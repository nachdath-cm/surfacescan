"""
Détection de CMS (WordPress, Joomla, Drupal) et de leur version, puis
comparaison avec la dernière version publiée et une courte liste de failles
massivement exploitées.

Limite connue : les plugins WordPress sont listés mais pas croisés avec une
base de vulnérabilités (prochaine étape : API WPScan / Wordfence Intelligence).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from app.core.models import Category, Finding, Severity
from app.scanners.http_probe import Page, UnsafeTarget, make_client, safe_get

CAT = Category.CMS

Version = tuple[int, ...]


def parse_version(s: str) -> Version:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


@dataclass
class CMSInfo:
    name: str | None = None
    version: str | None = None
    latest: str | None = None
    plugins: list[str] = field(default_factory=list)
    exposed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "version": self.version, "latest": self.latest,
                "plugins": self.plugins, "exposed": self.exposed}


# (cms, version_min incluse, version_max exclue, sévérité, titre, référence)
KNOWN_VULNS: list[tuple[str, Version, Version, Severity, str, str]] = [
    ("WordPress", (4, 7, 0), (4, 7, 2), Severity.CRITICAL,
     "Injection de contenu via l'API REST (défacement massif en 2017)", "CVE-2017-1001000"),
    ("Joomla", (4, 0, 0), (4, 2, 8), Severity.CRITICAL,
     "Accès non authentifié aux webservices (fuite des identifiants de base de données)", "CVE-2023-23752"),
    ("Joomla", (1, 5, 0), (3, 4, 6), Severity.CRITICAL,
     "Exécution de code à distance par injection d'objet", "CVE-2015-8562"),
    ("Drupal", (7, 0, 0), (7, 58, 0), Severity.CRITICAL,
     "Drupalgeddon 2 : exécution de code à distance", "CVE-2018-7600"),
]

# Branches en fin de vie (plus aucun correctif de sécurité)
EOL_BRANCHES: list[tuple[str, Version, Version, str]] = [
    ("Joomla", (1, 0, 0), (4, 0, 0), "Joomla 3 et antérieurs : fin de support le 17/08/2023"),
    ("Drupal", (1, 0, 0), (8, 0, 0), "Drupal 7 et antérieurs : fin de support le 05/01/2025"),
    ("Drupal", (8, 0, 0), (10, 0, 0), "Drupal 8 et 9 : fin de support (11/2021 et 11/2023)"),
]


def detect(page: Page) -> CMSInfo:
    body = page.body
    h = page.headers
    info = CMSInfo()

    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I) \
        or re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator', body, re.I)
    generator = (gen.group(1) if gen else "") + " " + h.get("x-generator", "")

    if "wordpress" in generator.lower() or "/wp-content/" in body or "/wp-includes/" in body:
        info.name = "WordPress"
        m = re.search(r"WordPress\s+([\d.]+)", generator, re.I)
        if m:
            info.version = m.group(1)
        info.plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9_-]+)/", body, re.I)))[:30]
    elif "joomla" in generator.lower() or "/media/jui/" in body or "/media/system/js/" in body:
        info.name = "Joomla"
    elif "drupal" in generator.lower() or "drupal-settings-json" in body or "/sites/default/files/" in body:
        info.name = "Drupal"
        m = re.search(r"Drupal\s+(\d+)", generator, re.I)
        if m:
            info.version = m.group(1)
    return info


async def _get(client: httpx.AsyncClient, url: str) -> Page | None:
    try:
        return await safe_get(client, url)
    except (httpx.HTTPError, UnsafeTarget):
        return None


async def enrich(info: CMSInfo, base_url: str) -> None:
    """Requêtes complémentaires (GET publics, comme un visiteur) pour préciser la version."""
    base = base_url.rstrip("/")
    async with make_client() as client:
        if info.name == "WordPress":
            if not info.version:
                feed = await _get(client, f"{base}/feed/")
                if feed and feed.status == 200:
                    m = re.search(r"wordpress\.org/\?v=([\d.]+)", feed.body)
                    if m:
                        info.version = m.group(1)
            users = await _get(client, f"{base}/wp-json/wp/v2/users")
            if users and users.status == 200 and users.body.lstrip().startswith("[{"):
                info.exposed.append("wp-json/wp/v2/users")
            xmlrpc = await _get(client, f"{base}/xmlrpc.php")
            if xmlrpc and xmlrpc.status == 405 and "XML-RPC" in xmlrpc.body:
                info.exposed.append("xmlrpc.php")
            try:
                r = await client.get("https://api.wordpress.org/core/version-check/1.7/")
                info.latest = r.json()["offers"][0]["current"]
            except (httpx.HTTPError, ValueError, KeyError, IndexError):
                pass
        elif info.name == "Joomla":
            manifest = await _get(client, f"{base}/administrator/manifests/files/joomla.xml")
            if manifest and manifest.status == 200:
                m = re.search(r"<version>([\d.]+)</version>", manifest.body)
                if m:
                    info.version = m.group(1)
        elif info.name == "Drupal" and info.version in (None, "7"):
            changelog = await _get(client, f"{base}/CHANGELOG.txt")
            if changelog and changelog.status == 200:
                m = re.search(r"Drupal (7\.\d+)", changelog.body)
                if m:
                    info.version = m.group(1)


def analyze(info: CMSInfo, location: str) -> list[Finding]:
    if not info.name:
        return []
    f: list[Finding] = []
    v = parse_version(info.version) if info.version else None

    if v:
        f.append(Finding(
            CAT, Severity.LOW, f"Version de {info.name} divulguée ({info.version})",
            "La version exacte permet à un attaquant de cibler directement les failles connues.",
            location=location,
            recommendation="Masquer la balise generator et bloquer l'accès aux fichiers qui révèlent la version.",
        ))
        for cms, vmin, vmax, sev, title, ref in KNOWN_VULNS:
            if cms == info.name and vmin <= v < vmax:
                f.append(Finding(
                    CAT, sev, f"{info.name} {info.version} : {title}",
                    "Faille publique exploitée à grande échelle par des robots.",
                    location=location,
                    recommendation=f"Mettre à jour {info.name} immédiatement, puis vérifier l'absence de compromission.",
                    reference=ref,
                ))
        for cms, vmin, vmax, label in EOL_BRANCHES:
            if cms == info.name and vmin <= v < vmax:
                f.append(Finding(
                    CAT, Severity.HIGH, f"{info.name} {info.version} n'est plus maintenu",
                    f"{label}. Aucune nouvelle faille ne sera corrigée.",
                    location=location,
                    recommendation=f"Planifier la migration vers une version supportée de {info.name}.",
                ))
        if info.latest and v < parse_version(info.latest):
            lv = parse_version(info.latest)
            behind_major = (v[0], v[1] if len(v) > 1 else 0) < (lv[0], lv[1] if len(lv) > 1 else 0)
            f.append(Finding(
                CAT, Severity.HIGH if behind_major else Severity.MEDIUM,
                f"{info.name} pas à jour ({info.version} → {info.latest})",
                "Les mises à jour de WordPress corrigent régulièrement des failles de sécurité."
                + (" Le site a au moins une version majeure de retard." if behind_major else ""),
                location=location,
                recommendation="Faire une sauvegarde puis mettre à jour depuis le tableau de bord, "
                               "et activer les mises à jour automatiques de sécurité.",
            ))
    else:
        f.append(Finding(
            CAT, Severity.INFO, f"{info.name} détecté (version non déterminée)",
            "Le CMS est identifiable mais sa version est masquée, ce qui est une bonne pratique.",
            location=location,
            recommendation=f"S'assurer que {info.name}, son thème et ses extensions sont à jour.",
        ))

    if info.plugins:
        f.append(Finding(
            CAT, Severity.INFO, f"{len(info.plugins)} extension(s) WordPress identifiée(s)",
            "Extensions visibles depuis la page d'accueil : " + ", ".join(info.plugins) + ". "
            "Les extensions sont la première source de piratage des sites WordPress.",
            location=location,
            recommendation="Supprimer les extensions inutilisées et mettre à jour les autres.",
        ))
    if "wp-json/wp/v2/users" in info.exposed:
        f.append(Finding(
            CAT, Severity.LOW, "Liste des utilisateurs WordPress publique",
            "L'API REST révèle les identifiants de connexion des comptes, ce qui facilite la force brute.",
            location=f"{location.rstrip('/')}/wp-json/wp/v2/users",
            recommendation="Restreindre cet endpoint aux utilisateurs connectés (extension de sécurité ou filtre rest_endpoints).",
        ))
    if "xmlrpc.php" in info.exposed:
        f.append(Finding(
            CAT, Severity.LOW, "xmlrpc.php accessible",
            "XML-RPC permet de tester des centaines de mots de passe en une seule requête.",
            location=f"{location.rstrip('/')}/xmlrpc.php",
            recommendation="Désactiver XML-RPC si aucune application ne l'utilise (Jetpack, app mobile…).",
        ))
    return f
