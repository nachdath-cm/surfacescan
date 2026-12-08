"""
Découverte des sous-domaines : Certificate Transparency (crt.sh) + subfinder
si le binaire est installé, puis résolution DNS pour ne garder que les hôtes
vivants.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass, field

import httpx

from app.config import settings
from app.core.models import Category, Finding, Severity
from app.core.net import is_in_scope, is_public_ip
from app.scanners.dns_utils import make_resolver, name_exists, query_names

log = logging.getLogger(__name__)

# Préfixes qui ne devraient généralement pas être joignables publiquement.
SENSITIVE_PREFIXES: dict[str, str] = {
    "dev": "environnement de développement",
    "test": "environnement de test",
    "staging": "pré-production",
    "preprod": "pré-production",
    "recette": "environnement de recette",
    "demo": "démonstration",
    "old": "ancienne version",
    "backup": "sauvegarde",
    "bak": "sauvegarde",
    "admin": "administration",
    "phpmyadmin": "administration de base de données",
    "pma": "administration de base de données",
    "cpanel": "panneau d'hébergement",
    "whm": "panneau d'hébergement",
    "webdisk": "accès fichiers cPanel",
    "ftp": "transfert de fichiers",
    "jenkins": "intégration continue",
    "gitlab": "dépôt de code",
    "git": "dépôt de code",
    "vpn": "accès VPN",
    "remote": "accès distant",
    "intranet": "intranet",
    "erp": "ERP",
    "crm": "CRM",
}

# Cibles de CNAME connues pour permettre un "subdomain takeover" lorsque la
# ressource a été supprimée côté fournisseur.
TAKEOVER_SUFFIXES = (
    ".github.io", ".herokuapp.com", ".herokudns.com", ".azurewebsites.net",
    ".cloudapp.net", ".trafficmanager.net", ".blob.core.windows.net",
    ".s3.amazonaws.com", ".netlify.app", ".vercel.app", ".myshopify.com",
    ".wpengine.com", ".pantheonsite.io", ".surge.sh", ".bitbucket.io",
    ".ghost.io", ".helpscoutdocs.com", ".zendesk.com", ".readthedocs.io",
)


@dataclass
class Host:
    name: str
    ips: list[str] = field(default_factory=list)
    cname: str | None = None

    def to_dict(self) -> dict:
        return {"name": self.name, "ips": self.ips, "cname": self.cname}


async def from_crtsh(domain: str, client: httpx.AsyncClient) -> set[str]:
    for attempt in range(3):
        try:
            r = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                timeout=settings.crtsh_timeout,
            )
            if r.status_code == 200:
                return parse_crtsh(r.json(), domain)
            log.warning("crt.sh HTTP %s (essai %d)", r.status_code, attempt + 1)
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("crt.sh erreur %s (essai %d)", exc, attempt + 1)
        await asyncio.sleep(2 * (attempt + 1))
    raise RuntimeError("crt.sh indisponible")


def parse_crtsh(entries: list[dict], domain: str) -> set[str]:
    names: set[str] = set()
    for entry in entries:
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name and " " not in name and "@" not in name and is_in_scope(name, domain):
                names.add(name)
    return names


async def from_subfinder(domain: str) -> set[str]:
    binary = shutil.which(settings.subfinder_path)
    if not binary:
        return set()
    proc = await asyncio.create_subprocess_exec(
        binary, "-d", domain, "-silent", "-timeout", "20",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=settings.subfinder_timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return set()
    return {
        line.strip().lower() for line in out.decode(errors="replace").splitlines()
        if line.strip() and is_in_scope(line.strip(), domain)
    }


async def _resolve(resolver, name: str) -> Host:
    cnames = await query_names(resolver, name, "CNAME")
    ips = await query_names(resolver, name, "A") + await query_names(resolver, name, "AAAA")
    return Host(name=name, ips=sorted(set(ips)), cname=cnames[0] if cnames else None)


async def discover(domain: str) -> tuple[list[Host], list[Finding], list[str]]:
    errors: list[str] = []
    async with httpx.AsyncClient(headers={"User-Agent": "SurfaceScan/0.1"}) as client:
        crt_task = asyncio.create_task(from_crtsh(domain, client))
        sf_task = asyncio.create_task(from_subfinder(domain))
        names: set[str] = {domain, f"www.{domain}"}
        try:
            names |= await crt_task
        except RuntimeError as exc:
            errors.append(f"Certificate Transparency : {exc}")
        names |= await sf_task

    candidates = sorted(names, key=lambda n: (n.count("."), n))
    truncated = len(candidates) > settings.max_subdomains
    candidates = candidates[: settings.max_subdomains]

    resolver = make_resolver()
    sem = asyncio.Semaphore(20)

    async def resolve_one(n: str) -> Host:
        async with sem:
            return await _resolve(resolver, n)

    resolved = await asyncio.gather(*(resolve_one(n) for n in candidates))
    live = [h for h in resolved if h.ips]
    dangling = [h for h in resolved if h.cname and not h.ips]

    findings: list[Finding] = []
    findings.append(Finding(
        Category.SUBDOMAINS, Severity.INFO,
        f"{len(live)} hôte(s) actif(s) découvert(s)",
        f"{len(names)} nom(s) trouvés via Certificate Transparency"
        f"{' et subfinder' if shutil.which(settings.subfinder_path) else ''}, "
        f"dont {len(live)} résolvent vers une adresse IP."
        + (f" Analyse limitée aux {settings.max_subdomains} premiers." if truncated else ""),
        recommendation="Tenir un inventaire à jour de tous les sous-domaines et supprimer ceux qui ne servent plus.",
    ))

    for h in live:
        labels = h.name.removesuffix("." + domain).split(".") if h.name != domain else []
        prefix = next(
            (p for p in (lbl.rstrip("0123456789-") for lbl in labels) if p in SENSITIVE_PREFIXES),
            None,
        )
        if prefix:
            findings.append(Finding(
                Category.SUBDOMAINS, Severity.MEDIUM,
                f"Sous-domaine sensible exposé : {h.name}",
                f"Ce nom évoque un(e) {SENSITIVE_PREFIXES[prefix]}. Ce type de service est souvent "
                "moins protégé que le site principal et constitue une cible prioritaire pour un attaquant.",
                location=h.name,
                recommendation="Vérifier s'il doit vraiment être accessible depuis Internet ; sinon le "
                               "restreindre par IP/VPN ou le supprimer du DNS.",
            ))
        private = [ip for ip in h.ips if not is_public_ip(ip)]
        if private:
            findings.append(Finding(
                Category.SUBDOMAINS, Severity.LOW,
                f"Adresse IP interne publiée dans le DNS : {h.name}",
                f"{h.name} pointe vers {', '.join(private)}. Cela révèle la structure du réseau interne.",
                location=h.name,
                recommendation="Ne publier les enregistrements internes que sur un DNS interne.",
            ))

    for h in dangling:
        exists = await name_exists(resolver, h.cname) if h.cname else None
        risky = h.cname and h.cname.lower().endswith(TAKEOVER_SUFFIXES)
        if exists is False:
            findings.append(Finding(
                Category.SUBDOMAINS, Severity.HIGH if risky else Severity.MEDIUM,
                f"CNAME orphelin : {h.name}",
                f"{h.name} est un alias vers {h.cname}, qui n'existe plus. "
                + ("Ce fournisseur permet à n'importe qui de recréer la ressource et de "
                   "publier son propre contenu sous votre nom de domaine (subdomain takeover)."
                   if risky else
                   "Si quelqu'un peut réenregistrer cette cible, il contrôlera ce sous-domaine."),
                location=h.name,
                recommendation="Supprimer l'enregistrement CNAME s'il n'est plus utilisé.",
                reference="OWASP WSTG-CONF-10",
            ))

    return live, findings, errors
