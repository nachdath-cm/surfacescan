"""
Récupération HTTP sûre (redirections suivies à la main, chaque saut vérifié
pour ne jamais atteindre une IP privée) + analyse des en-têtes de sécurité.
"""

from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app.config import settings
from app.core.models import Category, Finding, Severity
from app.core.net import is_public_ip

UA = "Mozilla/5.0 (compatible; SurfaceScan/0.1; +security audit)"
MAX_BODY = 1_500_000


class UnsafeTarget(Exception):
    pass


@dataclass
class Page:
    url: str
    status: int
    headers: httpx.Headers
    body: str
    set_cookies: list[str] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)


async def _assert_public(host: str) -> None:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTarget(f"{host} ne résout pas") from exc
    for info in infos:
        if not is_public_ip(info[4][0]):
            raise UnsafeTarget(f"{host} pointe vers une adresse non publique")


async def safe_get(client: httpx.AsyncClient, url: str, follow: bool = True,
                   max_redirects: int = 5) -> Page:
    chain: list[str] = []
    cookies: list[str] = []
    for _ in range(max_redirects + 1):
        await _assert_public(urlsplit(url).hostname or "")
        async with client.stream("GET", url, follow_redirects=False) as resp:
            body_bytes = b""
            async for chunk in resp.aiter_bytes():
                body_bytes += chunk
                if len(body_bytes) > MAX_BODY:
                    break
            cookies.extend(resp.headers.get_list("set-cookie"))
            if follow and resp.is_redirect and "location" in resp.headers:
                chain.append(url)
                url = urljoin(url, resp.headers["location"])
                continue
            enc = resp.encoding or "utf-8"
            return Page(url, resp.status_code, resp.headers,
                        body_bytes.decode(enc, errors="replace"), cookies, chain)
    raise UnsafeTarget("Trop de redirections")


def make_client() -> httpx.AsyncClient:
    # verify=False : la validité du certificat est jugée par le scanner TLS ;
    # ici on veut lire les en-têtes même si le certificat est cassé.
    return httpx.AsyncClient(
        headers={"User-Agent": UA}, timeout=settings.http_timeout, verify=False
    )


async def fetch_homepage(domain: str) -> tuple[Page | None, Page | None, list[str]]:
    """Retourne (page HTTPS finale, réponse brute http:// sans suivi, erreurs)."""
    errors: list[str] = []
    https_page = plain = None
    async with make_client() as client:
        for host in (domain, f"www.{domain}"):
            try:
                https_page = await safe_get(client, f"https://{host}/")
                break
            except (httpx.HTTPError, UnsafeTarget) as exc:
                errors.append(f"https://{host} : {exc.__class__.__name__}")
        for host in (domain, f"www.{domain}"):
            try:
                plain = await safe_get(client, f"http://{host}/", follow=False)
                break
            except (httpx.HTTPError, UnsafeTarget):
                continue
    return https_page, plain, errors


# ---------------------------------------------------------------------------
# Analyse
# ---------------------------------------------------------------------------

PHP_EOL_BELOW = (8, 2)  # 8.1 en fin de vie depuis le 31/12/2025


def analyze(page: Page | None, plain: Page | None, domain: str) -> list[Finding]:
    f: list[Finding] = []
    cat = Category.HTTP_HEADERS

    if page is None:
        if plain is not None:
            f.append(Finding(
                Category.TLS, Severity.HIGH, "Site accessible uniquement en HTTP",
                "Aucune réponse HTTPS exploitable : les visiteurs et leurs formulaires transitent en clair.",
                location=f"http://{domain}",
                recommendation="Installer un certificat (Let's Encrypt est gratuit) et rediriger tout le trafic vers HTTPS.",
            ))
        return f

    loc = page.url
    if plain is not None:
        loc_header = plain.headers.get("location", "")
        if not (plain.status in (301, 302, 307, 308) and loc_header.startswith("https://")):
            f.append(Finding(
                Category.TLS, Severity.MEDIUM, "Pas de redirection HTTP → HTTPS",
                f"http://{domain}/ répond {plain.status} sans rediriger vers HTTPS : un visiteur "
                "qui tape l'adresse sans « https » navigue en clair.",
                location=f"http://{domain}/",
                recommendation="Ajouter une redirection permanente (301) de HTTP vers HTTPS.",
            ))

    h = page.headers
    hsts = h.get("strict-transport-security")
    if not hsts:
        f.append(Finding(
            cat, Severity.MEDIUM, "En-tête Strict-Transport-Security (HSTS) absent",
            "Sans HSTS, un attaquant sur le même réseau (Wi-Fi public) peut forcer une connexion "
            "non chiffrée au premier accès.",
            location=loc,
            recommendation="Ajouter : Strict-Transport-Security: max-age=31536000; includeSubDomains",
            reference="OWASP Secure Headers",
        ))
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if not m or int(m.group(1)) < 15_552_000:
            f.append(Finding(
                cat, Severity.LOW, "HSTS avec une durée trop courte",
                f"Valeur actuelle : « {hsts} ». Une durée inférieure à 6 mois offre une protection limitée.",
                location=loc,
                recommendation="Utiliser max-age=31536000 (1 an).",
            ))

    csp = h.get("content-security-policy")
    if not csp:
        f.append(Finding(
            cat, Severity.MEDIUM, "Content-Security-Policy absente",
            "La CSP limite l'impact d'une faille XSS ou d'un script malveillant injecté (ex. skimmer de carte bancaire).",
            location=loc,
            recommendation="Définir une CSP, en commençant en mode Content-Security-Policy-Report-Only.",
            reference="OWASP Secure Headers",
        ))

    if not h.get("x-frame-options") and not (csp and "frame-ancestors" in csp):
        f.append(Finding(
            cat, Severity.LOW, "Protection anti-clickjacking absente",
            "Le site peut être affiché dans une iframe sur un site tiers pour piéger les clics des visiteurs.",
            location=loc,
            recommendation="Ajouter X-Frame-Options: SAMEORIGIN ou CSP frame-ancestors 'self'.",
        ))
    if (h.get("x-content-type-options") or "").lower() != "nosniff":
        f.append(Finding(
            cat, Severity.LOW, "X-Content-Type-Options: nosniff absent",
            "Le navigateur peut interpréter un fichier téléversé comme un script.",
            location=loc, recommendation="Ajouter X-Content-Type-Options: nosniff.",
        ))
    if not h.get("referrer-policy"):
        f.append(Finding(
            cat, Severity.INFO, "Referrer-Policy absente",
            "Les URL complètes (avec paramètres) peuvent fuiter vers les sites tiers.",
            location=loc, recommendation="Ajouter Referrer-Policy: strict-origin-when-cross-origin.",
        ))

    server = h.get("server", "")
    if re.search(r"\d", server):
        f.append(Finding(
            cat, Severity.LOW, "Version du serveur web divulguée",
            f"En-tête Server : « {server} ». Indique à un attaquant quelles failles tester.",
            location=loc, recommendation="Masquer la version (ServerTokens Prod / server_tokens off).",
        ))
    powered = h.get("x-powered-by", "")
    if powered:
        f.append(Finding(
            cat, Severity.LOW, "En-tête X-Powered-By divulgué",
            f"X-Powered-By : « {powered} ».",
            location=loc, recommendation="Supprimer cet en-tête (expose_php = Off pour PHP).",
        ))
        m = re.search(r"PHP/(\d+)\.(\d+)(?:\.(\d+))?", powered)
        if m and (int(m.group(1)), int(m.group(2))) < PHP_EOL_BELOW:
            f.append(Finding(
                Category.CMS, Severity.HIGH, f"PHP {m.group(1)}.{m.group(2)} en fin de vie",
                "Cette version de PHP ne reçoit plus de correctifs de sécurité.",
                location=loc,
                recommendation="Passer à PHP 8.3 ou plus récent (souvent un simple réglage dans cPanel / hPanel).",
                reference="https://www.php.net/supported-versions.php",
            ))

    insecure = []
    for c in page.set_cookies:
        parts = c.split(";")
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.strip().split("=", 1)[0].lower() for p in parts[1:]}
        if "secure" not in attrs or "httponly" not in attrs:
            insecure.append(name)
    if insecure:
        f.append(Finding(
            cat, Severity.LOW, "Cookies sans attributs Secure/HttpOnly",
            f"Cookies concernés : {', '.join(sorted(set(insecure))[:8])}.",
            location=loc,
            recommendation="Positionner Secure et HttpOnly (et SameSite=Lax) sur les cookies de session.",
        ))
    return f
