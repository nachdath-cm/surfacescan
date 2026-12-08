"""
Validation des domaines et garde-fous réseau.

Le scanner tourne sur notre infra : tout ce qu'il contacte doit être une IP
publique, sinon un client pourrait nous faire scanner notre propre réseau
interne (SSRF) via un sous-domaine qui pointe sur 10.x / 127.0.0.1.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*\.(xn--[a-z0-9-]{{2,59}}|[a-z]{{2,63}})$")


class InvalidDomain(ValueError):
    pass


def normalize_domain(raw: str) -> str:
    """'https://www.Exemple.bj/contact' -> 'exemple.bj'."""
    value = (raw or "").strip().lower()
    if not value:
        raise InvalidDomain("Domaine vide.")
    if "://" not in value:
        value = "//" + value
    host = urlsplit(value).hostname or ""
    host = host.rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if host.startswith("www."):
        host = host[4:]
    try:
        ipaddress.ip_address(host)
        raise InvalidDomain("Indiquez un nom de domaine, pas une adresse IP.")
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomain(f"Nom de domaine invalide : {raw!r}") from exc
    if not DOMAIN_RE.match(host):
        raise InvalidDomain(f"Nom de domaine invalide : {raw!r}")
    return host


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def is_in_scope(hostname: str, domain: str) -> bool:
    hostname = hostname.lower().rstrip(".")
    return hostname == domain or hostname.endswith("." + domain)
