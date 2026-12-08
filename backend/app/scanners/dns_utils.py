"""Petits helpers DNS asynchrones (dnspython)."""

from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.config import settings


def make_resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = settings.dns_timeout
    r.timeout = settings.dns_timeout
    return r


async def query_txt(resolver, name: str) -> list[str]:
    try:
        answer = await resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        return []
    out = []
    for rdata in answer:
        out.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
    return out


async def query_names(resolver, name: str, rtype: str) -> list[str]:
    try:
        answer = await resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
            dns.exception.Timeout):
        return []
    return [r.to_text().rstrip(".") for r in answer]


async def name_exists(resolver, name: str) -> bool | None:
    """True/False si on sait, None si le DNS ne répond pas (ne pas conclure)."""
    try:
        await resolver.resolve(name, "A")
        return True
    except dns.resolver.NXDOMAIN:
        return False
    except dns.resolver.NoAnswer:
        return True
    except (dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
