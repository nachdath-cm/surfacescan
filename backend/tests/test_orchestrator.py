import asyncio

import httpx

from app.core.models import Category
from app.scanners import email_auth, http_probe, orchestrator, subdomains, tls_check


def _patch(monkeypatch, homepage):
    async def discover(domain):
        return [], [], []

    async def email(domain):
        return [], {"dmarc": "v=DMARC1; p=reject"}

    async def fetch(domain):
        return homepage

    async def no_tls(host):
        return None

    monkeypatch.setattr(subdomains, "discover", discover)
    monkeypatch.setattr(email_auth, "scan", email)
    monkeypatch.setattr(http_probe, "fetch_homepage", fetch)
    monkeypatch.setattr(tls_check, "check", no_tls)


def test_unreachable_site_is_not_scored_as_perfect(monkeypatch):
    _patch(monkeypatch, (None, None, ["https://a.bj : ConnectTimeout"]))
    r = asyncio.run(orchestrator.run_scan("a.bj", "passive"))
    assert Category.HTTP_HEADERS not in r.categories_checked
    assert Category.TLS not in r.categories_checked
    assert Category.CMS not in r.categories_checked
    assert any("injoignable" in e for e in r.errors)


def test_http_only_site_flags_tls(monkeypatch):
    plain = http_probe.Page("http://a.bj/", 200, httpx.Headers({}), "")
    _patch(monkeypatch, (None, plain, ["https://a.bj : ConnectError"]))
    r = asyncio.run(orchestrator.run_scan("a.bj", "passive"))
    assert Category.TLS in r.categories_checked
    assert any(f.title == "Site accessible uniquement en HTTP" for f in r.findings)
