from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.models import Category, Finding, Severity
from app.core.net import InvalidDomain, is_public_ip, normalize_domain
from app.core.scoring import assess
from app.scanners import cms, email_auth, http_probe, ports, subdomains, tls_check


def titles(findings):
    return [f.title for f in findings]


# --- domaines ---------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("exemple.bj", "exemple.bj"),
    ("https://www.Exemple.BJ/contact?x=1", "exemple.bj"),
    ("shop.exemple.co.uk.", "shop.exemple.co.uk"),
    ("*.exemple.bj", "exemple.bj"),
    ("café.fr", "xn--caf-dma.fr"),
])
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "192.168.1.1", "exa mple.bj", "-bad.bj", "a..b"])
def test_normalize_domain_rejects(raw):
    with pytest.raises(InvalidDomain):
        normalize_domain(raw)


def test_public_ip():
    assert is_public_ip("8.8.8.8")
    for ip in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.0.1", "::1", "nope"):
        assert not is_public_ip(ip)


# --- e-mail -----------------------------------------------------------------

def test_spf_missing_with_mx_is_high():
    f, rec = email_auth.analyze_spf(["google-site-verification=x"], True, "a.bj")
    assert rec is None and f[0].severity == Severity.HIGH


def test_spf_missing_without_mx():
    f, _ = email_auth.analyze_spf([], False, "a.bj")
    assert f[0].severity == Severity.MEDIUM and "-all" in f[0].recommendation


@pytest.mark.parametrize("record,severity", [
    ("v=spf1 include:_spf.google.com +all", Severity.HIGH),
    ("v=spf1 include:_spf.google.com ?all", Severity.MEDIUM),
    ("v=spf1 include:_spf.google.com", Severity.MEDIUM),
])
def test_spf_weak(record, severity):
    f, _ = email_auth.analyze_spf([record], True, "a.bj")
    assert [x.severity for x in f] == [severity]


def test_spf_good():
    assert email_auth.analyze_spf(["v=spf1 include:_spf.google.com ~all"], True, "a.bj")[0] == []
    assert email_auth.analyze_spf(["v=spf1 redirect=_spf.a.bj"], True, "a.bj")[0] == []


def test_spf_duplicate_and_lookup_limit():
    f, _ = email_auth.analyze_spf(["v=spf1 -all", "v=spf1 mx -all"], True, "a.bj")
    assert "Plusieurs" in f[0].title
    many = "v=spf1 " + " ".join(f"include:s{i}.x.com" for i in range(11)) + " -all"
    f, _ = email_auth.analyze_spf([many], True, "a.bj")
    assert any("trop complexe" in t for t in titles(f))


def test_dmarc():
    f, _ = email_auth.analyze_dmarc([], "a.bj")
    assert f[0].severity == Severity.HIGH
    assert email_auth.analyze_dmarc([], "a.bj", has_mx=False)[0] == []
    f, _ = email_auth.analyze_dmarc(["v=DMARC1; p=none"], "a.bj")
    assert {x.severity for x in f} == {Severity.MEDIUM, Severity.LOW}
    f, _ = email_auth.analyze_dmarc(["v=DMARC1; p=reject; rua=mailto:d@a.bj"], "a.bj")
    assert f == []
    f, _ = email_auth.analyze_dmarc(["v=DMARC1; p=quarantine; pct=20; rua=mailto:d@a.bj"], "a.bj")
    assert "20%" in f[0].title


# --- HTTP -------------------------------------------------------------------

def page(headers=None, body="", cookies=None, url="https://a.bj/"):
    return http_probe.Page(url, 200, httpx.Headers(headers or {}), body, cookies or [])


def test_headers_bare_site():
    f = http_probe.analyze(page({"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"},
                                cookies=["PHPSESSID=abc; path=/"]),
                           http_probe.Page("http://a.bj/", 200, httpx.Headers({}), ""), "a.bj")
    t = titles(f)
    assert "En-tête Strict-Transport-Security (HSTS) absent" in t
    assert "Content-Security-Policy absente" in t
    assert "Pas de redirection HTTP → HTTPS" in t
    assert "Version du serveur web divulguée" in t
    assert any("PHP 7.4 en fin de vie" in x for x in t)
    assert "Cookies sans attributs Secure/HttpOnly" in t


def test_headers_hardened_site():
    good = page({
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Server": "nginx",
    }, cookies=["sid=1; Path=/; Secure; HttpOnly; SameSite=Lax"])
    redirect = http_probe.Page("http://a.bj/", 301, httpx.Headers({"Location": "https://a.bj/"}), "")
    assert http_probe.analyze(good, redirect, "a.bj") == []


def test_cookie_name_containing_secure_is_not_fooled():
    f = http_probe.analyze(page(cookies=["secure_httponly_pref=1; path=/"]), None, "a.bj")
    assert "Cookies sans attributs Secure/HttpOnly" in titles(f)


def test_http_only_site():
    f = http_probe.analyze(None, http_probe.Page("http://a.bj/", 200, httpx.Headers({}), ""), "a.bj")
    assert f[0].category == Category.TLS and f[0].severity == Severity.HIGH


# --- TLS --------------------------------------------------------------------

def tls(**kw):
    base = dict(host="a.bj", valid=True, verify_error="", issuer="Let's Encrypt", sans=["a.bj"],
                negotiated="TLSv1.3", legacy_protocols=[],
                not_after=datetime.now(timezone.utc) + timedelta(days=80))
    base.update(kw)
    return tls_check.TLSInfo(**base)


def test_tls_ok():
    assert tls_check.analyze(tls()) == []


def test_tls_problems():
    expired = tls(valid=False, verify_error="certificate has expired",
                  not_after=datetime.now(timezone.utc) - timedelta(days=3))
    assert titles(tls_check.analyze(expired)) == ["Certificat TLS expiré"]
    assert tls_check.analyze(tls(valid=False, verify_error="Hostname mismatch"))[0].severity == Severity.HIGH
    soon = tls_check.analyze(tls(not_after=datetime.now(timezone.utc) + timedelta(days=5, hours=1)))
    assert soon[0].severity == Severity.MEDIUM
    legacy = tls_check.analyze(tls(legacy_protocols=["TLS 1.0"], negotiated="TLSv1.2"))
    assert {f.severity for f in legacy} == {Severity.MEDIUM, Severity.INFO}


# --- CMS --------------------------------------------------------------------

WP_HTML = """<html><head><meta name="generator" content="WordPress 6.1.1" />
<link href="/wp-content/plugins/contact-form-7/style.css"><script src="/wp-content/plugins/elementor/a.js">
</head></html>"""


def test_cms_wordpress_outdated():
    info = cms.detect(page(body=WP_HTML))
    assert info.name == "WordPress" and info.version == "6.1.1"
    assert info.plugins == ["contact-form-7", "elementor"]
    info.latest = "6.8.3"
    info.exposed = ["xmlrpc.php"]
    f = cms.analyze(info, "https://a.bj/")
    t = titles(f)
    assert "WordPress pas à jour (6.1.1 → 6.8.3)" in t
    assert next(x for x in f if "pas à jour" in x.title).severity == Severity.HIGH
    assert "xmlrpc.php accessible" in t


def test_cms_known_vulns_and_eol():
    f = cms.analyze(cms.CMSInfo(name="Joomla", version="4.2.7"), "u")
    assert any(x.reference == "CVE-2023-23752" for x in f)
    assert not any(x.reference == "CVE-2023-23752" for x in cms.analyze(cms.CMSInfo(name="Joomla", version="4.2.8"), "u"))
    f = cms.analyze(cms.CMSInfo(name="Drupal", version="7.50"), "u")
    assert any(x.reference == "CVE-2018-7600" for x in f)
    assert any("n'est plus maintenu" in x.title for x in f)


def test_cms_none():
    assert cms.analyze(cms.detect(page(body="<html>hello</html>")), "u") == []


# --- sous-domaines / ports --------------------------------------------------

def test_parse_crtsh():
    entries = [{"name_value": "*.a.bj\nwww.a.bj\nmail.a.bj"}, {"name_value": "evil.com"},
               {"name_value": "dev.a.bj"}, {"name_value": "x@a.bj"}]
    assert subdomains.parse_crtsh(entries, "a.bj") == {"a.bj", "www.a.bj", "mail.a.bj", "dev.a.bj"}


def test_port_findings():
    ops = [ports.OpenPort("1.2.3.4", 443, "HTTPS"), ports.OpenPort("1.2.3.4", 3306, "MySQL"),
           ports.OpenPort("1.2.3.5", 3389, "RDP"), ports.OpenPort("1.2.3.4", 22, "SSH", "SSH-2.0-OpenSSH_7.4")]
    f = ports.findings_for(ops, {"1.2.3.4": ["a.bj"], "1.2.3.5": ["rdp.a.bj"]})
    sev = {x.title.split("/")[0]: x.severity for x in f}
    assert sev == {"Port 22": Severity.LOW, "Port 3306": Severity.HIGH, "Port 3389": Severity.CRITICAL}
    assert "OpenSSH_7.4" in next(x for x in f if "22/" in x.title).description


# --- score ------------------------------------------------------------------

def F(cat, sev):
    return Finding(cat, sev, "t", "d")


def test_score_perfect():
    a = assess([], set(Category))
    assert a.score == 100 and a.grade == "A" and a.risk_level == "FAIBLE"


def test_score_clean_categories_count():
    # Un seul LOW ne doit pas faire tomber tout le score (bug du Toolkit).
    a = assess([F(Category.HTTP_HEADERS, Severity.LOW)], set(Category))
    assert a.score > 95


def test_score_critical_cap():
    a = assess([F(Category.PORTS, Severity.CRITICAL)], set(Category))
    assert a.score <= 49 and a.risk_level == "ÉLEVÉ"
    a = assess([F(Category.EMAIL, Severity.HIGH)], set(Category))
    assert a.score <= 74 and a.risk_level == "MODÉRÉ"
