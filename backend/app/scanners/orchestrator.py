"""Enchaîne les scanners et produit un ScanReport."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from urllib.parse import urlsplit

from app.core.models import Category, ScanReport
from app.core.net import is_public_ip
from app.scanners import cms, email_auth, http_probe, ports, subdomains, tls_check

log = logging.getLogger(__name__)

ProgressCb = Callable[[int, str], None]


async def run_scan(domain: str, mode: str, progress: ProgressCb | None = None) -> ScanReport:
    report = ScanReport(domain=domain, mode=mode)

    def step(pct: int, label: str) -> None:
        log.info("[%s] %d%% %s", domain, pct, label)
        if progress:
            progress(pct, label)

    async def guarded(name: str, coro):
        try:
            return await coro
        except Exception as exc:  # un scanner en panne ne doit pas tuer le scan
            log.exception("Scanner %s en échec", name)
            report.errors.append(f"{name} : {exc.__class__.__name__}: {exc}")
            return None

    step(5, "Recherche des sous-domaines et des enregistrements e-mail")
    sub_res, mail_res = await asyncio.gather(
        guarded("Sous-domaines", subdomains.discover(domain)),
        guarded("E-mail", email_auth.scan(domain)),
    )
    hosts: list[subdomains.Host] = []
    if sub_res:
        hosts, sub_findings, sub_errors = sub_res
        report.add(Category.SUBDOMAINS, sub_findings)
        report.errors.extend(sub_errors)
        report.assets["hosts"] = [h.to_dict() for h in hosts]
    if mail_res:
        mail_findings, mail_info = mail_res
        report.add(Category.EMAIL, mail_findings)
        report.assets["email"] = mail_info

    step(35, "Analyse du site web (HTTPS, en-têtes, certificat)")
    web = await guarded("Site web", http_probe.fetch_homepage(domain))
    page = plain = None
    if web:
        page, plain, web_errors = web
        findings = http_probe.analyze(page, plain, domain)
        if page:
            report.add(Category.HTTP_HEADERS, findings)
            report.assets["website"] = {"url": page.url, "status": page.status,
                                        "server": page.headers.get("server", "")}
        elif plain:
            # Site en HTTP seul : le constat porte sur TLS, les en-têtes ne sont pas évalués.
            report.add(Category.TLS, findings)
            report.errors.extend(web_errors)
        else:
            # Injoignable : ne pas compter ces catégories comme « parfaites ».
            report.errors.append("Site web injoignable (ni HTTPS ni HTTP) : en-têtes, TLS et CMS non évalués")
            report.errors.extend(web_errors)

    tls_host = domain
    if page:
        tls_host = urlsplit(page.url).hostname or domain
    tls_info = await guarded("TLS", tls_check.check(tls_host))
    if tls_info:
        report.add(Category.TLS, tls_check.analyze(tls_info))
        report.assets["tls"] = tls_info.to_dict()
    elif page:
        report.errors.append(f"TLS : impossible d'inspecter {tls_host}:443")

    step(55, "Détection du CMS et des versions")
    if page:
        info = cms.detect(page)
        if info.name:
            await guarded("CMS", cms.enrich(info, page.url))
        report.add(Category.CMS, cms.analyze(info, page.url))
        report.assets["cms"] = info.to_dict()

    if mode == "full":
        step(70, "Scan des ports exposés")
        ip_to_hosts: dict[str, list[str]] = {}
        for h in hosts:
            for ip in h.ips:
                if is_public_ip(ip) and ":" not in ip:  # IPv4 uniquement pour l'instant
                    ip_to_hosts.setdefault(ip, []).append(h.name)
        port_res = await guarded("Ports", ports.scan(ip_to_hosts))
        if port_res:
            open_ports, port_findings = port_res
            report.add(Category.PORTS, port_findings)
            report.assets["open_ports"] = [p.to_dict() for p in open_ports]
            report.assets["ips_scanned"] = len(ip_to_hosts)

    step(95, "Calcul du score")
    return report
