"""
Scan de ports TCP (connect) sur une liste courte de services à risque.

Volontairement léger : pas de SYN scan, pas de -sV, uniquement des
connexions TCP complètes sur ~35 ports. Réservé aux domaines vérifiés.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from app.config import settings
from app.core.models import Category, Finding, Severity

# port -> (service, sévérité si ouvert, explication)
PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP", Severity.MEDIUM, "FTP transmet identifiants et fichiers en clair."),
    22: ("SSH", Severity.LOW, "SSH exposé : cible permanente d'attaques par force brute."),
    23: ("Telnet", Severity.CRITICAL, "Telnet transmet tout en clair, y compris les mots de passe."),
    25: ("SMTP", Severity.INFO, "Serveur de messagerie (normal si vous hébergez vos e-mails)."),
    53: ("DNS", Severity.INFO, "Serveur DNS exposé."),
    80: ("HTTP", Severity.INFO, "Serveur web."),
    110: ("POP3", Severity.LOW, "POP3 non chiffré."),
    111: ("RPCbind", Severity.HIGH, "RPCbind ne devrait jamais être exposé à Internet."),
    135: ("MS-RPC", Severity.HIGH, "Service RPC Windows exposé."),
    139: ("NetBIOS", Severity.HIGH, "Partage Windows (NetBIOS) exposé."),
    143: ("IMAP", Severity.LOW, "IMAP non chiffré."),
    443: ("HTTPS", Severity.INFO, "Serveur web chiffré."),
    445: ("SMB", Severity.CRITICAL, "Partage de fichiers Windows exposé (vecteur des rançongiciels type WannaCry)."),
    465: ("SMTPS", Severity.INFO, "Messagerie chiffrée."),
    587: ("Submission", Severity.INFO, "Envoi de messagerie."),
    993: ("IMAPS", Severity.INFO, "IMAP chiffré."),
    995: ("POP3S", Severity.INFO, "POP3 chiffré."),
    1433: ("MSSQL", Severity.HIGH, "Base de données SQL Server accessible depuis Internet."),
    1521: ("Oracle", Severity.HIGH, "Base de données Oracle accessible depuis Internet."),
    2082: ("cPanel", Severity.LOW, "Interface cPanel non chiffrée."),
    2083: ("cPanel SSL", Severity.INFO, "Interface d'administration cPanel."),
    2086: ("WHM", Severity.LOW, "Interface WHM non chiffrée."),
    2087: ("WHM SSL", Severity.INFO, "Interface d'administration WHM."),
    2222: ("SSH/DirectAdmin", Severity.LOW, "SSH alternatif ou DirectAdmin exposé."),
    3306: ("MySQL", Severity.HIGH, "Base de données MySQL/MariaDB accessible depuis Internet."),
    3389: ("RDP", Severity.CRITICAL, "Bureau à distance Windows exposé : premier vecteur d'entrée des rançongiciels."),
    5432: ("PostgreSQL", Severity.HIGH, "Base de données PostgreSQL accessible depuis Internet."),
    5900: ("VNC", Severity.CRITICAL, "Prise de contrôle à distance VNC exposée."),
    6379: ("Redis", Severity.CRITICAL, "Redis exposé, souvent sans authentification."),
    8080: ("HTTP-alt", Severity.LOW, "Serveur web secondaire (souvent une console d'admin ou un environnement de test)."),
    8443: ("HTTPS-alt", Severity.LOW, "Serveur web secondaire (souvent une console d'admin)."),
    8888: ("HTTP-alt", Severity.LOW, "Serveur web secondaire."),
    9200: ("Elasticsearch", Severity.CRITICAL, "Elasticsearch exposé : fuites massives de données fréquentes."),
    10000: ("Webmin", Severity.HIGH, "Console d'administration Webmin exposée."),
    11211: ("Memcached", Severity.HIGH, "Memcached exposé (fuite de données, amplification DDoS)."),
    27017: ("MongoDB", Severity.CRITICAL, "MongoDB exposé, souvent sans authentification."),
}

BANNER_PORTS = {21, 22, 25, 110, 143, 2222}


@dataclass
class OpenPort:
    ip: str
    port: int
    service: str
    banner: str = ""

    def to_dict(self) -> dict:
        return {"ip": self.ip, "port": self.port, "service": self.service, "banner": self.banner}


async def _probe(ip: str, port: int, sem: asyncio.Semaphore) -> OpenPort | None:
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=settings.port_connect_timeout
            )
        except (OSError, asyncio.TimeoutError):
            return None
        banner = ""
        if port in BANNER_PORTS:
            try:
                data = await asyncio.wait_for(reader.read(200), timeout=2.0)
                banner = data.decode("utf-8", errors="replace").strip().splitlines()[0][:120] if data else ""
            except (OSError, asyncio.TimeoutError, IndexError):
                pass
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return OpenPort(ip, port, PORTS[port][0], banner)


async def scan(ip_to_hosts: dict[str, list[str]]) -> tuple[list[OpenPort], list[Finding]]:
    """ip_to_hosts : IP publique -> noms d'hôte qui pointent dessus."""
    ips = list(ip_to_hosts)[: settings.max_ips_port_scan]
    sem = asyncio.Semaphore(100)
    results = await asyncio.gather(*(_probe(ip, p, sem) for ip in ips for p in PORTS))
    open_ports = [r for r in results if r]
    return open_ports, findings_for(open_ports, ip_to_hosts)


def findings_for(open_ports: list[OpenPort], ip_to_hosts: dict[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []
    by_port: dict[int, list[OpenPort]] = {}
    for op in open_ports:
        by_port.setdefault(op.port, []).append(op)

    for port, items in sorted(by_port.items()):
        service, severity, why = PORTS[port]
        if severity == Severity.INFO:
            continue
        locations = []
        for op in items:
            hosts = ", ".join(ip_to_hosts.get(op.ip, [])[:3])
            locations.append(f"{op.ip}:{port}" + (f" ({hosts})" if hosts else ""))
        banners = sorted({op.banner for op in items if op.banner})
        desc = why
        if banners:
            desc += f" Bannière : « {banners[0]} »."
        findings.append(Finding(
            Category.PORTS, severity,
            f"Port {port}/{service} ouvert sur {len(items)} adresse(s)",
            desc,
            location="; ".join(locations[:5]),
            recommendation=_recommendation(port),
        ))
    return findings


def _recommendation(port: int) -> str:
    if port in (3306, 5432, 1433, 1521, 6379, 27017, 9200, 11211):
        return ("Fermer ce port au pare-feu : une base de données ne doit être joignable que "
                "depuis le serveur applicatif (localhost ou réseau privé).")
    if port in (3389, 5900, 445, 139, 135, 111):
        return ("Fermer immédiatement ce port côté Internet et passer par un VPN pour l'accès "
                "distant.")
    if port == 23:
        return "Désactiver Telnet et utiliser SSH."
    if port == 21:
        return "Remplacer FTP par SFTP, ou au minimum imposer FTPS."
    if port in (22, 2222):
        return ("Authentification par clé uniquement, désactiver le login root, installer "
                "fail2ban, ou restreindre l'accès par IP.")
    if port in (2082, 2086):
        return "Utiliser uniquement les ports chiffrés (2083/2087)."
    return "Vérifier que ce service doit être public ; sinon le restreindre par IP ou le fermer."
