"""Vérification du certificat et des versions de protocole TLS."""

from __future__ import annotations

import asyncio
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID

from app.config import settings
from app.core.models import Category, Finding, Severity
from app.core.net import is_public_ip


@dataclass
class TLSInfo:
    host: str
    valid: bool
    verify_error: str
    not_after: datetime | None
    issuer: str
    sans: list[str]
    negotiated: str
    legacy_protocols: list[str]

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "valid": self.valid,
            "verify_error": self.verify_error,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "issuer": self.issuer,
            "sans": self.sans,
            "negotiated": self.negotiated,
            "legacy_protocols": self.legacy_protocols,
        }


def _connect(host: str, ctx: ssl.SSLContext) -> ssl.SSLSocket:
    ip = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)[0][4][0]
    if not is_public_ip(ip):
        raise ConnectionError("adresse non publique")
    raw = socket.create_connection((ip, 443), timeout=settings.http_timeout)
    try:
        return ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise


def _accepts(host: str, version: ssl.TLSVersion) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return False  # OpenSSL local ne sait plus parler cette version
    try:
        with _connect(host, ctx):
            return True
    except (OSError, ssl.SSLError):
        return False


def _inspect(host: str) -> TLSInfo:
    verify_error = ""
    try:
        with _connect(host, ssl.create_default_context()):
            pass
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with _connect(host, ctx) as s:
        der = s.getpeercert(binary_form=True)
        negotiated = s.version() or ""

    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) or \
        cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)

    legacy = [name for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1))
              if _accepts(host, v)]

    return TLSInfo(
        host=host,
        valid=not verify_error,
        verify_error=verify_error,
        not_after=cert.not_valid_after_utc,
        issuer=str(issuer_cn[0].value) if issuer_cn else "",
        sans=list(sans),
        negotiated=negotiated,
        legacy_protocols=legacy,
    )


async def check(host: str) -> TLSInfo | None:
    try:
        return await asyncio.to_thread(_inspect, host)
    except (OSError, ssl.SSLError, ConnectionError, IndexError):
        return None


def analyze(info: TLSInfo, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    f: list[Finding] = []
    loc = f"{info.host}:443"
    days_left = (info.not_after - now).days if info.not_after else None

    if days_left is not None and days_left < 0:
        f.append(Finding(
            Category.TLS, Severity.HIGH, "Certificat TLS expiré",
            f"Le certificat a expiré le {info.not_after:%d/%m/%Y}. Les navigateurs affichent une "
            "alerte de sécurité et la plupart des visiteurs quittent le site.",
            location=loc, recommendation="Renouveler le certificat et activer le renouvellement automatique.",
        ))
    elif not info.valid:
        f.append(Finding(
            Category.TLS, Severity.HIGH, "Certificat TLS invalide",
            f"Le navigateur refuse le certificat : {info.verify_error}. "
            f"Noms couverts : {', '.join(info.sans[:6]) or 'aucun'}.",
            location=loc,
            recommendation="Installer un certificat couvrant ce nom, émis par une autorité reconnue (ex. Let's Encrypt).",
        ))
    elif days_left is not None and days_left < 14:
        f.append(Finding(
            Category.TLS, Severity.MEDIUM, f"Certificat TLS expire dans {days_left} jour(s)",
            f"Expiration le {info.not_after:%d/%m/%Y}.",
            location=loc, recommendation="Renouveler maintenant et vérifier le renouvellement automatique.",
        ))
    elif days_left is not None and days_left < 30:
        f.append(Finding(
            Category.TLS, Severity.LOW, f"Certificat TLS expire dans {days_left} jours",
            f"Expiration le {info.not_after:%d/%m/%Y}.",
            location=loc, recommendation="Vérifier que le renouvellement automatique est en place.",
        ))

    if info.legacy_protocols:
        f.append(Finding(
            Category.TLS, Severity.MEDIUM,
            f"Protocoles obsolètes acceptés : {', '.join(info.legacy_protocols)}",
            "TLS 1.0 et 1.1 sont dépréciés (RFC 8996) et vulnérables à plusieurs attaques connues.",
            location=loc, recommendation="N'accepter que TLS 1.2 et TLS 1.3.",
            reference="RFC 8996",
        ))
    if info.negotiated and info.negotiated not in ("TLSv1.3",):
        f.append(Finding(
            Category.TLS, Severity.INFO, "TLS 1.3 non supporté",
            f"Version négociée : {info.negotiated}.",
            location=loc, recommendation="Activer TLS 1.3 (plus rapide et plus sûr).",
        ))
    return f
