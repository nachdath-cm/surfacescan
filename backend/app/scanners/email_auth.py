"""
SPF / DKIM / DMARC. C'est souvent le point le plus parlant pour une PME :
sans DMARC, n'importe qui peut envoyer un e-mail « de la part du DG » au
comptable (fraude au président / faux RIB).
"""

from __future__ import annotations

import asyncio
import re

from app.core.models import Category, Finding, Severity
from app.scanners.dns_utils import make_resolver, query_names, query_txt

DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim",
    "s1", "s2", "zoho", "zmail", "mxvault", "hostingermail1", "hostingermail2",
    "smtp", "mandrill", "sendgrid", "brevo", "sib", "mailjet", "titan1",
)

SPF_LOOKUP_MECHANISMS = re.compile(r"^[+\-~?]?(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", re.I)

CAT = Category.EMAIL


def analyze_spf(txt_records: list[str], has_mx: bool, domain: str) -> tuple[list[Finding], str | None]:
    spf = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if not spf:
        if has_mx:
            return [Finding(
                CAT, Severity.HIGH, "Aucun enregistrement SPF",
                "Rien n'indique quels serveurs ont le droit d'envoyer des e-mails pour ce domaine : "
                "l'usurpation d'adresse (phishing, fraude au faux virement) est facilitée.",
                location=domain,
                recommendation="Publier un TXT « v=spf1 include:<votre fournisseur> -all » (ex. include:_spf.google.com).",
                reference="RFC 7208",
            )], None
        return [Finding(
            CAT, Severity.MEDIUM, "Domaine sans e-mail non protégé contre l'usurpation",
            "Le domaine ne reçoit pas d'e-mail (pas de MX) mais rien n'interdit à un tiers d'envoyer en son nom.",
            location=domain,
            recommendation="Publier « v=spf1 -all » et « v=DMARC1; p=reject; » pour déclarer que ce domaine n'envoie jamais d'e-mail.",
        )], None

    if len(spf) > 1:
        return [Finding(
            CAT, Severity.MEDIUM, "Plusieurs enregistrements SPF",
            "Plusieurs TXT « v=spf1 » rendent le SPF invalide (permerror) : il est ignoré par les destinataires.",
            location=domain, recommendation="Fusionner en un seul enregistrement SPF.",
            reference="RFC 7208 §3.2",
        )], spf[0]

    record = spf[0]
    terms = record.split()[1:]
    findings: list[Finding] = []
    all_term = next((t.lower() for t in terms if t.lower().lstrip("+-~?") == "all"), None)
    has_redirect = any(t.lower().startswith("redirect=") for t in terms)

    if all_term in ("+all", "all"):
        findings.append(Finding(
            CAT, Severity.HIGH, "SPF autorise tout le monde (+all)",
            f"« {record} » autorise n'importe quel serveur au monde à envoyer au nom du domaine.",
            location=domain, recommendation="Remplacer +all par -all (ou ~all le temps de la transition).",
        ))
    elif all_term == "?all":
        findings.append(Finding(
            CAT, Severity.MEDIUM, "SPF neutre (?all)",
            f"« {record} » ne donne aucune consigne aux destinataires : équivaut à ne pas avoir de SPF.",
            location=domain, recommendation="Terminer par -all ou ~all.",
        ))
    elif all_term is None and not has_redirect:
        findings.append(Finding(
            CAT, Severity.MEDIUM, "SPF sans mécanisme « all » final",
            f"« {record} » ne dit pas quoi faire des serveurs non listés.",
            location=domain, recommendation="Ajouter -all (ou ~all) en fin d'enregistrement.",
        ))

    lookups = sum(1 for t in terms if SPF_LOOKUP_MECHANISMS.match(t))
    if lookups > 10:
        findings.append(Finding(
            CAT, Severity.MEDIUM, f"SPF trop complexe ({lookups} requêtes DNS)",
            "Au-delà de 10 requêtes DNS, le SPF échoue (permerror) chez les destinataires.",
            location=domain, recommendation="Réduire le nombre d'include ou utiliser l'aplatissement SPF.",
            reference="RFC 7208 §4.6.4",
        ))
    return findings, record


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def analyze_dmarc(txt_records: list[str], domain: str, has_mx: bool = True) -> tuple[list[Finding], str | None]:
    recs = [t for t in txt_records if t.replace(" ", "").lower().startswith("v=dmarc1")]
    loc = f"_dmarc.{domain}"
    if not recs and not has_mx:
        return [], None  # déjà couvert par « Domaine sans e-mail non protégé »
    if not recs:
        return [Finding(
            CAT, Severity.HIGH, "Aucune politique DMARC",
            "Sans DMARC, les messageries (Gmail, Outlook…) n'ont pas de consigne pour rejeter les e-mails "
            "qui usurpent votre domaine. C'est la protection principale contre la fraude au président.",
            location=loc,
            recommendation="Publier « v=DMARC1; p=none; rua=mailto:dmarc@<domaine> », analyser les rapports "
                           "2 à 4 semaines, puis passer à p=quarantine puis p=reject.",
            reference="RFC 7489",
        )], None
    if len(recs) > 1:
        return [Finding(
            CAT, Severity.MEDIUM, "Plusieurs enregistrements DMARC",
            "Plusieurs politiques DMARC : les destinataires les ignorent toutes.",
            location=loc, recommendation="Ne conserver qu'un seul enregistrement.",
        )], recs[0]

    record = recs[0]
    tags = parse_tags(record)
    findings: list[Finding] = []
    policy = tags.get("p", "").lower()
    if policy not in ("quarantine", "reject"):
        findings.append(Finding(
            CAT, Severity.MEDIUM, f"DMARC en mode surveillance (p={policy or 'absent'})",
            "La politique est publiée mais ne demande ni de mettre en spam ni de rejeter les e-mails usurpés.",
            location=loc,
            recommendation="Après analyse des rapports, passer à p=quarantine puis p=reject.",
        ))
    if not tags.get("rua"):
        findings.append(Finding(
            CAT, Severity.LOW, "DMARC sans adresse de rapport (rua)",
            "Vous ne recevez aucun rapport sur qui envoie des e-mails en votre nom.",
            location=loc, recommendation="Ajouter rua=mailto:dmarc@<domaine>.",
        ))
    pct = tags.get("pct")
    if pct and pct.isdigit() and int(pct) < 100 and policy in ("quarantine", "reject"):
        findings.append(Finding(
            CAT, Severity.LOW, f"DMARC appliqué à {pct}% des messages seulement",
            "Une partie des e-mails usurpés échappe à la politique.",
            location=loc, recommendation="Passer à pct=100.",
        ))
    return findings, record


async def scan(domain: str) -> tuple[list[Finding], dict]:
    resolver = make_resolver()
    mx, root_txt, dmarc_txt = await asyncio.gather(
        query_names(resolver, domain, "MX"),
        query_txt(resolver, domain),
        query_txt(resolver, f"_dmarc.{domain}"),
    )
    has_mx = bool([m for m in mx if m.split()[-1] not in (".", "")])

    spf_findings, spf_record = analyze_spf(root_txt, has_mx, domain)
    dmarc_findings, dmarc_record = analyze_dmarc(dmarc_txt, domain, has_mx)

    dkim_results = await asyncio.gather(
        *(query_txt(resolver, f"{s}._domainkey.{domain}") for s in DKIM_SELECTORS)
    )
    dkim_found = [s for s, recs in zip(DKIM_SELECTORS, dkim_results)
                  if any("p=" in r.replace(" ", "") for r in recs)]

    findings = spf_findings + dmarc_findings
    if has_mx and not dkim_found:
        findings.append(Finding(
            CAT, Severity.LOW, "Aucune clé DKIM trouvée sur les sélecteurs courants",
            "DKIM signe vos e-mails pour prouver qu'ils n'ont pas été modifiés. Nous avons testé "
            f"{len(DKIM_SELECTORS)} sélecteurs courants sans résultat (un sélecteur personnalisé peut exister).",
            location=f"*._domainkey.{domain}",
            recommendation="Activer la signature DKIM dans la console de votre fournisseur e-mail "
                           "(Google Workspace, Microsoft 365, Zoho, cPanel…).",
        ))

    return findings, {
        "mx": mx,
        "spf": spf_record,
        "dmarc": dmarc_record,
        "dkim_selectors": dkim_found,
    }
