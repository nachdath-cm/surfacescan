"""
Rapport PDF client. Moteur repris du AI Security Toolkit
(risk_toolkit/report/pdf_generator.py), avec :
- une synthèse en langage non technique pour le dirigeant,
- l'inventaire des actifs exposés,
- un plan d'action priorisé,
- l'échappement du contenu distant (en-têtes, bannières…) : ReportLab
  interprète le texte des Paragraph comme du balisage.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from app.config import settings
from app.core.models import SEVERITY_ORDER, Category, ScanReport, Severity
from app.core.scoring import Assessment

INK = colors.HexColor("#111827")
MUTED = colors.HexColor("#6b7280")
LINE = colors.HexColor("#e5e7eb")

SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#7f1d1d"),
    Severity.HIGH: colors.HexColor("#dc2626"),
    Severity.MEDIUM: colors.HexColor("#d97706"),
    Severity.LOW: colors.HexColor("#2563eb"),
    Severity.INFO: colors.HexColor("#6b7280"),
}
LEVEL_COLORS = {
    "FAIBLE": colors.HexColor("#16a34a"),
    "MODÉRÉ": colors.HexColor("#d97706"),
    "ÉLEVÉ": colors.HexColor("#dc2626"),
    "CRITIQUE": colors.HexColor("#7f1d1d"),
}

LEVEL_MESSAGES = {
    "FAIBLE": "Votre exposition sur Internet est bien maîtrisée. Quelques améliorations restent possibles.",
    "MODÉRÉ": "Plusieurs points faibles sont visibles depuis Internet. Ils ne sont pas tous urgents, "
              "mais un attaquant opportuniste pourrait en tirer parti.",
    "ÉLEVÉ": "Des failles sérieuses sont visibles depuis Internet. Elles doivent être corrigées dans les "
             "prochaines semaines.",
    "CRITIQUE": "Des failles graves sont exposées et activement recherchées par des robots malveillants. "
                "Une action immédiate est recommandée.",
}

E = escape


def _styles():
    s = getSampleStyleSheet()
    s.add(ParagraphStyle("Title1", fontName="Helvetica-Bold", fontSize=24, leading=28,
                         alignment=TA_CENTER, textColor=INK, spaceAfter=6))
    s.add(ParagraphStyle("Sub", fontSize=12, leading=16, alignment=TA_CENTER, textColor=MUTED, spaceAfter=4))
    s.add(ParagraphStyle("H2", fontName="Helvetica-Bold", fontSize=15, leading=18, textColor=INK,
                         spaceBefore=16, spaceAfter=8))
    s.add(ParagraphStyle("FTitle", fontName="Helvetica-Bold", fontSize=10.5, leading=13.5, textColor=INK,
                         spaceBefore=8))
    s.add(ParagraphStyle("Body2", fontSize=9.5, leading=13, textColor=colors.HexColor("#374151"), spaceAfter=3))
    s.add(ParagraphStyle("Cell", fontSize=8.5, leading=11, textColor=INK))
    return s


def _table(rows, widths, header=True, zebra=False):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), INK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    if zebra:
        for i in range(2, len(rows), 2):
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f9fafb")))
    t.setStyle(TableStyle(style))
    return t


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    text = f"{settings.brand_name} — Rapport de surface d'attaque — confidentiel"
    if settings.brand_contact:
        text += f" — {settings.brand_contact}"
    canvas.drawString(2 * cm, 1.2 * cm, text)
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


def _cover(report: ScanReport, a: Assessment, s) -> list:
    color = LEVEL_COLORS[a.risk_level]
    story = [
        Spacer(1, 2.5 * cm),
        Paragraph("Rapport de surface d'attaque", s["Title1"]),
        Paragraph(f"Domaine analysé : <b>{E(report.domain)}</b>", s["Sub"]),
        Paragraph(f"Généré le {report.generated_at.strftime('%d/%m/%Y à %H:%M UTC')} — "
                  f"scan {'complet' if report.mode == 'full' else 'passif'}", s["Sub"]),
        Spacer(1, 1 * cm),
    ]
    gauge = Table([
        [Paragraph(f"<b>{a.grade}</b>", ParagraphStyle("g", fontName="Helvetica-Bold", fontSize=48,
                                                       leading=52, alignment=TA_CENTER, textColor=color))],
        [Paragraph(f"<b>{a.score:.0f}/100</b>", ParagraphStyle("sc", fontSize=18, leading=22,
                                                               alignment=TA_CENTER, textColor=color))],
        [Paragraph(f"Niveau de risque : <b>{a.risk_level}</b>",
                   ParagraphStyle("lv", fontSize=13, alignment=TA_CENTER, textColor=color))],
    ], colWidths=[17 * cm])
    gauge.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 1, LINE), ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f9fafb")),
        ("TOPPADDING", (0, 0), (-1, 0), 18), ("BOTTOMPADDING", (0, -1), (-1, -1), 18),
    ]))
    story += [gauge, Spacer(1, 0.8 * cm)]

    counts = report.by_severity_count()
    rows = [["Gravité", "Nombre"]] + [[sev.label_fr, str(counts[sev])] for sev in SEVERITY_ORDER]
    story.append(_table(rows, [8.5 * cm, 8.5 * cm]))
    return story


def _executive_summary(report: ScanReport, a: Assessment, s) -> list:
    story = [Paragraph("Synthèse pour la direction", s["H2"]), HRFlowable(width="100%", color=LINE),
             Spacer(1, 6), Paragraph(LEVEL_MESSAGES[a.risk_level], s["Body2"]), Spacer(1, 6)]

    hosts = report.assets.get("hosts", [])
    ports = report.assets.get("open_ports", [])
    facts = [f"<b>{len(hosts)}</b> serveur(s) / sous-domaine(s) actif(s) identifié(s)."]
    if report.mode == "full":
        facts.append(f"<b>{len(ports)}</b> port(s) ouvert(s) sur {report.assets.get('ips_scanned', 0)} adresse(s) IP.")
    else:
        facts.append("Scan passif : les ports n'ont pas été testés (domaine non vérifié).")
    cms_info = report.assets.get("cms") or {}
    if cms_info.get("name"):
        facts.append(f"Site propulsé par <b>{E(cms_info['name'])}</b>"
                     + (f" {E(cms_info['version'])}" if cms_info.get("version") else "") + ".")
    email = report.assets.get("email") or {}
    facts.append("Protection anti-usurpation e-mail (DMARC) : "
                 + ("<b>présente</b>." if email.get("dmarc") else "<b>absente</b>."))
    for fact in facts:
        story.append(Paragraph(f"• {fact}", s["Body2"]))

    story += [Spacer(1, 10), Paragraph("Score par domaine de sécurité", s["H2"]),
              HRFlowable(width="100%", color=LINE), Spacer(1, 6)]
    rows = [["Domaine", "Score", "Constats", "Pire gravité"]]
    for cs in a.category_scores:
        rows.append([cs.category.value, f"{cs.score:.0f}/100", str(cs.findings_count),
                     cs.worst_severity.label_fr if cs.worst_severity else "-"])
    t = _table(rows, [8 * cm, 3 * cm, 3 * cm, 3 * cm])
    for i, cs in enumerate(a.category_scores, start=1):
        if cs.score < 40:
            t.setStyle(TableStyle([("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fee2e2"))]))
        elif cs.score < 70:
            t.setStyle(TableStyle([("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fef3c7"))]))
    story.append(t)
    return story


def _action_plan(report: ScanReport, s) -> list:
    story = [Paragraph("Plan d'action prioritaire", s["H2"]), HRFlowable(width="100%", color=LINE), Spacer(1, 6)]
    urgent = [f for f in report.sorted_findings() if f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)]
    if not urgent:
        story.append(Paragraph("Aucune action urgente. Continuez à appliquer les mises à jour.", s["Body2"]))
        return story
    rows = [["#", "Gravité", "Action"]]
    for i, f in enumerate(urgent[:15], 1):
        rows.append([
            str(i),
            Paragraph(f'<font color="{SEVERITY_COLORS[f.severity].hexval()}"><b>{f.severity.label_fr}</b></font>', s["Cell"]),
            Paragraph(f"<b>{E(f.title)}</b><br/>{E(f.recommendation)}", s["Cell"]),
        ])
    story.append(_table(rows, [1 * cm, 2.3 * cm, 13.7 * cm], zebra=True))
    return story


def _assets(report: ScanReport, s) -> list:
    story = [Paragraph("Inventaire des actifs exposés", s["H2"]), HRFlowable(width="100%", color=LINE), Spacer(1, 6)]
    hosts = report.assets.get("hosts", [])
    if hosts:
        rows = [["Hôte", "Adresses IP", "Alias (CNAME)"]]
        for h in hosts[:60]:
            rows.append([Paragraph(E(h["name"]), s["Cell"]), Paragraph(E(", ".join(h["ips"][:3])), s["Cell"]),
                         Paragraph(E(h.get("cname") or "-"), s["Cell"])])
        story.append(_table(rows, [6.5 * cm, 5.5 * cm, 5 * cm], zebra=True))
        if len(hosts) > 60:
            story.append(Paragraph(f"… et {len(hosts) - 60} autres.", s["Body2"]))
    ports = report.assets.get("open_ports", [])
    if ports:
        story.append(Spacer(1, 10))
        rows = [["Adresse IP", "Port", "Service", "Bannière"]]
        for p in sorted(ports, key=lambda p: (p["ip"], p["port"])):
            rows.append([p["ip"], str(p["port"]), p["service"], Paragraph(E(p.get("banner", "")), s["Cell"])])
        story.append(_table(rows, [4 * cm, 2 * cm, 3.5 * cm, 7.5 * cm], zebra=True))
    return story


def _details(report: ScanReport, s) -> list:
    story = [Paragraph("Détail des constats", s["H2"]), HRFlowable(width="100%", color=LINE)]
    grouped = report.by_category()
    for category in Category:
        findings = sorted(grouped.get(category, []), key=lambda f: SEVERITY_ORDER.index(f.severity))
        if not findings:
            continue
        story.append(Paragraph(category.value, ParagraphStyle("h3", parent=s["H2"], fontSize=12.5, spaceBefore=12)))
        for f in findings:
            color = SEVERITY_COLORS[f.severity].hexval()
            block = [Paragraph(f'<font color="{color}">[{f.severity.label_fr}]</font> {E(f.title)}', s["FTitle"])]
            if f.location:
                block.append(Paragraph(f"<i>Emplacement :</i> {E(f.location)}", s["Body2"]))
            block.append(Paragraph(E(f.description), s["Body2"]))
            if f.recommendation:
                block.append(Paragraph(f"<b>Recommandation :</b> {E(f.recommendation)}", s["Body2"]))
            if f.reference:
                block.append(Paragraph(f"<i>Référence : {E(f.reference)}</i>", s["Body2"]))
            story.append(KeepTogether(block))
    if not report.findings:
        story.append(Paragraph("Aucun constat.", s["Body2"]))
    return story


def _methodology(report: ScanReport, s) -> list:
    story = [Paragraph("Méthodologie et limites", s["H2"]), HRFlowable(width="100%", color=LINE), Spacer(1, 6)]
    lines = [
        "Analyse réalisée depuis Internet, sans identifiant, comme le ferait un attaquant externe.",
        "Sous-domaines : journaux publics Certificate Transparency (crt.sh) et sources passives (subfinder).",
        "E-mail : enregistrements DNS SPF, DMARC et sélecteurs DKIM courants.",
        "Site web : en-têtes HTTP de sécurité, certificat et versions TLS, détection CMS.",
        "Ports : connexion TCP sur une liste de services à risque (scan complet uniquement)."
        if report.mode == "full" else
        "Ports : non testés. Un scan complet nécessite de vérifier la propriété du domaine.",
        "Ce rapport ne remplace pas un test d'intrusion : il ne teste ni les applications authentifiées, "
        "ni le réseau interne, ni les failles logiques.",
    ]
    for line in lines:
        story.append(Paragraph(f"• {line}", s["Body2"]))
    if report.errors:
        story.append(Spacer(1, 6))
        story.append(Paragraph("<b>Étapes incomplètes :</b>", s["Body2"]))
        for err in report.errors:
            story.append(Paragraph(f"- {E(err)}", s["Body2"]))
    return story


def generate_pdf(report: ScanReport, assessment: Assessment, output_path: str) -> str:
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    s = _styles()
    doc = SimpleDocTemplate(output_path, pagesize=A4, topMargin=2 * cm, bottomMargin=2 * cm,
                            leftMargin=2 * cm, rightMargin=2 * cm,
                            title=f"Surface d'attaque — {report.domain}", author=settings.brand_name)
    story = _cover(report, assessment, s)
    story.append(PageBreak())
    story += _executive_summary(report, assessment, s)
    story.append(PageBreak())
    story += _action_plan(report, s)
    story.append(PageBreak())
    story += _details(report, s)
    story.append(PageBreak())
    story += _assets(report, s)
    story += _methodology(report, s)
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return output_path
