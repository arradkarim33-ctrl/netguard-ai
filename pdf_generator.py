"""
pdf_generator.py
----------------
Generation native d'un rapport PDF professionnel, sans dependre du
navigateur (contrairement au rapport HTML qui necessite "Imprimer > PDF").

Utilise reportlab, une bibliotheque Python pure pour la creation de PDF,
ce qui permet un controle precis de la mise en page (tableaux, couleurs,
pagination) et un rendu identique sur toutes les machines.
"""

from io import BytesIO
from datetime import datetime
import re

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT

SEVERITY_COLORS_PDF = {
    "critique": colors.HexColor("#dc2626"),
    "eleve": colors.HexColor("#ea580c"),
    "moyen": colors.HexColor("#d97706"),
    "faible": colors.HexColor("#16a34a"),
}


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="NGTitle", fontSize=22, leading=26, textColor=colors.HexColor("#0f172a"),
        spaceAfter=4, fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="NGMeta", fontSize=10, leading=14, textColor=colors.HexColor("#64748b"),
        spaceAfter=14,
    ))
    styles.add(ParagraphStyle(
        name="NGSection", fontSize=14, leading=18, textColor=colors.HexColor("#1e3a8a"),
        spaceBefore=18, spaceAfter=8, fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="NGBody", fontSize=10, leading=15, textColor=colors.HexColor("#1f2937"),
        spaceAfter=6, alignment=TA_LEFT,
    ))
    styles.add(ParagraphStyle(
        name="NGScoreNumber", fontSize=40, leading=44, alignment=TA_CENTER,
        fontName="Helvetica-Bold", spaceAfter=2,
    ))
    styles.add(ParagraphStyle(
        name="NGScoreLabel", fontSize=11, leading=14, alignment=TA_CENTER,
        textColor=colors.HexColor("#64748b"), spaceAfter=10,
    ))
    return styles


def _findings_table(findings: list, styles) -> Table:
    header = ["Port", "Service", "Severite", "Explication", "Recommandation"]
    data = [header]

    for f in findings:
        data.append([
            str(f["port"]),
            f["service"],
            f["severity"].upper(),
            Paragraph(f["reason"], styles["NGBody"]),
            Paragraph(f["recommendation"], styles["NGBody"]),
        ])

    table = Table(data, colWidths=[1.5 * cm, 2.5 * cm, 2 * cm, 5.5 * cm, 5.5 * cm], repeatRows=1)

    style_commands = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]

    for row_idx, f in enumerate(findings, start=1):
        color = SEVERITY_COLORS_PDF.get(f["severity"], colors.grey)
        style_commands.append(("TEXTCOLOR", (2, row_idx), (2, row_idx), color))
        style_commands.append(("FONTNAME", (2, row_idx), (2, row_idx), "Helvetica-Bold"))

    table.setStyle(TableStyle(style_commands))
    return table


def generate_pdf_report(scan_results: dict, risk_evaluation: dict, ai_analysis: str,
                         os_info: dict = None, credential_results: list = None) -> bytes:
    """
    Construit le rapport complet en PDF et retourne les bytes du fichier
    (utilisables directement dans st.download_button, sans ecrire sur disque).
    """
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
    )
    styles = _build_styles()
    elements = []

    generated_at = datetime.now().strftime("%d/%m/%Y a %H:%M")

    elements.append(Paragraph("Rapport d'audit de securite reseau", styles["NGTitle"]))
    elements.append(Paragraph(
        f"Genere par NetGuard AI le {generated_at}<br/>"
        f"Cible analysee : {scan_results['target_input']} ({scan_results['target_ip']})<br/>"
        f"Ports scannes : {scan_results['ports_scanned']} | "
        f"Duree du scan : {scan_results['duration_seconds']:.2f}s",
        styles["NGMeta"],
    ))

    score = risk_evaluation["risk_score"]
    score_color = SEVERITY_COLORS_PDF.get(
        "critique" if score >= 75 else "eleve" if score >= 50 else
        "moyen" if score >= 25 else "faible", colors.grey
    )
    score_style = ParagraphStyle(
        name="ScoreColored", parent=styles["NGScoreNumber"], textColor=score_color,
    )
    elements.append(Paragraph(f"{score}/100", score_style))
    elements.append(Paragraph(risk_evaluation["risk_level"], styles["NGScoreLabel"]))

    if os_info:
        elements.append(Paragraph(
            f"<b>Systeme d'exploitation probable :</b> {os_info['os_guess']} "
            f"(TTL observe : {os_info['ttl_observed']}, confiance : {os_info['confidence']})",
            styles["NGBody"],
        ))

    elements.append(Paragraph("1. Resultats du scan", styles["NGSection"]))
    elements.append(Paragraph(
        f"{len(risk_evaluation['findings'])} port(s) ouvert(s) detecte(s) sur la cible.",
        styles["NGBody"],
    ))
    elements.append(Spacer(1, 8))

    if risk_evaluation["findings"]:
        elements.append(_findings_table(risk_evaluation["findings"], styles))
    else:
        elements.append(Paragraph("Aucun port ouvert detecte.", styles["NGBody"]))

    if credential_results:
        elements.append(Paragraph("2. Tests de configuration par defaut", styles["NGSection"]))
        for c in credential_results:
            status = "VULNERABLE" if c["vulnerable"] else "OK"
            color = "#dc2626" if c["vulnerable"] else "#16a34a"
            elements.append(Paragraph(
                f"<b>{c['check']}</b> (port {c['port']}) — "
                f"<font color='{color}'><b>{status}</b></font><br/>{c['detail']}",
                styles["NGBody"],
            ))

    elements.append(PageBreak())
    section_num = 3 if credential_results else 2
    elements.append(Paragraph(f"{section_num}. Analyse et recommandations (assistee par IA)", styles["NGSection"]))

    for paragraph in ai_analysis.split("\n"):
        if paragraph.strip():
            safe_text = paragraph.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            # Conversion simple du markdown **gras** vers la balise <b> de reportlab
            safe_text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", safe_text)
            elements.append(Paragraph(safe_text, styles["NGBody"]))

    elements.append(Spacer(1, 20))
    elements.append(Paragraph(
        "Rapport genere automatiquement par NetGuard AI — Projet de cybersecurite. "
        "Ce rapport est a but educatif. Ne jamais scanner un reseau sans autorisation explicite.",
        ParagraphStyle(name="Footer", fontSize=8, textColor=colors.HexColor("#9ca3af"), alignment=TA_CENTER),
    ))

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes
