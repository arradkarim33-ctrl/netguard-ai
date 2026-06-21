"""
report_generator.py
--------------------
Genere un rapport final au format HTML (facilement convertible en PDF
en l'ouvrant dans un navigateur et en utilisant "Imprimer > Enregistrer en PDF").

On choisit HTML plutot qu'un PDF genere par code car :
- Aucune dependance supplementaire complexe a installer
- Mise en forme visuelle propre et professionnelle facile a obtenir
- Tu peux l'ouvrir et l'exporter en PDF toi-meme en 2 clics avant de l'envoyer
"""

from datetime import datetime

SEVERITY_COLORS = {
    "critique": "#dc2626",
    "eleve": "#ea580c",
    "moyen": "#d97706",
    "faible": "#16a34a",
}


def _findings_to_html(findings: list) -> str:
    rows = []
    for f in findings:
        color = SEVERITY_COLORS.get(f["severity"], "#6b7280")
        banner = f.get("banner", "") or "-"
        rows.append(f"""
        <tr>
            <td>{f['port']}</td>
            <td>{f['service']}</td>
            <td><span style="background:{color}; color:white; padding:3px 10px;
                border-radius:12px; font-size:13px; text-transform:uppercase;">
                {f['severity']}</span></td>
            <td>{f['reason']}</td>
            <td>{f['recommendation']}</td>
            <td style="font-family: monospace; font-size:12px;">{banner}</td>
        </tr>""")
    return "".join(rows)


def generate_html_report(scan_results: dict, risk_evaluation: dict, ai_analysis: str) -> str:
    """
    Construit le rapport HTML complet a partir de toutes les donnees
    collectees par les autres modules.
    """
    generated_at = datetime.now().strftime("%d/%m/%Y a %H:%M")
    score_color = SEVERITY_COLORS.get(
        "critique" if risk_evaluation["risk_score"] >= 75 else
        "eleve" if risk_evaluation["risk_score"] >= 50 else
        "moyen" if risk_evaluation["risk_score"] >= 25 else
        "faible", "#6b7280"
    )

    ai_analysis_html = ai_analysis.replace("\n", "<br>")

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Rapport d'audit NetGuard AI</title>
<style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; max-width: 900px; margin: 40px auto;
            color: #1f2937; line-height: 1.6; padding: 0 20px; }}
    h1 {{ color: #111827; border-bottom: 3px solid #2563eb; padding-bottom: 10px; }}
    h2 {{ color: #1e3a8a; margin-top: 40px; }}
    .meta {{ color: #6b7280; font-size: 14px; margin-bottom: 30px; }}
    .score-box {{ background: #f9fafb; border-left: 6px solid {score_color}; padding: 20px;
                  border-radius: 6px; margin: 20px 0; }}
    .score-number {{ font-size: 48px; font-weight: bold; color: {score_color}; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
    th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #e5e7eb; font-size: 14px; }}
    th {{ background: #f3f4f6; }}
    .ai-section {{ background: #eff6ff; padding: 20px; border-radius: 8px; margin-top: 15px; }}
    .footer {{ margin-top: 50px; font-size: 12px; color: #9ca3af; text-align: center; }}
</style>
</head>
<body>

<h1>Rapport d'audit de securite reseau</h1>
<div class="meta">
    Genere par NetGuard AI le {generated_at}<br>
    Cible analysee : {scan_results['target_input']} ({scan_results['target_ip']})<br>
    Ports scannes : {scan_results['ports_scanned']} | Duree du scan : {scan_results['duration_seconds']:.2f}s
</div>

<div class="score-box">
    <div class="score-number">{risk_evaluation['risk_score']}/100</div>
    <div><strong>{risk_evaluation['risk_level']}</strong></div>
</div>

<h2>1. Resultats du scan</h2>
<p>{len(risk_evaluation['findings'])} port(s) ouvert(s) detecte(s) sur la cible.</p>

<table>
    <tr>
        <th>Port</th><th>Service</th><th>Severite</th>
        <th>Explication</th><th>Recommandation</th><th>Banniere recue</th>
    </tr>
    {_findings_to_html(risk_evaluation['findings'])}
</table>

<h2>2. Analyse et recommandations (assistee par IA)</h2>
<div class="ai-section">
    {ai_analysis_html}
</div>

<div class="footer">
    Rapport genere automatiquement par NetGuard AI -- Projet de cybersecurite.<br>
    Ce rapport est a but educatif. Ne jamais scanner un reseau sans autorisation explicite.
</div>

</body>
</html>"""

    return html


def save_report(html_content: str, filepath: str = "rapport_netguard.html") -> str:
    """Sauvegarde le rapport HTML sur disque et retourne le chemin du fichier."""
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html_content)
    return filepath
