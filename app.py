"""
app.py
------
Interface graphique web pour NetGuard AI, construite avec Streamlit.

Fonctionnalites :
- Lancement du scan avec confirmation d'autorisation legale obligatoire
- Barre de progression en temps reel port par port
- Detection basique du systeme d'exploitation (OS fingerprinting via TTL)
- Affichage visuel des resultats (score de risque + tableau colore)
- Analyse IA standard + mode avance Red Team / Blue Team
- Historique des scans avec graphique d'evolution du risque dans le temps
- Chat interactif avec l'IA sur les resultats du scan
- Journalisation structuree de toutes les actions (audit trail)

Lancement :
    streamlit run app.py
"""

import streamlit as st
import pandas as pd
import json

from scanner import scan_target_with_progress, scan_range_with_progress
from risk_rules import evaluate_scan_results, get_maturity_grade
from ai_analyzer import get_ai_analysis, get_redblue_analysis, chat_about_results, get_remediation_scripts
from report_generator import generate_html_report
from pdf_generator import generate_pdf_report
from os_fingerprint import detect_os
from scan_history import save_scan, get_history, get_previous_scan, compare_scans
from credential_check import run_credential_checks
from network_graph import generate_network_svg
from cve_lookup import lookup_cves_for_findings
import demo_scenario
import logger


st.set_page_config(page_title="NetGuard AI", page_icon="🛡️", layout="wide")

if "dark_mode" not in st.session_state:
    st.session_state.dark_mode = True


def render_theme_css(dark: bool) -> str:
    """
    Genere le CSS du theme selon le mode choisi. Garder le meme systeme
    de variables CSS (--bg, --panel, etc.) et ne changer que leurs valeurs
    permet de basculer clair/sombre sans dupliquer toutes les regles de style.
    """
    if dark:
        palette = {
            "bg": "#0A0E14", "panel": "#11161F", "border": "#1C2330",
            "accent": "#39FF88", "danger": "#FF3B5C", "warn": "#FFB23B",
            "text_dim": "#6B7785", "text": "#D7DEE6",
        }
    else:
        palette = {
            "bg": "#F4F6F8", "panel": "#FFFFFF", "border": "#DDE3EA",
            "accent": "#0E8F4C", "danger": "#D6304A", "warn": "#C77600",
            "text_dim": "#5B6675", "text": "#0F172A",
        }

    root_vars = """
    :root {
        --bg: %(bg)s;
        --panel: %(panel)s;
        --border: %(border)s;
        --accent: %(accent)s;
        --danger: %(danger)s;
        --warn: %(warn)s;
        --text-dim: %(text_dim)s;
        --text: %(text)s;
    }
    """ % palette

    static_rules = """
.stApp { background-color: var(--bg); color: var(--text); }
[data-testid="stSidebar"] { background-color: var(--panel); border-right: 1px solid var(--border); }
* { font-family: 'Inter', sans-serif; }

/* ---- En-tete ---- */
.ng-eyebrow {
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    color: var(--accent);
    letter-spacing: 3px;
    text-transform: uppercase;
    margin-bottom: 4px;
}
.ng-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 34px;
    font-weight: 800;
    color: var(--text);
    letter-spacing: -0.5px;
    margin-bottom: 2px;
}
.ng-subtitle {
    color: var(--text-dim);
    font-size: 14px;
    margin-bottom: 28px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 18px;
}

/* ---- Carte de score avec balayage radar ---- */
.score-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 26px 22px;
    text-align: center;
    position: relative;
    overflow: hidden;
}
.score-card::before {
    content: "";
    position: absolute;
    top: -100%; left: 0; right: 0; height: 200%;
    background: linear-gradient(180deg, transparent 0%, rgba(57,255,136,0.08) 48%, rgba(57,255,136,0.18) 50%, rgba(57,255,136,0.08) 52%, transparent 100%);
    animation: radar-sweep 3.2s linear infinite;
}
@keyframes radar-sweep {
    0% { transform: translateY(-10%); }
    100% { transform: translateY(60%); }
}
.score-number {
    font-family: 'JetBrains Mono', monospace;
    font-size: 54px;
    font-weight: 800;
    line-height: 1;
    position: relative;
    z-index: 1;
}
.score-label {
    color: var(--text-dim);
    font-size: 12px;
    margin-top: 8px;
    text-transform: uppercase;
    letter-spacing: 2px;
    position: relative;
    z-index: 1;
}

/* ---- Cartes de resultats (findings) ---- */
.finding-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 3px solid #6b7785;
    border-radius: 2px;
    padding: 14px 18px;
    margin-bottom: 8px;
}
.finding-card strong {
    font-family: 'JetBrains Mono', monospace;
    font-size: 14px;
    letter-spacing: 0.3px;
}
.badge {
    font-family: 'JetBrains Mono', monospace;
    padding: 2px 10px;
    border-radius: 2px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 1px;
}
.trend-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 3px solid var(--accent);
    border-radius: 2px;
    padding: 14px 18px;
    margin-top: 12px;
    font-size: 13px;
}

/* ---- Sections / labels type terminal ---- */
.ng-section-label {
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    color: var(--accent);
    letter-spacing: 2px;
    text-transform: uppercase;
    margin: 4px 0 10px 0;
}

/* ---- Boutons ---- */
.stButton button[kind="primary"] {
    background-color: var(--accent);
    color: #0A0E14;
    font-family: 'JetBrains Mono', monospace;
    font-weight: 700;
    letter-spacing: 0.5px;
    border-radius: 2px;
    border: none;
}
.stButton button[kind="primary"]:disabled {
    background-color: var(--border);
    color: var(--text-dim);
}

/* ---- Onglets ---- */
.stTabs [data-baseweb="tab"] {
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
}

/* ---- Metriques natives Streamlit ---- */
[data-testid="stMetricValue"] {
    font-family: 'JetBrains Mono', monospace;
    color: var(--text);
}
[data-testid="stMetricLabel"] {
    color: var(--text-dim);
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 1px;
}
"""

    return f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;800&family=Inter:wght@400;500;600&display=swap');
{root_vars}
{static_rules}
</style>
"""


with st.sidebar:
    theme_label = "🌙 Mode sombre" if st.session_state.dark_mode else "☀️ Mode clair"
    new_dark_mode = st.toggle(theme_label, value=st.session_state.dark_mode)
    if new_dark_mode != st.session_state.dark_mode:
        st.session_state.dark_mode = new_dark_mode
        st.rerun()

st.markdown(render_theme_css(st.session_state.dark_mode), unsafe_allow_html=True)

SEVERITY_COLORS = {
    "critique": "#FF3B5C", "eleve": "#FF8A3B", "moyen": "#FFB23B", "faible": "#39FF88",
}

SCORE_COLOR_THRESHOLDS = [(75, "#FF3B5C"), (50, "#FF8A3B"), (25, "#FFB23B"), (0, "#39FF88")]


def get_score_color(score: int) -> str:
    for threshold, color in SCORE_COLOR_THRESHOLDS:
        if score >= threshold:
            return color
    return "#22c55e"


for key, default in [
    ("scan_results", None), ("risk_evaluation", None), ("ai_analysis", None),
    ("os_info", None), ("comparison", None), ("redblue_analysis", None),
    ("chat_history", []), ("credential_results", None),
    ("remediation_scripts", None), ("cve_results", {}), ("is_demo", False),
    ("range_scan_hosts", None), ("range_scan_summary", None),
]:
    if key not in st.session_state:
        st.session_state[key] = default


st.markdown('<div class="ng-eyebrow">// AUDIT RESEAU AUTOMATISE</div>', unsafe_allow_html=True)
st.markdown('<div class="ng-title">🛡️ NETGUARD AI</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="ng-subtitle">Scanner de vulnerabilites reseau avec analyse assistee par intelligence artificielle</div>',
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("⚙️ Configuration du scan")

    demo_mode = st.checkbox(
        "🎬 Utiliser le scenario de demonstration",
        help="Charge des resultats pre-calcules d'une machine volontairement mal configuree. "
             "Utile pour presenter toutes les fonctionnalites sans dependre du reseau reel.",
    )

    scan_mode = st.radio(
        "Type de scan",
        ["Une seule machine", "Plage d'adresses IP"],
        disabled=demo_mode,
        help="La plage IP utilise le format 192.168.1.1-50 (dernier octet uniquement, max 254 adresses).",
    )

    if scan_mode == "Une seule machine":
        target = st.text_input("Cible a scanner", value="127.0.0.1",
                                disabled=demo_mode,
                                help="Utilisez 127.0.0.1 ou localhost pour scanner votre propre machine.")
    else:
        target = st.text_input("Plage IP a scanner", value="192.168.1.1-20",
                                disabled=demo_mode,
                                help="Format : base.octet-octet, ex: 192.168.1.1-20")

    authorized = st.checkbox(
        "Je confirme etre proprietaire de cette cible ou avoir une autorisation explicite pour la scanner.",
        disabled=demo_mode,
    )

    can_run = authorized or demo_mode
    run_button = st.button("🚀 Lancer le scan", use_container_width=True,
                            type="primary", disabled=not can_run)
    if not can_run:
        st.caption("⚠️ Cochez la case d'autorisation, ou activez le mode demonstration.")

    st.markdown("---")
    st.caption(
        "Scanner un systeme sans autorisation est illegal dans la plupart des juridictions. "
        "Cet outil est destine a un usage educatif et a l'audit de systemes autorises uniquement."
    )

if run_button:
    if demo_mode:
        logger.log_scan_start("DEMO_SCENARIO", True)
        with st.spinner("Chargement du scenario de demonstration..."):
            scan_results = demo_scenario.get_demo_scan_results()
            risk_evaluation = evaluate_scan_results(scan_results["open_ports"])
            os_info = demo_scenario.get_demo_os_info()
            credential_results = demo_scenario.get_demo_credential_results()
            ai_analysis = demo_scenario.DEMO_AI_ANALYSIS_FALLBACK

        previous_scan = get_previous_scan(scan_results["target_input"])
        comparison = compare_scans({"risk_score": risk_evaluation["risk_score"]}, previous_scan)

        st.session_state.scan_results = scan_results
        st.session_state.risk_evaluation = risk_evaluation
        st.session_state.ai_analysis = ai_analysis
        st.session_state.os_info = os_info
        st.session_state.comparison = comparison
        st.session_state.redblue_analysis = None
        st.session_state.remediation_scripts = None
        st.session_state.cve_results = {}
        st.session_state.chat_history = []
        st.session_state.credential_results = credential_results
        st.session_state.is_demo = True

    elif scan_mode == "Plage d'adresses IP":
        logger.log_scan_start(target, authorized)
        progress_bar = st.progress(0, text="Initialisation du scan de plage...")
        hosts_found = []

        for update in scan_range_with_progress(target):
            if update["done"]:
                hosts_found = update["results_by_host"]
                progress_bar.progress(1.0, text="Scan de plage termine.")
            else:
                pct = update["current"] / update["total"]
                status = "en ligne ✅" if update["host_online"] else "hors ligne / filtre"
                progress_bar.progress(
                    pct, text=f"Test de {update['current_ip']} ({status}) — {update['current']}/{update['total']}"
                )

        progress_bar.empty()

        if not hosts_found:
            st.warning("Aucune machine avec des ports ouverts detectee sur cette plage.")
            st.session_state.scan_results = None
        else:
            # On affiche en detail la machine la plus a risque de la plage trouvee
            best_target_results = max(
                hosts_found,
                key=lambda h: evaluate_scan_results(h["open_ports"])["risk_score"],
            )
            scan_results = best_target_results
            risk_evaluation = evaluate_scan_results(scan_results["open_ports"])

            st.session_state.range_scan_hosts = hosts_found
            st.session_state.range_scan_summary = [
                {
                    "ip": h["target_ip"],
                    "ports_ouverts": len(h["open_ports"]),
                    "score": evaluate_scan_results(h["open_ports"])["risk_score"],
                }
                for h in hosts_found
            ]

            logger.log_scan_complete(target, scan_results["target_ip"],
                                      len(risk_evaluation["findings"]), scan_results["duration_seconds"])
            logger.log_risk_evaluation(target, risk_evaluation["risk_score"], risk_evaluation["risk_level"])

            with st.spinner("Detection du systeme d'exploitation..."):
                os_info = detect_os(scan_results["target_ip"])

            with st.spinner("Test des configurations par defaut connues..."):
                credential_results = run_credential_checks(scan_results["target_ip"], scan_results["open_ports"])

            with st.spinner("Analyse des resultats par l'IA..."):
                ai_analysis = get_ai_analysis(scan_results, risk_evaluation)
                logger.log_ai_call("analyse_standard", "indisponible" not in ai_analysis.lower())

            previous_scan = get_previous_scan(scan_results["target_input"])
            comparison = compare_scans({"risk_score": risk_evaluation["risk_score"]}, previous_scan)
            save_scan(scan_results, risk_evaluation, os_info)

            st.session_state.scan_results = scan_results
            st.session_state.risk_evaluation = risk_evaluation
            st.session_state.ai_analysis = ai_analysis
            st.session_state.os_info = os_info
            st.session_state.comparison = comparison
            st.session_state.redblue_analysis = None
            st.session_state.remediation_scripts = None
            st.session_state.cve_results = {}
            st.session_state.chat_history = []
            st.session_state.credential_results = credential_results
            st.session_state.is_demo = False

    else:
        logger.log_scan_start(target, authorized)

        progress_bar = st.progress(0, text="Initialisation du scan...")
        final_results = None

        for update in scan_target_with_progress(target):
            if update["done"]:
                final_results = update["results"]
                progress_bar.progress(1.0, text="Scan termine.")
            else:
                pct = update["current"] / update["total"]
                progress_bar.progress(
                    pct,
                    text=f"Test du port {update['current_port']} ({update['current_service']}) "
                         f"— {update['current']}/{update['total']}",
                )

        scan_results = final_results
        risk_evaluation = evaluate_scan_results(scan_results["open_ports"])
        logger.log_scan_complete(target, scan_results["target_ip"],
                                  len(risk_evaluation["findings"]), scan_results["duration_seconds"])
        logger.log_risk_evaluation(target, risk_evaluation["risk_score"], risk_evaluation["risk_level"])

        with st.spinner("Detection du systeme d'exploitation..."):
            os_info = detect_os(scan_results["target_ip"])

        with st.spinner("Test des configurations par defaut connues..."):
            credential_results = run_credential_checks(scan_results["target_ip"], scan_results["open_ports"])
            for cr in credential_results:
                logger.log_ai_call(f"credential_check_{cr['check']}", True, str(cr["vulnerable"]))

        with st.spinner("Analyse des resultats par l'IA..."):
            ai_analysis = get_ai_analysis(scan_results, risk_evaluation)
            logger.log_ai_call("analyse_standard", "indisponible" not in ai_analysis.lower())

        previous_scan = get_previous_scan(target)
        comparison = compare_scans({"risk_score": risk_evaluation["risk_score"]}, previous_scan)

        save_scan(scan_results, risk_evaluation, os_info)

        st.session_state.scan_results = scan_results
        st.session_state.risk_evaluation = risk_evaluation
        st.session_state.ai_analysis = ai_analysis
        st.session_state.os_info = os_info
        st.session_state.comparison = comparison
        st.session_state.redblue_analysis = None
        st.session_state.remediation_scripts = None
        st.session_state.cve_results = {}
        st.session_state.chat_history = []
        st.session_state.credential_results = credential_results
        st.session_state.is_demo = False

        progress_bar.empty()


if st.session_state.scan_results is None:
    st.info("👈 Configurez une cible, confirmez l'autorisation, et lancez un scan pour commencer.")
else:
    scan_results = st.session_state.scan_results
    risk_evaluation = st.session_state.risk_evaluation
    ai_analysis = st.session_state.ai_analysis
    os_info = st.session_state.os_info
    comparison = st.session_state.comparison

    tab_overview, tab_network, tab_creds, tab_cve, tab_history, tab_redblue, tab_logs = st.tabs(
        ["📊 Vue d'ensemble", "🌐 Carte reseau", "🔑 Configurations",
         "🛡️ CVE & Remediation", "📈 Historique", "⚔️ Red Team / Blue Team", "📝 Logs"]
    )

    with tab_overview:
        col1, col2 = st.columns([1, 2])

        with col1:
            score = risk_evaluation["risk_score"]
            color = get_score_color(score)
            st.markdown(f"""
            <div class="score-card">
                <div class="score-number" style="color:{color};">{score}/100</div>
                <div class="score-label">{risk_evaluation['risk_level']}</div>
            </div>
            """, unsafe_allow_html=True)

            maturity = get_maturity_grade(score)
            st.markdown(f"""
            <div class="trend-box" style="text-align:center; border-left: 4px solid {maturity['color']};">
                <span style="font-family:'JetBrains Mono', monospace; font-size:28px; font-weight:800;
                    color:{maturity['color']};">{maturity['grade']}</span>
                <div style="color:var(--text-dim); font-size:12px; margin-top:4px;">{maturity['label']}</div>
            </div>
            """, unsafe_allow_html=True)

            if st.session_state.is_demo:
                st.warning("🎬 Scenario de demonstration — donnees pre-calculees, pas un scan reel.")

            st.markdown(" ")
            st.metric("Cible analysee", scan_results["target_ip"])
            st.metric("Ports ouverts detectes", len(risk_evaluation["findings"]))
            st.metric("Duree du scan", f"{scan_results['duration_seconds']:.2f}s")

            st.markdown("**🖥️ Systeme d'exploitation probable**")
            st.write(f"{os_info['os_guess']}")
            st.caption(f"TTL observe : {os_info['ttl_observed']} | Confiance : {os_info['confidence']}")

            if comparison and comparison["has_previous"]:
                trend_icon = {"amelioration": "✅", "degradation": "⚠️", "stable": "➖"}.get(
                    comparison["trend"], "")
                st.markdown(f"""
                <div class="trend-box">
                    {trend_icon} <strong>Evolution depuis le dernier scan</strong><br>
                    <span style="color:#94a3b8; font-size:14px;">{comparison['summary']}</span>
                </div>
                """, unsafe_allow_html=True)

        with col2:
            st.markdown('<div class="ng-section-label">// PORTS OUVERTS ET EVALUATION</div>', unsafe_allow_html=True)
            if not risk_evaluation["findings"]:
                st.success("Aucun port ouvert detecte parmi la liste analysee.")
            for f in risk_evaluation["findings"]:
                color = SEVERITY_COLORS.get(f["severity"], "#6b7280")
                banner_html = (
                    f"<br><span style='color:#64748b; font-size:12px; font-family:monospace;'>"
                    f"banniere: {f['banner'][:60]}</span>" if f.get("banner") else ""
                )
                st.markdown(f"""
                <div class="finding-card" style="border-left-color:{color};">
                    <strong>Port {f['port']} — {f['service']}</strong>
                    <span class="badge" style="background:{color}; color:#0b1120; float:right;">
                        {f['severity']}
                    </span>
                    <br><span style="color:#94a3b8; font-size:14px;">{f['reason']}</span>
                    <br><span style="color:#38bdf8; font-size:13px;">💡 {f['recommendation']}</span>
                    {banner_html}
                </div>
                """, unsafe_allow_html=True)

        st.markdown("---")
        st.markdown('<div class="ng-section-label">// SYNTHESE DE L\'ANALYSE IA</div>', unsafe_allow_html=True)
        st.markdown(ai_analysis)

        st.markdown("---")
        st.markdown('<div class="ng-section-label">// EXPORTER LE RAPPORT</div>', unsafe_allow_html=True)
        col_exp1, col_exp2, col_exp3 = st.columns(3)

        with col_exp1:
            html_report = generate_html_report(scan_results, risk_evaluation, ai_analysis)
            st.download_button(
                label="📄 Rapport HTML", data=html_report,
                file_name="rapport_netguard.html", mime="text/html",
                use_container_width=True,
            )

        with col_exp2:
            pdf_bytes = generate_pdf_report(
                scan_results, risk_evaluation, ai_analysis, os_info,
                st.session_state.credential_results,
            )
            st.download_button(
                label="📑 Rapport PDF", data=pdf_bytes,
                file_name="rapport_netguard.pdf", mime="application/pdf",
                use_container_width=True,
            )

        with col_exp3:
            export_data = {
                "scan_results": scan_results,
                "risk_evaluation": risk_evaluation,
                "os_info": os_info,
                "credential_results": st.session_state.credential_results,
            }
            json_bytes = json.dumps(export_data, indent=2, ensure_ascii=False).encode("utf-8")
            st.download_button(
                label="🗂️ Donnees JSON", data=json_bytes,
                file_name="netguard_export.json", mime="application/json",
                use_container_width=True,
            )

        st.markdown("---")
        st.markdown('<div class="ng-section-label">// ASSISTANT IA — POSEZ VOS QUESTIONS</div>', unsafe_allow_html=True)
        st.caption(
            "Exemples : « Pourquoi le port 445 est-il dangereux ? », "
            "« Quel est le risque le plus urgent a corriger ? »"
        )

        for msg in st.session_state.chat_history:
            with st.chat_message("user" if msg["role"] == "user" else "assistant"):
                st.markdown(msg["content"])

        user_question = st.chat_input("Tape ta question ici...")

        if user_question:
            logger.log_chat_message("user", scan_results["target_input"])
            st.session_state.chat_history.append({"role": "user", "content": user_question})
            with st.chat_message("user"):
                st.markdown(user_question)

            with st.chat_message("assistant"):
                with st.spinner("L'assistant reflechit..."):
                    answer = chat_about_results(
                        user_question, st.session_state.chat_history[:-1],
                        scan_results, risk_evaluation,
                    )
                st.markdown(answer)

            logger.log_chat_message("assistant", scan_results["target_input"])
            st.session_state.chat_history.append({"role": "assistant", "content": answer})

    with tab_network:
        st.markdown('<div class="ng-section-label">// CARTE RESEAU</div>', unsafe_allow_html=True)
        st.caption(
            "Representation visuelle de la machine cible et de ses ports ouverts, "
            "colores selon leur niveau de severite."
        )

        if not risk_evaluation["findings"]:
            st.info("Aucun port ouvert a representer sur la carte.")
        else:
            svg = generate_network_svg(
                scan_results["target_ip"], risk_evaluation["findings"],
                dark=st.session_state.dark_mode,
            )
            st.markdown(svg, unsafe_allow_html=True)

        if st.session_state.range_scan_summary:
            st.markdown("---")
            st.markdown('<div class="ng-section-label">// RESUME DE LA PLAGE SCANNEE</div>', unsafe_allow_html=True)
            st.caption(
                f"{len(st.session_state.range_scan_summary)} machine(s) avec des ports ouverts "
                f"detectee(s) sur la plage. La machine la plus a risque est affichee en detail ci-dessus."
            )
            range_df = pd.DataFrame(st.session_state.range_scan_summary).sort_values(
                "score", ascending=False
            )
            st.dataframe(range_df, use_container_width=True, hide_index=True)

    with tab_creds:
        st.markdown(
            '<div class="ng-section-label">// TESTS DE CONFIGURATION ET CREDENTIALS PAR DEFAUT</div>',
            unsafe_allow_html=True,
        )
        st.caption(
            "Tests non-intrusifs : verification d'acces anonymes ou d'absence "
            "totale d'authentification sur les services detectes. Aucune attaque "
            "par force brute ou tentative de mot de passe n'est effectuee."
        )

        credential_results = st.session_state.credential_results

        if not credential_results:
            st.info(
                "Aucun service testable parmi les ports ouverts detectes "
                "(FTP, Telnet, Redis, MongoDB)."
            )
        else:
            vulnerable_count = sum(1 for c in credential_results if c["vulnerable"])
            if vulnerable_count > 0:
                st.error(
                    f"⚠️ {vulnerable_count} configuration(s) a risque detectee(s) "
                    f"sur {len(credential_results)} service(s) teste(s)."
                )
            else:
                st.success(f"Aucune mauvaise configuration detectee sur {len(credential_results)} service(s) teste(s).")

            for c in credential_results:
                color = "#FF3B5C" if c["vulnerable"] else "#39FF88"
                icon = "🔓" if c["vulnerable"] else "🔒"
                st.markdown(f"""
                <div class="finding-card" style="border-left-color:{color};">
                    <strong>{icon} {c['check']} (port {c['port']})</strong>
                    <span class="badge" style="background:{color}; color:#0A0E14; float:right;">
                        {c['severity']}
                    </span>
                    <br><span style="color:#94a3b8; font-size:14px;">{c['detail']}</span>
                </div>
                """, unsafe_allow_html=True)

    with tab_cve:
        st.markdown('<div class="ng-section-label">// RECHERCHE DE CVE CONNUES (BASE NVD)</div>', unsafe_allow_html=True)
        st.caption(
            "Recherche en temps reel dans la base officielle du NIST (National Vulnerability "
            "Database) des vulnerabilites connues correspondant aux bannieres de service detectees. "
            "Necessite une connexion internet et peut etre limite par les quotas de l'API publique."
        )

        if st.button("🔎 Rechercher les CVE associees"):
            with st.spinner("Interrogation de la base NVD..."):
                cve_results = lookup_cves_for_findings(risk_evaluation["findings"])
                st.session_state.cve_results = cve_results

        if st.session_state.cve_results:
            for port, cves in st.session_state.cve_results.items():
                st.markdown(f"**Port {port}**")
                for cve in cves:
                    score_text = f"CVSS {cve['cvss_score']}" if cve["cvss_score"] else "Score non disponible"
                    st.markdown(f"""
                    <div class="finding-card" style="border-left-color:#FF8A3B;">
                        <strong>{cve['cve_id']}</strong>
                        <span class="badge" style="background:#FF8A3B; color:#0A0E14; float:right;">{score_text}</span>
                        <br><span style="color:#94a3b8; font-size:13px;">{cve['description']}</span>
                    </div>
                    """, unsafe_allow_html=True)
        elif st.session_state.cve_results == {}:
            st.info("Cliquez sur le bouton ci-dessus pour lancer la recherche (aucune recherche effectuee encore).")

        st.markdown("---")
        st.markdown('<div class="ng-section-label">// SCRIPTS DE REMEDIATION GENERES PAR IA</div>', unsafe_allow_html=True)
        st.caption(
            "Genere des commandes concretes (PowerShell / bash) pour corriger les problemes "
            "detectes. Verifiez toujours une commande avant de l'executer sur un systeme reel."
        )

        if st.button("🛠️ Generer les scripts de remediation"):
            with st.spinner("L'IA redige les scripts de correction..."):
                remediation = get_remediation_scripts(risk_evaluation)
                logger.log_ai_call("remediation_scripts", "indisponible" not in remediation.lower())
                st.session_state.remediation_scripts = remediation

        if st.session_state.remediation_scripts:
            st.markdown(st.session_state.remediation_scripts)

    with tab_history:
        st.subheader("📈 Evolution du score de risque dans le temps")
        history = get_history(target=scan_results["target_input"], limit=50)

        if len(history) < 2:
            st.info("Effectuez plusieurs scans sur cette cible pour voir apparaitre un graphique d'evolution.")
        else:
            df = pd.DataFrame(history)
            df["scanned_at"] = pd.to_datetime(df["scanned_at"])
            df = df.sort_values("scanned_at")
            st.line_chart(df.set_index("scanned_at")["risk_score"])

        st.markdown("---")
        st.subheader("🗂️ Historique complet des scans (toutes cibles)")
        all_history = get_history(limit=50)
        if all_history:
            display_df = pd.DataFrame(all_history)[
                ["scanned_at", "target", "target_ip", "risk_score", "risk_level", "open_ports_count", "os_guess"]
            ]
            st.dataframe(display_df, use_container_width=True, hide_index=True)
        else:
            st.info("Aucun scan enregistre pour le moment.")

    with tab_redblue:
        st.subheader("⚔️ Simulation d'attaque et de defense (tabletop exercise)")
        st.caption(
            "L'IA raisonne sous deux angles : comment un attaquant exploiterait ces failles "
            "(Red Team), et comment les detecter / bloquer (Blue Team). Exercice purement "
            "conceptuel, aucune commande d'exploitation n'est generee."
        )

        if st.button("🎯 Generer l'analyse Red Team / Blue Team"):
            with st.spinner("L'IA simule les scenarios d'attaque et de defense..."):
                redblue = get_redblue_analysis(scan_results, risk_evaluation)
                logger.log_ai_call("redblue_analysis", "indisponible" not in redblue.lower())
                st.session_state.redblue_analysis = redblue

        if st.session_state.redblue_analysis:
            st.markdown(st.session_state.redblue_analysis)

    with tab_logs:
        st.subheader("📝 Journal d'audit (piste de tracabilite)")
        st.caption(
            "Toutes les actions effectuees par l'outil sont journalisees avec horodatage, "
            "conformement aux bonnes pratiques d'audit en cybersecurite."
        )
        st.code(logger.get_recent_logs(100), language="text")
