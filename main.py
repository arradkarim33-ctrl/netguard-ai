"""
main.py
-------
Point d'entree du programme NetGuard AI.
Orchestre les 4 etapes : scan -> evaluation des risques -> analyse IA -> rapport.

Usage :
    py main.py
    (puis entrer une cible quand demande, ex: 127.0.0.1 ou localhost)
"""

from scanner import scan_target
from risk_rules import evaluate_scan_results
from ai_analyzer import get_ai_analysis
from report_generator import generate_html_report, save_report


def run_audit(target: str) -> str:
    """
    Lance l'audit complet sur une cible et retourne le chemin du rapport genere.
    """
    print(f"\n[1/4] Scan en cours sur '{target}'...")
    scan_results = scan_target(target)
    print(f"      -> {len(scan_results['open_ports'])} port(s) ouvert(s) trouve(s) "
          f"en {scan_results['duration_seconds']:.2f} secondes.")

    print("[2/4] Evaluation des risques (base de regles statique)...")
    risk_evaluation = evaluate_scan_results(scan_results["open_ports"])
    print(f"      -> Score de risque : {risk_evaluation['risk_score']}/100 "
          f"({risk_evaluation['risk_level']})")

    print("[3/4] Analyse contextuelle via l'API Claude...")
    ai_analysis = get_ai_analysis(scan_results, risk_evaluation)
    print("      -> Analyse recue.")

    print("[4/4] Generation du rapport HTML...")
    html_report = generate_html_report(scan_results, risk_evaluation, ai_analysis)
    filepath = save_report(html_report, "rapport_netguard.html")
    print(f"      -> Rapport sauvegarde : {filepath}\n")

    return filepath


if __name__ == "__main__":
    print("=" * 60)
    print("  NetGuard AI -- Scanner de vulnerabilites reseau")
    print("=" * 60)

    target = input("\nEntrez la cible a scanner (ex: 127.0.0.1 ou localhost) : ").strip()
    if not target:
        target = "127.0.0.1"
        print(f"Aucune cible saisie, utilisation de la valeur par defaut : {target}")

    report_path = run_audit(target)
    print(f"Audit termine. Ouvrez '{report_path}' dans votre navigateur pour voir le rapport complet.")
