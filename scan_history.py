"""
scan_history.py
---------------
Module de gestion de l'historique des scans, utilisant SQLite (base de
donnees legere integree a Python, aucune installation supplementaire
necessaire).

Permet de :
- Sauvegarder chaque scan effectue (cible, score, date)
- Recuperer l'historique complet pour affichage dans un graphique
  d'evolution du risque dans le temps
- Comparer un nouveau scan au precedent pour detecter une amelioration
  ou une degradation de la securite
"""

import sqlite3
import json
from datetime import datetime

DB_FILE = "netguard_history.db"


def init_db():
    """Cree la table d'historique si elle n'existe pas encore."""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            target_ip TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            open_ports_count INTEGER,
            findings_json TEXT,
            os_guess TEXT,
            scanned_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def save_scan(scan_results: dict, risk_evaluation: dict, os_info: dict = None) -> int:
    """
    Enregistre un scan dans l'historique. Retourne l'identifiant de
    l'enregistrement cree, utile pour reference future.
    """
    init_db()
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    os_guess = os_info["os_guess"] if os_info else "Non detecte"

    cursor.execute("""
        INSERT INTO scan_history
        (target, target_ip, risk_score, risk_level, open_ports_count, findings_json, os_guess, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_results["target_input"],
        scan_results["target_ip"],
        risk_evaluation["risk_score"],
        risk_evaluation["risk_level"],
        len(risk_evaluation["findings"]),
        json.dumps(risk_evaluation["findings"], ensure_ascii=False),
        os_guess,
        datetime.now().isoformat(),
    ))

    conn.commit()
    record_id = cursor.lastrowid
    conn.close()
    return record_id


def get_history(target: str = None, limit: int = 50) -> list:
    """
    Recupere l'historique des scans, du plus recent au plus ancien.
    Si une cible est specifiee, filtre uniquement sur cette cible
    (utile pour le graphique d'evolution d'une machine specifique).
    """
    init_db()
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    if target:
        cursor.execute("""
            SELECT * FROM scan_history WHERE target = ?
            ORDER BY scanned_at DESC LIMIT ?
        """, (target, limit))
    else:
        cursor.execute("""
            SELECT * FROM scan_history ORDER BY scanned_at DESC LIMIT ?
        """, (limit,))

    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_previous_scan(target: str) -> dict:
    """
    Recupere le scan precedent pour une cible donnee (le 2eme plus recent,
    car le plus recent est celui qu'on vient de faire). Utile pour
    comparer "avant / apres" et detecter une amelioration de la securite.
    Retourne None s'il n'y a pas de scan precedent.
    """
    history = get_history(target=target, limit=2)
    if len(history) < 2:
        return None
    return history[1]


def compare_scans(current: dict, previous: dict) -> dict:
    """
    Compare deux scans et retourne un resume des changements :
    amelioration ou degradation du score, ports nouvellement ouverts/fermes.
    """
    if previous is None:
        return {
            "has_previous": False,
            "score_change": 0,
            "summary": "Aucun scan precedent disponible pour comparaison.",
        }

    score_change = current["risk_score"] - previous["risk_score"]

    if score_change < 0:
        trend = "amelioration"
        summary = f"Le score de risque a diminue de {abs(score_change)} points depuis le dernier scan. Bonne progression."
    elif score_change > 0:
        trend = "degradation"
        summary = f"Le score de risque a augmente de {score_change} points depuis le dernier scan. Attention."
    else:
        trend = "stable"
        summary = "Le score de risque est identique au dernier scan."

    return {
        "has_previous": True,
        "score_change": score_change,
        "trend": trend,
        "summary": summary,
        "previous_date": previous["scanned_at"],
    }


if __name__ == "__main__":
    init_db()
    print(f"Base de donnees initialisee : {DB_FILE}")
    print(f"Historique actuel : {len(get_history())} scan(s) enregistre(s)")
