"""
logger.py
---------
Module de journalisation (logging) structure pour NetGuard AI.

Bonne pratique professionnelle en cybersecurite : toute action sensible
(lancement d'un scan, cible visee, resultats obtenus) doit etre tracee
avec un horodatage precis. C'est ce qu'on appelle une "piste d'audit"
(audit trail) -- indispensable dans un contexte reel pour la conformite,
la detection d'usage abusif, et l'investigation en cas d'incident.

Les logs sont stockes dans un fichier texte simple (netguard.log) au
format structure : horodatage | niveau | message
"""

import logging
import os

LOG_FILE = "netguard.log"

# Configuration du logger : un seul logger reutilise partout dans l'application
logger = logging.getLogger("netguard")
logger.setLevel(logging.INFO)

# Eviter d'ajouter plusieurs handlers si le module est importe plusieurs fois
if not logger.handlers:
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)


def log_scan_start(target: str, authorized: bool):
    """Enregistre le lancement d'un scan, y compris la confirmation d'autorisation."""
    logger.info(f"SCAN_START | cible={target} | autorisation_confirmee={authorized}")


def log_scan_complete(target: str, ip: str, open_ports_count: int, duration: float):
    """Enregistre la fin d'un scan avec ses statistiques cles."""
    logger.info(
        f"SCAN_COMPLETE | cible={target} | ip={ip} | "
        f"ports_ouverts={open_ports_count} | duree={duration:.2f}s"
    )


def log_risk_evaluation(target: str, risk_score: int, risk_level: str):
    """Enregistre le resultat de l'evaluation de risque."""
    logger.info(f"RISK_EVALUATION | cible={target} | score={risk_score} | niveau={risk_level}")


def log_ai_call(call_type: str, success: bool, detail: str = ""):
    """Enregistre chaque appel a l'IA (analyse, chat, red/blue team) avec son statut."""
    status = "SUCCESS" if success else "FAILURE"
    logger.info(f"AI_CALL | type={call_type} | statut={status} | detail={detail}")


def log_chat_message(role: str, target: str):
    """Enregistre qu'un message a ete echange dans le chat (sans stocker le contenu, par discretion)."""
    logger.info(f"CHAT_MESSAGE | role={role} | cible_associee={target}")


def log_error(context: str, error: str):
    """Enregistre une erreur survenue dans l'application."""
    logger.error(f"ERROR | contexte={context} | erreur={error}")


def get_recent_logs(n_lines: int = 50) -> str:
    """Retourne les n dernieres lignes du fichier de log, pour affichage dans l'interface."""
    if not os.path.exists(LOG_FILE):
        return "Aucun log disponible pour le moment."
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    return "".join(lines[-n_lines:])
