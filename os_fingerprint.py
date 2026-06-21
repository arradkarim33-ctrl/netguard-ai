"""
os_fingerprint.py
-----------------
Module de detection basique du systeme d'exploitation d'une machine cible,
base sur l'analyse de la valeur TTL (Time To Live) des paquets reseau.

Principe (technique reelle utilisee en reconnaissance reseau) :
Chaque systeme d'exploitation utilise une valeur TTL initiale differente
par defaut dans ses paquets IP. En observant la valeur TTL recue dans la
reponse d'un ping, on peut deduire la famille d'OS probable :

    TTL ~ 128  -> Windows
    TTL ~ 64   -> Linux / macOS / la plupart des systemes Unix
    TTL ~ 255  -> Equipements reseau (routeurs Cisco, certains systemes Unix anciens)

Cette technique a des limites importantes (le TTL diminue a chaque saut
reseau, et peut etre modifie), donc le resultat est presente comme une
PROBABILITE, pas une certitude absolue -- c'est important de le dire
honnetement a l'oral, ca montre une comprehension fine du sujet plutot
qu'une boite noire.
"""

import platform
import subprocess
import re


TTL_SIGNATURES = [
    (128, 10, "Windows"),
    (64, 10, "Linux / macOS / Unix"),
    (255, 10, "Equipement reseau (routeur/switch) ou Unix ancien"),
]


def _ping_target(target: str) -> str:
    """
    Execute un ping systeme vers la cible et retourne la sortie brute.
    Compatible Windows (utilise -n) et Linux/macOS (utilise -c).
    """
    is_windows = platform.system().lower() == "windows"
    count_flag = "-n" if is_windows else "-c"

    try:
        result = subprocess.run(
            ["ping", count_flag, "1", target],
            capture_output=True,
            text=True,
            timeout=3,
        )
        return result.stdout
    except (subprocess.SubprocessError, OSError):
        return ""


def _extract_ttl(ping_output: str) -> int:
    """
    Extrait la valeur TTL depuis la sortie texte du ping.
    Le format differe legerement entre Windows ("TTL=64") et Linux/macOS ("ttl=64").
    Retourne None si aucune valeur n'a pu etre extraite.
    """
    match = re.search(r"ttl[=:]\s*(\d+)", ping_output, re.IGNORECASE)
    if match:
        return int(match.group(1))
    return None


def detect_os(target: str) -> dict:
    """
    Tente de deduire le systeme d'exploitation de la cible a partir du TTL.
    Retourne un dictionnaire avec le TTL observe, l'OS probable, et un
    niveau de confiance (cette technique seule n'est jamais 100% fiable).
    """
    ping_output = _ping_target(target)
    ttl = _extract_ttl(ping_output)

    if ttl is None:
        return {
            "ttl_observed": None,
            "os_guess": "Indetermine (la cible ne repond pas au ping ou le bloque)",
            "confidence": "aucune",
        }

    best_match = None
    smallest_diff = float("inf")
    for reference_ttl, tolerance, os_name in TTL_SIGNATURES:
        diff = abs(ttl - reference_ttl)
        if diff <= tolerance and diff < smallest_diff:
            smallest_diff = diff
            best_match = os_name

    if best_match is None:
        return {
            "ttl_observed": ttl,
            "os_guess": f"Non reconnu (TTL={ttl}, ne correspond a aucune signature connue)",
            "confidence": "faible",
        }

    confidence = "elevee" if smallest_diff == 0 else "moyenne"

    return {
        "ttl_observed": ttl,
        "os_guess": best_match,
        "confidence": confidence,
    }


if __name__ == "__main__":
    print("Test de detection OS sur 127.0.0.1...")
    result = detect_os("127.0.0.1")
    print(result)
