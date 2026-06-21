"""
credential_check.py
--------------------
Module de detection de mots de passe par defaut et de services mal
configures. C'est une technique reelle et fondamentale en pentest
(test d'intrusion) : de nombreuses compromissions reelles dans
l'industrie viennent de services laisses avec leurs identifiants
d'usine (FTP anonyme, bases de donnees sans mot de passe, etc.),
pas d'attaques sophistiquees.

Approche utilisee ici : test passif et non-intrusif.
- On ne teste PAS de longues listes de mots de passe (ce serait du
  brute-force, potentiellement illegal et bruyant sur le reseau)
- On teste uniquement les configurations "ouvertes par defaut" les
  plus connues : acces anonyme, absence totale d'authentification
- Chaque test a un timeout court et ne fait qu'une tentative

Cette nuance est IMPORTANTE a presenter a l'oral : la difference entre
"detection de mauvaise configuration" (legitime, rapide, peu intrusif)
et "brute-force de mots de passe" (intrusif, lent, potentiellement illegal
sans autorisation explicite tres precise) est une vraie distinction
methodologique en cybersecurite professionnelle.
"""

import socket
import ftplib


def check_ftp_anonymous(target: str, port: int = 21, timeout: float = 2.0) -> dict:
    """
    Teste si un serveur FTP accepte une connexion anonyme (identifiant
    'anonymous' sans mot de passe reel). C'est une mauvaise pratique
    tres repandue et facilement detectable sans etre intrusif.
    """
    try:
        ftp = ftplib.FTP(timeout=timeout)
        ftp.connect(target, port)
        ftp.login("anonymous", "anonymous@example.com")
        ftp.quit()
        return {
            "check": "FTP anonyme",
            "vulnerable": True,
            "detail": "Le serveur FTP accepte les connexions anonymes sans authentification reelle.",
            "severity": "eleve",
        }
    except Exception:
        return {
            "check": "FTP anonyme",
            "vulnerable": False,
            "detail": "Connexion anonyme refusee ou service non disponible.",
            "severity": "faible",
        }


def check_redis_no_auth(target: str, port: int = 6379, timeout: float = 2.0) -> dict:
    """
    Teste si un serveur Redis repond sans authentification. Redis n'a
    historiquement aucune authentification par defaut, ce qui en a fait
    une cible privilegiee pour des compromissions massives de serveurs
    mal configures exposes sur Internet.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        sock.sendall(b"PING\r\n")
        response = sock.recv(64).decode(errors="ignore")
        sock.close()

        if "PONG" in response or "+PONG" in response:
            return {
                "check": "Redis sans authentification",
                "vulnerable": True,
                "detail": "Le serveur Redis repond aux commandes sans demander d'authentification.",
                "severity": "critique",
            }
        return {
            "check": "Redis sans authentification",
            "vulnerable": False,
            "detail": "Le service ne repond pas comme un serveur Redis ouvert.",
            "severity": "faible",
        }
    except Exception:
        return {
            "check": "Redis sans authentification",
            "vulnerable": False,
            "detail": "Service non disponible ou inaccessible.",
            "severity": "faible",
        }


def check_mongodb_no_auth(target: str, port: int = 27017, timeout: float = 2.0) -> dict:
    """
    Teste si un port MongoDB est ouvert sans verifier l'authentification
    complete (test de connexion basique uniquement, pas de requete de
    donnees). De nombreuses instances MongoDB exposees sans authentification
    ont ete victimes de vols de donnees massifs.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()

        if result == 0:
            return {
                "check": "MongoDB accessible",
                "vulnerable": True,
                "detail": "Le port MongoDB est ouvert et accessible depuis le reseau. "
                          "Verification manuelle de l'authentification recommandee.",
                "severity": "eleve",
            }
        return {
            "check": "MongoDB accessible",
            "vulnerable": False,
            "detail": "Port ferme ou inaccessible.",
            "severity": "faible",
        }
    except Exception:
        return {
            "check": "MongoDB accessible",
            "vulnerable": False,
            "detail": "Service non disponible.",
            "severity": "faible",
        }


def check_telnet_open(target: str, port: int = 23, timeout: float = 2.0) -> dict:
    """
    Verifie si Telnet est actif. Telnet ne necessite pas de test de
    credential specifique pour etre signale -- sa seule presence est
    deja un risque critique car le protocole entier est non chiffre,
    identifiants compris.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()

        if result == 0:
            return {
                "check": "Telnet actif",
                "vulnerable": True,
                "detail": "Telnet est actif. Tout identifiant transitant sur ce service "
                          "est envoye en clair sur le reseau, sans aucun chiffrement.",
                "severity": "critique",
            }
        return {
            "check": "Telnet actif",
            "vulnerable": False,
            "detail": "Telnet n'est pas actif sur cette machine.",
            "severity": "faible",
        }
    except Exception:
        return {
            "check": "Telnet actif",
            "vulnerable": False,
            "detail": "Service non disponible.",
            "severity": "faible",
        }


# Association entre un port detecte ouvert et le test de credential a lancer
CREDENTIAL_CHECKS = {
    21: check_ftp_anonymous,
    23: check_telnet_open,
    6379: check_redis_no_auth,
    27017: check_mongodb_no_auth,
}


def run_credential_checks(target: str, open_ports: list) -> list:
    """
    Lance les tests de credentials/mauvaise configuration pertinents
    selon les ports reellement detectes ouverts lors du scan. Ne teste
    QUE les ports presents dans CREDENTIAL_CHECKS, pour rester rapide
    et ne pas générer de bruit reseau inutile.
    """
    results = []
    open_port_numbers = {p["port"] for p in open_ports}

    for port, check_function in CREDENTIAL_CHECKS.items():
        if port in open_port_numbers:
            result = check_function(target)
            result["port"] = port
            results.append(result)

    return results
