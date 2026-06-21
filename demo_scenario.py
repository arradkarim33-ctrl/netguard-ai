"""
demo_scenario.py
-----------------
Scenario de demonstration pre-calcule, utilisable sans dependre du reseau
reel pendant la soutenance. Tres utile pour eviter tout risque de bug
"live" devant le jury (reseau Wi-Fi capricieux, pare-feu de la salle qui
bloque les scans, etc.).

Le scenario represente une machine fictive volontairement mal configuree,
avec plusieurs niveaux de severite representes, pour montrer toutes les
fonctionnalites de l'outil meme si le scan reel ne renvoie peu de resultats
(ce qui est le cas normal sur une machine personnelle bien protegee).
"""

from datetime import datetime

DEMO_TARGET = "10.0.0.42"
DEMO_TARGET_INPUT = "demo-server-prod (scenario de demonstration)"


def get_demo_scan_results() -> dict:
    """Retourne des resultats de scan factices mais realistes pour la demo."""
    return {
        "target_input": DEMO_TARGET_INPUT,
        "target_ip": DEMO_TARGET,
        "started_at": datetime.now().isoformat(),
        "finished_at": datetime.now().isoformat(),
        "duration_seconds": 4.82,
        "ports_scanned": 24,
        "open_ports": [
            {"port": 21, "service": "FTP", "banner": "220 ProFTPD 1.3.5 Server ready"},
            {"port": 22, "service": "SSH", "banner": "SSH-2.0-OpenSSH_7.4"},
            {"port": 23, "service": "Telnet", "banner": ""},
            {"port": 80, "service": "HTTP", "banner": "Apache/2.4.29 (Ubuntu)"},
            {"port": 445, "service": "SMB", "banner": ""},
            {"port": 3306, "service": "MySQL", "banner": "5.5.5-10.1.41-MariaDB"},
            {"port": 3389, "service": "RDP", "banner": ""},
            {"port": 6379, "service": "Redis", "banner": ""},
        ],
    }


def get_demo_os_info() -> dict:
    """Retourne une detection OS factice coherente avec le scenario."""
    return {
        "ttl_observed": 64,
        "os_guess": "Linux / macOS / Unix",
        "confidence": "elevee",
    }


def get_demo_credential_results() -> list:
    """Retourne des resultats de test de configuration factices pour la demo."""
    return [
        {
            "check": "FTP anonyme", "port": 21, "vulnerable": True,
            "detail": "Le serveur FTP accepte les connexions anonymes sans authentification reelle.",
            "severity": "eleve",
        },
        {
            "check": "Telnet actif", "port": 23, "vulnerable": True,
            "detail": "Telnet est actif. Tout identifiant transitant sur ce service "
                      "est envoye en clair sur le reseau, sans aucun chiffrement.",
            "severity": "critique",
        },
        {
            "check": "Redis sans authentification", "port": 6379, "vulnerable": True,
            "detail": "Le serveur Redis repond aux commandes sans demander d'authentification.",
            "severity": "critique",
        },
    ]


DEMO_AI_ANALYSIS_FALLBACK = """**Resume executif**
Le serveur analyse presente plusieurs vulnerabilites critiques qui exposent l'organisation a un risque eleve de compromission. Trois services (Telnet, Redis, FTP anonyme) permettent un acces sans authentification reelle, ce qui constitue une porte d'entree directe pour un attaquant.

**Risques les plus urgents**
1. Redis sans authentification (critique) — un attaquant peut lire, modifier ou supprimer toutes les donnees en memoire sans aucune barriere.
2. Telnet actif (critique) — tout identifiant transitant sur ce protocole est envoye en clair, interceptable par n'importe qui sur le reseau.
3. RDP expose (eleve) — cible privilegiee pour des attaques par force brute automatisees, vecteur connu de propagation de ransomwares.

**Plan d'action recommande**
1. Desactiver immediatement Telnet et le remplacer par SSH.
2. Activer l'authentification Redis et restreindre son acces au reseau interne uniquement.
3. Desactiver l'acces anonyme FTP ou migrer vers SFTP.
4. Limiter l'exposition RDP via VPN et activer l'authentification multi-facteurs.
5. Planifier un nouvel audit dans 30 jours pour verifier la mise en oeuvre des corrections."""
