"""
risk_rules.py
-------------
Base de connaissances statique sur les risques associes a certains
ports/services. C'est la partie "expertise metier" du projet : avant
meme de demander a l'IA d'analyser, on applique des regles deterministes
connues en cybersecurite (equivalent simplifie d'une base de type CVE).

Chaque regle a :
- un niveau de severite (faible, moyen, eleve, critique)
- une explication
- une recommandation
"""

RISK_DATABASE = {
    21: {
        "service": "FTP",
        "severity": "eleve",
        "reason": "FTP transmet les identifiants et les fichiers en clair (sans chiffrement), "
                   "ce qui les rend interceptables par une attaque man-in-the-middle.",
        "recommendation": "Desactiver FTP et utiliser SFTP ou FTPS a la place.",
    },
    23: {
        "service": "Telnet",
        "severity": "critique",
        "reason": "Telnet ne chiffre aucune donnee, y compris les mots de passe. "
                   "C'est un protocole obsolete considere comme dangereux depuis des annees.",
        "recommendation": "Desactiver Telnet immediatement et utiliser SSH a la place.",
    },
    25: {
        "service": "SMTP",
        "severity": "moyen",
        "reason": "Un serveur SMTP mal configure peut etre utilise comme relais "
                   "pour envoyer du spam ou des emails de phishing (open relay).",
        "recommendation": "Verifier que le serveur n'est pas configure en open relay.",
    },
    135: {
        "service": "RPC",
        "severity": "eleve",
        "reason": "Le service RPC Windows a ete historiquement la cible de vers "
                   "informatiques majeurs (ex: Blaster) en raison de failles critiques.",
        "recommendation": "Bloquer ce port via un pare-feu si l'acces externe n'est pas necessaire.",
    },
    139: {
        "service": "NetBIOS",
        "severity": "eleve",
        "reason": "NetBIOS expose des informations sur le systeme et peut etre exploite "
                   "pour des attaques de type enumeration ou partage de fichiers non securise.",
        "recommendation": "Restreindre ce port au reseau local uniquement, jamais sur Internet.",
    },
    445: {
        "service": "SMB",
        "severity": "critique",
        "reason": "SMB a ete exploite par des ransomwares majeurs (WannaCry, NotPetya) "
                   "via des failles comme EternalBlue.",
        "recommendation": "Maintenir le systeme a jour et bloquer ce port depuis Internet.",
    },
    1433: {
        "service": "MSSQL",
        "severity": "eleve",
        "reason": "Une base de donnees exposee directement peut etre la cible d'attaques "
                   "par force brute sur les identifiants ou d'injections.",
        "recommendation": "Ne jamais exposer une base de donnees directement sur Internet.",
    },
    3306: {
        "service": "MySQL",
        "severity": "eleve",
        "reason": "Meme raison que MSSQL : une base de donnees accessible publiquement "
                   "est une cible privilegiee pour le vol de donnees.",
        "recommendation": "Restreindre l'acces par IP et utiliser des mots de passe forts.",
    },
    3389: {
        "service": "RDP",
        "severity": "critique",
        "reason": "RDP est l'une des portes d'entree les plus exploitees par les ransomwares "
                   "via des attaques par force brute sur les mots de passe.",
        "recommendation": "Activer l'authentification a plusieurs facteurs et limiter l'acces via VPN.",
    },
    5432: {
        "service": "PostgreSQL",
        "severity": "eleve",
        "reason": "Base de donnees exposee = cible privilegiee pour l'exfiltration de donnees.",
        "recommendation": "Restreindre l'acces reseau et utiliser des certificats SSL.",
    },
    5900: {
        "service": "VNC",
        "severity": "eleve",
        "reason": "VNC est souvent deploye avec une authentification faible ou inexistante, "
                   "permettant une prise de controle complete de la machine.",
        "recommendation": "Utiliser un tunnel SSH ou VPN pour acceder a VNC, jamais en direct.",
    },
    6379: {
        "service": "Redis",
        "severity": "critique",
        "reason": "Redis n'a historiquement aucune authentification par defaut, ce qui a cause "
                   "de nombreuses compromissions de serveurs exposes par erreur.",
        "recommendation": "Activer l'authentification Redis et ne jamais l'exposer publiquement.",
    },
    27017: {
        "service": "MongoDB",
        "severity": "critique",
        "reason": "De nombreuses bases MongoDB exposees sans authentification ont ete "
                   "victimes de vol massif de donnees ces dernieres annees.",
        "recommendation": "Activer l'authentification et restreindre l'acces reseau immediatement.",
    },
}

# Poids numerique par niveau de severite, utilise pour calculer un score global
SEVERITY_WEIGHTS = {
    "faible": 1,
    "moyen": 3,
    "eleve": 6,
    "critique": 10,
}


def evaluate_port(port: int, service: str, banner: str = "") -> dict:
    """
    Evalue le risque associe a un port ouvert specifique.
    Retourne None si le port n'est pas dans la base de connaissances
    (port considere comme faible risque par defaut).
    """
    rule = RISK_DATABASE.get(port)
    if rule is None:
        return {
            "port": port,
            "service": service,
            "severity": "faible",
            "reason": "Aucun risque connu associe a ce port dans la base de regles.",
            "recommendation": "Surveillance standard recommandee.",
            "banner": banner,
        }

    return {
        "port": port,
        "service": rule["service"],
        "severity": rule["severity"],
        "reason": rule["reason"],
        "recommendation": rule["recommendation"],
        "banner": banner,
    }


def get_maturity_grade(risk_score: int) -> dict:
    """
    Convertit le score de risque numerique en une notation litterale
    de type scolaire (A a F), plus immediatement lisible qu'un nombre
    pour un public non-technique (jury, direction d'entreprise...).

    Logique : score de risque ELEVE = note BASSE (mauvaise maturite),
    donc on inverse l'echelle.
    """
    if risk_score == 0:
        return {"grade": "A+", "label": "Excellente posture de securite", "color": "#16a34a"}
    elif risk_score < 15:
        return {"grade": "A", "label": "Tres bonne posture de securite", "color": "#22c55e"}
    elif risk_score < 30:
        return {"grade": "B", "label": "Bonne posture, ameliorations mineures possibles", "color": "#84cc16"}
    elif risk_score < 50:
        return {"grade": "C", "label": "Posture moyenne, des actions sont necessaires", "color": "#eab308"}
    elif risk_score < 70:
        return {"grade": "D", "label": "Posture fragile, des risques significatifs existent", "color": "#f97316"}
    elif risk_score < 90:
        return {"grade": "E", "label": "Posture faible, action urgente requise", "color": "#ef4444"}
    else:
        return {"grade": "F", "label": "Posture critique, intervention immediate necessaire", "color": "#dc2626"}


def evaluate_scan_results(open_ports: list) -> dict:
    """
    Prend la liste des ports ouverts (sortie de scanner.py) et applique
    les regles de risque a chacun. Calcule egalement un score de risque
    global pour la machine scannee.
    """
    findings = []
    total_score = 0

    for entry in open_ports:
        finding = evaluate_port(entry["port"], entry["service"], entry.get("banner", ""))
        findings.append(finding)
        total_score += SEVERITY_WEIGHTS.get(finding["severity"], 0)

    # Normalisation simple du score sur une echelle de 0 a 100
    # (plafonne a 100 pour eviter des scores absurdes si beaucoup de ports critiques)
    risk_score = min(total_score * 5, 100)

    if risk_score == 0:
        risk_level = "Aucun risque detecte"
    elif risk_score < 25:
        risk_level = "Risque faible"
    elif risk_score < 50:
        risk_level = "Risque moyen"
    elif risk_score < 75:
        risk_level = "Risque eleve"
    else:
        risk_level = "Risque critique"

    return {
        "findings": findings,
        "risk_score": risk_score,
        "risk_level": risk_level,
    }
