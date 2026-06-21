"""
scanner.py
----------
Module de scan de ports et de detection de services.
Utilise uniquement la bibliotheque standard Python (socket) pour eviter
toute dependance externe complexe (pas besoin d'installer Nmap separement).
"""

import socket
from datetime import datetime

# Liste des ports les plus courants et leur service associe.
# On limite volontairement la liste pour que le scan reste rapide
# (un scan complet des 65535 ports serait trop long pour une demo).
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def scan_port(target: str, port: int, timeout: float = 0.5) -> bool:
    """
    Teste si un port specifique est ouvert sur la machine cible.
    Retourne True si le port repond (ouvert), False sinon.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target, port))
        return result == 0
    except socket.error:
        return False
    finally:
        sock.close()


def grab_banner(target: str, port: int, timeout: float = 1.0) -> str:
    """
    Tente de recuperer la banniere du service (texte renvoye par le service
    a la connexion). Beaucoup de services anciens renvoient leur nom de
    version ici, ce qui est tres utile pour detecter des versions obsoletes.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        try:
            banner = sock.recv(1024).decode(errors="ignore").strip()
        except socket.error:
            banner = ""
        sock.close()
        return banner
    except socket.error:
        return ""


def resolve_target(target: str) -> str:
    """
    Convertit un nom d'hote (ex: 'localhost') en adresse IP.
    Leve une exception claire si la cible est invalide.
    """
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ValueError(f"Impossible de resoudre la cible '{target}': {exc}")


def scan_target(target: str, ports: dict = None, timeout: float = 0.5) -> dict:
    """
    Scanne une liste de ports sur la cible et retourne un dictionnaire
    structure avec les resultats : ports ouverts, service associe, banniere.

    Cette fonction est le coeur du scanner. Elle ne fait AUCUNE analyse
    de risque elle-meme — ca, c'est le role de risk_rules.py / ai_analyzer.py.
    Separer "collecte de donnees" et "analyse" est une bonne pratique
    d'architecture logicielle (separation of concerns).
    """
    if ports is None:
        ports = COMMON_PORTS

    ip = resolve_target(target)
    started_at = datetime.now()

    open_ports = []
    for port, service_name in ports.items():
        is_open = scan_port(ip, port, timeout=timeout)
        if is_open:
            banner = grab_banner(ip, port)
            open_ports.append({
                "port": port,
                "service": service_name,
                "banner": banner,
            })

    finished_at = datetime.now()

    return {
        "target_input": target,
        "target_ip": ip,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_seconds": (finished_at - started_at).total_seconds(),
        "ports_scanned": len(ports),
        "open_ports": open_ports,
    }


def scan_target_with_progress(target: str, ports: dict = None, timeout: float = 0.5):
    """
    Version "generatrice" de scan_target : au lieu de retourner le resultat
    final d'un coup, elle "yield" (produit) une mise a jour de progression
    apres chaque port teste. Cela permet a l'interface graphique d'afficher
    une vraie barre de progression port par port plutot qu'un simple spinner.

    Utilisation :
        for progress in scan_target_with_progress(target):
            if progress["done"]:
                final_results = progress["results"]
            else:
                update_progress_bar(progress["current"], progress["total"])
    """
    if ports is None:
        ports = COMMON_PORTS

    ip = resolve_target(target)
    started_at = datetime.now()

    open_ports = []
    total = len(ports)

    for i, (port, service_name) in enumerate(ports.items(), start=1):
        is_open = scan_port(ip, port, timeout=timeout)
        if is_open:
            banner = grab_banner(ip, port)
            open_ports.append({
                "port": port,
                "service": service_name,
                "banner": banner,
            })

        yield {
            "done": False,
            "current": i,
            "total": total,
            "current_port": port,
            "current_service": service_name,
        }

    finished_at = datetime.now()

    results = {
        "target_input": target,
        "target_ip": ip,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_seconds": (finished_at - started_at).total_seconds(),
        "ports_scanned": len(ports),
        "open_ports": open_ports,
    }

    yield {
        "done": True,
        "results": results,
    }


def parse_ip_range(range_input: str) -> list:
    """
    Parse une entree de plage IP simple au format "192.168.1.1-254"
    (dernier octet uniquement) et retourne la liste des adresses IP completes.

    Limite volontaire a une plage sur le dernier octet uniquement, pour
    rester simple et eviter un usage abusif (scan de plages massives).
    """
    if "-" not in range_input:
        return [range_input.strip()]

    base, end_octet = range_input.rsplit(".", 1)[0], range_input.rsplit(".", 1)[1]
    if "-" not in end_octet:
        return [range_input.strip()]

    start_str, end_str = end_octet.split("-")
    start, end = int(start_str), int(end_str)

    if end < start:
        start, end = end, start

    # Limite de securite : 254 adresses max (une plage /24 complete)
    end = min(end, start + 254)

    return [f"{base}.{i}" for i in range(start, end + 1)]


def scan_range_with_progress(range_input: str, ports: dict = None, timeout: float = 0.3):
    """
    Scanne plusieurs machines d'une plage IP. Pour chaque machine, on ne
    teste qu'un sous-ensemble reduit de ports cles (pour rester rapide sur
    plusieurs machines), sauf si l'utilisateur ne scanne qu'une seule IP.

    Produit (yield) une mise a jour de progression pour chaque machine
    testee, avec le statut "en ligne" ou "hors ligne" et le resultat du
    scan si la machine repond.
    """
    if ports is None:
        ports = COMMON_PORTS

    targets = parse_ip_range(range_input)
    total = len(targets)
    results_by_host = []

    for i, ip in enumerate(targets, start=1):
        # Test rapide de presence (un seul port cle, ex: 80) avant de scanner
        # tous les ports -- evite de perdre du temps sur des machines hors ligne
        quick_check = scan_port(ip, 80, timeout=timeout) or scan_port(ip, 22, timeout=timeout) \
            or scan_port(ip, 443, timeout=timeout) or scan_port(ip, 445, timeout=timeout)

        host_result = None
        if quick_check or len(targets) <= 5:
            # Si la machine semble en ligne, ou si la plage est petite,
            # on fait un scan complet de cette machine
            try:
                host_result = scan_target(ip, ports=ports, timeout=timeout)
            except ValueError:
                host_result = None

        if host_result and host_result["open_ports"]:
            results_by_host.append(host_result)

        yield {
            "done": False,
            "current": i,
            "total": total,
            "current_ip": ip,
            "host_online": bool(host_result and host_result["open_ports"]),
        }

    yield {
        "done": True,
        "results_by_host": results_by_host,
    }


if __name__ == "__main__":
    # Petit test manuel : scanne localhost (ta propre machine)
    print("Scan de localhost en cours...")
    results = scan_target("127.0.0.1")
    print(f"Cible resolue : {results['target_ip']}")
    print(f"Ports ouverts trouves : {len(results['open_ports'])}")
    for p in results["open_ports"]:
        print(f"  - Port {p['port']} ({p['service']}) | banniere: {p['banner'][:50]}")
