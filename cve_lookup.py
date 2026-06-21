"""
cve_lookup.py
-------------
Recherche de vraies vulnerabilites connues (CVE) via l'API publique du
NVD (National Vulnerability Database, gere par le NIST americain).

Contrairement a risk_rules.py qui contient des regles statiques ecrites
a la main, ce module interroge une base de donnees officielle et a jour
en temps reel, ce qui est un vrai differentiateur technique pour le projet.

Limites assumees et a presenter honnetement a l'oral :
- L'API NVD necessite un terme de recherche assez precis (nom de produit
  + version) pour des resultats pertinents ; une simple banniere "Apache"
  sans version precise donnera des resultats peu specifiques.
- L'API publique sans cle a un rate-limit assez bas (environ 5 requetes
  par 30 secondes), donc ce module est utilise avec parcimonie (un seul
  appel par service avec banniere exploitable), pas en boucle systematique.
"""

import time
import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def search_cve(keyword: str, max_results: int = 3, timeout: float = 5.0) -> list:
    """
    Recherche des CVE correspondant a un mot-cle (typiquement extrait
    d'une banniere de service, ex: "Apache 2.4.29" ou "OpenSSH 7.4").

    Retourne une liste de dictionnaires simplifies (id, description courte,
    score de severite CVSS si disponible). Retourne une liste vide en cas
    d'erreur reseau ou d'absence de resultat, sans jamais faire planter
    l'application.
    """
    if not keyword or len(keyword.strip()) < 3:
        return []

    try:
        response = requests.get(
            NVD_API_URL,
            params={"keywordSearch": keyword, "resultsPerPage": max_results},
            timeout=timeout,
        )
        if response.status_code != 200:
            return []

        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])

        results = []
        for vuln in vulnerabilities[:max_results]:
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "Inconnu")

            descriptions = cve.get("descriptions", [])
            description_text = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"), ""
            )

            metrics = cve.get("metrics", {})
            cvss_score = None
            for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metric_key in metrics and metrics[metric_key]:
                    cvss_score = metrics[metric_key][0].get("cvssData", {}).get("baseScore")
                    break

            results.append({
                "cve_id": cve_id,
                "description": description_text[:300],
                "cvss_score": cvss_score,
            })

        return results

    except (requests.RequestException, ValueError, KeyError):
        return []


def extract_searchable_keyword(banner: str, service: str) -> str:
    """
    Tente d'extraire un mot-cle de recherche pertinent depuis une banniere
    de service brute. Les bannieres contiennent souvent le nom du logiciel
    et sa version (ex: "Apache/2.4.29" ou "OpenSSH_7.4"), ce qui est
    exactement ce qu'il faut pour une recherche CVE efficace.

    Si la banniere est vide ou inexploitable, retourne le nom du service
    seul (donnera des resultats plus generiques mais toujours utiles).
    """
    if not banner or len(banner.strip()) < 3:
        return service

    return banner.strip()[:80]


def lookup_cves_for_findings(findings: list, max_lookups: int = 3) -> dict:
    """
    Pour une liste de findings (resultat de risk_rules), cherche les CVE
    associees aux services qui ont une banniere exploitable.

    Limite le nombre de recherches (max_lookups) pour respecter le
    rate-limit de l'API publique du NVD et eviter de ralentir l'audit.
    Retourne un dictionnaire {port: [liste de CVE trouvees]}.
    """
    results = {}
    lookups_done = 0

    for finding in findings:
        if lookups_done >= max_lookups:
            break

        banner = finding.get("banner", "")
        if not banner:
            continue

        keyword = extract_searchable_keyword(banner, finding["service"])
        cves = search_cve(keyword)

        if cves:
            results[finding["port"]] = cves

        lookups_done += 1
        time.sleep(1.5)  # respect du rate-limit de l'API publique

    return results
