"""
ai_analyzer.py
--------------
Module qui envoie les resultats du scan + l'evaluation des risques
a l'API Claude (Anthropic) pour obtenir une analyse contextuelle
en langage naturel : synthese, priorisation des risques, et
recommandations personnalisees.

Important (a mentionner dans le rapport et a la soutenance) :
L'IA n'est PAS utilisee pour decider si un port est dangereux —
cette decision reste basee sur la base de regles deterministe
(risk_rules.py). L'IA est utilisee comme COUCHE D'AIDE A LA DECISION :
elle synthetise, contextualise et explique les resultats de maniere
comprehensible pour un humain, ce qui est un usage realiste et
responsable de l'IA en cybersecurite (l'IA n'a pas acces direct
au reseau, elle ne fait qu'analyser des donnees deja collectees).
"""

import os
import json
from dotenv import load_dotenv
from anthropic import Anthropic

load_dotenv()

client = Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

MODEL_NAME = "claude-sonnet-4-6"


def build_prompt(scan_results: dict, risk_evaluation: dict) -> str:
    """
    Construit le prompt envoye a l'IA. On lui donne les donnees brutes
    deja collectees et deja evaluees, et on lui demande une synthese,
    pas une nouvelle decision de risque (elle ne refait pas le travail
    de risk_rules.py, elle l'explique).
    """
    findings_text = json.dumps(risk_evaluation["findings"], indent=2, ensure_ascii=False)

    prompt = f"""Tu es un analyste en cybersecurite. Voici les resultats d'un audit reseau automatise.

Cible scannee : {scan_results['target_input']} ({scan_results['target_ip']})
Score de risque calcule : {risk_evaluation['risk_score']}/100
Niveau de risque : {risk_evaluation['risk_level']}

Detail des ports ouverts et de leur evaluation de risque :
{findings_text}

Redige une analyse claire et professionnelle en francais, structuree ainsi :
1. Resume executif (3-4 phrases, comprehensible par un non-technicien)
2. Les 3 risques les plus urgents a traiter, par ordre de priorite, avec une justification courte
3. Plan d'action recommande (etapes concretes, dans l'ordre)

Reste factuel et base-toi uniquement sur les donnees fournies. Ne pas inventer de vulnerabilites
non presentes dans les donnees ci-dessus."""

    return prompt


def get_ai_analysis(scan_results: dict, risk_evaluation: dict) -> str:
    """
    Appelle l'API Claude avec les resultats du scan et retourne
    l'analyse en texte. En cas d'erreur (pas de cle API, pas de credit,
    probleme reseau), retourne un message de fallback clair au lieu
    de faire planter tout le programme -- important pour une demo live
    le jour de la soutenance.
    """
    prompt = build_prompt(scan_results, risk_evaluation)

    try:
        response = client.messages.create(
            model=MODEL_NAME,
            max_tokens=1000,
            messages=[
                {"role": "user", "content": prompt}
            ],
        )
        return response.content[0].text

    except Exception as exc:
        return (
            "Analyse IA indisponible (erreur : {}).\n"
            "Le rapport continue avec l'evaluation basee sur les regles statiques uniquement."
        ).format(exc)


def build_system_context(scan_results: dict, risk_evaluation: dict) -> str:
    """
    Construit un contexte systeme donne a l'IA au debut d'une conversation
    de chat, pour qu'elle reponde en se basant sur les VRAIES donnees
    du scan effectue plutot que sur des connaissances generiques.
    """
    findings_text = json.dumps(risk_evaluation["findings"], indent=2, ensure_ascii=False)

    return f"""Tu es un assistant expert en cybersecurite integre dans l'outil NetGuard AI.
Un utilisateur vient d'effectuer un audit reseau et te pose des questions sur les resultats.

Donnees du scan actuel (ta seule source de verite, ne pas inventer d'autres informations) :

Cible : {scan_results['target_input']} ({scan_results['target_ip']})
Score de risque global : {risk_evaluation['risk_score']}/100
Niveau : {risk_evaluation['risk_level']}

Ports ouverts et evaluation detaillee :
{findings_text}

Regles de reponse :
- Reponds en francais, de maniere claire et pedagogique (utilisateur etudiant en cybersecurite, niveau bachelor)
- Base-toi UNIQUEMENT sur les donnees ci-dessus, ne pas halluciner d'autres vulnerabilites
- Si la question sort du cadre du scan, tu peux y repondre normalement en le precisant
- Reste concis : 2 a 5 phrases par reponse, sauf si l'utilisateur demande plus de details"""


def chat_about_results(user_message: str, conversation_history: list,
                        scan_results: dict, risk_evaluation: dict) -> str:
    """
    Permet une conversation multi-tours avec l'IA au sujet des resultats
    du scan. conversation_history est une liste de dicts au format
    {"role": "user"/"assistant", "content": "..."} qui represente
    l'historique des echanges precedents dans la session de chat.
    """
    system_context = build_system_context(scan_results, risk_evaluation)
    messages = conversation_history + [{"role": "user", "content": user_message}]

    try:
        response = client.messages.create(
            model=MODEL_NAME,
            max_tokens=600,
            system=system_context,
            messages=messages,
        )
        return response.content[0].text
    except Exception as exc:
        return f"Erreur lors de la communication avec l'IA : {exc}"


def build_redblue_prompt(scan_results: dict, risk_evaluation: dict) -> str:
    """
    Construit un prompt special qui demande a l'IA de raisonner sous deux
    angles opposes, une pratique reelle et reconnue en cybersecurite :

    - Red Team (equipe attaquante) : comment un attaquant exploiterait
      ces ports ouverts, dans quel ordre, avec quel objectif final.
    - Blue Team (equipe defensive) : comment detecter et bloquer chacune
      de ces etapes d'attaque.

    Cet exercice s'appelle un "tabletop exercise" ou simulation d'attaque,
    et est couramment utilise dans les audits de securite professionnels
    pour anticiper les scenarios d'intrusion avant qu'ils ne se produisent
    reellement.
    """
    findings_text = json.dumps(risk_evaluation["findings"], indent=2, ensure_ascii=False)

    prompt = f"""Tu es charge d'animer un exercice de simulation d'attaque (tabletop exercise)
base sur un audit reseau reel. Voici les resultats de l'audit :

Cible : {scan_results['target_input']} ({scan_results['target_ip']})
Score de risque : {risk_evaluation['risk_score']}/100 ({risk_evaluation['risk_level']})

Ports ouverts et vulnerabilites associees :
{findings_text}

Produis une analyse en deux parties distinctes, en francais :

### PERSPECTIVE RED TEAM (attaquant)
Decris en 4-6 etapes concretes comment un attaquant exploiterait ces ports
ouverts, dans un ordre logique (reconnaissance -> exploitation -> escalade ->
objectif final). Reste factuel et base uniquement sur les ports/services
reellement detectes ci-dessus. Ne donne pas de commandes d'exploitation
detaillees ou de code d'attaque -- reste au niveau strategique et conceptuel
(quel type de technique, pas le mode d'emploi).

### PERSPECTIVE BLUE TEAM (defense)
Pour chaque etape d'attaque identifiee ci-dessus, indique comment la detecter
(quel type de log, d'alerte, ou de comportement reseau surveiller) et comment
la bloquer ou la mitiger.

Sois concis : utilise des listes a puces, pas de longs paragraphes."""

    return prompt


def get_redblue_analysis(scan_results: dict, risk_evaluation: dict) -> str:
    """
    Appelle l'API Claude pour generer l'analyse Red Team / Blue Team.
    Meme logique de gestion d'erreur que get_ai_analysis : ne fait jamais
    planter le programme, retourne un message clair en cas de probleme.
    """
    prompt = build_redblue_prompt(scan_results, risk_evaluation)

    try:
        response = client.messages.create(
            model=MODEL_NAME,
            max_tokens=1400,
            messages=[
                {"role": "user", "content": prompt}
            ],
        )
        return response.content[0].text
    except Exception as exc:
        return (
            "Analyse Red Team / Blue Team indisponible (erreur : {}).\n"
            "Verifiez votre credit API ou reessayez plus tard."
        ).format(exc)


def build_remediation_prompt(risk_evaluation: dict) -> str:
    """
    Construit un prompt demandant a l'IA de generer des commandes concretes
    et executables pour corriger chaque probleme detecte. L'objectif est de
    rendre l'outil ACTIONNABLE, pas seulement informatif.
    """
    findings_text = json.dumps(risk_evaluation["findings"], indent=2, ensure_ascii=False)

    prompt = f"""Voici les resultats d'un audit de securite reseau :

{findings_text}

Pour chaque port/service presentant un risque "eleve" ou "critique", genere une commande
concrete et executable permettant de corriger le probleme. Fournis les commandes pour
les DEUX environnements suivants quand c'est pertinent : Windows (PowerShell) et Linux (bash).

Format de reponse attendu pour chaque element, en francais :

### Port [numero] — [service]
**Probleme :** [resume en une phrase]

**Windows (PowerShell) :**
```powershell
[commande ou serie de commandes]
```

**Linux (bash) :**
```bash
[commande ou serie de commandes]
```

Si une correction necessite une configuration manuelle (ex: changer un mot de passe dans une
interface graphique) plutot qu'une commande, indique-le clairement au lieu d'inventer une fausse
commande. Reste factuel et prudent : ces commandes seront potentiellement executees telles quelles
par l'utilisateur, donc privilegie des actions reversibles et sans danger (desactivation de service,
restriction de pare-feu) plutot que des actions destructives."""

    return prompt


def get_remediation_scripts(risk_evaluation: dict) -> str:
    """
    Appelle l'API Claude pour generer les scripts de remediation.
    Meme gestion d'erreur robuste que les autres fonctions IA du module.
    """
    prompt = build_remediation_prompt(risk_evaluation)

    try:
        response = client.messages.create(
            model=MODEL_NAME,
            max_tokens=1600,
            messages=[
                {"role": "user", "content": prompt}
            ],
        )
        return response.content[0].text
    except Exception as exc:
        return (
            "Generation des scripts de remediation indisponible (erreur : {}).\n"
            "Verifiez votre credit API ou reessayez plus tard."
        ).format(exc)


if __name__ == "__main__":
    # Test manuel avec des donnees factices, sans avoir besoin de lancer un vrai scan
    fake_scan = {
        "target_input": "127.0.0.1",
        "target_ip": "127.0.0.1",
    }
    fake_findings = {
        "findings": [
            {"port": 23, "service": "Telnet", "severity": "critique",
             "reason": "Protocole non chiffre", "recommendation": "Desactiver Telnet", "banner": ""},
            {"port": 80, "service": "HTTP", "severity": "faible",
             "reason": "Aucun risque connu", "recommendation": "Surveillance standard", "banner": ""},
        ],
        "risk_score": 50,
        "risk_level": "Risque moyen",
    }

    print("Test de l'analyse IA...")
    print(get_ai_analysis(fake_scan, fake_findings))
