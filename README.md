# NetGuard AI — Scanner de vulnerabilites reseau avec analyse IA

## Installation (a faire une seule fois)

1. Extraire ce zip dans un dossier
2. Ouvrir un terminal (cmd) dans ce dossier
3. Creer et activer l'environnement virtuel si pas deja fait :
   ```
   py -m venv venv
   venv\Scripts\activate
   ```
4. Installer les dependances :
   ```
   pip install -r requirements.txt
   ```
5. Renommer le fichier `.env.example` en `.env`
6. Ouvrir `.env` et remplacer `ta_cle_ici` par ta vraie cle API Anthropic
   (celle qui commence par `sk-ant-...`)

## Lancer le projet

### Option A — Interface graphique (recommande)

```
streamlit run app.py
```

Cela ouvre une page dans ton navigateur (http://localhost:8501).

### Mode demonstration (sans dependre du reseau reel)

Coche la case **"Utiliser le scenario de demonstration"** dans la barre
laterale pour charger des resultats pre-calcules d'une machine
volontairement mal configuree. Utile pour presenter toutes les
fonctionnalites pendant la soutenance sans risquer un probleme reseau
en live (Wi-Fi de la salle, pare-feu, etc.).

### Fonctionnalites disponibles (7 onglets)

1. **📊 Vue d'ensemble** : scan avec barre de progression en temps reel,
   detection OS (TTL), score de risque + note de maturite (A+ a F),
   liste des ports avec recommandations, analyse IA, comparaison
   automatique avec le scan precedent, exports HTML/PDF/JSON, et chat
   interactif pour poser des questions sur les resultats
2. **🌐 Carte reseau** : visualisation graphique (SVG) de la machine
   scannee et de ses ports ouverts, colores par severite. Affiche aussi
   un tableau recapitulatif si un scan de plage IP a ete effectue
3. **🔑 Configurations** : tests non-intrusifs de mauvaises configurations
   connues (FTP anonyme, Telnet actif, Redis/MongoDB sans authentification)
4. **🛡️ CVE & Remediation** : recherche en temps reel dans la base
   officielle NVD (NIST) des vulnerabilites connues, et generation par
   l'IA de scripts de correction concrets (PowerShell + bash)
5. **📈 Historique** : graphique d'evolution du score de risque dans le
   temps + tableau de tous les scans effectues (base SQLite locale)
6. **⚔️ Red Team / Blue Team** : simulation d'attaque (comment un
   attaquant exploiterait les failles) et de defense (comment les
   detecter/bloquer) — exercice professionnel reconnu en audit
7. **📝 Logs** : journal d'audit complet de toutes les actions effectuees

### Scan d'une plage d'adresses IP

Dans la barre laterale, choisis "Plage d'adresses IP" et utilise le
format `192.168.1.1-50` (dernier octet uniquement, maximum 254 adresses
par scan). L'outil scanne chaque machine, et affiche en detail celle
presentant le score de risque le plus eleve.

### Mode clair / sombre

Bascule disponible en haut de la barre laterale.

### Option B — Ligne de commande (version simple, sans interface)

```
py main.py
```

Tape `127.0.0.1` ou `localhost` pour scanner ta propre machine.
Ne jamais scanner une machine qui ne t'appartient pas sans autorisation.

## Structure du projet

- `scanner.py` — scan des ports (version simple + version avec progression
  + version scan de plage IP)
- `risk_rules.py` — base de regles de risque statique + calcul du score
  + conversion en note de maturite (A+ a F)
- `os_fingerprint.py` — detection basique du systeme d'exploitation via TTL
- `credential_check.py` — detection non-intrusive de mauvaises configurations
  connues (jamais de brute-force de mots de passe)
- `cve_lookup.py` — recherche de vraies CVE via l'API publique du NVD (NIST)
- `network_graph.py` — generation de la visualisation SVG du reseau scanne
- `scan_history.py` — historique des scans (SQLite), comparaison avant/apres
- `demo_scenario.py` — donnees pre-calculees pour le mode demonstration
- `ai_analyzer.py` — appels API Claude : analyse standard, Red Team /
  Blue Team, chat interactif, generation de scripts de remediation
- `report_generator.py` — generation du rapport HTML
- `pdf_generator.py` — generation native du rapport PDF (sans navigateur)
- `logger.py` — journalisation structuree de toutes les actions (audit trail)
- `app.py` — interface graphique Streamlit complete (7 onglets)
- `main.py` — version ligne de commande simple

## Notes pour la soutenance

- L'OS fingerprinting par TTL est une vraie technique de reconnaissance
  reseau, mais elle a des limites (le TTL peut etre modifie par des
  pare-feux, ou diminuer selon le nombre de routeurs traverses) -- le
  resultat est presente comme une probabilite, pas une certitude.
- Le mode Red Team / Blue Team genere un raisonnement strategique et
  conceptuel, jamais de commandes d'exploitation reelles -- usage
  responsable de l'IA en cybersecurite.
- Les tests de configuration (`credential_check.py`) sont volontairement
  NON-INTRUSIFS : ils verifient seulement les acces ouverts par defaut
  (anonyme, sans authentification), sans jamais tester de listes de mots
  de passe. C'est une distinction methodologique importante a expliquer
  a l'oral : detection de mauvaise configuration vs brute-force.
- La recherche CVE depend de l'API publique du NVD, qui peut etre lente
  ou limitee en frequence d'appels. Le mode demonstration permet de ne
  pas en dependre pendant l'oral.
- Les scripts de remediation generes par l'IA doivent toujours etre
  relus avant execution sur un systeme reel -- c'est mentionne dans
  l'interface elle-meme, bonne pratique a souligner a l'oral.

## Notes techniques

- Tous les fichiers `netguard_history.db` et `netguard.log` se creent
  automatiquement au premier lancement, pas besoin de les creer a la main.
- Le scan de plage IP est volontairement limite a 254 adresses (une
  plage /24) pour rester raisonnable en temps d'execution et eviter
  tout usage qui ressemblerait a une attaque reseau a grande echelle.
