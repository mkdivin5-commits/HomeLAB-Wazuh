#!/usr/bin/env python3
# generate_report.py
# Petit outil pour ne pas relire les alertes Wazuh une par une dans le dashboard.
# Il lit alerts.json (une alerte JSON par ligne) et sort un résumé en Markdown.
# Exemple : python3 generate_report.py alerts.json --out rapport_wazuh.md

import sys
import json
import argparse
from collections import Counter
from datetime import datetime

ALERTS_PAR_DEFAUT = "/var/ossec/logs/alerts/alerts.json"


def comme_dico(valeur):
    # dans alerts.json un champ peut être absent, null, ou ne pas être un objet
    if isinstance(valeur, dict):
        return valeur
    return {}


def texte_md(texte):
    # un | casserait les colonnes du tableau, un saut de ligne casserait la puce
    return str(texte).replace("|", "\\|").replace("\n", " ")


def lire_alertes(chemin):
    alertes = []
    with open(chemin, encoding="utf-8") as f:
        for i, ligne in enumerate(f, 1):
            ligne = ligne.strip()
            if not ligne:
                continue
            try:
                alerte = json.loads(ligne)
            except json.JSONDecodeError:
                # une ligne cassée ne doit pas faire planter tout le script
                print(f"ligne {i} ignorée (JSON invalide)", file=sys.stderr)
                continue
            if not isinstance(alerte, dict):
                print(f"ligne {i} ignorée (ce n'est pas un objet JSON)", file=sys.stderr)
                continue
            alertes.append(alerte)
    return alertes


def compter(alertes):
    par_regle = Counter()
    infos = {}
    par_ip = Counter()
    evenements = []

    for alerte in alertes:
        regle = comme_dico(alerte.get("rule"))
        donnees = comme_dico(alerte.get("data"))
        agent_w = comme_dico(alerte.get("agent"))

        rid = str(regle.get("id", "inconnu"))
        niveau = regle.get("level", 0)
        if niveau is None:
            niveau = 0
        desc = regle.get("description", "(sans description)")
        ip = donnees.get("srcip") or "inconnue"
        agent = agent_w.get("name") or "inconnu"
        date = alerte.get("timestamp") or ""

        par_regle[rid] += 1
        # je garde la première description vue : elle ne devrait pas changer pour un même id
        if rid not in infos:
            infos[rid] = (desc, niveau)
        par_ip[ip] += 1
        evenements.append((date, rid, desc, niveau, agent, ip))

    # les dates Wazuh sont en ISO, donc trier en texte revient à trier dans le temps
    # une date absente vaut "" et passe donc en tete, avant les vraies dates
    evenements.sort(key=lambda e: e[0])
    return par_regle, infos, par_ip, evenements


def ecrire_rapport(chemin, source, alertes, par_regle, infos, par_ip, evenements):
    with open(chemin, "w", encoding="utf-8") as f:
        f.write("# Rapport de synthèse — Alertes Wazuh\n\n")
        f.write(f"Source : `{source}`  \n")
        f.write("Généré le " + datetime.now().strftime("%d/%m/%Y à %H:%M") + "\n\n")
        f.write(f"**Total d'alertes analysées : {len(alertes)}**\n\n")

        f.write("## Alertes par règle\n\n")
        f.write("| Règle | Description | Niveau | Occurrences |\n")
        f.write("|---|---|---|---|\n")
        for rid, nb in par_regle.most_common():
            desc, niveau = infos[rid]
            f.write(f"| {rid} | {texte_md(desc)} | {niveau} | {nb} |\n")

        f.write("\n## Top IP sources\n\n")
        f.write("| IP source | Occurrences |\n")
        f.write("|---|---|\n")
        for ip, nb in par_ip.most_common(10):
            f.write(f"| {ip} | {nb} |\n")

        f.write("\n## Chronologie\n\n")
        for date, rid, desc, niveau, agent, ip in evenements:
            f.write(f"- `{date}` — [{agent}] règle {rid} (niveau {niveau}) : {texte_md(desc)} (source : {ip})\n")


def main():
    p = argparse.ArgumentParser(description="Résumé Markdown des alertes Wazuh")
    p.add_argument("alerts", nargs="?", default=ALERTS_PAR_DEFAUT,
                   help=f"chemin vers alerts.json (défaut : {ALERTS_PAR_DEFAUT})")
    p.add_argument("--out", default="rapport_wazuh.md", help="fichier Markdown de sortie")
    args = p.parse_args()

    try:
        alertes = lire_alertes(args.alerts)
    except FileNotFoundError:
        print(f"Erreur : fichier introuvable : {args.alerts}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Erreur : lecture impossible ({e})", file=sys.stderr)
        sys.exit(1)

    if not alertes:
        print("Aucune alerte trouvée ou fichier vide.", file=sys.stderr)
        sys.exit(1)

    par_regle, infos, par_ip, evenements = compter(alertes)
    try:
        ecrire_rapport(args.out, args.alerts, alertes, par_regle, infos, par_ip, evenements)
    except OSError as e:
        print(f"Erreur : écriture impossible dans {args.out} ({e})", file=sys.stderr)
        sys.exit(1)
    print(f"Rapport généré : {args.out} ({len(alertes)} alertes, {len(par_regle)} règles distinctes)")


if __name__ == "__main__":
    main()
