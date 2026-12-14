
# Labo Wazuh - détection SSH et scan de ports

## C'est quoi

J'ai monté un labo chez moi pour comprendre comment Wazuh réagit quand on
l'attaque. Le but c'était de voir par moi-même, pas juste de lire la doc.

J'ai fait deux attaques : un brute-force SSH avec Hydra, et un scan de ports
avec Nmap. Le labo a été fait le 1er novembre 2026.

Auteur : Ezéchiel Divin Makosso

Tout a été fait sur mes propres VM, j'ai visé personne.

## Les questions que je me posais

Au début je me demandais trois choses :

- est-ce que Wazuh détecte une attaque SSH tout seul, sans règle ?
- est-ce qu'il voit un scan de ports ?
- à partir de quand faut écrire ses propres règles ?

## Comment c'est monté

J'ai deux machines physiques. Sur la première j'ai une VM KVM avec le serveur
Wazuh. Sur la deuxième j'ai deux VM VirtualBox : une Kali pour attaquer et une
Ubuntu comme cible.

Les adresses :

- serveur Wazuh : 172.20.10.3
- cible Ubuntu : 172.20.10.4
- Kali : 172.20.10.5

Le réseau c'est un partage de connexion depuis mon téléphone, donc du
172.20.10.0/28. Le serveur Wazuh est dans une VM KVM derrière le réseau
192.168.122.x, du coup l'agent peut pas le joindre directement, il passe par
172.20.10.3.

## Installation

Le serveur Wazuh je l'ai installé avec le script officiel :

    curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
    sudo bash ./wazuh-install.sh -a

Ça a planté deux fois. La première fois le port 443 était pris par Apache2,
j'ai désactivé Apache et relancé. La deuxième fois APT était verrouillé, j'ai
attendu et relancé.

Pour vérifier que le dashboard répond :

    curl -k -I https://localhost

Ensuite l'agent sur la cible. Au début la VM était en NAT (10.0.2.15) et elle
joignait pas le serveur, donc je l'ai passée en accès par pont pour avoir
172.20.10.4. J'ai testé les ports avant :

    nc -zv 172.20.10.3 1514
    nc -zv 172.20.10.3 1515

Puis j'ai installé l'agent :

    wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.9-1_amd64.deb
    sudo WAZUH_MANAGER='172.20.10.3' WAZUH_AGENT_NAME='ubuntu-cible' \
        dpkg -i ./wazuh-agent_4.14.9-1_amd64.deb
    sudo systemctl daemon-reload
    sudo systemctl enable --now wazuh-agent

Dans le dashboard l'agent 001 ubuntu-cible est actif, c'est bon.

## Les tests

### SSH à la main

D'abord j'ai testé en SSH depuis Kali. Les deux premières tentatives ont été
refusées parce que SSH était pas encore démarré sur la cible. Je l'ai démarré,
ensuite j'ai tapé plusieurs mauvais mots de passe puis le bon.

Dans Wazuh ça a donné 5 alertes :

- règle 5715 (authentication success), niveau 3, 1 fois
- règle 5760 (authentication failed), niveau 5, 3 fois
- règle 5503 (PAM user login failed), niveau 5, 1 fois

Donc oui, pour les échecs SSH classiques Wazuh détecte tout seul avec ses
règles par défaut. Le dashboard associe même les techniques MITRE (Password
Guessing, SSH, Remote Services, Valid Accounts).

### Hydra

Les essais à la main ça fait que 3 échecs, c'est pas très représentatif. J'ai
donc fait un brute-force avec Hydra et une petite wordlist de 5 mots de passe :

    echo -e "123456\npassword\nazerty\nadmin\nletmein" > /tmp/wordlist.txt
    hydra -l vboxuser -P /tmp/wordlist.txt ssh://172.20.10.4

5 essais en 3 secondes, aucun mot de passe trouvé.

Côté Wazuh ça a donné 10 alertes (5 fois la règle 5503 et 5 fois la 5760).
Toutes de niveau 3 ou 5.

Ce que j'ai compris : le brute-force est bien visible, mais il remonte pas en
gravité tant qu'il y a pas de succès. Les règles par défaut comptent les
échecs, elles signalent pas une campagne. Pour ça il faudrait une règle basée
sur la fréquence.

### Nmap

    nmap -sS 172.20.10.4

Hôte actif, 999 ports fermés, port 22 ouvert, en 1 seconde.

Et dans Wazuh : rien. Aucune alerte.

Là j'ai compris que l'agent Wazuh lit des journaux, il voit pas le trafic
réseau. Et un scan Nmap par défaut n'écrit rien dans les journaux système de
la cible. Donc y a aucune ligne à lire, aucune alerte à produire.

J'ai essayé de rendre le scan visible à la main : règle iptables LOG avec un
préfixe NMAP-SCAN, puis rsyslog pour écrire dans un fichier, puis déclaration
du fichier dans la config de l'agent avec <localfile>.

Les lignes NMAP-SCAN apparaissent bien dans kern.log côté cible, et Wireshark
confirme les paquets côté Kali. Mais j'ai jamais vu les règles personnalisées
se déclencher avant de perdre l'accès aux machines. Donc la chaîne est écrite
mais pas validée.

### Les règles que j'ai essayées

J'ai écrit deux règles dans local_rules.xml sur le serveur :

    <rule id="100100" level="7">
      <if_sid>1002</if_sid>
      <match>NMAP-SCAN:</match>
      <description>Scan reseau detecte (iptables) depuis $(srcip)</description>
      <group>recon,nmap_scan,</group>
    </rule>

    <rule id="100101" level="12" frequency="10" timeframe="15">
      <if_matched_sid>100100</if_matched_sid>
      <description>Scan de ports probable : plusieurs paquets SYN rapproches depuis $(srcip)</description>
      <group>recon,nmap_scan,</group>
    </rule>

La première attrape un paquet, la deuxième passe en niveau 12 si 10 paquets
arrivent en 15 secondes. Le manager a redémarré sans erreur, mais j'ai jamais
vu les règles se déclencher sur un vrai scan. Le if_sid 1002 c'était une
hypothèse de ma part, et c'est probablement ça qui bloque. Je préfère
l'écrire ici plutôt que de faire croire que ça marchait.

## Le script Python

J'ai aussi écrit un petit script pour pas relire les alertes une par une dans
le dashboard. Il lit alerts.json (une alerte JSON par ligne) et sort un résumé
en Markdown.

Utilisation :

    python3 generate_report.py alerts.json --out rapport_wazuh.md

Le script fait trois choses : lire les alertes en ignorant les lignes cassées,
compter par règle et par IP source, et écrire un rapport Markdown avec un
tableau des règles, un top 10 des IP et une chronologie.

Le fichier s'appelle script _python_lab_wazuh.py dans le dépôt.

Attention : le script a tourné que sur un jeu de données reconstitué, pas sur
le fichier d'alertes complet du labo.

## Ce qui a pas marché / les limites

Faut être honnête, y a pas mal de choses que j'ai pas validées :

- un seul agent, un seul service observé (SSH sur Ubuntu). Rien sur Windows,
  serveur web, etc.
- Wazuh lit des journaux, il voit pas le trafic. Un scan reste invisible tant
  que personne le fait journaliser.
- toutes mes alertes viennent des règles par défaut, niveau 3 ou 5. Aucune
  alerte niveau 12+, donc j'ai pas vraiment testé la priorisation.
- un échec d'authentification c'est pas un brute-force. Sans règle de
  fréquence, une campagne et une faute de frappe se ressemblent.
- la détection du scan est pas prouvée. La journalisation iptables est
  confirmée mais les règles 100100 et 100101 se sont jamais déclenchées.
- j'ai pas mesuré les faux positifs / faux négatifs. J'ai 171 alertes de bruit
  de fond sur 24h que j'ai pas analysées une par une.
- j'ai pas testé le cas le plus intéressant : un brute-force qui finit par
  réussir. C'est pourtant le signal qui compte.
- j'ai fait que scan de ports + dictionnaire SSH, rien d'autre (pas d'élévation
  de privilèges, pas de mouvement latéral).
- le dashboard est en heure locale et la cible en UTC, donc mes rapprochements
  sont à la minute, pas à la seconde.
- aucune réponse automatisée, aucun playbook. Le labo s'arrête à l'alerte.

## Conclusion

Pour répondre à mes 3 questions :

1. Oui, Wazuh détecte seul des échecs SSH classiques avec ses règles par défaut.
2. Non, il voit pas un scan de ports sans qu'on lui fasse lire un journal qui
   en parle.
3. Il faut écrire ses propres règles dès qu'on veut détecter de la fréquence,
   un scan réseau, ou faire de la corrélation.

Et le point important : j'ai eu aucune alerte niveau 12+, donc le scénario de
priorisation a pas vraiment été testé. C'est la prochaine étape.

## Fichiers du dépôt

    README.md
    Homelab_Wazuh_SIEM___rapport_Ezechiel_Makosso_compressed.pdf
    script _python_lab_wazuh.py
    images/  (captures numérotées dans l'ordre du rapport)
