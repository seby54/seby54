#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DBaaS Explorer - inventaire des bases de données rangées dans HashiCorp Vault, connexion et requêtes.

Version Flask : l'outil est un serveur web qui écoute sur 127.0.0.1 ; l'interface s'ouvre dans le navigateur.
Tout le code Python est dans ce fichier ; la feuille de style est dbaasexplorer.css, à côté.

Deux modes, sessions indépendantes dans les deux (une par navigateur : son jeton Vault, son inventaire, ses onglets) :
  - local (non prod, par défaut) : http://127.0.0.1:8765/, navigateur ouvert au lancement, « Quitter » arrête l'outil,
    réglages enregistrés dans config.json, session fermée après 8 h sans nouvelles du navigateur ;
  - serveur partagé (prod), dès qu'une --url-publique est donnée : derrière nginx, multi-utilisateur, « Quitter »
    absent (« Déconnexion » ne ferme que sa session), réglages valables pour la session seulement (valeurs par
    défaut, certificat d'entreprise et proxy dans config.json du serveur), session fermée après 30 min sans
    nouvelles du navigateur (la page envoie un signe de vie par minute) : connexions fermées, transactions
    annulées, comptes temporaires révoqués. Le journal d'audit inscrit l'adresse IP du poste (X-Real-IP).

Ce que fait l'outil :
  1. Connexion à Vault : adresse + namespace (obligatoire) + jeton (jeton en mémoire uniquement). Les
     adresses qui ont fonctionné au moins une fois sont retenues (liste déroulante) ; les namespaces
     ne le sont jamais : on les saisit à chaque lancement.
  2. Analyse du namespace saisi (et de ceux ajoutés à la main), sans jamais lister les autres :
     - moteurs « database » : configurations (chaîne de connexion), rôles statiques et dynamiques ;
     - moteurs KV (v1 et v2) : secrets qui décrivent une base (URL, JDBC, hôte/port, comptes).
  3. Fiche de chaque base : chaîne de connexion (mot de passe masqué), hôtes, comptes visibles. Les mots de
     passe des secrets KV ne sont pas gardés pendant l'analyse : ils sont relus dans Vault à l'usage.
  4. Connexion aux bases PostgreSQL, MongoDB, Elasticsearch, Oracle, SQL Server et Redis avec les comptes
     lus dans Vault (aucun mot de passe n'est demandé ni enregistré). Connexion manuelle possible dès la page
     d'accueil, sans Vault (adresse, compte et mot de passe tapés, rien d'enregistré ; le journal d'audit retient
     alors le compte de la base et le poste ; « connexionManuelleSansVault »: false dans config.json la retire).
     Certificats d'autorité, à côté du script,
     jamais servis par le site :
       cert/global.pem                  commun à toutes les bases, déposé à la main (pas modifiable dans la page) ;
       cert/<namespace>/<base>.pem      propre à une base, déposé depuis sa fiche (« Certificat de la base… »),
                                        rechargé automatiquement à chaque connexion ; l'ancien est gardé en .bak.
  5. Explorateur d'objets (bases, schémas, tables, vues, colonnes, collections, index, clés Redis par préfixe) et
     éditeur de requêtes (SQL, commandes façon mongosh, requêtes façon Kibana Dev Tools, commandes façon redis-cli).
     Lecture seule par défaut ; « Autoriser l'écriture » se coche onglet par onglet, avec confirmation.
     En écriture (SQL), chaque exécution est « tout ou rien » : en cas d'erreur, retour au point d'avant
     l'exécution, la transaction continue ; COMMIT par « Valider (COMMIT) » ou en tapant COMMIT seul.
  6. Journal d'audit dbaasexplorer.log (à côté du script, une ligne JSON par événement), avec l'identité
     Vault, le namespace et le compte de la base : connexions, type et tables de chaque requête (lecture
     comprise) et son issue, refus de la lecture seule, déverrouillage de l'écriture, COMMIT, ROLLBACK.
     Journal impossible à écrire : ni connexion, ni requête, ni déverrouillage.

Sécurité du serveur web : écoute sur 127.0.0.1 seulement ; cookie de session aléatoire HttpOnly SameSite=Strict ;
jeton anti-CSRF propre à chaque session sur chaque appel ; contrôle de l'en-tête Host (contre le « DNS rebinding »)
et de l'origine ; politique CSP stricte (aucun script en ligne). Pas de clé d'accès : une session ne permet rien
sans jeton Vault valide ou, en connexion manuelle, sans compte de base valide, et ne voit jamais celle d'un autre.

Pilotes et Flask (dans le venv, sans droits administrateur), avec le Python du venv :
  Mac / Linux : ~/mac/explorer/venv/bin/python -m pip install flask "psycopg[binary]" pymongo oracledb pymssql
  Windows     : venv\\Scripts\\python -m pip install flask "psycopg[binary]" pymongo oracledb pymssql
  (les messages de l'outil donnent la commande exacte, avec le chemin du Python qui le fait tourner)
Elasticsearch passe par http.client et Redis par un client RESP intégré (bibliothèque standard), sans pilote.

Lancement local (le navigateur s'ouvre tout seul sur http://127.0.0.1:8765/) :
  ~/mac/explorer/venv/bin/python ~/mac/explorer/dbaasexplorer.py
  venv\\Scripts\\python dbaasexplorer.py         (Windows : invite de commandes ou PowerShell)
  python dbaasexplorer.py --port 8765           port d'écoute (8765 par défaut, 0 = au hasard)
  python dbaasexplorer.py --sans-navigateur     n'ouvre pas le navigateur
  python dbaasexplorer.py --url-publique https://serveur.intra
                                                serveur partagé derrière nginx (adresse par laquelle on passe) ;
                                                répétable, ou variable d'environnement DBAAS_URL_PUBLIQUE
  python dbaasexplorer.py --expiration 60       minutes sans nouvelles du navigateur avant de fermer sa session
  python dbaasexplorer.py --langue fr           langue par défaut (anglais si absent ; variable DBAAS_LANGUE).
                                                Chacun la change dans la page (English / Français), retenue par
                                                un cookie. Textes anglais : TRADUCTIONS_EN, clé = texte français.
Derrière nginx (sur la même machine) : proxy_pass http://127.0.0.1:8765; proxy_set_header Host $http_host;
proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-Proto $scheme; proxy_read_timeout 3600s;
client_max_body_size 20m. Arrêt du service (SIGTERM) : toutes les sessions sont fermées proprement.
  python dbaasexplorer.py --version             version
Relancé en local alors qu'il tourne déjà sur ce port : l'outil rouvre simplement le navigateur sur l'instance en cours.
Arrêt : bouton « Quitter » (menu ☰, local seulement), Ctrl+C ou SIGTERM ; les comptes temporaires sont révoqués.

Raccourcis (dans la page) : F5 relance l'analyse de Vault, ⌘F / Ctrl+F cherche dans l'inventaire,
⌘Entrée / Ctrl+Entrée exécute la sélection (ou le bloc sous le curseur), avec Maj : exécute tout,
Alt+W ferme l'onglet de connexion.

Python 3.9+, Flask 2.2+, bibliothèque standard et les pilotes ci-dessus.
"""

APP_NAME = "DBaaS Explorer"
ORG_NAME = "explorateur-maison"
VERSION = "3.3"           # à augmenter à chaque modification
VERSION_DATE = "23/12/2026"

import base64
import datetime
import decimal
import fnmatch
import hashlib
import hmac
import html
import http.client
import importlib
import json
import logging
import os
import re
import secrets
import signal
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse


# Console : sous Windows, sortie redirigée (service, tâche planifiée) en cp1252, ou absente (pythonw) : les caractères
# qu'elle ne sait pas écrire (☰, « », …) sont remplacés au lieu de faire tomber l'outil.
for _nom_flux in ("stdout", "stderr"):
    if getattr(sys, _nom_flux) is None:
        setattr(sys, _nom_flux, open(os.devnull, "w", encoding="utf-8"))
    try:
        getattr(sys, _nom_flux).reconfigure(errors="replace")
    except Exception:
        pass


def commande_pip(paquets):
    """Commande d'installation avec le Python qui fait tourner l'outil (celui du venv), pour ce système."""
    exe = sys.executable or "python"
    if sys.platform != "win32":
        maison = os.path.expanduser("~")
        if maison and exe.startswith(maison + os.sep):
            exe = "~" + exe[len(maison):]
    if " " in exe:
        exe = '"%s"' % exe
    return "%s -m pip install %s" % (exe, paquets)


# ======================================================================
# Langues : anglais par défaut, français. Le texte français du code sert de clé : _t() le traduit dans la langue de
# la session (TRADUCTIONS_EN, plus bas) ; _n() marque un texte de constante, traduit là où il est affiché.
# ======================================================================

LANGUES = ("en", "fr")


def _langue_demandee():
    """--langue fr|en (ou DBAAS_LANGUE) : langue de la console et des nouvelles sessions. Anglais par défaut."""
    choix = os.environ.get("DBAAS_LANGUE") or ""
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--langue" and i + 1 < len(args):
            choix = args[i + 1]
        elif a.startswith("--langue="):
            choix = a.split("=", 1)[1]
    choix = choix.strip().lower()[:2]
    return choix if choix in LANGUES else "en"


LANGUE_DEFAUT = [_langue_demandee()]


class _LangueFil(threading.local):
    valeur = None


_LANGUE = _LangueFil()


def langue_courante():
    return _LANGUE.valeur or LANGUE_DEFAUT[0]


def _t(texte):
    """Texte affiché, dans la langue du fil en cours (session du navigateur, sinon celle de la console)."""
    if langue_courante() == "fr" or not isinstance(texte, str):
        return texte
    return TRADUCTIONS_EN.get(texte, texte)


def _n(texte):
    """Texte d'une constante du module : gardé en français, traduit par _t() là où il est affiché."""
    return texte


# ======================================================================
# Version, Flask
# ======================================================================

_VERSIONS = {}


def version_paquet(nom):
    """Version d'un paquet installé, lue une fois (avant le verrou) puis gardée."""
    if nom not in _VERSIONS:
        try:
            import importlib.metadata
            _VERSIONS[nom] = importlib.metadata.version(nom)
        except Exception:
            _VERSIONS[nom] = "absent"
    return _VERSIONS[nom]


def version_details():
    return _t("%s %s du %s\nPython %s\nFlask %s · Werkzeug %s") % (
        APP_NAME, VERSION, VERSION_DATE, sys.version.split()[0], version_paquet("flask"), version_paquet("werkzeug"))


def verifier_flask():
    """Vérifie que Flask (et Werkzeug) sont présents."""
    try:
        import flask        # noqa: F401
        import werkzeug     # noqa: F401
    except ImportError:
        sys.stderr.write(
            _t("Flask est absent. Installez-le dans le venv (sans droits administrateur) :\n  %s\n")
            % commande_pip("flask"))
        return False
    return True


def ligne_de_commande_sans_flask():
    if "--version" in sys.argv[1:]:
        print(_t("%s %s du %s") % (APP_NAME, VERSION, VERSION_DATE))
        return 0
    if "--help" in sys.argv[1:] or "-h" in sys.argv[1:]:
        print(_t("%s %s\n  --port N            port d'écoute sur 127.0.0.1 (8765 par défaut, 0 = au hasard)\n"
              "  --sans-navigateur   n'ouvre pas le navigateur\n"
              "  --url-publique URL  serveur partagé derrière nginx : adresse par laquelle on passe,\n"
              "                      ex. https://serveur.intra ; répétable, ou variable DBAAS_URL_PUBLIQUE\n"
              "  --expiration MIN    minutes sans nouvelles du navigateur avant de fermer sa session\n"
              "                      (30 en serveur partagé, 480 en local)\n"
              "  --langue en|fr      langue par défaut des pages et de la console (anglais si absent) ;\n"
              "                      chacun la change dans la page. Variable DBAAS_LANGUE\n"
              "  --version           version") % (APP_NAME, VERSION))
        return 0
    return None




# ======================================================================
# Textes en anglais : clé = texte français du code (généré, 685 textes)
# ======================================================================

TRADUCTIONS_EN = {
    "%s %s du %s\nPython %s\nFlask %s · Werkzeug %s":
        "%s %s of %s\nPython %s\nFlask %s · Werkzeug %s",
    "%s %s du %s":
        "%s %s of %s",
    "%s %s\n  --port N            port d'écoute sur 127.0.0.1 (8765 par défaut, 0 = au hasard)\n  --sans-navigateur   n'ouvre pas le navigateur\n  --url-publique URL  serveur partagé derrière nginx : adresse par laquelle on passe,\n                      ex. https://serveur.intra ; répétable, ou variable DBAAS_URL_PUBLIQUE\n  --expiration MIN    minutes sans nouvelles du navigateur avant de fermer sa session\n                      (30 en serveur partagé, 480 en local)\n  --langue en|fr      langue par défaut des pages et de la console (anglais si absent) ;\n                      chacun la change dans la page. Variable DBAAS_LANGUE\n  --version           version":
        "%s %s\n  --port N            listening port on 127.0.0.1 (8765 by default, 0 = random)\n  --sans-navigateur   do not open the browser\n  --url-publique URL  shared server behind nginx: the address people use,\n                      e.g. https://server.intra ; repeatable, or variable DBAAS_URL_PUBLIQUE\n  --expiration MIN    minutes without news from the browser before its session is closed\n                      (30 on a shared server, 480 locally)\n  --langue en|fr      default language of the pages and the console (English if absent);\n                      everyone can change it in the page. Variable DBAAS_LANGUE\n  --version           version",
    "Flask est absent. Installez-le dans le venv (sans droits administrateur) :\n  %s\n":
        "Flask is missing. Install it in the venv (no administrator rights needed):\n  %s\n",
    "Inconnu":
        "Unknown",
    "Compte saisi à la main":
        "Account typed by hand",
    "Connexion manuelle":
        "Manual connection",
    "Rôle statique":
        "Static role",
    "Rôle dynamique (compte temporaire)":
        "Dynamic role (temporary account)",
    "Secret KV":
        "KV secret",
    "Dans la chaîne de connexion":
        "In the connection string",
    "Compte racine de Vault":
        "Vault root account",
    "la connexion resterait à écouter le canal (utilisez redis-cli)":
        "the connection would stay listening to the channel (use redis-cli)",
    "pas d'abonnement dans l'outil":
        "no subscriptions in the tool",
    "la connexion resterait à recopier tout le trafic du serveur (utilisez redis-cli)":
        "the connection would stay copying all the server traffic (use redis-cli)",
    "commande de réplication":
        "replication command",
    "l'identité est celle du compte choisi à la connexion (journal d'audit)":
        "the identity is the one of the account chosen at connection (audit log)",
    "l'outil parle le protocole RESP2, avec le compte choisi à la connexion":
        "the tool speaks the RESP2 protocol, with the account chosen at connection",
    "l'outil gère l'état de la connexion (base courante, compte)":
        "the tool manages the state of the connection (current database, account)",
    "fermez l'onglet":
        "close the tab",
    "une surveillance de clé ne peut pas durer d'une exécution à l'autre : MULTI … EXEC dans la même exécution suffit":
        "a key watch cannot last from one run to the next: MULTI … EXEC in the same run is enough",
    "pas de WATCH dans l'outil":
        "no WATCH in the tool",
    "la connexion ne répondrait plus":
        "the connection would stop answering",
    "messages poussés que l'outil n'attend pas":
        "pushed messages the tool does not expect",
    "http.client (intégré)":
        "http.client (built in)",
    "client RESP (intégré)":
        "RESP client (built in)",
    "Pilote %s absent pour %s.\nInstallez-le dans le venv (sans droits administrateur) :\n  %s\npuis relancez l'outil.\n\nDétail : %s":
        "Driver %s missing for %s.\nInstall it in the venv (no administrator rights needed):\n  %s\nthen restart the tool.\n\nDetail: %s",
    "trousseau du Mac":
        "Mac keychain",
    "magasin de certificats de Windows":
        "Windows certificate store",
    "Requête refusée par Vault (400)":
        "Request rejected by Vault (400)",
    "Accès refusé par Vault (403)":
        "Access denied by Vault (403)",
    "Chemin introuvable dans Vault (404)":
        "Path not found in Vault (404)",
    "Opération non permise par Vault (405)":
        "Operation not allowed by Vault (405)",
    "Vault n'est pas encore à jour (412), réessayez":
        "Vault is not up to date yet (412), try again",
    "Trop de requêtes : Vault demande de patienter (429)":
        "Too many requests: Vault asks to wait (429)",
    "Erreur interne de Vault (500)":
        "Vault internal error (500)",
    "Vault injoignable derrière le relais (502)":
        "Vault unreachable behind the relay (502)",
    "Vault est scellé ou indisponible (503)":
        "Vault is sealed or unavailable (503)",
    "sans limite":
        "no limit",
    "%d jours":
        "%d days",
    "Journal d'audit impossible à écrire : %s\n(%s)\n\nRien n'est lancé : chaque connexion, chaque requête (lecture comprise) et chaque déverrouillage de l'écriture doivent y être inscrits.":
        "Cannot write the audit log: %s\n(%s)\n\nNothing is run: every connection, every query (reads included) and every unlocking of writes must be recorded in it.",
    "Rôles autorisés":
        "Allowed roles",
    "Vérification à l'enregistrement":
        "Verification on save",
    "configuration Vault":
        "Vault configuration",
    "Certificat TLS de la base :":
        "Database TLS certificate:",
    "Que faire :":
        "What to do:",
    "  • ou, pour une autorité d'entreprise : fenêtre de connexion à Vault › Avancé › certificat ;":
        "  • or, for a company authority: Vault sign-in window › Advanced › certificate;",
    "\nLe compte n'a pas le droit d'exécuter cette commande (ACL Redis).":
        "\nThe account is not allowed to run this command (Redis ACL).",
    "\nRedis Cluster : toutes les clés d'une même commande doivent être dans le même slot (étiquette {…}).":
        "\nRedis Cluster: all the keys of a single command must be in the same slot ({…} tag).",
    "\nTYPE clé donne le type de la valeur, et donc les commandes qui s'y appliquent.":
        "\nTYPE key gives the type of the value, and so the commands that apply to it.",
    "Réponse inattendue de Vault (%d)":
        "Unexpected response from Vault (%d)",
    "%d min":
        "%d min",
    "MongoDB Atlas (non pris en charge)":
        "MongoDB Atlas (not supported)",
    "%s (non pris en charge)":
        "%s (not supported)",
    "%s, champ%s « %s »":
        "%s, field%s “%s”",
    "Vault ne donne ni identifiant ni nom pour ce jeton : l'écriture reste verrouillée (le journal d'audit doit dire qui l'autorise).":
        "Vault gives neither an identifier nor a name for this token: writes stay locked (the audit log must say who allows them).",
    "champ « %s »":
        "field “%s”",
    "Champ de connexion":
        "Connection field",
    "Champs du secret":
        "Secret fields",
    "secret Vault":
        "Vault secret",
    "oui":
        "yes",
    "non":
        "no",
    "Moteur non pris en charge par l'outil : fiche seulement.":
        "Engine not supported by the tool: details only.",
    "Le mot de passe tapé à la main n'est plus en mémoire : relancez la connexion.":
        "The password typed by hand is no longer in memory: connect again.",
    "Le mot de passe du compte racine est géré par Vault et n'est pas lisible.\nUtilisez un rôle statique ou dynamique de cette base.":
        "The root account password is managed by Vault and cannot be read.\nUse a static or dynamic role of this database.",
    "chaîne non fermée":
        "unclosed string",
    "expression régulière non fermée":
        "unclosed regular expression",
    "texte en trop après la valeur":
        "extra text after the value",
    "Une commande commence par « db. » (ou show dbs, show collections, use <base>).\nExemples :\n  db.getCollection(\"clients\").find({ville: \"Lyon\"}).limit(20)\n  db.clients.aggregate([{$group: {_id: \"$ville\", n: {$sum: 1}}}])\n  db.clients.countDocuments({})":
        "A command starts with “db.” (or show dbs, show collections, use <database>).\nExamples:\n  db.getCollection(\"clients\").find({ville: \"Lyon\"}).limit(20)\n  db.clients.aggregate([{$group: {_id: \"$ville\", n: {$sum: 1}}}])\n  db.clients.countDocuments({})",
    "Méthode attendue, par exemple .find({}) ou .countDocuments({}).":
        "Method expected, for example .find({}) or .countDocuments({}).",
    "Requête vide.":
        "Empty query.",
    "La première ligne doit être « MÉTHODE chemin », par exemple :\n  GET mon-index/_search\n  {\"query\": {\"match_all\": {}}}":
        "The first line must be “METHOD path”, for example:\n  GET my-index/_search\n  {\"query\": {\"match_all\": {}}}",
    "valeur":
        "value",
    "clé":
        "key",
    "Ce pilote ne sait pas interrompre une requête en cours.":
        "This driver cannot interrupt a running query.",
    "  • fenêtre « Connexion manuelle » › Certificat : joindre l'autorité de cette base (.pem, .crt) ;":
        "  • “Manual connection” window › Certificate: attach the authority of this database (.pem, .crt);",
    "-- %s · lecture seule\nSELECT current_user AS compte, current_database() AS base, now() AS maintenant;\n":
        "-- %s · read-only\nSELECT current_user AS account, current_database() AS database_name, now() AS now;\n",
    "Nom de schéma Oracle invalide : %s\nLettres, chiffres, _ $ # (ou un nom exact entre guillemets).":
        "Invalid Oracle schema name: %s\nLetters, digits, _ $ # (or an exact name in double quotes).",
    "Adresse de la base Oracle inconnue.":
        "Unknown Oracle database address.",
    "Ni service ni SID connu pour cette base Oracle.":
        "No known service or SID for this Oracle database.",
    "Sur Oracle, %s valide la transaction tout seul (COMMIT implicite) : impossible à annuler ensuite avec « Annuler (ROLLBACK) ».%s\n\nExécuter quand même ?":
        "On Oracle, %s commits the transaction by itself (implicit COMMIT): it cannot be undone afterwards with “Roll back (ROLLBACK)”.%s\n\nRun anyway?",
    "-- %s · lecture seule\nSELECT USER AS compte, SYS_CONTEXT('USERENV','DB_NAME') AS base, SYSDATE AS maintenant FROM dual\n":
        "-- %s · read-only\nSELECT USER AS account, SYS_CONTEXT('USERENV','DB_NAME') AS database_name, SYSDATE AS now FROM dual\n",
    "-- %s · lecture seule\nSELECT SUSER_SNAME() AS compte, DB_NAME() AS base, SYSDATETIME() AS maintenant;\n":
        "-- %s · read-only\nSELECT SUSER_SNAME() AS account, DB_NAME() AS database_name, SYSDATETIME() AS now;\n",
    "// %s · lecture seule · base courante : %s\n// db.getCollection(\"nom\").find({champ: \"valeur\"}).limit(20)\nshow collections\n":
        "// %s · read-only · current database: %s\n// db.getCollection(\"name\").find({field: \"value\"}).limit(20)\nshow collections\n",
    "# %s · lecture seule\nGET _cluster/health\n\nGET _cat/indices?v&s=index\n":
        "# %s · read-only\nGET _cluster/health\n\nGET _cat/indices?v&s=index\n",
    "Plus de 500 commandes à la fois : exécutez-les en plusieurs fois.":
        "More than 500 commands at once: run them in several goes.",
    "MULTI sans EXEC (ni DISCARD) dans la même exécution : la connexion resterait en transaction. Sélectionnez tout le bloc MULTI … EXEC.":
        "MULTI without EXEC (or DISCARD) in the same run: the connection would stay in a transaction. Select the whole MULTI … EXEC block.",
    "%d octet(s)":
        "%d byte(s)",
    "curseur suivant : %s%s":
        "next cursor: %s%s",
    "%d élément(s)":
        "%d item(s)",
    "# %s · lecture seule · base %s\n# Une commande par ligne : Entrée (⌘ ou Ctrl) exécute la ligne sous le curseur ou la sélection ;\n# avec Maj, tout l'éditeur. KEYS est exécuté par SCAN (le serveur n'est pas bloqué).\nINFO keyspace\nSCAN 0 COUNT 100\n":
        "# %s · read-only · database %s\n# One command per line: Enter (⌘ or Ctrl) runs the line under the cursor or the selection;\n# with Shift, the whole editor. KEYS is run with SCAN (the server is not blocked).\nINFO keyspace\nSCAN 0 COUNT 100\n",
    "Commande qui touche toute la base ou le serveur Redis (%s) :\n  %s\n\nElle est immédiate, sans retour possible. Continuer ?":
        "Command that affects the whole database or the Redis server (%s):\n  %s\n\nIt takes effect immediately and cannot be undone. Continue?",
    "Réponses":
        "Replies",
    "Vault ne vérifie pas le certificat (insecure_tls) ; l'outil le vérifie toujours.":
        "Vault does not check the certificate (insecure_tls); the tool always checks it.",
    "Adresse de la base inconnue (configuration illisible dans Vault).":
        "Unknown database address (unreadable configuration in Vault).",
    "Aucun certificat dans %s (formats acceptés : PEM, DER, base64).":
        "No certificate in %s (accepted formats: PEM, DER, base64).",
    "Fichier de certificat introuvable, ou pas un fichier ordinaire : %s":
        "Certificate file not found, or not a regular file: %s",
    "Dossier de certificats refusé (lien symbolique hors de %s/) : %s":
        "Certificate folder refused (symbolic link outside %s/): %s",
    "Identité Vault inconnue : l'écriture reste verrouillée.":
        "Unknown Vault identity: writes stay locked.",
    "utilisé par Vault pour gérer les comptes":
        "used by Vault to manage the accounts",
    "Configuration illisible (accès refusé) : chaîne de connexion inconnue.":
        "Unreadable configuration (access denied): connection string unknown.",
    "Lecture des secrets KV arrêtée à %d secrets (réglable dans les paramètres).":
        "Reading of KV secrets stopped at %d secrets (adjustable in the settings).",
    "Le secret %s%s ne contient plus de mot de passe pour %s (champ « %s »).":
        "The secret %s%s no longer contains a password for %s (field “%s”).",
    "Vault n'a pas renvoyé de mot de passe pour %s.":
        "Vault returned no password for %s.",
    "Hôtes supplémentaires refusés par le verrou : %s\n(%s)":
        "Additional hosts refused by the lock: %s\n(%s)",
    "Syntaxe : %s (position %d)\n  …%s ⟨ici⟩ %s…":
        "Syntax: %s (position %d)\n  …%s ⟨here⟩ %s…",
    "nom attendu":
        "name expected",
    "fonction inconnue : %s()":
        "unknown function: %s()",
    "valeur attendue":
        "value expected",
    "valeur inattendue : %s":
        "unexpected value: %s",
    "Méthode inconnue ou non prise en charge : %s()":
        "Unknown or unsupported method: %s()",
    "Lecture seule : $out et $merge écrivent dans une collection.":
        "Read-only: $out and $merge write to a collection.",
    " (%d octets)":
        " (%d bytes)",
    "%d document(s)":
        "%d document(s)",
    "%d ligne(s)":
        "%d row(s)",
    "réponse":
        "response",
    "Identité Vault inconnue : la requête n'est pas lancée (le journal d'audit doit dire qui la fait). Reconnectez-vous à Vault.":
        "Unknown Vault identity: the query is not run (the audit log must say who runs it). Sign in to Vault again.",
    "le certificat présenté ne porte pas le nom « %s ». L'inventaire donne peut-être une adresse IP ou un alias au lieu du nom inscrit dans le certificat.":
        "the certificate presented does not carry the name “%s”. The inventory may give an IP address or an alias instead of the name written in the certificate.",
    "le certificat de %s est signé par une autorité que l'outil ne connaît pas (autorité propre au service DBaaS, autorité interne, ou certificat autosigné).":
        "the certificate of %s is signed by an authority the tool does not know (authority of the DBaaS service, internal authority, or self-signed certificate).",
    "Certificat des bases (%s/%s), utilisé mais insuffisant.":
        "Database certificate (%s/%s), used but not enough.",
    "Autorité trouvée dans Vault (%s), utilisée mais insuffisante.":
        "Authority found in Vault (%s), used but not enough.",
    "Certificat déposé pour cette base (%s), utilisé mais insuffisant.":
        "Certificate uploaded for this database (%s), used but not enough.",
    "  • déposez le certificat d'autorité commun à toutes les bases (PEM, celui d'IBM Cloud Databases) dans %s/%s, à côté du script ;":
        "  • put the authority certificate shared by all databases (PEM, the IBM Cloud Databases one) in %s/%s, next to the script;",
    "  • fiche de la base › « Certificat de la base… » : déposer le certificat d'autorité fourni par le service (.pem, .crt ; IBM Cloud Databases : « ca_certificate_base64 » décodé) ; il est rangé dans %s et rechargé à chaque connexion ;":
        "  • database details › “Database certificate…”: upload the authority certificate provided by the service (.pem, .crt; IBM Cloud Databases: “ca_certificate_base64” decoded); it is stored in %s and reloaded at each connection;",
    "Le serveur Oracle exige son chiffrement natif (Native Network Encryption). Le pilote oracledb en mode « thin » ne le connaît pas, et le mode « thick » (bibliothèque C) est bloqué par le verrou. Demandez un accès TCPS (TLS) à la base.":
        "The Oracle server requires its native encryption (Native Network Encryption). The oracledb driver in “thin” mode does not support it, and “thick” mode (C library) is blocked by the lock. Ask for TCPS (TLS) access to the database.",
    "Le compte utilise un ancien format de mot de passe Oracle (10G) que le mode thin refuse. Le DBA doit renouveler le mot de passe du compte (format 11G/12C).":
        "The account uses an old Oracle password format (10G) that thin mode refuses. The DBA must renew the account password (11G/12C format).",
    "Le listener ne connaît pas ce service : vérifiez le nom de service dans Vault.":
        "The listener does not know this service: check the service name in Vault.",
    "Le listener ne connaît pas ce SID : vérifiez le SID dans Vault (ou donnez un nom de service).":
        "The listener does not know this SID: check the SID in Vault (or give a service name).",
    "Rien à exécuter.":
        "Nothing to run.",
    "instruction de transaction":
        "transaction statement",
    "« %s » refusé : l'outil gère lui-même la transaction (retour au point d'avant l'exécution en cas d'erreur, inscription au journal).\nUtilisez « Valider (COMMIT) » ou « Annuler (ROLLBACK) », ou tapez COMMIT ou ROLLBACK seul.":
        "“%s” refused: the tool manages the transaction itself (back to the point before the run on error, recorded in the log).\nUse “Commit (COMMIT)” or “Roll back (ROLLBACK)”, or type COMMIT or ROLLBACK alone.",
    "Le serveur a abandonné toute la transaction : ROLLBACK complet, les modifications non validées sont perdues%s. Une nouvelle transaction démarre ; l'écriture reste autorisée.":
        "The server aborted the whole transaction: full ROLLBACK, uncommitted changes are lost%s. A new transaction starts; writes stay allowed.",
    "Bases du serveur":
        "Databases on the server",
    "Adresse du serveur SQL Server inconnue.":
        "Unknown SQL Server address.",
    "pymssql ne sait pas interrompre cette requête.":
        "pymssql cannot interrupt this query.",
    "Les adresses mongodb+srv:// demandent une résolution DNS que le verrou ne permet pas.\nDemandez la liste des hôtes du cluster (mongodb://hote1:27017,hote2:27017/…).":
        "mongodb+srv:// addresses need a DNS lookup that the lock does not allow.\nAsk for the list of the cluster hosts (mongodb://host1:27017,host2:27017/…).",
    "%s() n'est pas pris en charge par l'outil.":
        "%s() is not supported by the tool.",
    "Adresse Elasticsearch inconnue pour cette base.":
        "Unknown Elasticsearch address for this database.",
    "L'adresse est en http : le mot de passe circulerait en clair.":
        "The address uses http: the password would travel in clear text.",
    "Identifiants refusés (401)":
        "Credentials refused (401)",
    "Droits insuffisants (403)":
        "Insufficient rights (403)",
    "Introuvable (404)":
        "Not found (404)",
    "connexion Redis coupée":
        "Redis connection closed",
    "réponse Redis illisible : %r":
        "unreadable Redis response: %r",
    "Lecture seule : %s refusé.\nCochez « Autoriser l'écriture » pour cet onglet si vous devez vraiment modifier la base.":
        "Read-only: %s refused.\nTick “Allow writes” for this tab if you really need to change the database.",
    "… (tronqué : %d octets en tout)":
        "… (truncated: %d bytes in all)",
    "rôles":
        "roles",
    "maître":
        "master",
    "ping_envoyé":
        "ping_sent",
    "pong_reçu":
        "pong_received",
    "époque":
        "epoch",
    "champ":
        "field",
    "Adresse Redis inconnue pour cette base.":
        "Unknown Redis address for this database.",
    "Aucune commande en cours.":
        "No command running.",
    "nœuds annoncés par Redis Cluster":
        "nodes announced by Redis Cluster",
    "Aucune commande à exécuter.":
        "No command to run.",
    "MULTI … EXEC n'est pas pris en charge par l'outil sur un Redis Cluster.":
        "MULTI … EXEC is not supported by the tool on a Redis Cluster.",
    "KEYS exécuté par SCAN (le serveur n'est pas bloqué)":
        "KEYS run with SCAN (the server is not blocked)",
    "Moteur non pris en charge : %s":
        "Engine not supported: %s",
    "Verrou : %s interdit":
        "Lock: %s forbidden",
    "Adresse invalide : %s":
        "Invalid address: %s",
    "Vault redirige vers une autre adresse (%d) : indiquez l'adresse du nœud actif ou du répartiteur.":
        "Vault redirects to another address (%d): give the address of the active node or of the load balancer.",
    "Fichier de certificat illisible (%s) : %s":
        "Unreadable certificate file (%s): %s",
    "%s\nRemplacez %s/%s (à côté du script) par le certificat d'autorité des bases au format PEM, ou retirez-le.":
        "%s\nReplace %s/%s (next to the script) with the authority certificate of the databases in PEM format, or remove it.",
    "%s : liste des configurations refusée.":
        "%s: list of configurations refused.",
    "Configuration « %s » non listée : connue seulement par ses rôles.":
        "Configuration “%s” not listed: known only through its roles.",
    "Accès refusé : aucun moteur de secrets visible.":
        "Access denied: no secrets engine visible.",
    "Pas de mot de passe dans le secret %s pour %s.":
        "No password in the secret %s for %s.",
    "Lecture seule : « %s » refusé.\nCochez « Autoriser l'écriture » pour cet onglet si vous devez vraiment modifier la base.":
        "Read-only: “%s” refused.\nTick “Allow writes” for this tab if you really need to change the database.",
    "Lecture seule : « %s » refusé dans la requête.\nCochez « Autoriser l'écriture » pour cet onglet si vous devez vraiment modifier la base.":
        "Read-only: “%s” refused in the query.\nTick “Allow writes” for this tab if you really need to change the database.",
    "« %s » attendu":
        "“%s” expected",
    "nombre attendu":
        "number expected",
    "Méthode de base inconnue : db.%s()":
        "Unknown database method: db.%s()",
    "Méthode chaînée non prise en charge : .%s()":
        "Chained method not supported: .%s()",
    "Lecture seule : %s() refusé.\nCochez « Autoriser l'écriture » pour cet onglet si vous devez vraiment modifier la base.":
        "Read-only: %s() refused.\nTick “Allow writes” for this tab if you really need to change the database.",
    "Lecture seule : commande « %s » refusée.":
        "Read-only: command “%s” refused.",
    "<illisible : %s>":
        "<unreadable: %s>",
    "%d affiché(s) sur %s trouvé(s) · %s ms côté serveur%s":
        "%d shown out of %s found · %s ms on the server%s",
    "  • Vault demande seulement sslmode=%s ; l'outil le renforce en verify-full. Pour s'en tenir à %s : Paramètres › décocher « Vérifier le certificat des bases ».":
        "  • Vault only asks for sslmode=%s; the tool tightens it to verify-full. To stick to %s: Settings › untick “Check the database certificate”.",
    "Le chiffrement est exigé (encrypt) : le serveur ne le propose peut-être pas, ou n'accepte pas la version de TLS de pymssql.":
        "Encryption is required (encrypt): the server may not offer it, or may not accept the TLS version of pymssql.",
    "Connexion fermée.":
        "Connection closed.",
    "Identité Vault inconnue : rien n'est lancé. Reconnectez-vous à Vault.":
        "Unknown Vault identity: nothing is run. Sign in to Vault again.",
    " (sauf ce qu'une instruction DDL d'Oracle avait déjà validé)":
        " (except what an Oracle DDL statement had already committed)",
    "Valeur refusée dans l'adresse Oracle : %r":
        "Value refused in the Oracle address: %r",
    "\nLes modifications en attente seront validées en même temps.":
        "\nPending changes will be committed at the same time.",
    "schéma courant":
        "current schema",
    "base courante":
        "current database",
    "db.%s() non pris en charge.":
        "db.%s() not supported.",
    "%d valeur(s)":
        "%d value(s)",
    "%s n'est pas possible dans l'outil : %s.":
        "%s is not possible in the tool: %s.",
    "Clé illisible.":
        "Unreadable key.",
    " (parcours terminé)":
        " (scan finished)",
    " (relancez avec ce curseur pour la suite)":
        " (run again with this cursor for the rest)",
    "membre":
        "member",
    "paramètre":
        "parameter",
    "Redis Cluster : CLUSTER SLOTS refusé (%s).":
        "Redis Cluster: CLUSTER SLOTS refused (%s).",
    "%d clé(s)%s":
        "%d key(s)%s",
    "KEYS motif* pour chercher plus loin":
        "KEYS pattern* to search further",
    "commande":
        "command",
    "%d commande(s)":
        "%d command(s)",
    "lu par %s":
        "read with %s",
    "Verrou : import de %s interdit":
        "Lock: import of %s forbidden",
    "Verrou : résolution de %s:%s non autorisée":
        "Lock: resolving %s:%s not allowed",
    "Réglages non enregistrés : %s\n":
        "Settings not saved: %s\n",
    "Certificat d'entreprise introuvable, ou pas un fichier ordinaire : %s\nCorrigez-le dans la fenêtre de connexion › Avancé.":
        "Company certificate not found, or not a regular file: %s\nFix it in the sign-in window › Advanced.",
    "Serveur introuvable : %s (%s)":
        "Server not found: %s (%s)",
    "Certificat du serveur refusé : %s\nIndiquez le certificat de l'entreprise dans « Avancé ».":
        "Server certificate refused: %s\nGive the company certificate in “Advanced”.",
    "Erreur TLS : %s":
        "TLS error: %s",
    "Délai dépassé en attendant %s":
        "Timed out waiting for %s",
    "Connexion impossible à %s : %s":
        "Cannot connect to %s: %s",
    " », « ":
        "”, “",
    "ce n'est pas un fichier ordinaire":
        "it is not a regular file",
    "Impossible de lire votre identité Vault (auth/token/lookup-self) :\n%s\n\nL'écriture reste verrouillée : le journal d'audit doit dire qui l'autorise.":
        "Cannot read your Vault identity (auth/token/lookup-self):\n%s\n\nWrites stay locked: the audit log must say who allows them.",
    "champ « %s » (compte par défaut de Redis)":
        "field “%s” (Redis default account)",
    "%s : liste des %s refusée.":
        "%s: list of %s refused.",
    "%s%s/%s : base inconnue.":
        "%s%s/%s: unknown database.",
    "rotation : %s":
        "rotation: %s",
    "rotation planifiée":
        "scheduled rotation",
    "durée : %s":
        "lifetime: %s",
    "%s%s : liste refusée.":
        "%s%s: list refused.",
    "Lecture seule : « %s » refusé (fonction qui agit sur le serveur).":
        "Read-only: “%s” refused (function that acts on the server).",
    "Date illisible : %s":
        "Unreadable date: %s",
    "getCollection(\"nom\") attendu":
        "getCollection(\"name\") expected",
    "« ( » attendu après %s":
        "“(” expected after %s",
    "Instance nommée « %s » sans port : l'outil demande son port au service SQL Browser (UDP 1434), souvent filtré. Faites ajouter le port dans Vault (hote\\%s,port ou hote:port).":
        "Named instance “%s” without a port: the tool asks the SQL Browser service (UDP 1434) for its port, which is often filtered. Have the port added in Vault (host\\%s,port or host:port).",
    "Le serveur ne répond pas en TLS : ce Redis n'est peut-être pas chiffré (connexion manuelle : décochez TLS ; Vault : « tls » de la configuration).":
        "The server does not answer in TLS: this Redis may not be encrypted (manual connection: untick TLS; Vault: “tls” in the configuration).",
    "Mot de passe ou compte refusé. Redis sans ACL (version 5 ou compte « default ») : laissez l'utilisateur vide.":
        "Password or account refused. Redis without ACL (version 5 or “default” account): leave the user empty.",
    "ROLLBACK effectué : les modifications non validées sont annulées.":
        "ROLLBACK done: uncommitted changes are cancelled.",
    " L'écriture reste autorisée : corrigez et relancez.":
        " Writes stay allowed: fix and run again.",
    "La connexion à la base semble perdue (%s) : les modifications non validées sont perdues. Fermez l'onglet et reconnectez-vous.":
        "The connection to the database seems lost (%s): uncommitted changes are lost. Close the tab and connect again.",
    "1 document inséré (_id %s)":
        "1 document inserted (_id %s)",
    "%d document(s) inséré(s)":
        "%d document(s) inserted",
    "%d trouvé(s), %d modifié(s)%s":
        "%d found, %d modified%s",
    "%d document(s) supprimé(s)":
        "%d document(s) deleted",
    "Index créé : %s":
        "Index created: %s",
    "%s · %s doc · %s":
        "%s · %s docs · %s",
    "Lecture seule : %s %s refusé.\nCochez « Autoriser l'écriture » pour cet onglet si vous devez vraiment modifier le cluster.":
        "Read-only: %s %s refused.\nTick “Allow writes” for this tab if you really need to change the cluster.",
    "%d client(s)":
        "%d client(s)",
    "%d nœud(s)":
        "%d node(s)",
    "ligne":
        "line",
    "%s:%s est un Sentinel Redis, pas un serveur de données : connectez-vous au maître (son adresse : SENTINEL GET-MASTER-ADDR-BY-NAME dans redis-cli).":
        "%s:%s is a Redis Sentinel, not a data server: connect to the master (its address: SENTINEL GET-MASTER-ADDR-BY-NAME in redis-cli).",
    " (cluster)":
        " (cluster)",
    "Redis refuse les identifiants de %s : %s":
        "Redis refuses the credentials of %s: %s",
    "Commande interrompue. La connexion est rouverte à la commande suivante.":
        "Command interrupted. The connection is reopened at the next command.",
    "Redis Cluster renvoie vers %s:%s, hôte que l'inventaire ne donne pas. Fermez l'onglet et reconnectez-vous : l'outil proposera de l'autoriser.":
        "Redis Cluster redirects to %s:%s, a host the inventory does not give. Close the tab and connect again: the tool will offer to allow it.",
    "%d clé(s)":
        "%d key(s)",
    "%d+ clé(s)":
        "%d+ key(s)",
    "… parcours limité à %d clés":
        "… scan limited to %d keys",
    "Verrou : connexion vers %r non autorisée":
        "Lock: connection to %r not allowed",
    "Certificat d'entreprise illisible (%s) : %s":
        "Unreadable company certificate (%s): %s",
    "Le proxy %s demande une authentification (407) : l'outil ne la gère pas (mot de passe jamais demandé). Essayez un autre proxy de l'entreprise.":
        "The proxy %s asks for authentication (407): the tool does not handle it (a password is never asked). Try another company proxy.",
    "Le proxy %s refuse d'aller vers %s : %s":
        "The proxy %s refuses to go to %s: %s",
    "dans « %s »":
        "in “%s”",
    " · agrégations dans l'onglet JSON":
        " · aggregations in the JSON tab",
    "%s\nDéposez un autre fichier dans la fiche de la base (« Certificat de la base… ») : il remplacera %s.":
        "%s\nUpload another file in the database details (“Database certificate…”): it will replace %s.",
    "Certificats d'autorité illisibles : %s":
        "Unreadable authority certificates: %s",
    "Le serveur a coupé la connexion : ce port attend peut-être TLS (connexion manuelle : cochez TLS).":
        "The server closed the connection: this port may expect TLS (manual connection: tick TLS).",
    "COMMIT effectué : les modifications sont enregistrées.":
        "COMMIT done: changes are saved.",
    "Rien de cette exécution n'est appliqué (retour au point d'avant l'exécution). ":
        "Nothing from this run is applied (back to the point before the run). ",
    "Instruction exécutée":
        "Statement run",
    " · Oracle a validé la transaction tout seul (COMMIT implicite du DDL)":
        " · Oracle committed the transaction by itself (implicit COMMIT of the DDL)",
    "Schéma « %s » refusé par Oracle : %s":
        "Schema “%s” refused by Oracle: %s",
    "pymssql %s est trop ancien pour les options de cette base (chiffrement demandé par Vault).\nMettez-le à jour : %s":
        "pymssql %s is too old for the options of this database (encryption requested by Vault).\nUpdate it: %s",
    "Base courante : %s":
        "Current database: %s",
    "Guillemet non fermé : %s":
        "Unclosed quote: %s",
    "Connexion Redis perdue (%s) : elle est rouverte à la commande suivante.":
        "Redis connection lost (%s): it is reopened at the next command.",
    "%d clé(s) · %d maître(s) · base courante":
        "%d key(s) · %d master(s) · current database",
    " · base courante":
        " · current database",
    "Hôte introuvable : %s (%s)":
        "Host not found: %s (%s)",
    "Les modifications précédentes restent en attente de « Valider (COMMIT) ».":
        "The previous changes are still waiting for “Commit (COMMIT)”.",
    "Aucune modification en attente.":
        "No pending changes.",
    "%d ligne(s) concernée(s)":
        "%d row(s) affected",
    "vue matérialisée":
        "materialized view",
    "partitionnée":
        "partitioned",
    "synonyme → %s.%s":
        "synonym → %s.%s",
    ", 1 créé":
        ", 1 created",
    "Erreur %d":
        "Error %d",
    "Après un guillemet fermant, il faut un espace : %s":
        "After a closing quote, a space is needed: %s",
    "Instruction %d/%d : %s":
        "Statement %d/%d: %s",
    "%d ligne(s)%s":
        "%d row(s)%s",
    "%d entrée(s)":
        "%d entry(ies)",
    " (limite atteinte)":
        " (limit reached)",
    "\n\n(%d commande(s) exécutée(s) avant celle-ci)":
        "\n\n(%d command(s) run before this one)",
    "SQL (PostgreSQL, Oracle, SQL Server)\n  ⌘Entrée / Ctrl+Entrée exécute la sélection, sinon le bloc sous le curseur (lignes séparées par une\n  ligne vide) ; avec Maj, exécute tout l'éditeur (instructions séparées par « ; », « GO »).\n  Lecture seule : seules les requêtes SELECT / WITH / SHOW / EXPLAIN / VALUES passent, la\n  session est en lecture seule quand la base le permet, et chaque requête finit par un ROLLBACK.\n\nMongoDB (façon mongosh)\n  show dbs · show collections · use crm\n  db.getCollection(\"clients\").find({ville: \"Lyon\", ca: {$gt: 1000}}, {nom: 1}).sort({nom: 1}).limit(20)\n  db.clients.aggregate([{$match: {actif: true}}, {$group: {_id: \"$ville\", n: {$sum: 1}}}])\n  db.clients.countDocuments({}) · db.clients.distinct(\"ville\") · db.runCommand({ping: 1})\n  Valeurs : ObjectId(\"…\"), ISODate(\"2026-01-01\"), /regex/i, clés sans guillemets.\n\nElasticsearch (façon Kibana Dev Tools)\n  GET index/_search\n  {\"query\": {\"match\": {\"message\": \"erreur\"}}, \"size\": 20}\n\n  GET _cat/indices · GET _cluster/health · POST _sql {\"query\": \"SELECT …\"}\n  Lecture seule : GET, et POST vers _search, _count, _msearch, _sql, _mget…\n\nRedis (façon redis-cli)\n  Une commande par ligne : ⌘Entrée / Ctrl+Entrée exécute la ligne sous le curseur (ou la sélection),\n  avec Maj tout l'éditeur. Arguments entre \"…\" (\\n, \\\", \\xHH) ou '…' ; # en début de ligne : commentaire.\n  GET clé · HGETALL clé · LRANGE clé 0 99 · ZRANGE clé 0 9 WITHSCORES · XRANGE flux - + COUNT 10\n  SCAN 0 MATCH session:* COUNT 1000 · TYPE clé · TTL clé · INFO keyspace · SELECT 2\n  KEYS, SMEMBERS et HGETALL sont lus par SCAN / SSCAN / HSCAN : le serveur n'est pas bloqué ; les\n  listes sont limitées au nombre de lignes des Paramètres.\n  Lecture seule : commandes de lecture seulement (GET, SCAN, INFO, CONFIG GET…). En écriture, chaque\n  commande est immédiate ; MULTI … EXEC dans la même exécution. FLUSHDB, CONFIG SET… demandent une\n  confirmation. SUBSCRIBE, MONITOR, AUTH, WATCH sont refusés (la connexion ne s'y prête pas).\n  Arbre : clés regroupées par préfixe (séparateur « : »), 5000 clés parcourues par niveau.\n\nRaccourcis : F5 analyse Vault · ⌘F / Ctrl+F recherche dans l'inventaire · Alt+W ferme l'onglet.":
        "SQL (PostgreSQL, Oracle, SQL Server)\n  ⌘Enter / Ctrl+Enter runs the selection, otherwise the block under the cursor (lines separated by an\n  empty line); with Shift, runs the whole editor (statements separated by “;”, “GO”).\n  Read-only: only SELECT / WITH / SHOW / EXPLAIN / VALUES queries go through, the\n  session is read-only when the database allows it, and every query ends with a ROLLBACK.\n\nMongoDB (mongosh style)\n  show dbs · show collections · use crm\n  db.getCollection(\"clients\").find({ville: \"Lyon\", ca: {$gt: 1000}}, {nom: 1}).sort({nom: 1}).limit(20)\n  db.clients.aggregate([{$match: {actif: true}}, {$group: {_id: \"$ville\", n: {$sum: 1}}}])\n  db.clients.countDocuments({}) · db.clients.distinct(\"ville\") · db.runCommand({ping: 1})\n  Values: ObjectId(\"…\"), ISODate(\"2026-01-01\"), /regex/i, keys without quotes.\n\nElasticsearch (Kibana Dev Tools style)\n  GET index/_search\n  {\"query\": {\"match\": {\"message\": \"error\"}}, \"size\": 20}\n\n  GET _cat/indices · GET _cluster/health · POST _sql {\"query\": \"SELECT …\"}\n  Read-only: GET, and POST to _search, _count, _msearch, _sql, _mget…\n\nRedis (redis-cli style)\n  One command per line: ⌘Enter / Ctrl+Enter runs the line under the cursor (or the selection),\n  with Shift the whole editor. Arguments in \"…\" (\\n, \\\", \\xHH) or '…'; # at the start of a line: comment.\n  GET key · HGETALL key · LRANGE key 0 99 · ZRANGE key 0 9 WITHSCORES · XRANGE stream - + COUNT 10\n  SCAN 0 MATCH session:* COUNT 1000 · TYPE key · TTL key · INFO keyspace · SELECT 2\n  KEYS, SMEMBERS and HGETALL are read with SCAN / SSCAN / HSCAN: the server is not blocked; the\n  lists are limited to the number of rows set in the Settings.\n  Read-only: read commands only (GET, SCAN, INFO, CONFIG GET…). With writes allowed, each\n  command takes effect immediately; MULTI … EXEC in the same run. FLUSHDB, CONFIG SET… ask for a\n  confirmation. SUBSCRIBE, MONITOR, AUTH, WATCH are refused (the connection is not suited to them).\n  Tree: keys grouped by prefix (“:” separator), 5000 keys scanned per level.\n\nShortcuts: F5 scans Vault · ⌘F / Ctrl+F searches the inventory · Alt+W closes the tab.",
    "%d base(s), %d compte(s) dans %d namespace(s)":
        "%d database(s), %d account(s) in %d namespace(s)",
    "non lisible":
        "not readable",
    "généré à la connexion":
        "generated at connection",
    "identifiants du rôle statique (mot de passe lisible dans Vault)":
        "static role credentials (password readable in Vault)",
    "page du rôle dynamique (« Generate credentials » crée un compte temporaire)":
        "dynamic role page (“Generate credentials” creates a temporary account)",
    "Ouvre dans le navigateur la page de Vault : %s.":
        "Opens the Vault page in the browser: %s.",
    "%s (manuelle)":
        "%s (manual)",
    "Jeton refusé par Vault (403) : jeton invalide ou expiré, ou namespace de départ incorrect.":
        "Token refused by Vault (403): invalid or expired token, or wrong starting namespace.",
    "Aucun certificat déposé pour cette base.":
        "No certificate uploaded for this database.",
    "Objet inconnu.":
        "Unknown object.",
    "Autoriser l'écriture sur %s (%s) avec le compte %s ?\n\nLes requêtes pourront modifier ou supprimer des données réelles.%s\n\nL'autorisation ne vaut que pour cet onglet. Elle est inscrite au journal d'audit (%s, à côté du script) avec votre identité (Vault, ou le compte de la base sans Vault), le namespace et le compte de la base, comme le type de chaque requête.":
        "Allow writes on %s (%s) with the account %s?\n\nQueries will be able to change or delete real data.%s\n\nThe permission only applies to this tab. It is recorded in the audit log (%s, next to the script) with your identity (Vault, or the database account without Vault), the namespace and the database account, as is the type of each query.",
    " · jeton valide encore %s":
        " · token valid for %s more",
    " · namespace de départ %s":
        " · starting namespace %s",
    " · + %d autre(s) Vault":
        " · + %d other Vault(s)",
    "Analyse : %d/%d namespaces · %d base(s) trouvée(s)…":
        "Scan: %d/%d namespaces · %d database(s) found…",
    "absent":
        "missing",
    "aucun certificat déposé":
        "no certificate uploaded",
    "certificat d'entreprise":
        "company certificate",
    "Certificat d'autorité (public) fourni par le service DBaaS pour cette base.\nRangé dans %s à côté du script, rechargé à chaque connexion ; le site ne le sert jamais.":
        "Authority certificate (public) provided by the DBaaS service for this database.\nStored in %s next to the script, reloaded at each connection; the site never serves it.",
    "Chemin Vault":
        "Vault path",
    "Base":
        "Database",
    "%s · namespace %s · %s":
        "%s · namespace %s · %s",
    "Moteur inconnu.":
        "Unknown engine.",
    "fichier joint à cette connexion (%s)":
        "file attached to this connection (%s)",
    "Pas de connexion à Vault.":
        "No connection to Vault.",
    "Connecté à %s (%s)":
        "Connected to %s (%s)",
    "Hôte refusé.":
        "Host refused.",
    "Indiquez l'adresse de Vault.":
        "Give the Vault address.",
    "Indiquez le namespace à analyser (obligatoire) : l'outil ne liste jamais les namespaces de Vault.":
        "Give the namespace to scan (required): the tool never lists the Vault namespaces.",
    "Indiquez un jeton.":
        "Give a token.",
    "L'adresse est en http : le jeton et les mots de passe lus circuleront en clair sur le réseau. Continuer ?":
        "The address uses http: the token and the passwords read will travel in clear text on the network. Continue?",
    "Pas de connexion à Vault : rechargez la page.":
        "No connection to Vault: reload the page.",
    "Indiquez l'adresse du Vault.":
        "Give the address of the Vault.",
    "Indiquez le namespace à ajouter (chemin complet).":
        "Give the namespace to add (full path).",
    "Base introuvable dans l'inventaire : relancez l'analyse (F5).":
        "Database not found in the inventory: scan again (F5).",
    "Une connexion manuelle ne range pas de certificat : joignez-le dans sa fenêtre.":
        "A manual connection does not store a certificate: attach it in its window.",
    "%d certificat(s) rangé(s) dans %s%s ; rechargé(s) à chaque connexion à cette base.":
        "%d certificate(s) stored in %s%s; reloaded at each connection to this database.",
    "%s retiré : gardé en %s.bak.":
        "%s removed: kept as %s.bak.",
    "Cet onglet est fermé.":
        "This tab is closed.",
    "Demande expirée : relancez la connexion.":
        "Request expired: connect again.",
    "Commun à toutes les bases, en plus des autorités du système. Il ne se change pas ici : déposez le fichier PEM dans %s, puis relancez la connexion. Un certificat propre à une base se dépose dans sa fiche.":
        "Shared by all databases, in addition to the system authorities. It is not changed here: put the PEM file in %s, then connect again. A certificate specific to one database is uploaded in its details.",
    "%s\n\nPilotes :\n%s\n\nInventaire des bases rangées dans Vault, connexion et requêtes.\nJeton et mots de passe en mémoire seulement ; lecture seule par défaut.\nServeur local : 127.0.0.1:%d.":
        "%s\n\nDrivers:\n%s\n\nInventory of the databases stored in Vault, connection and queries.\nToken and passwords in memory only; read-only by default.\nLocal server: 127.0.0.1:%d.",
    "Sur le serveur partagé, l'outil ne s'arrête pas depuis la page : « Déconnexion » ferme votre session seulement.":
        "On the shared server, the tool is not stopped from the page: “Sign out” closes your session only.",
    "Écriture autorisée sur %s avec le compte %s : les requêtes modifient réellement la base (journal d'audit : %s).":
        "Writes allowed on %s with the account %s: queries really change the database (audit log: %s).",
    " · base : %s":
        " · database: %s",
    " · schéma : %s":
        " · schema: %s",
    "Analyse : 0/%d namespace(s)…":
        "Scan: 0/%d namespace(s)…",
    "configuration de la connexion":
        "connection configuration",
    "secret KV":
        "KV secret",
    "%d certificat(s), déposé le %s":
        "%d certificate(s), uploaded on %s",
    "sslmode %s":
        "sslmode %s",
    "certificat non vérifié par libpq dans ce mode":
        "certificate not checked by libpq in this mode",
    "autorités : ":
        "authorities: ",
    "nom vérifié : %s":
        "name checked: %s",
    "Vault":
        "Vault",
    "Hôte(s)":
        "Host(s)",
    "Options":
        "Options",
    "Fichier vide : %s":
        "Empty file: %s",
    "Fichier trop gros (2 Mo au plus) : %s":
        "File too big (2 MB at most): %s",
    "Adresse attendue : https://hote:9200 (sans compte dans l'adresse).":
        "Address expected: https://host:9200 (no account in the address).",
    "%s : moteur non pris en charge par l'outil.":
        "%s: engine not supported by the tool.",
    "Le mot de passe de %s n'est pas lisible : choisissez un autre compte.":
        "The password of %s cannot be read: choose another account.",
    "Adresse publique attendue : http(s)://serveur[:port][/chemin] (schéma compris) : %s":
        "Public address expected: http(s)://server[:port][/path] (scheme included): %s",
    "Jeton refusé par ce Vault (403) : jeton invalide ou expiré, ou namespace incorrect.":
        "Token refused by this Vault (403): invalid or expired token, or wrong namespace.",
    "Namespace déjà dans l'inventaire.":
        "Namespace already in the inventory.",
    "Fermez d'abord les onglets ouverts sur les bases de ce Vault.":
        "First close the tabs open on the databases of this Vault.",
    "La connexion manuelle sans Vault est désactivée sur ce serveur (« connexionManuelleSansVault » dans config.json) : connectez-vous d'abord à Vault.":
        "Manual connection without Vault is turned off on this server (“connexionManuelleSansVault” in config.json): sign in to Vault first.",
    "Indiquez l'utilisateur.":
        "Give the user.",
    "Une requête est déjà en cours dans cet onglet.":
        "A query is already running in this tab.",
    "non chargé":
        "not loaded",
    "Langue inconnue : %s (en ou fr)":
        "Unknown language: %s (en or fr)",
    " Transaction manuelle : rien n'est enregistré avant « Valider (COMMIT) »%s. Une exécution en erreur est annulée en entier, la transaction continue.":
        " Manual transaction: nothing is saved before “Commit (COMMIT)”%s. A run that fails is cancelled as a whole, the transaction goes on.",
    "\nSQL : transaction manuelle, rien n'est enregistré avant « Valider (COMMIT) ». Une exécution en erreur est annulée en entier et la transaction continue : pas besoin de décocher.":
        "\nSQL: manual transaction, nothing is saved before “Commit (COMMIT)”. A run that fails is cancelled as a whole and the transaction goes on: no need to untick.",
    "\nMongoDB, Elasticsearch et Redis n'ont pas de transaction : chaque modification est immédiate.":
        "\nMongoDB, Elasticsearch and Redis have no transactions: each change takes effect immediately.",
    "%d certificat(s)":
        "%d certificate(s)",
    "illisible : %s":
        "unreadable: %s",
    "TCPS (TLS)":
        "TCPS (TLS)",
    "TCP sans TLS (protocole demandé par Vault)":
        "TCP without TLS (protocol requested by Vault)",
    "celles du système par défaut":
        "the system defaults",
    "Index":
        "Index",
    "(généré à la connexion)":
        "(generated at connection)",
    "moteur database de Vault":
        "Vault database engine",
    "Fichier illisible : %s":
        "Unreadable file: %s",
    "Port invalide : %s":
        "Invalid port: %s",
    "Hôtes attendus : hote1:27017,hote2:27017 (rien d'autre).":
        "Hosts expected: host1:27017,host2:27017 (nothing else).",
    "Hôte invalide : un nom de serveur ou une adresse IP, sans espace ni port.":
        "Invalid host: a server name or an IP address, without spaces or port.",
    "%s est en http : le mot de passe circulera en clair. Continuer ?":
        "%s uses http: the password will travel in clear text. Continue?",
    "Vault va créer un compte temporaire sur %s (rôle %s%s).\n%s\n\nContinuer ?":
        "Vault will create a temporary account on %s (role %s%s).\n%s\n\nContinue?",
    "Le serveur renvoie vers d'autres hôtes que %s (cluster, Oracle RAC…) :\n%s\n\nLes autoriser pour cette session ?":
        "The server redirects to hosts other than %s (cluster, Oracle RAC…):\n%s\n\nAllow them for this session?",
    "Connexion impossible à %s avec %s :\n\n%s%s%s":
        "Cannot connect to %s with %s:\n\n%s%s%s",
    "Adresse publique invalide (port) : %s":
        "Invalid public address (port): %s",
    "Trop de sessions ouvertes sur ce serveur : réessayez dans quelques minutes.":
        "Too many sessions open on this server: try again in a few minutes.",
    "Certificat d'entreprise introuvable, ou pas un fichier ordinaire : %s":
        "Company certificate not found, or not a regular file: %s",
    "Indiquez le jeton de ce Vault.":
        "Give the token of this Vault.",
    " (l'ancien est gardé en .bak)":
        " (the old one is kept as .bak)",
    " — modifications en attente":
        " — pending changes",
    "illisible (%s)":
        "unreadable (%s)",
    "%s (Vault) → %s":
        "%s (Vault) → %s",
    "TLS, certificat vérifié":
        "TLS, certificate checked",
    "sans TLS (Vault ne le demande pas)":
        "without TLS (Vault does not ask for it)",
    " ILLISIBLE":
        " UNREADABLE",
    "Service":
        "Service",
    "Nom de replica set invalide.":
        "Invalid replica set name.",
    "le fichier joint":
        "the attached file",
    "Vault refuse de donner les identifiants de %s :\n%s":
        "Vault refuses to give the credentials of %s:\n%s",
    "Accès refusé (adresse non autorisée).":
        "Access denied (address not allowed).",
    "Session expirée ou fermée : la page va se recharger.":
        "Session expired or closed: the page will reload.",
    "Accès refusé.":
        "Access denied.",
    "Requête refusée.":
        "Request refused.",
    "connexion manuelle":
        "manual connection",
    " · pymssql ne vérifie pas le certificat du serveur":
        " · pymssql does not check the server certificate",
    "Indiquez le nom de service ou le SID Oracle (lettres, chiffres, . _ $ # -).":
        "Give the Oracle service name or SID (letters, digits, . _ $ # -).",
    "Il sera révoqué à la fermeture de l'onglet.":
        "It will be revoked when the tab is closed.",
    "Il expirera à la fin de sa durée de vie.":
        "It will expire at the end of its lifetime.",
    "celui saisi":
        "the one typed",
    "ceux de l'inventaire":
        "those of the inventory",
    "JavaScript est nécessaire pour utiliser DBaaS Explorer.":
        "JavaScript is required to use DBaaS Explorer.",
    "Compte introuvable : relancez l'analyse (F5).":
        "Account not found: scan again (F5).",
    "Expression régulière invalide : %s":
        "Invalid regular expression: %s",
    "chiffrement exigé (encrypt)":
        "encryption required (encrypt)",
    "chiffrement par défaut de pymssql":
        "pymssql default encryption",
    "Base Redis : un numéro (0, 1, 2…).":
        "Redis database: a number (0, 1, 2…).",
    "saisi à la main":
        "typed by hand",
    "Nom d'instance invalide.":
        "Invalid instance name.",
    "Chargement…":
        "Loading…",
    "Le port %d est déjà pris%s : relancez avec --port N.\n":
        "Port %d is already taken%s: start again with --port N.\n",
    "Attention : %s introuvable à côté du script, la page sera sans mise en forme.\n":
        "Warning: %s not found next to the script, the page will have no styling.\n",
    "%s %s, serveur partagé (une session par navigateur, fermée après %d min sans nouvelles) :":
        "%s %s, shared server (one session per browser, closed after %d min without news):",
    "Écoute locale pour le proxy : %s (Ctrl+C ou arrêt du service pour arrêter)":
        "Local listening for the proxy: %s (Ctrl+C or stop the service to stop)",
    "%s %s, local : %s\n(« Quitter » dans le menu ☰ de la page, ou Ctrl+C ici, pour arrêter.)":
        "%s %s, local: %s\n(“Quit” in the ☰ menu of the page, or Ctrl+C here, to stop.)",
    "Adresse de session non enregistrée : %s\n":
        "Session address not saved: %s\n",
    "Navigateur non ouvert (%s) : ouvrez l'adresse ci-dessus.\n":
        "Browser not opened (%s): open the address above.\n",
    "Dossier %s non créé : %s\n":
        "Folder %s not created: %s\n",
    "%s tourne déjà : %s (navigateur rouvert dessus)":
        "%s is already running: %s (browser reopened on it)",
    "Impossible d'écouter sur 127.0.0.1:%d (%s) : relancez avec --port N.\n":
        "Cannot listen on 127.0.0.1:%d (%s): start again with --port N.\n",
    "Argument inconnu : %s (voir --help)":
        "Unknown argument: %s (see --help)",
    " (une instance tourne déjà ?)":
        " (is an instance already running?)",
    " par un autre programme":
        " by another program",
    "Expiration invalide (minutes, de 1 à 10080) : %s":
        "Invalid expiration (minutes, from 1 to 10080): %s",
    "Autres":
        "Others",
    "{0} jours":
        "{0} days",
    "Le serveur de DBaaS Explorer ne répond plus (arrêté ?). Relancez l'outil.":
        "The DBaaS Explorer server no longer answers (stopped?). Restart the tool.",
    "Votre session est fermée (inactivité, ou redémarrage de l'outil) : ses connexions ont été fermées.\nLa page va se recharger.":
        "Your session is closed (inactivity, or the tool was restarted): its connections have been closed.\nThe page will reload.",
    "Accès refusé par le serveur de l'outil.":
        "Access denied by the tool's server.",
    "Réponse illisible du serveur de l'outil ({0}).":
        "Unreadable response from the tool's server ({0}).",
    "Copié dans le presse-papiers.":
        "Copied to the clipboard.",
    "Copie impossible.":
        "Copy failed.",
    "Fichier illisible : {0}":
        "Unreadable file: {0}",
    "Copier":
        "Copy",
    "Oui":
        "Yes",
    "Non":
        "No",
    "Tout sélectionner":
        "Select all",
    "{0} ligne(s) exportée(s) dans resultat.csv (dossier des téléchargements)":
        "{0} row(s) exported to resultat.csv (downloads folder)",
    "Copier avec les en-têtes":
        "Copy with headers",
    "Voir la valeur…":
        "View the value…",
    "Exporter en CSV…":
        "Export to CSV…",
    "{0} caractères":
        "{0} characters",
    "Fermer":
        "Close",
    "Messages":
        "Messages",
    "Résultat":
        "Result",
    "Résultat {0}":
        "Result {0}",
    " — limite atteinte, d'autres lignes existent":
        " — limit reached, more rows exist",
    "{0} ligne(s){1} · {2} s{3}":
        "{0} row(s){1} · {2} s{3}",
    "ERREUR : {0}":
        "ERROR: {0}",
    "Erreur":
        "Error",
    "SELECT …   ({0}Entrée exécute la sélection ou le bloc sous le curseur)":
        "SELECT …   ({0}Enter runs the selection or the block under the cursor)",
    "db.getCollection(\"nom\").find({})   ({0}Entrée)":
        "db.getCollection(\"name\").find({})   ({0}Enter)",
    "GET index/_search\n{ \"query\": { \"match_all\": {} } }   ({0}Entrée)":
        "GET index/_search\n{ \"query\": { \"match_all\": {} } }   ({0}Enter)",
    "GET clé · HGETALL clé · SCAN 0 MATCH motif* COUNT 100   ({0}Entrée exécute la ligne sous le curseur)":
        "GET key · HGETALL key · SCAN 0 MATCH pattern* COUNT 100   ({0}Enter runs the line under the cursor)",
    "Exécuter":
        "Run",
    "Sélection, ou ligne sous le curseur (":
        "Selection, or the line under the cursor (",
    "Sélection, ou bloc sous le curseur (":
        "Selection, or the block under the cursor (",
    "{0}Entrée)":
        "{0}Enter)",
    "Tout exécuter":
        "Run all",
    "Tout le contenu de l'éditeur ({0}Maj+Entrée)":
        "The whole content of the editor ({0}Shift+Enter)",
    "Arrêter":
        "Stop",
    "Interrompre la requête en cours":
        "Interrupt the running query",
    "Historique":
        "History",
    "LECTURE SEULE":
        "READ-ONLY",
    "Lecture seule par défaut. Cocher demande une confirmation et ne vaut que pour cet onglet.":
        "Read-only by default. Ticking asks for a confirmation and only applies to this tab.",
    "Autoriser l'écriture":
        "Allow writes",
    "Valider (COMMIT)":
        "Commit (COMMIT)",
    "Annuler (ROLLBACK)":
        "Roll back (ROLLBACK)",
    "Nom":
        "Name",
    "Détail":
        "Detail",
    "Recharger les objets":
        "Reload the objects",
    "Objets":
        "Objects",
    "Fermer l'onglet (Alt+W)":
        "Close the tab (Alt+W)",
    "ÉCRITURE AUTORISÉE":
        "WRITES ALLOWED",
    "expiré":
        "expired",
    "encore {0}":
        "{0} left",
    " · compte temporaire, {0}":
        " · temporary account, {0}",
    "(vide)":
        "(empty)",
    "Afficher les premières lignes":
        "Show the first rows",
    "Compter":
        "Count",
    "Afficher la valeur":
        "Show the value",
    "Taille":
        "Size",
    "Lister ces clés (KEYS, par SCAN)":
        "List these keys (KEYS, with SCAN)",
    "Choisir cette base et lister des clés":
        "Choose this database and list keys",
    "Nombre de clés (DBSIZE)":
        "Number of keys (DBSIZE)",
    "Ouvrir cette base dans un nouvel onglet":
        "Open this database in a new tab",
    "Insérer le nom dans l'éditeur":
        "Insert the name in the editor",
    "Copier le nom":
        "Copy the name",
    "Copier le nom complet ({0})":
        "Copy the full name ({0})",
    "Exécution…":
        "Running…",
    "Interruption demandée…":
        "Interruption requested…",
    "revenir en lecture seule":
        "going back to read-only",
    "Une transaction est en cours sur {0}.\nQue faire avant de {1} ?":
        "A transaction is in progress on {0}.\nWhat to do before {1}?",
    "Ne rien faire":
        "Do nothing",
    "COMMIT effectué":
        "COMMIT done",
    "Modifications enregistrées (COMMIT).":
        "Changes saved (COMMIT).",
    "ROLLBACK effectué":
        "ROLLBACK done",
    "Modifications annulées (ROLLBACK).":
        "Changes cancelled (ROLLBACK).",
    "Fiche":
        "Overview",
    "fermer l'onglet":
        "closing the tab",
    "fermé":
        "closed",
    " avec {0}":
        " with {0}",
    "Connexion à {0}{1}…":
        "Connecting to {0}{1}…",
    "Le mot de passe de {0} n'est pas lisible : choisissez un autre compte.":
        "The password of {0} cannot be read: choose another account.",
    "Pas de page Vault pour cette base.":
        "No Vault page for this database.",
    "Ouvert dans le navigateur : {0}":
        "Opened in the browser: {0}",
    "DBaaS Explorer - autre compte":
        "DBaaS Explorer - other account",
    "utilisateur de la base":
        "database user",
    "tapé ici, gardé en mémoire le temps de la connexion seulement":
        "typed here, kept in memory only for the time of the connection",
    "facultatif : schéma courant après la connexion (sinon celui du compte)":
        "optional: current schema after connection (otherwise the account's one)",
    "Utilisateur":
        "User",
    "Mot de passe":
        "Password",
    "Schéma":
        "Schema",
    "Se connecter à {0} ({1}, {2}) avec un compte qui n'est pas dans Vault. Rien n'est enregistré : le mot de passe reste en mémoire le temps de la connexion, puis il est oublié.":
        "Connect to {0} ({1}, {2}) with an account that is not in Vault. Nothing is saved: the password stays in memory for the time of the connection, then it is forgotten.",
    "Nom de schéma Oracle invalide : {0}\nLettres, chiffres, _ $ # (ou un nom exact entre guillemets).":
        "Invalid Oracle schema name: {0}\nLetters, digits, _ $ # (or an exact name in double quotes).",
    "Annuler":
        "Cancel",
    "Se connecter":
        "Connect",
    " (sans Vault)":
        " (without Vault)",
    "DBaaS Explorer - connexion manuelle{0}":
        "DBaaS Explorer - manual connection{0}",
    "nom du serveur ou adresse IP":
        "server name or IP address",
    "facultatif : instance nommée (sans port, trouvée par SQL Browser)":
        "optional: named instance (without port, found by SQL Browser)",
    "nom du service Oracle (ou SID)":
        "Oracle service name (or SID)",
    "TCP (sans TLS)":
        "TCP (without TLS)",
    "facultatif : nom du replica set":
        "optional: replica set name",
    "Retirer":
        "Remove",
    "joint : {0}":
        "attached: {0}",
    "facultatif : autorité de cette base, en plus de cert/global.pem (rien n'est rangé)":
        "optional: authority of this database, in addition to cert/global.pem (nothing is stored)",
    "Fichier trop gros (2 Mo au plus) : {0}":
        "File too big (2 MB at most): {0}",
    "Moteur":
        "Engine",
    "Adresse":
        "Address",
    "Hôte":
        "Host",
    "Hôtes":
        "Hosts",
    "Port":
        "Port",
    "Instance":
        "Instance",
    "Service / SID":
        "Service / SID",
    "Protocole":
        "Protocol",
    "Base d'authentification":
        "Authentication database",
    "Replica set":
        "Replica set",
    "Certificat":
        "Certificate",
    "Connexion sans Vault : adresse, compte et mot de passe tapés à la main. Rien n'est enregistré (ni l'adresse, ni le compte, ni le mot de passe). Le journal d'audit inscrit la connexion et les requêtes avec le compte de la base et l'adresse de votre poste, faute d'identité Vault.":
        "Connection without Vault: address, account and password typed by hand. Nothing is saved (neither the address, nor the account, nor the password). The audit log records the connection and the queries with the database account and the address of your workstation, since there is no Vault identity.",
    "Base qui n'est pas dans l'inventaire de Vault. Connexion éphémère : rien n'est enregistré (ni l'adresse, ni le compte, ni le mot de passe) ; le journal d'audit inscrit la connexion et les requêtes, comme pour les autres bases.":
        "Database that is not in the Vault inventory. Short-lived connection: nothing is saved (neither the address, nor the account, nor the password); the audit log records the connection and the queries, as for the other databases.",
    "1521 (TCP) ou 2484 (TCPS)":
        "1521 (TCP) or 2484 (TCPS)",
    "facultatif":
        "optional",
    "0 (numéro de la base)":
        "0 (database number)",
    "facultatif : default (Redis protégé par un mot de passe seul)":
        "optional: default (Redis protected by a password only)",
    "Exiger le chiffrement (pymssql ne vérifie pas le certificat)":
        "Require encryption (pymssql does not check the certificate)",
    "TLS (certificat vérifié ; le certificat joint ne sert qu'avec TLS)":
        "TLS (certificate checked; the attached certificate is only used with TLS)",
    "La connexion précédente n'a pas abouti : corrigez puis relancez.":
        "The previous connection did not succeed: fix and try again.",
    "la base":
        "the database",
    "Rechercher : nom, hôte, compte, namespace… ({0}F)":
        "Search: name, host, account, namespace… ({0}F)",
    "Tous les moteurs":
        "All engines",
    "Vault {0}":
        "Vault {0}",
    "autre Vault":
        "other Vault",
    "{0}\nJeton en mémoire seulement":
        "{0}\nToken in memory only",
    "(racine)":
        "(root)",
    "\nVault {0}":
        "\nVault {0}",
    "Namespace {0}{1}":
        "Namespace {0}{1}",
    "analyse…":
        "scanning…",
    "accès refusé":
        "access denied",
    "{0} base(s)":
        "{0} database(s)",
    "aucune base":
        "no database",
    "Se connecter avec":
        "Connect with",
    "(aucun compte visible)":
        "(no visible account)",
    "Se connecter avec un autre compte…":
        "Connect with another account…",
    "Copier la chaîne de connexion (sans mot de passe)":
        "Copy the connection string (without password)",
    "Copier le chemin Vault":
        "Copy the Vault path",
    "Ouvrir dans Vault":
        "Open in Vault",
    "Copier l'utilisateur":
        "Copy the user",
    "Copier le nom du namespace":
        "Copy the namespace name",
    "Copier l'adresse":
        "Copy the address",
    "Retirer ce Vault de l'inventaire":
        "Remove this Vault from the inventory",
    "Analyse de Vault terminée":
        "Vault scan finished",
    "DBaaS Explorer - ajouter un namespace":
        "DBaaS Explorer - add a namespace",
    "Vault de la connexion : {0}":
        "Vault of the connection: {0}",
    "{0} (jeton déjà saisi)":
        "{0} (token already given)",
    "Autre adresse…":
        "Other address…",
    "obligatoire : chemin complet, ex. equipe-a/projet":
        "required: full path, e.g. team-a/project",
    "jeton de cet autre Vault (en mémoire seulement)":
        "token of this other Vault (in memory only)",
    "Namespace":
        "Namespace",
    "Jeton":
        "Token",
    "Un autre Vault garde son propre jeton, en mémoire seulement ; ses namespaces apparaissent sous son nom dans l'inventaire et ses comptes sont lus dans ce Vault-là.":
        "Another Vault keeps its own token, in memory only; its namespaces appear under its name in the inventory and its accounts are read in that Vault.",
    "Ajouter":
        "Add",
    "Connexion…":
        "Connecting…",
    " · Vault {0}":
        " · Vault {0}",
    "Inventaire de Vault":
        "Vault inventory",
    "{0} base(s), {1} compte(s) visible(s), {2} namespace(s) analysé(s).":
        "{0} database(s), {1} visible account(s), {2} namespace(s) scanned.",
    "Remarques de l'analyse":
        "Scan notes",
    "Sélectionnez une base dans l'arbre pour voir sa chaîne de connexion et ses comptes. Double-cliquez sur un compte pour vous connecter. Les mots de passe sont lus dans Vault au moment de la connexion et restent en mémoire.":
        "Select a database in the tree to see its connection string and its accounts. Double-click an account to connect. Passwords are read in Vault at connection time and stay in memory.",
    "Chaîne de connexion":
        "Connection string",
    "Copier sans mot de passe":
        "Copy without password",
    "Certificat de la base : {0} — {1}":
        "Database certificate: {0} — {1}",
    "Certificat de la base…":
        "Database certificate…",
    "Ne plus utiliser {0} (gardé en .bak)":
        "Stop using {0} (kept as .bak)",
    "Comptes visibles ({0})":
        "Visible accounts ({0})",
    "Compte":
        "Account",
    "Type":
        "Type",
    "Détails":
        "Details",
    "Autre compte…":
        "Other account…",
    "Se connecter avec un utilisateur et un mot de passe tapés à la main (rien n'est enregistré)":
        "Connect with a user and a password typed by hand (nothing is saved)",
    "Rôle statique : mot de passe lu dans Vault (static-creds). Rôle dynamique : Vault crée un compte temporaire à chaque connexion, révoqué à la fermeture de l'onglet. Compte racine : utilisé par Vault lui-même, son mot de passe n'est pas lisible.":
        "Static role: password read in Vault (static-creds). Dynamic role: Vault creates a temporary account at each connection, revoked when the tab is closed. Root account: used by Vault itself, its password cannot be read.",
    "Certificat d'autorité de {0}":
        "Authority certificate of {0}",
    "Certificat d'autorité (public) fourni par le service DBaaS : PEM, CRT, CER, DER ou base64 (IBM Cloud Databases : « ca_certificate_base64 »). Il est rangé dans {0}, à côté du script, et rechargé à chaque connexion à cette base. Seuls les certificats publics sont gardés ; le site ne le sert jamais.":
        "Authority certificate (public) provided by the DBaaS service: PEM, CRT, CER, DER or base64 (IBM Cloud Databases: “ca_certificate_base64”). It is stored in {0}, next to the script, and reloaded at each connection to this database. Only public certificates are kept; the site never serves it.",
    "Certificat actuel : {0}. Il sera gardé en .bak.":
        "Current certificate: {0}. It will be kept as .bak.",
    "ou glissez le fichier ici":
        "or drop the file here",
    "Déposer":
        "Upload",
    "Ne plus utiliser {0} pour {1} ?\nLe fichier est gardé en .bak, il n'est pas effacé.":
        "Stop using {0} for {1}?\nThe file is kept as .bak, it is not deleted.",
    "DBaaS Explorer - paramètres":
        "DBaaS Explorer - settings",
    "Lire les secrets KV pour y trouver des bases (sinon : moteurs « database » seulement)":
        "Read the KV secrets to find databases in them (otherwise: “database” engines only)",
    "facultatif : expression régulière sur le chemin, ex. (db|base|sql|mongo|elastic)":
        "optional: regular expression on the path, e.g. (db|base|sql|mongo|elastic)",
    "Vérifier le certificat des bases (PostgreSQL « require » devient « verify-full »)":
        "Check the database certificate (PostgreSQL “require” becomes “verify-full”)",
    "Révoquer les comptes temporaires (rôles dynamiques) à la fermeture de l'onglet":
        "Revoke temporary accounts (dynamic roles) when the tab is closed",
    "Masquer les index système d'Elasticsearch (« .kibana », « .security »…)":
        "Hide the Elasticsearch system indices (“.kibana”, “.security”…)",
    "Point-virgule ( ; )":
        "Semicolon ( ; )",
    "Virgule ( , )":
        "Comma ( , )",
    "Tabulation":
        "Tab",
    "Au plus":
        "At most",
    "secrets par namespace":
        "secrets per namespace",
    "Ne lire que":
        "Only read",
    "Résultats affichés":
        "Results shown",
    "lignes / documents":
        "rows / documents",
    "Certificat des bases":
        "Database certificate",
    "Séparateur CSV":
        "CSV separator",
    "présent":
        "present",
    "Serveur partagé : ces réglages valent pour votre session seulement. Les valeurs de départ viennent de config.json, sur le serveur.":
        "Shared server: these settings apply to your session only. The starting values come from config.json, on the server.",
    "Analyse de Vault":
        "Vault scan",
    "Bases de données":
        "Databases",
    "Pilotes":
        "Drivers",
    "Pilote":
        "Driver",
    "Version":
        "Version",
    "État":
        "Status",
    "Installez les pilotes manquants avec cette commande (sans droits administrateur), puis relancez l'outil.":
        "Install the missing drivers with this command (no administrator rights needed), then restart the tool.",
    "Relancer l'analyse de Vault avec ces réglages ?":
        "Scan Vault again with these settings?",
    "Enregistrer":
        "Save",
    "DBaaS Explorer - syntaxe des requêtes":
        "DBaaS Explorer - query syntax",
    "Dernière connexion : {0}":
        "Last connection: {0}",
    "obligatoire : chemin complet, par exemple equipe-a/projet":
        "required: full path, for example team-a/project",
    "Afficher":
        "Show",
    "Masquer":
        "Hide",
    "Oublier":
        "Forget",
    "Retirer cette adresse de la liste":
        "Remove this address from the list",
    "Retirer {0} de la liste des adresses retenues ?":
        "Remove {0} from the list of remembered addresses?",
    "facultatif : chemin du certificat de l'autorité d'entreprise (.pem), ex. ~/certificats/entreprise.pem":
        "optional: path of the company authority certificate (.pem), e.g. ~/certificates/company.pem",
    "Automatique (réglages du système)":
        "Automatic (system settings)",
    "Aucun":
        "None",
    "Adresse ci-dessous":
        "Address below",
    "Proxy":
        "Proxy",
    "Adresse du proxy":
        "Proxy address",
    "aucun":
        "none",
    "Proxy détecté : {0}":
        "Proxy detected: {0}",
    " (script PAC de Windows non interprété : {0} ; saisissez le proxy ci-dessus)":
        " (Windows PAC script not interpreted: {0}; enter the proxy above)",
    "Avancé ▸":
        "Advanced ▸",
    "Avancé ▾":
        "Advanced ▾",
    "Quitter":
        "Quit",
    "Adresse de Vault":
        "Vault address",
    "Bases de données rangées dans HashiCorp Vault - version {0}":
        "Databases stored in HashiCorp Vault - version {0}",
    "Le jeton se copie depuis l'interface de Vault (menu du compte › « Copy token ») ou avec « vault print token ». Il reste en mémoire et n'est jamais enregistré. Les adresses qui ont fonctionné au moins une fois sont retenues dans la liste.":
        "The token is copied from the Vault interface (account menu › “Copy token”) or with “vault print token”. It stays in memory and is never saved. Addresses that worked at least once are remembered in the list.",
    "Pas de jeton Vault, ou base absente de Vault ?":
        "No Vault token, or database not in Vault?",
    "Connexion manuelle…":
        "Manual connection…",
    "Adresse, compte et mot de passe tapés à la main, sans passer par Vault ; rien n'est enregistré":
        "Address, account and password typed by hand, without going through Vault; nothing is saved",
    "Connexion à Vault…":
        "Signing in to Vault…",
    "DBaaS Explorer - connexion à Vault":
        "DBaaS Explorer - sign in to Vault",
    "Saisissez un nouveau jeton.":
        "Enter a new token.",
    "Les onglets déjà ouverts restent ouverts.":
        "Tabs already open stay open.",
    "Sans Vault : connexions manuelles seulement (rien n'est enregistré)":
        "Without Vault: manual connections only (nothing is saved)",
    "Changer de jeton…":
        "Change token…",
    "Ajouter un namespace…":
        "Add a namespace…",
    "Se connecter à Vault…":
        "Sign in to Vault…",
    "Syntaxe des requêtes":
        "Query syntax",
    "Pilotes et paramètres…":
        "Drivers and settings…",
    "À propos de DBaaS Explorer":
        "About DBaaS Explorer",
    "Quitter (arrêter l'outil)":
        "Quit (stop the tool)",
    "Connexions manuelles, sans Vault":
        "Manual connections, without Vault",
    "Adresse, compte et mot de passe tapés à la main : rien n'est enregistré.":
        "Address, account and password typed by hand: nothing is saved.",
    "Le journal d'audit inscrit chaque connexion et chaque requête avec le compte de la base et l'adresse de votre poste, faute d'identité Vault. Connectez-vous à Vault pour voir l'inventaire des bases : les onglets ouverts restent ouverts.":
        "The audit log records each connection and each query with the database account and the address of your workstation, since there is no Vault identity. Sign in to Vault to see the inventory of the databases: open tabs stay open.",
    "Menu":
        "Menu",
    "Base qui n'est pas dans l'inventaire : adresse et compte tapés à la main, rien n'est enregistré":
        "Database that is not in the inventory: address and account typed by hand, nothing is saved",
    "Analyser":
        "Scan",
    "Relire Vault (F5)":
        "Re-read Vault (F5)",
    "Paramètres":
        "Settings",
    "Déconnexion":
        "Sign out",
    "Pas de connexion à Vault":
        "No connection to Vault",
    "L'inventaire des bases apparaît après la connexion à Vault. Les onglets ouverts restent ouverts.":
        "The inventory of the databases appears after signing in to Vault. Open tabs stay open.",
    "Autre namespace de ce Vault, ou d'un autre Vault (chemin complet à saisir)":
        "Another namespace of this Vault, or of another Vault (full path to type)",
    "Arrêter DBaaS Explorer ?\nLes connexions ouvertes sont fermées et les comptes temporaires révoqués.":
        "Stop DBaaS Explorer?\nOpen connections are closed and temporary accounts revoked.",
    "DBaaS Explorer est arrêté":
        "DBaaS Explorer is stopped",
    "Les connexions sont fermées et les comptes temporaires révoqués. Vous pouvez fermer cet onglet ; relancez l'outil pour l'utiliser à nouveau.":
        "Connections are closed and temporary accounts revoked. You can close this tab; restart the tool to use it again.",
}

# Textes de la page (servis par traductions.js)
TRADUCTIONS_JS_EN = {k: TRADUCTIONS_EN[k] for k in (
    "\nVault {0}",
    " (sans Vault)",
    " (script PAC de Windows non interprété : {0} ; saisissez le proxy ci-dessus)",
    " avec {0}",
    " · Vault {0}",
    " · compte temporaire, {0}",
    " — limite atteinte, d'autres lignes existent",
    "(aucun compte visible)",
    "(racine)",
    "(vide)",
    "0 (numéro de la base)",
    "1521 (TCP) ou 2484 (TCPS)",
    "Accès refusé par le serveur de l'outil.",
    "Adresse",
    "Adresse ci-dessous",
    "Adresse de Vault",
    "Adresse du proxy",
    "Adresse, compte et mot de passe tapés à la main : rien n'est enregistré.",
    "Adresse, compte et mot de passe tapés à la main, sans passer par Vault ; rien n'est enregistré",
    "Afficher",
    "Afficher la valeur",
    "Afficher les premières lignes",
    "Ajouter",
    "Ajouter un namespace…",
    "Analyse de Vault",
    "Analyse de Vault terminée",
    "Analyser",
    "Annuler",
    "Annuler (ROLLBACK)",
    "Arrêter",
    "Arrêter DBaaS Explorer ?\nLes connexions ouvertes sont fermées et les comptes temporaires révoqués.",
    "Au plus",
    "Aucun",
    "Automatique (réglages du système)",
    "Autoriser l'écriture",
    "Autre adresse…",
    "Autre compte…",
    "Autre namespace de ce Vault, ou d'un autre Vault (chemin complet à saisir)",
    "Autres",
    "Avancé ▸",
    "Avancé ▾",
    "Base",
    "Base d'authentification",
    "Base qui n'est pas dans l'inventaire : adresse et compte tapés à la main, rien n'est enregistré",
    "Base qui n'est pas dans l'inventaire de Vault. Connexion éphémère : rien n'est enregistré (ni l'adresse, ni le compte, ni le mot de passe) ; le journal d'audit inscrit la connexion et les requêtes, comme pour les autres bases.",
    "Bases de données",
    "Bases de données rangées dans HashiCorp Vault - version {0}",
    "COMMIT effectué",
    "Certificat",
    "Certificat actuel : {0}. Il sera gardé en .bak.",
    "Certificat d'autorité (public) fourni par le service DBaaS : PEM, CRT, CER, DER ou base64 (IBM Cloud Databases : « ca_certificate_base64 »). Il est rangé dans {0}, à côté du script, et rechargé à chaque connexion à cette base. Seuls les certificats publics sont gardés ; le site ne le sert jamais.",
    "Certificat d'autorité de {0}",
    "Certificat de la base : {0} — {1}",
    "Certificat de la base…",
    "Certificat des bases",
    "Changer de jeton…",
    "Chargement…",
    "Chaîne de connexion",
    "Choisir cette base et lister des clés",
    "Compte",
    "Compter",
    "Comptes visibles ({0})",
    "Connexion manuelle…",
    "Connexion sans Vault : adresse, compte et mot de passe tapés à la main. Rien n'est enregistré (ni l'adresse, ni le compte, ni le mot de passe). Le journal d'audit inscrit la connexion et les requêtes avec le compte de la base et l'adresse de votre poste, faute d'identité Vault.",
    "Connexion à Vault…",
    "Connexion à {0}{1}…",
    "Connexions manuelles, sans Vault",
    "Connexion…",
    "Copie impossible.",
    "Copier",
    "Copier avec les en-têtes",
    "Copier l'adresse",
    "Copier l'utilisateur",
    "Copier la chaîne de connexion (sans mot de passe)",
    "Copier le chemin Vault",
    "Copier le nom",
    "Copier le nom complet ({0})",
    "Copier le nom du namespace",
    "Copier sans mot de passe",
    "Copié dans le presse-papiers.",
    "DBaaS Explorer - ajouter un namespace",
    "DBaaS Explorer - autre compte",
    "DBaaS Explorer - connexion manuelle{0}",
    "DBaaS Explorer - connexion à Vault",
    "DBaaS Explorer - paramètres",
    "DBaaS Explorer - syntaxe des requêtes",
    "DBaaS Explorer est arrêté",
    "Dernière connexion : {0}",
    "Déconnexion",
    "Déposer",
    "Détail",
    "Détails",
    "ERREUR : {0}",
    "Enregistrer",
    "Erreur",
    "Exiger le chiffrement (pymssql ne vérifie pas le certificat)",
    "Exporter en CSV…",
    "Exécuter",
    "Exécution…",
    "Fermer",
    "Fermer l'onglet (Alt+W)",
    "Fiche",
    "Fichier illisible : {0}",
    "Fichier trop gros (2 Mo au plus) : {0}",
    "GET clé · HGETALL clé · SCAN 0 MATCH motif* COUNT 100   ({0}Entrée exécute la ligne sous le curseur)",
    "GET index/_search\n{ \"query\": { \"match_all\": {} } }   ({0}Entrée)",
    "Historique",
    "Hôte",
    "Hôtes",
    "Indiquez l'utilisateur.",
    "Installez les pilotes manquants avec cette commande (sans droits administrateur), puis relancez l'outil.",
    "Instance",
    "Insérer le nom dans l'éditeur",
    "Interrompre la requête en cours",
    "Interruption demandée…",
    "Inventaire de Vault",
    "Jeton",
    "L'inventaire des bases apparaît après la connexion à Vault. Les onglets ouverts restent ouverts.",
    "LECTURE SEULE",
    "La connexion précédente n'a pas abouti : corrigez puis relancez.",
    "Le jeton se copie depuis l'interface de Vault (menu du compte › « Copy token ») ou avec « vault print token ». Il reste en mémoire et n'est jamais enregistré. Les adresses qui ont fonctionné au moins une fois sont retenues dans la liste.",
    "Le journal d'audit inscrit chaque connexion et chaque requête avec le compte de la base et l'adresse de votre poste, faute d'identité Vault. Connectez-vous à Vault pour voir l'inventaire des bases : les onglets ouverts restent ouverts.",
    "Le mot de passe de {0} n'est pas lisible : choisissez un autre compte.",
    "Le serveur de DBaaS Explorer ne répond plus (arrêté ?). Relancez l'outil.",
    "Lecture seule par défaut. Cocher demande une confirmation et ne vaut que pour cet onglet.",
    "Les connexions sont fermées et les comptes temporaires révoqués. Vous pouvez fermer cet onglet ; relancez l'outil pour l'utiliser à nouveau.",
    "Les onglets déjà ouverts restent ouverts.",
    "Lire les secrets KV pour y trouver des bases (sinon : moteurs « database » seulement)",
    "Lister ces clés (KEYS, par SCAN)",
    "Masquer",
    "Masquer les index système d'Elasticsearch (« .kibana », « .security »…)",
    "Menu",
    "Messages",
    "Modifications annulées (ROLLBACK).",
    "Modifications enregistrées (COMMIT).",
    "Mot de passe",
    "Moteur",
    "Namespace",
    "Namespace {0}{1}",
    "Ne lire que",
    "Ne plus utiliser {0} (gardé en .bak)",
    "Ne plus utiliser {0} pour {1} ?\nLe fichier est gardé en .bak, il n'est pas effacé.",
    "Ne rien faire",
    "Nom",
    "Nom de schéma Oracle invalide : {0}\nLettres, chiffres, _ $ # (ou un nom exact entre guillemets).",
    "Nombre de clés (DBSIZE)",
    "Non",
    "Objets",
    "Oublier",
    "Oui",
    "Ouvert dans le navigateur : {0}",
    "Ouvrir cette base dans un nouvel onglet",
    "Ouvrir dans Vault",
    "Paramètres",
    "Pas de connexion à Vault",
    "Pas de jeton Vault, ou base absente de Vault ?",
    "Pas de page Vault pour cette base.",
    "Pilote",
    "Pilotes",
    "Pilotes et paramètres…",
    "Point-virgule ( ; )",
    "Port",
    "Protocole",
    "Proxy",
    "Proxy détecté : {0}",
    "Quitter",
    "Quitter (arrêter l'outil)",
    "ROLLBACK effectué",
    "Recharger les objets",
    "Rechercher : nom, hôte, compte, namespace… ({0}F)",
    "Relancer l'analyse de Vault avec ces réglages ?",
    "Relire Vault (F5)",
    "Remarques de l'analyse",
    "Replica set",
    "Retirer",
    "Retirer ce Vault de l'inventaire",
    "Retirer cette adresse de la liste",
    "Retirer {0} de la liste des adresses retenues ?",
    "Réponse illisible du serveur de l'outil ({0}).",
    "Résultat",
    "Résultat {0}",
    "Résultats affichés",
    "Révoquer les comptes temporaires (rôles dynamiques) à la fermeture de l'onglet",
    "Rôle statique : mot de passe lu dans Vault (static-creds). Rôle dynamique : Vault crée un compte temporaire à chaque connexion, révoqué à la fermeture de l'onglet. Compte racine : utilisé par Vault lui-même, son mot de passe n'est pas lisible.",
    "SELECT …   ({0}Entrée exécute la sélection ou le bloc sous le curseur)",
    "Saisissez un nouveau jeton.",
    "Sans Vault : connexions manuelles seulement (rien n'est enregistré)",
    "Schéma",
    "Se connecter",
    "Se connecter avec",
    "Se connecter avec un autre compte…",
    "Se connecter avec un utilisateur et un mot de passe tapés à la main (rien n'est enregistré)",
    "Se connecter à Vault…",
    "Se connecter à {0} ({1}, {2}) avec un compte qui n'est pas dans Vault. Rien n'est enregistré : le mot de passe reste en mémoire le temps de la connexion, puis il est oublié.",
    "Serveur partagé : ces réglages valent pour votre session seulement. Les valeurs de départ viennent de config.json, sur le serveur.",
    "Service",
    "Service / SID",
    "Syntaxe des requêtes",
    "Sélection, ou bloc sous le curseur (",
    "Sélection, ou ligne sous le curseur (",
    "Sélectionnez une base dans l'arbre pour voir sa chaîne de connexion et ses comptes. Double-cliquez sur un compte pour vous connecter. Les mots de passe sont lus dans Vault au moment de la connexion et restent en mémoire.",
    "Séparateur CSV",
    "TCP (sans TLS)",
    "TCPS (TLS)",
    "TLS (certificat vérifié ; le certificat joint ne sert qu'avec TLS)",
    "Tabulation",
    "Taille",
    "Tous les moteurs",
    "Tout exécuter",
    "Tout le contenu de l'éditeur ({0}Maj+Entrée)",
    "Tout sélectionner",
    "Type",
    "Un autre Vault garde son propre jeton, en mémoire seulement ; ses namespaces apparaissent sous son nom dans l'inventaire et ses comptes sont lus dans ce Vault-là.",
    "Une transaction est en cours sur {0}.\nQue faire avant de {1} ?",
    "Utilisateur",
    "Valider (COMMIT)",
    "Vault",
    "Vault de la connexion : {0}",
    "Vault {0}",
    "Version",
    "Virgule ( , )",
    "Voir la valeur…",
    "Votre session est fermée (inactivité, ou redémarrage de l'outil) : ses connexions ont été fermées.\nLa page va se recharger.",
    "Vérifier le certificat des bases (PostgreSQL « require » devient « verify-full »)",
    "absent",
    "accès refusé",
    "analyse…",
    "aucun",
    "aucune base",
    "autre Vault",
    "base courante",
    "db.getCollection(\"nom\").find({})   ({0}Entrée)",
    "encore {0}",
    "expiré",
    "facultatif",
    "facultatif : autorité de cette base, en plus de cert/global.pem (rien n'est rangé)",
    "facultatif : chemin du certificat de l'autorité d'entreprise (.pem), ex. ~/certificats/entreprise.pem",
    "facultatif : default (Redis protégé par un mot de passe seul)",
    "facultatif : expression régulière sur le chemin, ex. (db|base|sql|mongo|elastic)",
    "facultatif : instance nommée (sans port, trouvée par SQL Browser)",
    "facultatif : nom du replica set",
    "facultatif : schéma courant après la connexion (sinon celui du compte)",
    "fermer l'onglet",
    "fermé",
    "jeton de cet autre Vault (en mémoire seulement)",
    "joint : {0}",
    "la base",
    "lignes / documents",
    "nom du serveur ou adresse IP",
    "nom du service Oracle (ou SID)",
    "obligatoire : chemin complet, ex. equipe-a/projet",
    "obligatoire : chemin complet, par exemple equipe-a/projet",
    "ou glissez le fichier ici",
    "présent",
    "revenir en lecture seule",
    "sans limite",
    "schéma courant",
    "secrets par namespace",
    "tapé ici, gardé en mémoire le temps de la connexion seulement",
    "utilisateur de la base",
    "{0}\nJeton en mémoire seulement",
    "{0} (jeton déjà saisi)",
    "{0} base(s)",
    "{0} base(s), {1} compte(s) visible(s), {2} namespace(s) analysé(s).",
    "{0} caractères",
    "{0} jours",
    "{0} ligne(s) exportée(s) dans resultat.csv (dossier des téléchargements)",
    "{0} ligne(s){1} · {2} s{3}",
    "{0}Entrée)",
    "À propos de DBaaS Explorer",
    "ÉCRITURE AUTORISÉE",
    "État",
)}


# ======================================================================
# Verrou anti-exfiltration (audit hook, impossible à retirer)
# ======================================================================
# Les pilotes sont importés AVANT la pose du verrou : un module déjà chargé ne déclenche plus
# l'événement « import ». Aucune bibliothèque C ne peut plus être chargée ensuite (ctypes), ce que les
# pilotes ne font pas en se connectant (vérifié). Les connexions faites en Python (Vault, Elasticsearch, MongoDB, Oracle,
# Redis)
# ne vont que vers des hôtes autorisés à l'avance ; libpq (PostgreSQL) et FreeTDS (SQL Server)
# sont du code C que le verrou ne voit pas : ils ne reçoivent que l'hôte choisi dans l'inventaire (FreeTDS
# interroge aussi SQL Browser, UDP 1434, de ce même hôte pour une instance nommée donnée sans port).
# Flask et Werkzeug (qui importent socketserver et http.server) sont importés, et le port d'écoute est ouvert
# (socket.bind, sur 127.0.0.1), AVANT la pose du verrou : ensuite le serveur ne fait qu'accepter les connexions
# du navigateur ; aucun autre port ne peut plus être ouvert.

_RESEAU = {"hotes": set(), "ips": set(), "refus": []}
_VERROU = {"pose": False}

_MODULES_INTERDITS = (
    "urllib.request", "requests", "httpx", "urllib3", "ftplib", "smtplib", "poplib", "imaplib",
    "telnetlib", "nntplib", "webbrowser", "multiprocessing", "xmlrpc",
    "socketserver", "http.server", "http.cookiejar", "ctypes",
)

_EVENEMENTS_INTERDITS = (
    "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "os.startfile",
    "pty.spawn", "subprocess.Popen", "socket.bind", "socket.sendto", "socket.gethostbyname",
    "socket.gethostbyaddr", "webbrowser.open", "ctypes.dlopen", "ctypes.dlsym",
)


def _cle_hote(hote):
    if isinstance(hote, bytes):
        hote = hote.decode("ascii", "replace")
    return str(hote or "").strip().lower().rstrip(".")


def _port(valeur):
    try:
        return int(valeur)
    except (TypeError, ValueError):
        return -1


def _noter_refus(hote, port):
    cle = (hote, port)
    if cle not in _RESEAU["refus"]:
        _RESEAU["refus"].append(cle)
        del _RESEAU["refus"][:-20]


def _audit(evenement, args):
    if evenement == "import":
        nom = args[0] or ""
        for m in _MODULES_INTERDITS:
            if nom == m or nom.startswith(m + "."):
                raise RuntimeError(_t("Verrou : import de %s interdit") % nom)
    elif evenement in _EVENEMENTS_INTERDITS:
        raise RuntimeError(_t("Verrou : %s interdit") % evenement)
    elif evenement == "socket.getaddrinfo":
        hote, port = _cle_hote(args[0]), _port(args[1])
        if (hote, port) in _RESEAU["hotes"] or (hote, port) in _RESEAU["ips"]:
            return
        _noter_refus(hote, port)
        raise RuntimeError(_t("Verrou : résolution de %s:%s non autorisée") % (hote, port))
    elif evenement == "socket.connect":
        adresse = args[1]
        if isinstance(adresse, tuple) and len(adresse) >= 2:
            if (_cle_hote(adresse[0]), _port(adresse[1])) in _RESEAU["ips"]:
                return
        raise RuntimeError(_t("Verrou : connexion vers %r non autorisée") % (adresse,))


def installer_verrou():
    if not _VERROU["pose"]:
        sys.addaudithook(_audit)
        _VERROU["pose"] = True


def resoudre_autorise(hote, port):
    """Autorise (hote, port) puis les IP qu'il désigne : seule porte d'entrée vers le réseau."""
    cle, port = _cle_hote(hote), int(port)
    _RESEAU["hotes"].add((cle, port))
    infos = socket.getaddrinfo(cle, port, 0, socket.SOCK_STREAM)
    for info in infos:
        _RESEAU["ips"].add((_cle_hote(info[4][0]), port))


def refus_recents():
    """(hôte, port) refusés par le verrou depuis le dernier appel (puis la liste est vidée)."""
    refus = list(_RESEAU["refus"])
    del _RESEAU["refus"][:]
    return refus


# ======================================================================
# Pilotes des bases de données (importés avant le verrou)
# ======================================================================

MOTEURS = ("postgres", "mongo", "elastic", "oracle", "mssql", "redis")
NOMS_MOTEURS = {"postgres": "PostgreSQL", "mongo": "MongoDB", "elastic": "Elasticsearch",
                "oracle": "Oracle", "mssql": "SQL Server", "redis": "Redis", "inconnu": _n("Inconnu")}
SIGLES = {"postgres": "PG", "mongo": "MG", "elastic": "ES", "oracle": "OR", "mssql": "MS", "redis": "RD",
          "inconnu": "?"}
PORTS_DEFAUT = {"postgres": 5432, "mongo": 27017, "elastic": 9200, "oracle": 1521, "mssql": 1433, "redis": 6379}
PAQUETS_PIP = {"postgres": "\"psycopg[binary]\"", "mongo": "pymongo", "oracle": "oracledb", "mssql": "pymssql"}
COMMANDE_PIP = commande_pip(" ".join(PAQUETS_PIP[m] for m in ("postgres", "mongo", "oracle", "mssql")))

PILOTES = {}


def charger_pilotes():
    """Importe les pilotes présents (et leurs sous-modules utilisés plus tard) avant le verrou."""
    def essai(moteur, candidats):
        erreurs = []
        for nom, extras in candidats:
            try:
                mod = importlib.import_module(nom)
                for sous in extras:
                    try:
                        importlib.import_module(sous)
                    except Exception:
                        pass
                PILOTES[moteur] = {"module": mod, "nom": nom, "erreur": "",
                                   "version": str(getattr(mod, "__version__", "") or getattr(mod, "version", ""))}
                return
            except Exception as e:
                erreurs.append("%s : %s" % (nom, e))
        PILOTES[moteur] = {"module": None, "nom": candidats[0][0], "version": "",
                           "erreur": " ; ".join(erreurs) or "absent"}

    essai("postgres", (("psycopg", ("psycopg.pq", "psycopg.errors", "psycopg.conninfo", "psycopg.rows",
                                    "psycopg._dns", "psycopg.types.json")),
                       ("psycopg2", ("psycopg2.extensions", "psycopg2.extras"))))
    essai("mongo", (("pymongo", ("pymongo.errors", "pymongo.uri_parser", "bson", "bson.objectid",
                                 "bson.decimal128", "bson.int64", "bson.regex", "bson.timestamp",
                                 "bson.binary", "bson.son", "pymongo.auth", "pymongo.ssl_support",
                                 "pymongo.srv_resolver", "pymongo.compression_support",
                                 "pymongo.synchronous.mongo_client")),))
    essai("oracle", (("oracledb", ("oracledb.thin_impl", "oracledb.base_impl", "oracledb.exceptions")),))
    essai("mssql", (("pymssql", ("pymssql._mssql", "pymssql.exceptions")),))
    PILOTES["elastic"] = {"module": True, "nom": _n("http.client (intégré)"), "version": sys.version.split()[0],
                          "erreur": ""}
    PILOTES["redis"] = {"module": True, "nom": _n("client RESP (intégré)"), "version": sys.version.split()[0],
                        "erreur": ""}


def pilote(moteur):
    return (PILOTES.get(moteur) or {}).get("module")


def message_pilote_absent(moteur):
    info = PILOTES.get(moteur) or {}
    return (_t("Pilote %s absent pour %s.\nInstallez-le dans le venv (sans droits administrateur) :\n"
            "  %s\npuis relancez l'outil.\n\nDétail : %s")
            % (_t(info.get("nom", "?")), _t(NOMS_MOTEURS.get(moteur, moteur)), commande_pip(PAQUETS_PIP.get(moteur, "?")),
               info.get("erreur", "")))


# ======================================================================
# Avant le verrou : certificats du trousseau Mac, proxy du système
# ======================================================================

_CERTS = {"pem": [], "fichiers": {}, "dossier": ""}
_PROXY_AUTO = {"url": "", "exclusions": [], "pac": ""}
OID_AUTH_SERVEUR = "1.3.6.1.5.5.7.3.1"


def nom_magasin_systeme():
    """Autorités du système transmises aux pilotes (PostgreSQL, MongoDB, Oracle), en plus de cert/global.pem."""
    if not _CERTS["pem"]:
        return ""
    return _t("trousseau du Mac") if sys.platform == "darwin" else _t("magasin de certificats de Windows")


def exporter_certificats_systeme():
    """Avant le verrou : autorités du système en PEM, pour les pilotes qui veulent un fichier (libpq, pymongo,
    oracledb). Python les lit déjà lui-même (Vault, Elasticsearch, Redis). Mac : trousseaux ; Windows : magasins
    « ROOT » et « CA » (certificats valables pour l'authentification de serveur). Linux : rien de plus."""
    if sys.platform == "win32":
        _exporter_certificats_windows()
    elif sys.platform == "darwin":
        _exporter_certificats_mac()


def _exporter_certificats_windows():
    vus = set()
    for magasin in ("ROOT", "CA"):
        try:
            liste = ssl.enum_certificates(magasin)
        except Exception:
            continue
        for cert, encodage, confiance in liste:
            if encodage != "x509_asn" or cert in vus:
                continue
            if confiance is not True and OID_AUTH_SERVEUR not in (confiance or ()):
                continue
            vus.add(cert)
            try:                                # certificat que OpenSSL ne sait pas lire : écarté (il ferait échouer
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=cert)   # tout le fichier)
            except Exception:
                continue
            _CERTS["pem"].append(ssl.DER_cert_to_PEM_cert(cert).strip())


def _exporter_certificats_mac():
    trousseaux = ["/System/Library/Keychains/SystemRootCertificates.keychain",
                  "/Library/Keychains/System.keychain",
                  os.path.expanduser("~/Library/Keychains/login.keychain-db")]
    for kc in trousseaux:
        if not os.path.exists(kc):
            continue
        try:
            r = subprocess.run(["/usr/bin/security", "find-certificate", "-a", "-p", kc],
                               capture_output=True, timeout=30)
        except Exception:
            continue
        if r.returncode == 0:
            texte = r.stdout.decode("ascii", "replace")
            _CERTS["pem"].extend(re.findall(
                r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", texte, re.S))


def fichier_autorites(ca_entreprise="", supplement=""):
    """Fichier PEM (certificats publics seulement) pour les pilotes qui veulent un chemin :
    certificats du trousseau + certificat d'entreprise + certificats propres à la base (supplement).
    Rangé dans un dossier temporaire privé, un fichier par contenu."""
    morceaux = list(_CERTS["pem"])
    if ca_entreprise and fichier_ordinaire(ca_entreprise):
        try:
            with open(os.path.expanduser(ca_entreprise), "r", encoding="ascii", errors="replace") as f:
                morceaux.append(f.read())
        except Exception:
            pass
    if supplement:
        morceaux.append(supplement)
    if not morceaux:
        return ""
    contenu = "\n".join(morceaux) + "\n"
    cle = hashlib.sha256(contenu.encode("ascii", "replace")).hexdigest()[:12]
    deja = _CERTS["fichiers"].get(cle)
    if deja and os.path.exists(deja):
        return deja
    if not _CERTS["dossier"] or not os.path.isdir(_CERTS["dossier"]):
        _CERTS["dossier"] = tempfile.mkdtemp(prefix="dbaas-ca-")
    chemin = os.path.join(_CERTS["dossier"], "autorites-%s.pem" % cle)
    with open(chemin, "w", encoding="ascii", errors="replace") as f:
        f.write(contenu)
    _CERTS["fichiers"][cle] = chemin
    return chemin


def detecter_proxy():
    url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
    excl = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    exclusions = [e.strip() for e in excl.split(",") if e.strip()]
    if sys.platform == "darwin":
        try:
            import _scproxy
            if not url:
                url = _scproxy._get_proxies().get("https", "")
            reglages = _scproxy._get_proxy_settings()
            exclusions += list(reglages.get("exceptions", []) or [])
        except Exception:
            pass
    elif sys.platform == "win32" and not url:
        url, exceptions_windows, pac = proxy_windows()
        exclusions += exceptions_windows
        _PROXY_AUTO["pac"] = pac
    _PROXY_AUTO["url"] = url
    _PROXY_AUTO["exclusions"] = exclusions


def valeur_proxy_windows(valeur):
    """« hote:port » ou « http=hote:port;https=hote:port;… » (réglage ProxyServer de Windows) -> adresse https."""
    morceaux = {}
    for m in str(valeur or "").split(";"):
        m = m.strip()
        if "=" in m:
            k, v = m.split("=", 1)
            morceaux[k.strip().lower()] = v.strip()
        elif m:
            morceaux.setdefault("", m)
    return morceaux.get("https") or morceaux.get("http") or morceaux.get("") or ""


def proxy_windows():
    """Proxy des réglages Internet de Windows (utilisateur courant) : (adresse, exceptions, script PAC). Un script
    PAC n'est pas interprété (c'est du JavaScript) : il est seulement signalé, le proxy se saisit alors dans
    « Avancé »."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as cle:
            def lire(nom):
                try:
                    return winreg.QueryValueEx(cle, nom)[0]
                except OSError:
                    return None
            url, exceptions = "", []
            if lire("ProxyEnable"):
                url = valeur_proxy_windows(lire("ProxyServer"))
                exceptions = [e.strip() for e in str(lire("ProxyOverride") or "").split(";") if e.strip()]
            pac = "" if url else str(lire("AutoConfigURL") or "")[:300]
            return url, exceptions, pac
    except Exception:
        return "", [], ""


def proxy_exclu(hote, exclusions):
    """L'hôte est-il dans les exceptions du proxy ? « *.intra », « .intra », « intra.fr », « 10.* » ; « <local> »
    (Windows) : noms sans point."""
    h = hote.lower().strip("[]")
    for e in exclusions:
        e = e.lower().strip()
        if not e:
            continue
        if e == "<local>":
            if "." not in h:
                return True
            continue
        if "*" in e or "?" in e:
            if fnmatch.fnmatchcase(h, e) or (e.startswith("*.") and h == e[2:]):
                return True
            continue
        if h == e.lstrip(".") or (e.startswith(".") and h.endswith(e)) or h.endswith("." + e):
            return True
    return False


# ======================================================================
# Réglages (fichier JSON privé, copies de sécurité, écriture atomique)
# ======================================================================

def fichier_ordinaire(chemin):
    """Vrai fichier (ni tube nommé, ni périphérique, ni dossier) : on peut le lire sans bloquer l'outil."""
    try:
        return os.path.isfile(os.path.expanduser(chemin))
    except (TypeError, ValueError):
        return False


def chemin_court(chemin):
    maison = os.path.expanduser("~")
    if chemin and chemin.startswith(maison):
        return "~" + chemin[len(maison):]
    return chemin


def dossier_config():
    if sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    elif sys.platform == "win32":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, APP_NAME)


MAX_ADRESSES = 20

class Config:
    """Réglages enregistrés. Jamais de jeton ni de mot de passe ici : ils restent en mémoire.

    « vaults » : adresses de Vault qui ont fonctionné au moins une fois, la plus récente d'abord. Les
    namespaces ne sont jamais retenus : on les saisit à chaque lancement (ceux d'un ancien fichier sont
    effacés au premier enregistrement)."""
    DEFAUT = {"vaults": [], "caFile": "", "proxyMode": "auto", "proxy": "", "geometrie": "",
              "limiteLignes": 1000, "lireKv": True, "maxSecretsKv": 300, "filtreKv": "",
              "verifierTlsBases": True, "revoquerBaux": True, "masquerIndexSysteme": True,
              "retourLigne": False, "separateur": "", "certificatsBases": {},
              "nomsTlsBases": {}, "certificatBases": "", "connexionManuelleSansVault": True}

    def __init__(self):
        self.dossier = dossier_config()
        self.chemin = os.path.join(self.dossier, "config.json")
        self.data = json.loads(json.dumps(self.DEFAUT))
        self.charger()

    def charger(self):
        try:
            if not fichier_ordinaire(self.chemin):
                raise OSError("pas de fichier de réglages")
            with open(self.chemin, "r", encoding="utf-8") as f:
                lu = json.load(f)
            for k in self.DEFAUT:
                if k in lu and isinstance(lu[k], type(self.DEFAUT[k])):
                    self.data[k] = lu[k]
        except Exception:
            pass
        propres = []
        for v in self.data.get("vaults") or []:
            if isinstance(v, dict) and isinstance(v.get("url"), str) and v["url"]:
                propres.append({"url": v["url"], "derniere": str(v.get("derniere") or "")})
        self.data["vaults"] = propres[:MAX_ADRESSES]
        # « hôte:port » -> chemin d'un fichier de certificats publics (jamais de clé privée),
        # et -> vrai nom du serveur quand Vault ne donne qu'une adresse IP
        for cle in ("certificatsBases", "nomsTlsBases"):
            self.data[cle] = {str(k): v for k, v in (self.data.get(cle) or {}).items() if isinstance(v, str) and v}

    def get(self, cle):
        return self.data.get(cle, self.DEFAUT.get(cle))

    def set(self, cle, valeur):
        if cle in self.DEFAUT:
            self.data[cle] = valeur

    # --- adresses de Vault retenues ---
    def adresses(self):
        return list(self.data["vaults"])

    def adresse(self, url):
        for v in self.data["vaults"]:
            if v["url"] == url:
                return v
        return None

    def retenir_adresse(self, url, en_tete=True):
        """Appelé seulement après une connexion réussie : l'adresse remonte en tête de liste
        (en_tete=False : Vault ajouté en plus, il garde sa place ou se range à la fin). Jamais le namespace."""
        ancien = self.adresse(url)
        maintenant = datetime.datetime.now().strftime("%d/%m/%Y %H:%M")
        if not en_tete:
            if ancien is not None:
                ancien["derniere"] = maintenant
                return
            self.data["vaults"].append({"url": url, "derniere": maintenant})
            del self.data["vaults"][MAX_ADRESSES:]
            return
        self.data["vaults"] = [v for v in self.data["vaults"] if v["url"] != url]
        self.data["vaults"].insert(0, {"url": url, "derniere": maintenant})
        del self.data["vaults"][MAX_ADRESSES:]

    def oublier_adresse(self, url):
        self.data["vaults"] = [v for v in self.data["vaults"] if v["url"] != url]

    def enregistrer(self):
        try:
            os.makedirs(self.dossier, mode=0o700, exist_ok=True)
            copies = os.path.join(self.dossier, "copies")
            if os.path.exists(self.chemin):
                os.makedirs(copies, mode=0o700, exist_ok=True)
                horo = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
                shutil.copy2(self.chemin, os.path.join(copies, "config-%s.json" % horo))
                anciennes = sorted(f for f in os.listdir(copies) if f.startswith("config-"))
                for f in anciennes[:-10]:
                    os.remove(os.path.join(copies, f))
            tmp = self.chemin + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({k: self.data[k] for k in self.DEFAUT}, f, indent=2, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.chemin)
        except Exception as e:
            sys.stderr.write(_t("Réglages non enregistrés : %s\n") % e)


# ======================================================================
# HTTP sans urllib.request : http.client sur un socket autorisé par le verrou
# ======================================================================

class HttpError(Exception):
    def __init__(self, status, message, detail=""):
        Exception.__init__(self, message)
        self.status = status
        self.message = message
        self.detail = detail

    def __str__(self):
        return self.message


DEBIT_PAR_SECONDE = 10     # requêtes HTTP par seconde en moyenne (Vault, Elasticsearch)
DEBIT_POINTE = 20          # pointe permise


class Debit:
    """Limiteur partagé par tous les fils : jamais plus de DEBIT_PAR_SECONDE requêtes par seconde en moyenne,
    pour ne pas surcharger le Vault de l'entreprise (analyse d'un namespace, secrets KV)."""

    def __init__(self, par_seconde=DEBIT_PAR_SECONDE, pointe=DEBIT_POINTE):
        self.par_seconde = float(par_seconde)
        self.pointe = float(pointe)
        self.jetons = float(pointe)
        self.horloge = time.monotonic()
        self.verrou = threading.Lock()

    def attendre(self):
        while True:
            with self.verrou:
                maintenant = time.monotonic()
                self.jetons = min(self.pointe, self.jetons + (maintenant - self.horloge) * self.par_seconde)
                self.horloge = maintenant
                if self.jetons >= 1:
                    self.jetons -= 1
                    return
                attente = (1 - self.jetons) / self.par_seconde
            time.sleep(attente)


class Network:
    """Requêtes HTTPS : certificat toujours vérifié, proxy automatique, manuel ou aucun, débit limité."""

    def __init__(self, config):
        self.config = config
        self._ctx = None
        self._ctx_cle = None
        self.debit = Debit()

    def contexte(self):
        ca = self.config.get("caFile") or ""
        if self._ctx is not None and self._ctx_cle == ca:
            return self._ctx
        ctx = ssl.create_default_context()
        for pem in _CERTS["pem"]:
            try:
                ctx.load_verify_locations(cadata=pem)
            except Exception:
                pass
        if ca:
            if not fichier_ordinaire(ca):
                raise HttpError(0, _t("Certificat d'entreprise introuvable, ou pas un fichier ordinaire : %s\n"
                                   "Corrigez-le dans la fenêtre de connexion › Avancé.") % chemin_court(ca))
            try:
                ctx.load_verify_locations(cafile=os.path.expanduser(ca))
            except Exception as e:
                raise HttpError(0, _t("Certificat d'entreprise illisible (%s) : %s") % (chemin_court(ca), e))
        self._ctx, self._ctx_cle = ctx, ca
        return ctx

    @staticmethod
    def _analyser_proxy(url):
        if not url:
            return None
        if "://" not in url:
            url = "http://" + url
        u = urllib.parse.urlsplit(url)
        if not u.hostname:
            return None
        auth = None
        if u.username:
            brut = "%s:%s" % (urllib.parse.unquote(u.username), urllib.parse.unquote(u.password or ""))
            auth = "Basic " + base64.b64encode(brut.encode("utf-8")).decode("ascii")
        return u.hostname, u.port or 8080, auth

    def _proxy_pour(self, hote):
        mode = self.config.get("proxyMode")
        if mode == "aucun":
            return None
        if mode == "manuel":
            url = self.config.get("proxy") or ""
        else:
            url = _PROXY_AUTO["url"]
            h = hote.lower()
            if proxy_exclu(h, _PROXY_AUTO["exclusions"]):
                return None
            if h in ("localhost", "127.0.0.1", "::1"):
                return None
        return self._analyser_proxy(url)

    def requete(self, methode, url, entetes=None, corps=None, delai=30, sans_proxy=False, contexte=None,
                proxy_force=""):
        """proxy_force : « hote:port » imposé pour cette requête."""
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise HttpError(0, _t("Adresse invalide : %s") % url)
        hote = u.hostname
        port = u.port or (443 if u.scheme == "https" else 80)
        chemin = (u.path or "/") + ("?" + u.query if u.query else "")
        ctx = (contexte or self.contexte()) if u.scheme == "https" else None
        if proxy_force:
            proxy = self._analyser_proxy(proxy_force)
        else:
            proxy = None if sans_proxy else self._proxy_pour(hote)
        self.debit.attendre()
        try:
            if proxy:
                resoudre_autorise(proxy[0], proxy[1])
                if ctx is not None:
                    conn = http.client.HTTPSConnection(proxy[0], proxy[1], timeout=delai, context=ctx)
                else:
                    conn = http.client.HTTPConnection(proxy[0], proxy[1], timeout=delai)
                conn.set_tunnel(hote, port, headers={"Proxy-Authorization": proxy[2]} if proxy[2] else None)
            else:
                resoudre_autorise(hote, port)
                if ctx is not None:
                    conn = http.client.HTTPSConnection(hote, port, timeout=delai, context=ctx)
                else:
                    conn = http.client.HTTPConnection(hote, port, timeout=delai)
        except socket.gaierror as e:
            raise HttpError(0, _t("Serveur introuvable : %s (%s)") % (proxy[0] if proxy else hote, e))
        try:
            conn.request(methode, chemin, body=corps, headers=entetes or {})
            rep = conn.getresponse()
            donnees = rep.read()
            return rep.status, {k.lower(): v for k, v in rep.getheaders()}, donnees
        except ssl.SSLCertVerificationError as e:
            raise HttpError(0, _t("Certificat du serveur refusé : %s\n"
                               "Indiquez le certificat de l'entreprise dans « Avancé ».") % e.verify_message)
        except ssl.SSLError as e:
            raise HttpError(0, _t("Erreur TLS : %s") % e)
        except socket.timeout:
            raise HttpError(0, _t("Délai dépassé en attendant %s") % hote)
        except (OSError, http.client.HTTPException) as e:
            if proxy and "407" in str(e):
                raise HttpError(0, _t("Le proxy %s demande une authentification (407) : l'outil ne la gère pas "
                                   "(mot de passe jamais demandé). Essayez un autre proxy de l'entreprise.") % proxy[0])
            if proxy and "Tunnel connection failed" in str(e):
                raise HttpError(0, _t("Le proxy %s refuse d'aller vers %s : %s") % (proxy[0], hote, e))
            raise HttpError(0, _t("Connexion impossible à %s : %s") % (hote, e))
        finally:
            conn.close()


def message_erreur(err):
    if isinstance(err, HttpError):
        return err.message
    if isinstance(err, ErreurOutil):
        return str(err)
    texte = str(err).strip() or type(err).__name__
    return "%s : %s" % (type(err).__name__, texte)


class ErreurOutil(Exception):
    """Erreur expliquée à l'utilisateur (message déjà en français)."""


# ======================================================================
# Vault (réel et démo, même interface)
# ======================================================================

def normaliser_url_vault(texte):
    """« vault.exemple.fr/ui/vault/secrets » ou « https://x:8200/v1/ » -> https://x:8200"""
    t = (texte or "").strip()
    if not t:
        return ""
    if "://" not in t:
        t = "https://" + t
    u = urllib.parse.urlsplit(t)
    chemin = u.path or ""
    for suffixe in ("/ui", "/v1"):
        i = chemin.find(suffixe)
        if i >= 0 and (len(chemin) == i + len(suffixe) or chemin[i + len(suffixe)] == "/"):
            chemin = chemin[:i]
            break
    return urllib.parse.urlunsplit((u.scheme.lower(), u.netloc.lower(), chemin.rstrip("/"), "", ""))


def norm_ns(ns):
    return "/".join(p for p in str(ns or "").strip().split("/") if p)


def joindre_ns(*morceaux):
    return "/".join(norm_ns(m) for m in morceaux if norm_ns(m))


def nom_ns(ns):
    return ns if ns else "(racine)"


def message_vault(status, chemin, erreurs):
    textes = {
        400: _t("Requête refusée par Vault (400)"),
        403: _t("Accès refusé par Vault (403)"),
        404: _t("Chemin introuvable dans Vault (404)"),
        405: _t("Opération non permise par Vault (405)"),
        412: _t("Vault n'est pas encore à jour (412), réessayez"),
        429: _t("Trop de requêtes : Vault demande de patienter (429)"),
        500: _t("Erreur interne de Vault (500)"),
        502: _t("Vault injoignable derrière le relais (502)"),
        503: _t("Vault est scellé ou indisponible (503)"),
    }
    msg = textes.get(status) or (_t("Réponse inattendue de Vault (%d)") % status)
    if chemin:
        msg += " : %s" % chemin
    if erreurs:
        msg += "\n" + erreurs[:400]
    return msg


class VaultBase:
    demo = False
    hote = ""
    ns_depart = ""

    def appel(self, methode, chemin, ns="", corps=None, liste=False):
        raise NotImplementedError

    def lire(self, chemin, ns=""):
        return self.appel("GET", chemin, ns) or {}

    def lister(self, chemin, ns=""):
        """Clés d'un chemin (LIST) ; [] si le chemin n'existe pas."""
        try:
            r = self.appel("GET", chemin.rstrip("/"), ns, liste=True) or {}
        except HttpError as e:
            if e.status == 404:
                return []
            raise
        return [str(k) for k in ((r.get("data") or {}).get("keys") or [])]

    def jeton(self):
        return (self.lire("auth/token/lookup-self", self.ns_depart) or {}).get("data") or {}

    def revoquer(self, bail, ns):
        self.appel("PUT", "sys/leases/revoke", ns, {"lease_id": bail})


class VaultApi(VaultBase):
    def __init__(self, url, jeton, ns_depart, net):
        self.base = normaliser_url_vault(url)
        self.hote = urllib.parse.urlsplit(self.base).netloc
        self.ns_depart = norm_ns(ns_depart)
        self._jeton = jeton
        self.net = net

    def appel(self, methode, chemin, ns="", corps=None, liste=False):
        url = "%s/v1/%s%s" % (self.base, urllib.parse.quote(chemin.lstrip("/"), safe="/-_.~"),
                              "?list=true" if liste else "")
        entetes = {"X-Vault-Token": self._jeton, "X-Vault-Request": "true", "Accept": "application/json",
                   "User-Agent": "%s/%s" % (APP_NAME.replace(" ", "-"), VERSION)}
        ns = norm_ns(ns)
        if ns:
            entetes["X-Vault-Namespace"] = ns
        donnees = None
        if corps is not None:
            donnees = json.dumps(corps).encode("utf-8")
            entetes["Content-Type"] = "application/json"
        status, _h, brut = self.net.requete(methode, url, entetes, donnees)
        try:
            rep = json.loads(brut.decode("utf-8")) if brut else {}
        except Exception:
            rep = {}
        if status in (200, 204):
            return rep
        if status in (301, 302, 307, 308):
            raise HttpError(status, _t("Vault redirige vers une autre adresse (%d) : indiquez l'adresse du nœud "
                                    "actif ou du répartiteur.") % status)
        erreurs = "; ".join(str(e) for e in (rep.get("errors") or []) if e) if isinstance(rep, dict) else ""
        raise HttpError(status, message_vault(status, chemin, erreurs), erreurs)


def version_vault(vault):
    """(majeure, mineure) de Vault, lue une fois sur sys/seal-status (sans authentification) ; None si inconnue."""
    if hasattr(vault, "_version_ui"):
        return vault._version_ui
    version = None
    try:
        brut = str((vault.appel("GET", "sys/seal-status") or {}).get("version") or "")
        m = re.match(r"^v?(\d+)\.(\d+)", brut)
        if m:
            version = (int(m.group(1)), int(m.group(2)))
    except Exception:
        version = None
    try:
        vault._version_ui = version
    except Exception:
        pass
    return version


def url_vault_ui(racine, base, compte=None, version=None):
    """Page de l'interface web de Vault pour une base (ou un de ses comptes), "" si aucune ne convient.
    Vault 2.0 et plus : /ui/vault/secrets-engines/… ; avant : /ui/vault/secrets/…. KV v2 depuis 1.15 :
    …/kv/<chemin encodé>/details ; KV v1 (et KV v2 avant 1.15) : …/show/<chemin>. Moteur database :
    rôle statique → page des identifiants (lecture du mot de passe, rien n'est créé) ; rôle dynamique → page
    du rôle (Vault ne crée un compte temporaire que si on le demande) ; sinon → la connexion.
    Namespace en paramètre ?namespace=. Jamais de jeton dans l'adresse."""
    racine = str(racine or "").rstrip("/")
    if not re.match(r"^https?://[^/?#@\s]+(/[^?#@\s]*)?$", racine) or base is None \
            or base.source not in ("database", "kv"):
        return ""

    def glob(chemin):
        return "/".join(urllib.parse.quote(x, safe="") for x in str(chemin).strip("/").split("/")
                        if x and x not in (".", ".."))

    montage = base.montage.strip("/")
    if not montage:
        return ""
    params = []
    ns = norm_ns((compte.ns if compte is not None and compte.ns else "") or base.ns)
    if ns:
        params.append(("namespace", ns))
    if base.source == "database":
        if compte is not None and compte.origine == "statique":
            chemin = "credentials/" + glob(compte.nom)
            params.append(("roleType", "static"))
        elif compte is not None and compte.origine == "dynamique":
            chemin = "show/role/" + glob(compte.nom)
            params.append(("type", "dynamic"))
        else:
            chemin = "show/" + glob(base.chemin)
    else:
        secret = compte.chemin if (compte is not None and compte.origine in ("kv", "chaine") and compte.chemin) \
            else base.chemin
        if base.kv_v2 and (version is None or version >= (1, 15)):
            chemin = "kv/%s/details" % urllib.parse.quote(secret.strip("/"), safe="")
        else:
            chemin = "show/" + glob(secret)
    prefixe = "secrets-engines" if (version is not None and version >= (2, 0)) else "secrets"
    url = "%s/ui/vault/%s/%s/%s" % (racine, prefixe, urllib.parse.quote(montage, safe=""), chemin)
    if params:
        url += "?" + "&".join("%s=%s" % (k, urllib.parse.quote(v, safe="/")) for k, v in params)
    return url


def duree_lisible(secondes):
    try:
        s = int(secondes)
    except (TypeError, ValueError):
        return ""
    if s <= 0:
        return _t("sans limite")
    if s < 120:
        return "%d s" % s
    if s < 7200:
        return _t("%d min") % (s // 60)
    if s < 172800:
        return "%d h %02d" % (s // 3600, (s % 3600) // 60)
    return _t("%d jours") % (s // 86400)


# ======================================================================
# Inventaire : bases et comptes trouvés dans Vault
# ======================================================================

LIBELLES_ORIGINE = {
    "saisi": _n("Compte saisi à la main"),
    "manuelle": _n("Connexion manuelle"),
    "statique": _n("Rôle statique"),
    "dynamique": _n("Rôle dynamique (compte temporaire)"),
    "kv": _n("Secret KV"),
    "chaine": _n("Dans la chaîne de connexion"),
    "admin": _n("Compte racine de Vault"),
}


class Compte:
    """Un compte visible. Aucun mot de passe n'est gardé ici : pour un secret KV, seul le nom du champ qui le
    contient (cle_mdp) est retenu, et Vault est relu au moment de s'en servir (obtenir_identifiants)."""

    def __init__(self, nom, utilisateur="", origine="kv", ns="", chemin="", details="", cle_mdp="",
                 lisible=True):
        self.nom = nom
        self.utilisateur = utilisateur or ""
        self.origine = origine
        self.ns = ns
        self.chemin = chemin
        self.details = details
        self.cle_mdp = cle_mdp
        self.lisible = lisible
        self.base = None

    def libelle(self):
        return self.utilisateur or self.nom

    def a_mdp(self):
        """Un mot de passe est lisible dans Vault pour ce compte (rôle statique ou champ d'un secret KV)."""
        return self.origine == "statique" or (self.origine in ("kv", "chaine") and self.lisible and bool(self.cle_mdp))

    def connectable(self):
        return self.origine in ("statique", "dynamique", "saisi", "manuelle") or self.a_mdp()

    def copie(self):
        c = Compte(self.nom, self.utilisateur, self.origine, self.ns, self.chemin, self.details, self.cle_mdp,
                   self.lisible)
        return c


class Base:
    """Une base de données trouvée dans Vault (sans aucun secret, sauf les comptes en mémoire)."""
    _compteur = [0]

    def __init__(self, ns, source, montage, chemin, nom, moteur):
        Base._compteur[0] += 1
        self.id = Base._compteur[0]
        self.ns = ns
        self.source = source            # « database » ou « kv »
        self.montage = montage          # « database/ », « kv/ »…
        self.chemin = chemin            # nom de la configuration ou chemin du secret
        self.nom = nom
        self.moteur = moteur
        self.libelle_moteur = NOMS_MOTEURS.get(moteur, moteur)
        self.hotes = []                 # [(hôte, port)]
        self.base = ""                  # base / service Oracle / index
        self.sid = ""
        self.options = {}
        self.descripteur = ""           # descripteur Oracle complet
        self.url_es = ""
        self.srv = False                # mongodb+srv
        self.ca_pem = ""                # autorité(s) de la base trouvées dans Vault (certificats publics)
        self.ca_source = ""
        self.vault = None               # Vault d'où vient la base (lecture des comptes, révocation)
        self.kv_v2 = False              # secret KV version 2 (chemin de relecture du mot de passe)
        self.comptes = []
        self.details = {}               # métadonnées non secrètes (affichage)
        self.notes = []

    def ajouter_compte(self, compte):
        for c in self.comptes:
            if (c.origine, c.utilisateur, c.chemin, c.nom) == (compte.origine, compte.utilisateur,
                                                                 compte.chemin, compte.nom):
                return c
        compte.base = self
        self.comptes.append(compte)
        return compte

    def chemin_vault(self):
        if self.source == "database":
            return "%sconfig/%s" % (self.montage, self.chemin)
        return "%s%s" % (self.montage, self.chemin)

    def hote_principal(self):
        if self.hotes:
            h, p = self.hotes[0]
            return "%s:%s" % (h, p) if p else h
        return ""

    def cle_certificat(self):
        """Clé sous laquelle est retenu le certificat choisi à la main pour cette base."""
        cle = self.hote_principal()
        if not cle and self.url_es:
            cle = urllib.parse.urlsplit(self.url_es).netloc.split("@")[-1]
        return cle.lower()

    def hotes_texte(self):
        return ", ".join("%s:%s" % (h, p) if p else h for h, p in self.hotes)

    def texte_recherche(self):
        morceaux = [self.nom, self.ns, self.chemin_vault(), self.libelle_moteur, self.hotes_texte(), self.base]
        morceaux += [c.libelle() for c in self.comptes]
        return " ".join(m for m in morceaux if m).lower()


class ResultatNs:
    def __init__(self, ns):
        self.ns = ns
        self.vault = None               # Vault d'où vient le namespace
        self.vid = ""                   # "" = Vault de la connexion, sinon adresse d'un autre Vault
        self.bases = []
        self.notes = []
        self.refuse = False
        self.secrets_lus = 0
        self.tronque = False


# ----------------------------------------------------------------------
# Lecture des chaînes de connexion (URL, JDBC, Oracle, ADO.NET…)
# ----------------------------------------------------------------------

_SCHEMAS = {"postgres": "postgres", "postgresql": "postgres", "pgsql": "postgres",
            "mongodb": "mongo", "mongodb+srv": "mongo",
            "sqlserver": "mssql", "mssql": "mssql", "mssql+pymssql": "mssql",
            "oracle": "oracle", "oracle+oracledb": "oracle", "oracle+cx_oracle": "oracle",
            "elasticsearch": "elastic", "opensearch": "elastic", "es": "elastic",
            "postgresql+psycopg": "postgres", "postgresql+psycopg2": "postgres",
            "redis": "redis", "rediss": "redis", "valkey": "redis", "valkeys": "redis"}

_RE_SCHEMA = re.compile(r"^\s*(?:jdbc:)?([a-z][a-z0-9+_]*)(?::thin)?(?::@|://|:)", re.I)
_RE_GABARIT = re.compile(r"\{\{\s*[^}]*\}\}")


def _sans_gabarit(valeur):
    """{{username}} / {{password}} (gabarits de Vault) -> valeur absente."""
    v = urllib.parse.unquote(valeur or "")
    return "" if (not v or _RE_GABARIT.search(v)) else v


def devine_moteur(texte):
    t = " %s " % re.sub(r"[^a-z0-9+]+", " ", str(texte or "").lower())
    if re.search(r" (postgres|postgresql|pgsql|pg|psql|postgre|pgbouncer)", t):
        return "postgres"
    if re.search(r" (mongo|mongodb|mgo)", t):
        return "mongo"
    if re.search(r" (elastic|elasticsearch|opensearch|es|kibana)( |\d)", t):
        return "elastic"
    if re.search(r" (oracle|ora|orcl|oradb)( |\d)", t):
        return "oracle"
    if re.search(r" (mssql|sqlserver|sql server|sqlsrv|tsql)", t):
        return "mssql"
    if re.search(r" (redis|rediss|valkey|keydb)", t):
        return "redis"
    return ""


def moteur_du_plugin(plugin):
    p = (plugin or "").lower()
    if "mongodbatlas" in p:
        return "inconnu", _t("MongoDB Atlas (non pris en charge)")
    for cle, moteur in (("redis", "redis"), ("valkey", "redis"), ("postgres", "postgres"), ("redshift", "postgres"),
                        ("mongo", "mongo"),
                        ("elastic", "elastic"), ("opensearch", "elastic"), ("oracle", "oracle"),
                        ("mssql", "mssql"), ("sqlserver", "mssql")):
        if cle in p:
            return moteur, NOMS_MOTEURS[moteur]
    nom = re.sub(r"-database-plugin.*$", "", p) or "?"
    return "inconnu", _t("%s (non pris en charge)") % nom


def _hotes(texte, port_defaut):
    hotes = []
    for morceau in str(texte or "").split(","):
        m = morceau.strip()
        if not m:
            continue
        if m.startswith("["):
            fin = m.find("]")
            h, reste = m[1:fin], m[fin + 1:]
            p = reste[1:] if reste.startswith(":") else ""
        elif m.count(":") == 1:
            h, p = m.split(":")
        else:
            h, p = m, ""
        try:
            port = int(p) if p else port_defaut
        except ValueError:
            port = port_defaut
        hotes.append((h.strip(), port))
    return hotes


def _options_requete(texte):
    opts = {}
    for k, v in urllib.parse.parse_qsl(texte or "", keep_blank_values=True):
        opts[k.lower()] = v
    return opts


def _decouper_proprietes(texte):
    """Coupe « a=1;b={x;y};c='z;t' » aux « ; » qui ne sont pas dans une valeur entre {} ou guillemets."""
    t = str(texte or "")
    morceaux, courant, attente, i = [], [], "", 0
    while i < len(t):
        c = t[i]
        if attente:
            courant.append(c)
            if c == attente:
                if i + 1 < len(t) and t[i + 1] == attente:      # doublé : caractère échappé
                    courant.append(t[i + 1])
                    i += 2
                    continue
                attente = ""
        elif c == ";":
            morceaux.append("".join(courant))
            courant = []
        else:
            if c in "{'\"" and "".join(courant).rstrip().endswith("=") and not t.startswith("{{", i):
                attente = "}" if c == "{" else c
            courant.append(c)
        i += 1
    morceaux.append("".join(courant))
    return morceaux


def _proprietes(texte):
    """« a=1;b=2 » (ADO.NET, ODBC, JDBC SQL Server) -> {a: 1, b: 2} (clés en minuscules). Les valeurs
    entre {} ou guillemets peuvent contenir « ; » ; les gabarits {{…}} de Vault restent tels quels."""
    props = {}
    for morceau in _decouper_proprietes(texte):
        if "=" in morceau:
            k, v = morceau.split("=", 1)
            v = v.strip()
            if not _RE_GABARIT.match(v) and len(v) >= 2:
                if v[0] == "{" and v[-1] == "}":
                    v = v[1:-1].replace("}}", "}")
                elif v[0] in "'\"" and v[-1] == v[0]:
                    v = v[1:-1].replace(v[0] * 2, v[0])
            props[k.strip().lower()] = v
    return props


def _proprietes_ado(texte):
    """Propriétés d'une chaîne ADO.NET / ODBC / Npgsql / ODP.NET, ou None si ce n'en est pas une."""
    t = str(texte or "")
    if ";" not in t or not re.match(r"^\s*[A-Za-z][A-Za-z0-9 _]*\s*=", t):
        return None
    p = _proprietes(t)
    if any(p.get(k) for k in ("server", "data source", "address", "addr")):
        return p
    if p.get("host") and ("database" in p or "username" in p or "port" in p):
        return p
    if p.get("dbq") and "oracle" in (p.get("driver") or "").lower():
        return p
    return None


_SSLMODES_NPGSQL = {"verifyfull": "verify-full", "verifyca": "verify-ca", "disable": "disable", "allow": "allow",
                    "prefer": "prefer", "require": "require", "verify-full": "verify-full", "verify-ca": "verify-ca"}


def _vrai(valeur):
    return str(valeur or "").strip().lower() in ("true", "1", "yes", "oui", "on", "required", "require",
                                                  "mandatory", "strict")


def _serveur_mssql(texte, port="", instance=""):
    """Adresse SQL Server -> (hôte, port, instance). Formes lues : « hote », « hote:port », « hote,port »,
    « hote\\instance », « hote\\instance:port », « hote\\instance,port », « tcp:hote,port ». Un port écrit
    l'emporte sur l'instance (comme les pilotes JDBC et ADO.NET) ; port 0 = instance nommée sans port,
    à trouver par SQL Browser (UDP 1434)."""
    s = re.sub(r"^\s*tcp:", "", str(texte or ""), flags=re.I).strip()
    p = str(port or "").strip()
    inst = str(instance or "").strip()
    if "," in s:
        s, p2 = s.split(",", 1)
        p = p2.strip() or p
    if "\\" in s:
        s, inst2 = s.split("\\", 1)
        if ":" in inst2:
            inst2, p2 = inst2.split(":", 1)
            p = p2.strip() or p
        inst = inst2.strip() or inst
    elif s.count(":") == 1:
        s, p2 = s.split(":")
        p = p2.strip() or p
    try:
        num = int(p) if p else 0
    except ValueError:
        num = 0
    if not num and not inst:
        num = 1433
    return s.strip(), num, inst


def _fin_parentheses(texte, debut):
    """Position qui suit la parenthèse fermante du groupe ouvert en « debut » (len(texte) si non fermé)."""
    profondeur = 0
    for i in range(debut, len(texte)):
        if texte[i] == "(":
            profondeur += 1
        elif texte[i] == ")":
            profondeur -= 1
            if profondeur == 0:
                return i + 1
    return len(texte)


def _descripteur_oracle(texte):
    hotes =[(h, int(p)) for h, p in re.findall(r"\(\s*HOST\s*=\s*([^)\s]+)\s*\)\s*\(\s*PORT\s*=\s*(\d+)",
                                                texte, re.I)]
    if not hotes:
        hotes = [(h, 1521) for h in re.findall(r"\(\s*HOST\s*=\s*([^)\s]+)", texte, re.I)]
    service = re.search(r"\(\s*SERVICE_NAME\s*=\s*([^)\s]+)", texte, re.I)
    sid = re.search(r"\(\s*SID\s*=\s*([^)\s]+)", texte, re.I)
    tcps = re.search(r"PROTOCOL\s*=\s*TCPS", texte, re.I)
    return {"moteur": "oracle", "hotes": hotes, "base": service.group(1) if service else "",
            "sid": sid.group(1) if sid else "", "descripteur": texte.strip(),
            "options": {"protocol": "tcps"} if tcps else {}}


def _oracle_simple(texte):
    """host:port/service, host:port:SID, //host:port/service, tcps://host:port/service."""
    t = texte.strip()
    opts = {}
    m = re.match(r"^(tcps?)://", t, re.I)
    if m:
        if m.group(1).lower() == "tcps":
            opts["protocol"] = "tcps"
        t = t[m.end():]
    t = t.lstrip("/")
    m = re.match(r"^([^:/\s]+)(?::(\d+))?(?:/([^?\s:]+)(?::[^?\s]*)?|:([A-Za-z0-9_$#]+))?(?:\?(.*))?$", t)
    if not m:
        return None
    port = int(m.group(2)) if m.group(2) else 1521
    if m.group(5):
        opts.update(_options_requete(m.group(5)))
    return {"moteur": "oracle", "hotes": [(m.group(1), port)], "base": m.group(3) or "",
            "sid": m.group(4) or "", "options": opts}


_OPTIONS_UTILISATEUR = ("user", "username", "user id", "userid", "uid", "login")
_OPTIONS_MDP = ("password", "pwd", "pass", "passwd", "secret")


def analyser_chaine(texte, indice=""):
    """Décortique une chaîne de connexion. Renvoie un dict ou None si ce n'est pas une base connue.

    Clés : moteur, hotes, base, sid, options, utilisateur, mdp, descripteur, url_es, srv.
    Un utilisateur ou un mot de passe écrit dans les options (?password=…, ;password=…) en est retiré : il
    ne doit jamais s'afficher dans les options ni dans la chaîne montrée."""
    res = _analyser_chaine(texte, indice)
    if res:
        opts = res.get("options") or {}
        for k in list(opts):
            if k in _OPTIONS_UTILISATEUR or k in _OPTIONS_MDP:
                valeur = _sans_gabarit(opts.pop(k))          # toujours retiré des options
                champ = "utilisateur" if k in _OPTIONS_UTILISATEUR else "mdp"
                res[champ] = res[champ] or valeur
    return res


def _analyser_chaine(texte, indice=""):
    t = str(texte or "").strip()
    if not t or len(t) > 4000:
        return None
    res = {"moteur": "", "hotes": [], "base": "", "sid": "", "options": {}, "utilisateur": "", "mdp": "",
           "descripteur": "", "url_es": "", "srv": False}
    bas = t.lower()

    # Oracle : descripteur complet, précédé de user/pass@, de jdbc:oracle:thin:@ ou de « Data Source= »
    # (ODP.NET : « User Id=…;Password=…;Data Source=(DESCRIPTION=…) »)
    if "(description" in bas or "(address" in bas:
        debut = bas.find("(description")
        if debut < 0:
            debut = bas.find("(address")
        fin = _fin_parentheses(t, debut)
        avant, apres = t[:debut], t[fin:]
        m = re.search(r"([^/\s@;=]+)/([^@\s;]*)@\s*$", avant)
        if m:
            res["utilisateur"], res["mdp"] = _sans_gabarit(m.group(1)), _sans_gabarit(m.group(2))
        res.update(_descripteur_oracle(t[debut:fin]))
        props = _proprietes(avant + ";" + apres)
        res["utilisateur"] = res["utilisateur"] or _sans_gabarit(props.get("user id") or props.get("uid") or "")
        res["mdp"] = res["mdp"] or _sans_gabarit(props.get("password") or props.get("pwd") or "")
        return res

    # JDBC
    if bas.startswith("jdbc:"):
        reste = t[5:]
        rb = reste.lower()
        if rb.startswith("oracle:"):
            apres = reste.split("@", 1)[1] if "@" in reste else ""
            d = _oracle_simple(apres)
            if d:
                res.update(d)
                return res
            return None
        if rb.startswith("sqlserver://"):
            # jdbc:sqlserver://hote[\instance][:port];databaseName=…;instanceName=…;portNumber=…
            corps = reste[len("sqlserver://"):]
            hote_part, _, props = corps.partition(";")
            p = _proprietes(props)
            h, port, instance = _serveur_mssql(hote_part or p.get("servername") or p.get("server") or "",
                                               p.get("portnumber") or p.get("port") or "",
                                               p.get("instancename") or "")
            for k in ("servername", "server", "portnumber", "port", "instancename"):
                p.pop(k, None)
            res.update({"moteur": "mssql", "hotes": [(h, port)] if h else [],
                        "base": p.get("databasename") or p.get("database") or "",
                        "utilisateur": _sans_gabarit(p.get("user") or p.get("username") or ""),
                        "mdp": _sans_gabarit(p.get("password") or ""), "options": p})
            if instance:
                res["options"]["instance"] = instance
            return res
        t, bas = reste, rb

    # Oracle « user/pass@hote:port/service » ou « hote:port/service »
    m = re.match(r"^([^/\s@:]+)/([^@\s]*)@(.+)$", t)
    if m and "://" not in t:
        d = _oracle_simple(m.group(3))
        if d:
            res.update(d)
            res["utilisateur"], res["mdp"] = _sans_gabarit(m.group(1)), _sans_gabarit(m.group(2))
            return res

    # ADO.NET, ODBC, Npgsql, ODP.NET : Server=…;Database=…;User Id=…;Password=…
    p = _proprietes_ado(t)
    if p is not None:
        serveur = p.get("server") or p.get("data source") or p.get("address") or p.get("addr") or ""
        pilote_ado = ("%s %s" % (p.get("driver") or "", p.get("provider") or "")).lower()
        utilisateur = _sans_gabarit(p.get("user id") or p.get("uid") or p.get("username") or p.get("user") or "")
        mdp = _sans_gabarit(p.get("password") or p.get("pwd") or "")
        if "oracle" in pilote_ado or ("/" in serveur and "\\" not in serveur):
            # ODP.NET « Data Source=hote:1521/service », ODBC Oracle « Dbq=… »
            d = _oracle_simple(serveur or p.get("dbq") or "")
            if not d:
                return None
            res.update(d)
            res["utilisateur"], res["mdp"] = utilisateur, mdp
            return res
        if (p.get("host") and not serveur) or "postgres" in pilote_ado or "npgsql" in pilote_ado:
            port = str(p.get("port") or "")
            hotes = _hotes(p.get("host") or serveur, int(port) if port.isdigit() else 5432)
            mode = (p.get("ssl mode") or p.get("sslmode") or "").lower().replace(" ", "")
            res.update({"moteur": "postgres", "hotes": hotes, "base": p.get("database") or "",
                        "utilisateur": utilisateur, "mdp": mdp,
                        "options": {"sslmode": _SSLMODES_NPGSQL.get(mode, mode)} if mode else {}})
            return res
        h, port, instance = _serveur_mssql(serveur, p.get("port") or "")
        res.update({"moteur": "mssql", "hotes": [(h, port)] if h else [],
                    "base": p.get("database") or p.get("initial catalog") or "",
                    "utilisateur": utilisateur, "mdp": mdp,
                    "options": {k: v for k, v in p.items() if k in ("encrypt", "trustservercertificate",
                                                                    "applicationintent")}})
        if instance:
            res["options"]["instance"] = instance
        return res

    # URL : schema://[user[:pass]@]hote[:port][,hote2…][/base][?options]
    m = re.match(r"^([a-z][a-z0-9+_.-]*)://(.*)$", t, re.I)
    if not m:
        return None
    schema, reste = m.group(1).lower(), m.group(2)
    if schema in ("tcp", "tcps") and (indice == "oracle" or re.search(r":(1521|1522|2484)\b", reste)):
        d = _oracle_simple(t)                       # Easy Connect Oracle : tcps://hote:2484/service
        if d:
            res.update(d)
            return res
    moteur = _SCHEMAS.get(schema, "")
    if schema in ("http", "https"):
        moteur = "elastic" if (indice == "elastic" or re.search(r":(9200|9243)\b", reste)
                               or devine_moteur(reste.split("/")[0].split("@")[-1]) == "elastic") else ""
    if not moteur:
        return None
    requete = ""
    if "?" in reste:
        reste, requete = reste.split("?", 1)
    if "@" in reste:
        auth, reste = reste.rsplit("@", 1)
        if ":" in auth:
            u, pw = auth.split(":", 1)
        else:
            u, pw = auth, ""
        res["utilisateur"], res["mdp"] = _sans_gabarit(u), _sans_gabarit(pw)
    hote_part, _, chemin = reste.partition("/")
    if moteur == "mssql" and ";" in hote_part:
        hote_part, _, props = hote_part.partition(";")
        res["options"].update(_proprietes(props))
    res["moteur"] = moteur
    res["options"].update(_options_requete(requete))
    chemin = urllib.parse.unquote(chemin.strip("/"))
    if moteur == "mssql":
        # sqlserver://hote[:port][/instance]?database=… (format go-mssqldb, celui de Vault) ;
        # mssql://hote[:port]/base (SQLAlchemy). hote\instance[:port] est lu aussi.
        h, port, instance = _serveur_mssql(urllib.parse.unquote(hote_part), "",
                                           res["options"].pop("instance", "") or "")
        port_ecrit = bool(re.search(r"[:,]\s*\d+\s*$", hote_part))
        nom_base = res["options"].get("database") or res["options"].get("databasename") or ""
        if schema == "sqlserver" and chemin and not instance and (nom_base or not port_ecrit):
            instance, chemin = chemin, ""
            if not port_ecrit:
                port = 0
        res["hotes"] = [(h, port)] if h else []
        if instance:
            res["options"]["instance"] = instance
    else:
        res["hotes"] = _hotes(hote_part, PORTS_DEFAUT.get(moteur, 0) if schema != "mongodb+srv" else 0)
    if moteur == "elastic":
        h0 = hote_part.split(",")[0]
        port = res["hotes"][0][1] if res["hotes"] else 9200
        sch = schema if schema in ("http", "https") else "https"
        if ":" not in h0.split("]")[-1]:
            h0 = "%s:%d" % (h0, port)
        res["url_es"] = "%s://%s%s" % (sch, h0, ("/" + chemin) if chemin else "")
    elif moteur == "oracle":
        # oracle://hote:1521/service, ou ?service_name=… / ?sid=… (SQLAlchemy), ?protocol=tcps
        o = res["options"]
        res["base"] = chemin or o.pop("service_name", "") or ""
        sid = o.pop("sid", "") or ""
        res["sid"] = "" if res["base"] else sid
        if (o.get("protocol") or "").lower() == "tcps" or _vrai(o.get("ssl")) or _vrai(o.get("tls")):
            o["protocol"] = "tcps"
    elif moteur == "mssql":
        res["base"] = chemin or res["options"].get("database") or res["options"].get("databasename") or ""
    elif moteur == "redis":
        # redis://[utilisateur:mot de passe@]hote:6379/2 ; rediss:// (TLS) ; ?db=2
        o = res["options"]
        numero = chemin or o.pop("db", "") or ""
        res["base"] = numero if numero.isdigit() else ""
        if schema in ("rediss", "valkeys") or _vrai(o.get("ssl")) or _vrai(o.get("tls")):
            o["tls"] = "true"
        o.pop("ssl", None)
        if res["mdp"] and not res["utilisateur"]:
            res["utilisateur"] = "default"          # « redis://:motdepasse@hote » : compte par défaut de Redis
    else:
        res["base"] = chemin
    if schema == "mongodb+srv":
        res["srv"] = True
    return res


def ressemble_connexion(valeur):
    if not isinstance(valeur, str):
        return False
    v = valeur.strip()
    if not v or len(v) > 4000 or "\n" in v.strip():
        return False
    if _RE_SCHEMA.match(v) and (v.lower().startswith("jdbc:") or "://" in v):
        return True
    bas = v.lower()
    if "(description" in bas:
        return True
    if _proprietes_ado(v) is not None:
        return True
    if re.match(r"^[^/\s@:]+/[^@\s]*@[\w.-]+(:\d+)?[/:][\w.$#]+$", v):
        return True
    return False


# ----------------------------------------------------------------------
# Secrets KV : bases et comptes décrits par des champs
# ----------------------------------------------------------------------

_CLES_TYPE = ("type", "engine", "dbtype", "db_type", "database_type", "dbms", "sgbd", "driver", "kind",
              "technology", "techno", "db_engine", "provider", "moteur")
_CLES_HOTE = ("host", "hostname", "server", "address", "endpoint", "db_host", "dbhost", "database_host",
              "hote", "serveur", "url_host")
_CLES_PORT = ("port", "db_port", "dbport", "database_port")
_CLES_BASE = ("database", "dbname", "db", "db_name", "database_name", "base", "schema", "catalog")
_CLES_SERVICE = ("service_name", "service", "servicename", "oracle_service")
_CLES_SID = ("sid", "oracle_sid")
_RE_UTIL = re.compile(r"^(.*?)[_.\-]?(username|user_name|userid|user_id|user|login|uid|utilisateur|compte|"
                      r"account)$", re.I)
_RE_MDP = re.compile(r"^(.*?)[_.\-]?(password|passwd|pass|pwd|mot_de_passe|motdepasse|mdp|secret)$", re.I)


def _aplatir_secret(data, prefixe="", profondeur=0):
    plat = {}
    if not isinstance(data, dict):
        return plat
    for k, v in data.items():
        cle = ("%s.%s" % (prefixe, k)) if prefixe else str(k)
        if isinstance(v, dict) and profondeur < 2:
            plat.update(_aplatir_secret(v, cle, profondeur + 1))
        else:
            plat[cle] = v
    return plat


def _premier(plat_bas, cles):
    for c in cles:
        v = plat_bas.get(c)
        if v not in (None, "") and not isinstance(v, (dict, list)):
            return str(v)
    return ""


# ----------------------------------------------------------------------
# Certificats d'autorité des bases (publics) : dans Vault ou dans un fichier
# ----------------------------------------------------------------------

_RE_PEM = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
_RE_CLE_CERT = re.compile(r"(cert|crt|pem|(^|[_.\-])ca($|[_.\-])|^ca|ca$|tls|ssl|root)", re.I)
_RE_CLE_PRIVEE = re.compile(r"(key|cle|private|privee|secret|pass|pwd|token)", re.I)


def _pem_valide(pem):
    try:
        ssl.PEM_cert_to_DER_cert(pem)
        return True
    except Exception:
        return False


def extraire_certificats(valeur, base64_ok=True):
    """Certificats publics contenus dans une valeur : blocs PEM, ou base64 d'un PEM
    (ca_certificate_base64 d'IBM Cloud Databases…). Les clés privées ne sont jamais retenues."""
    if not isinstance(valeur, str) or len(valeur) > 500000:
        return []
    v = valeur.replace("\\n", "\n")
    trouves = [p for p in _RE_PEM.findall(v) if _pem_valide(p)]
    if trouves or not base64_ok:
        return trouves
    brut = re.sub(r"\s+", "", v)
    if len(brut) < 200 or not re.match(r"^[A-Za-z0-9+/=_\-]+$", brut):
        return []
    try:
        texte = base64.b64decode(brut.replace("-", "+").replace("_", "/") + "=" * (-len(brut) % 4)).decode(
            "ascii", "ignore")
    except Exception:
        return []
    return [p for p in _RE_PEM.findall(texte) if _pem_valide(p)]


def certificats_du_secret(data, cle="", profondeur=0, trouves=None):
    """[(champ, pem)] : certificats d'autorité trouvés dans un secret ou une configuration Vault."""
    trouves = [] if trouves is None else trouves
    if profondeur > 6 or len(trouves) > 20:
        return trouves
    if isinstance(data, dict):
        for k, v in data.items():
            certificats_du_secret(v, ("%s.%s" % (cle, k)) if cle else str(k), profondeur + 1, trouves)
    elif isinstance(data, list):
        for i, v in enumerate(data[:50]):
            certificats_du_secret(v, "%s[%d]" % (cle, i), profondeur + 1, trouves)
    elif isinstance(data, str):
        feuille = re.sub(r"\[\d+\]$", "", cle.split(".")[-1])
        if "-----BEGIN CERTIFICATE-----" in data:
            pems = extraire_certificats(data, base64_ok=False)
        elif _RE_CLE_CERT.search(feuille) and not _RE_CLE_PRIVEE.search(feuille):
            pems = extraire_certificats(data)
        else:
            pems = []
        connus = set(p for _c, p in trouves)
        for p in pems:
            if p not in connus:
                trouves.append((cle, p))
                connus.add(p)
    return trouves


def appliquer_certificats(base, data, origine):
    trouves = certificats_du_secret(data)
    if trouves:
        base.ca_pem = "\n".join(p for _c, p in trouves) + "\n"
        champs = sorted(set(c for c, _p in trouves))
        base.ca_source = _t("%s, champ%s « %s »") % (origine, "s" if len(champs) > 1 else "", _t(" », « ").join(champs))


TAILLE_CERTIFICAT_MAX = 2000000


def certificats_depuis_octets(brut, libelle):
    """Certificats publics (PEM) d'un contenu PEM, DER ou base64 d'un PEM. Une clé privée éventuelle n'est
    jamais retenue. ValueError s'il n'y a aucun certificat."""
    texte = brut.decode("ascii", "ignore")
    pems = extraire_certificats(texte)
    if not pems and brut[:1] == b"\x30":
        try:
            pem = ssl.DER_cert_to_PEM_cert(brut)
            if _pem_valide(pem):
                pems = [pem]
        except Exception:
            pems = []
    if not pems:
        raise ValueError(_t("Aucun certificat dans %s (formats acceptés : PEM, DER, base64).") % libelle)
    return "\n".join(pems) + "\n"


def lire_certificats_fichier(chemin):
    """Certificats publics d'un fichier .pem / .crt / .cer (PEM, DER, ou base64 d'un PEM).
    ValueError si le fichier n'en contient aucun."""
    chemin = os.path.expanduser(chemin)
    if not fichier_ordinaire(chemin):
        raise ValueError(_t("Fichier de certificat introuvable, ou pas un fichier ordinaire : %s") % chemin_court(chemin))
    try:
        with open(chemin, "rb") as f:
            brut = f.read(TAILLE_CERTIFICAT_MAX)
    except OSError as e:
        raise ValueError(_t("Fichier de certificat illisible (%s) : %s") % (chemin_court(chemin), e.strerror or e))
    return certificats_depuis_octets(brut, chemin_court(chemin))


# Certificats rangés à côté du script, jamais servis par le site web :
#   cert/global.pem                    commun à toutes les bases (déposé à la main, pas modifiable dans la page)
#   cert/<namespace>/<base>.pem        propre à une base, déposé depuis sa fiche, rechargé à chaque connexion
DOSSIER_CERTIFICATS = "cert"
FICHIER_CERTIFICAT_COMMUN = "global.pem"


def dossier_certificats():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), DOSSIER_CERTIFICATS)


def chemin_certificat_commun():
    return os.path.join(dossier_certificats(), FICHIER_CERTIFICAT_COMMUN)


def certificat_bases_utilise(reglages=None):
    """(chemin, origine) du certificat d'autorité commun à toutes les bases : cert/global.pem à côté du script
    (« global »), sinon ("", "")."""
    chemin = chemin_certificat_commun()
    if os.path.lexists(chemin):
        return chemin, "global"
    return "", ""


def certificat_commun(reglages=None):
    """Certificat(s) d'autorité commun(s) à toutes les bases (le même partout chez IBM Cloud Databases).
    "" s'il n'y en a pas ; ErreurOutil s'il est illisible."""
    chemin, _origine = certificat_bases_utilise(reglages)
    if not chemin:
        return ""
    try:
        return lire_certificats_fichier(chemin)
    except ValueError as e:
        raise ErreurOutil(_t("%s\nRemplacez %s/%s (à côté du script) par le certificat d'autorité des bases au format "
                          "PEM, ou retirez-le.") % (e, DOSSIER_CERTIFICATS, FICHIER_CERTIFICAT_COMMUN))


_NOMS_RESERVES_WINDOWS = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {"%s%d" % (p, i) for p in ("COM", "LPT")
                                                                           for i in range(10)}


def _segment_certificat(texte):
    """Morceau de chemin sûr : lettres, chiffres, . _ - (ni « .. », ni chemin caché, ni nom réservé de Windows
    comme CON ou NUL, même suivi d'une extension)."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(texte or "")).strip("._")[:120] or "_"
    if s.split(".")[0].upper() in _NOMS_RESERVES_WINDOWS:
        s = "_" + s
    return s


def certificat_de_la_base(base):
    """(chemin, chemin affiché) de cert/<namespace>/<base>.pem ; ("", "") pour une connexion manuelle.
    ErreurOutil si un lien symbolique ferait sortir le chemin du dossier cert/."""
    if base is None or base.source == "manuel" or not base.nom:
        return "", ""
    morceaux = [_segment_certificat(m) for m in norm_ns(base.ns).split("/") if m] or ["_racine"]
    morceaux.append(_segment_certificat(base.nom) + ".pem")
    racine = os.path.realpath(dossier_certificats())
    chemin = os.path.join(racine, *morceaux)
    if not os.path.realpath(os.path.dirname(chemin)).startswith(racine + os.sep):
        raise ErreurOutil(_t("Dossier de certificats refusé (lien symbolique hors de %s/) : %s")
                          % (DOSSIER_CERTIFICATS, "/".join(morceaux[:-1])))
    return chemin, "%s/%s" % (DOSSIER_CERTIFICATS, "/".join(morceaux))


# ----------------------------------------------------------------------
# Journal d'audit de l'écriture : dbaasexplorer.log à côté du script, une ligne JSON par événement
# ----------------------------------------------------------------------
# Inscrit, avec l'identité Vault, le namespace et le compte de la base : ouverture et fermeture de chaque
# connexion, type de CHAQUE requête (lecture comprise) et son issue, requêtes refusées en lecture seule,
# déverrouillage de l'écriture, COMMIT, ROLLBACK, retour en lecture seule.
# Si le journal ne peut pas être écrit : pas de connexion, pas de requête, pas de déverrouillage, pas de COMMIT.
# Jamais de mot de passe ni de jeton, ni le texte des requêtes (seulement leur type).

FICHIER_JOURNAL = "dbaasexplorer.log"
_VERROU_JOURNAL = threading.Lock()


def chemin_journal():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), FICHIER_JOURNAL)


def _message_journal(chemin, raison):
    return (_t("Journal d'audit impossible à écrire : %s\n(%s)\n\nRien n'est lancé : chaque connexion, chaque requête "
            "(lecture comprise) et chaque déverrouillage de l'écriture doivent y être inscrits.")
            % (chemin_court(chemin), raison))


def journaliser(evenement, champs):
    """Ajoute une ligne JSON au journal d'audit. ErreurOutil si c'est impossible : l'appelant refuse
    alors l'action. Fichier ordinaire seulement (pas de lien symbolique, pas de tube), droits 600."""
    ligne = {"date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "evenement": evenement}
    ligne.update(champs)
    ligne["outil"] = "%s %s" % (APP_NAME, VERSION)
    donnees = (json.dumps(ligne, ensure_ascii=False, default=str) + "\n").encode("utf-8")
    chemin = chemin_journal()
    drapeaux = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    with _VERROU_JOURNAL:
        try:
            fd = os.open(chemin, drapeaux, 0o600)
        except OSError as e:
            raise ErreurOutil(_message_journal(chemin, e.strerror or e))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ErreurOutil(_message_journal(chemin, _t("ce n'est pas un fichier ordinaire")))
            if hasattr(os, "fchmod") and st.st_mode & 0o077:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            reste = memoryview(donnees)
            while reste:
                reste = reste[os.write(fd, reste):]
            try:
                os.fsync(fd)
            except OSError:
                pass
        except OSError as e:
            raise ErreurOutil(_message_journal(chemin, e.strerror or e))
        finally:
            os.close(fd)


def identite_vault(vault):
    """Qui est connecté à Vault, d'après auth/token/lookup-self (lu à la connexion, sinon maintenant).
    uid : identifiant de connexion (meta username/uid/email…), à défaut le nom d'affichage du jeton.
    ErreurOutil si l'identité est inconnue : sans elle, l'écriture n'est pas déverrouillée."""
    info = getattr(vault, "info_jeton", None) if vault is not None else None
    if not isinstance(info, dict) or not info:
        if vault is None:
            raise ErreurOutil(_t("Identité Vault inconnue : l'écriture reste verrouillée."))
        try:
            info = vault.jeton()
        except Exception as e:
            raise ErreurOutil(_t("Impossible de lire votre identité Vault (auth/token/lookup-self) :\n%s\n\nL'écriture "
                              "reste verrouillée : le journal d'audit doit dire qui l'autorise.") % message_erreur(e))
        try:
            vault.info_jeton = info
        except Exception:
            pass
    meta = info.get("meta") if isinstance(info.get("meta"), dict) else {}
    uid = ""
    for k in ("username", "uid", "user", "preferred_username", "email", "upn", "name"):
        v = meta.get(k)
        if isinstance(v, str) and v.strip():
            uid = v.strip()
            break
    nom = str(info.get("display_name") or "").strip()
    uid = uid or nom
    if not uid:
        raise ErreurOutil(_t("Vault ne donne ni identifiant ni nom pour ce jeton : l'écriture reste verrouillée "
                          "(le journal d'audit doit dire qui l'autorise)."))
    morceaux = str(info.get("path") or "").split("/")
    auth = "/".join(morceaux[:2]) if len(morceaux) >= 2 and morceaux[0] == "auth" else ""
    return {"uid": uid[:200], "display_name": nom[:200], "entity_id": str(info.get("entity_id") or "")[:80],
            "auth": auth[:120]}


_OBJETS_SQL = {"table", "view", "index", "schema", "database", "user", "role", "login", "procedure", "proc",
               "function", "trigger", "sequence", "package", "type", "synonym", "tablespace", "extension",
               "policy", "materialized", "column"}
_MODIFICATEURS_SQL = {"or", "replace", "global", "local", "temporary", "temp", "unique", "public", "if", "not",
                      "exists", "clustered", "nonclustered", "unlogged", "editionable", "noneditionable", "force",
                      "recursive", "private"}


def type_instruction_sql(instruction, dialecte):
    """SELECT, INSERT, UPDATE, DELETE, MERGE, CREATE TABLE, DROP INDEX, PL/SQL (UPDATE)… d'une instruction."""
    mots = re.findall(r"[a-z_][a-z0-9_$#]*", code_sql(instruction, dialecte).lower())
    if not mots:
        return "?"
    v = mots[0]
    dml = [m for m in mots if m in ("insert", "update", "delete", "merge")]
    if dialecte == "oracle" and v in ("begin", "declare"):
        vus = []
        for m in mots:
            if m in ("insert", "update", "delete", "merge", "commit", "rollback", "execute", "truncate", "drop",
                     "create", "alter", "grant", "revoke") and m.upper() not in vus:
                vus.append(m.upper())
        return "PL/SQL" + (" (%s)" % ", ".join(vus) if vus else "")
    if v == "with":
        return dml[0].upper() if dml else "SELECT"
    if v == "select" and "into" in mots and dialecte in ("mssql", "postgres"):
        return "SELECT INTO"
    if v in ("create", "alter", "drop"):
        for m in mots[1:6]:
            if m in _MODIFICATEURS_SQL:
                continue
            if m in _OBJETS_SQL:
                return "%s %s" % (v.upper(), "VIEW" if m == "materialized" else ("PROCEDURE" if m == "proc" else m.upper()))
            break
        return v.upper()
    if v == "execute":
        return "EXEC"
    return v.upper()


def _jetons_sql(texte, dialecte):
    """Jetons d'une instruction : (« mot », texte), (« nom », identifiant entre guillemets ou crochets),
    (« chaine », ""), (« sym », caractère). Commentaires et chaînes sautés."""
    jetons, i, n = [], 0, len(texte)
    while i < n:
        c = texte[i]
        if c.isspace():
            i += 1
        elif texte.startswith("--", i):
            fin = texte.find("\n", i)
            i = n if fin < 0 else fin
        elif texte.startswith("/*", i):
            fin = texte.find("*/", i + 2)
            i = n if fin < 0 else fin + 2
        elif c == "'" or (c in "NnEe" and texte.startswith("'", i + 1) and (i == 0 or not texte[i - 1].isalnum())):
            k = texte.index("'", i) + 1
            while k < n:
                if texte[k] == "'":
                    if k + 1 < n and texte[k + 1] == "'":
                        k += 2
                        continue
                    break
                k += 1
            jetons.append(("chaine", ""))
            i = k + 1
        elif c == '"' or (c == "[" and dialecte == "mssql") or (c == "`"):
            ferme = "]" if c == "[" else c
            k, morceaux = i + 1, []
            while k < n:
                if texte[k] == ferme:
                    if k + 1 < n and texte[k + 1] == ferme:
                        morceaux.append(ferme)
                        k += 2
                        continue
                    break
                morceaux.append(texte[k])
                k += 1
            jetons.append(("nom", "".join(morceaux)))
            i = k + 1
        elif c == "$" and dialecte == "postgres" and re.match(r"\$([A-Za-z_]\w*)?\$", texte[i:]):
            balise = re.match(r"\$([A-Za-z_]\w*)?\$", texte[i:]).group(0)
            fin = texte.find(balise, i + len(balise))
            jetons.append(("chaine", ""))
            i = n if fin < 0 else fin + len(balise)
        elif c.isalpha() or c in "_@#":
            m = re.match(r"[\w@#$]+", texte[i:])
            jetons.append(("mot", m.group(0)))
            i += len(m.group(0))
        elif c.isdigit():
            m = re.match(r"[\d.]+", texte[i:])
            jetons.append(("nombre", m.group(0)))
            i += len(m.group(0))
        else:
            jetons.append(("sym", c))
            i += 1
    return jetons


_MOTS_SQL = {"select", "from", "where", "group", "order", "by", "having", "limit", "offset", "fetch", "union",
             "intersect", "except", "minus", "join", "inner", "left", "right", "full", "outer", "cross", "natural",
             "on", "using", "set", "values", "into", "as", "with", "returning", "for", "update", "delete", "insert",
             "merge", "when", "then", "matched", "not", "and", "or", "lateral", "only", "table", "window", "connect",
             "start", "pivot", "unpivot", "partition", "sample", "tablesample", "default", "output", "option",
             "top", "nolock", "apply", "if", "exists", "cascade", "restrict", "purge", "go", "is", "null", "in",
             "outer", "all", "distinct", "case", "end", "else", "between", "like", "row", "rows", "first", "next",
             "only", "share", "nowait", "skip", "locked", "of", "do", "nothing", "conflict", "primary", "key",
             "references", "constraint", "check", "unique", "index", "view", "add", "column", "rename", "to",
             "modify", "drop", "alter", "create", "truncate", "materialized", "temporary", "temp", "global",
             "local", "unlogged", "replace", "or", "concurrently", "e", "n"}
_OBJETS_TABLE = {"table": "table", "view": "vue", "index": "index"}


def tables_sql(instruction, dialecte):
    """Tables (et vues) nommées dans une instruction SQL, dans l'ordre : FROM, JOIN, UPDATE, INSERT INTO,
    DELETE FROM, MERGE INTO / USING, TRUNCATE, CREATE / ALTER / DROP TABLE ou VIEW, CREATE INDEX … ON.
    Les noms de CTE (WITH x AS), les sous-requêtes, les fonctions et DUAL ne sont pas des tables."""
    j = _jetons_sql(instruction, dialecte)
    n = len(j)
    tables, cte = [], set()

    def est_nom(k):
        return k < n and (j[k][0] == "nom" or (j[k][0] == "mot" and j[k][1].lower() not in _MOTS_SQL
                                               and not j[k][1].startswith("@")))

    def lire_nom(k, fonction_possible=False):
        """(nom qualifié, position suivante) ou (None, k). Après FROM / JOIN, « nom( » est une fonction."""
        if not est_nom(k):
            return None, k
        morceaux = [j[k][1]]
        k += 1
        while k + 1 < n and j[k] == ("sym", ".") and (j[k + 1][0] in ("nom", "mot")):
            morceaux.append(j[k + 1][1])
            k += 2
        if fonction_possible and k < n and j[k] == ("sym", "("):   # generate_series(…), TABLE(…)
            return None, k
        return ".".join(morceaux), k

    def ajouter(nom):
        if nom and nom.lower() not in ("dual",) and nom not in tables:
            tables.append(nom)

    def sauter_alias(k):
        if k < n and j[k][0] == "mot" and j[k][1].lower() == "as":
            k += 1
            return k + 1 if k < n and j[k][0] in ("mot", "nom") else k
        if est_nom(k):
            return k + 1
        return k

    # noms des CTE
    for k in range(n - 2):
        if j[k][0] in ("mot", "nom") and j[k + 1][0] == "mot" and j[k + 1][1].lower() == "as" \
                and j[k + 2] == ("sym", "(") and k > 0 and (j[k - 1] == ("sym", ",")
                                                            or (j[k - 1][0] == "mot"
                                                                and j[k - 1][1].lower() in ("with", "recursive"))):
            cte.add(j[k][1].lower())
    premier = j[0][1].lower() if n and j[0][0] == "mot" else ""
    k = 0
    while k < n:
        t, v = j[k]
        m = v.lower() if t == "mot" else ""
        precedent = j[k - 1][1].lower() if k > 0 and j[k - 1][0] == "mot" else ""
        if m in ("from", "join", "using") or (m == "into" and precedent in ("insert", "merge", "replace")) \
                or (m == "into" and premier == "select" and dialecte in ("mssql", "postgres")):
            k += 1
            while k < n and j[k][0] == "mot" and j[k][1].lower() in ("only", "lateral"):
                k += 1
            while True:
                nom, k2 = lire_nom(k, fonction_possible=m != "into")
                if not nom:
                    break
                ajouter(nom)
                k = sauter_alias(k2) if m != "into" else k2
                if m == "from" and k < n and j[k] == ("sym", ","):
                    k += 1
                    continue
                break
            continue
        if m == "update" and precedent not in ("for", "do", "key", "on", "of"):
            k += 1
            if k < n and j[k][0] == "mot" and j[k][1].lower() == "only":
                k += 1
            if k < n and j[k][0] == "mot" and j[k][1].lower() == "top":   # UPDATE TOP (10) t
                k += 1
                if k < n and j[k] == ("sym", "("):
                    while k < n and j[k] != ("sym", ")"):
                        k += 1
                    k += 1
            nom, k = lire_nom(k)
            ajouter(nom)
            continue
        if m == "delete":
            k += 1
            if k < n and j[k][0] == "mot" and j[k][1].lower() == "from":
                continue                                    # traité par « from »
            nom, k = lire_nom(k)                            # Oracle : DELETE t WHERE …
            ajouter(nom)
            continue
        if m in ("truncate", "lock") or (m in ("create", "alter", "drop", "comment") and k == 0):
            k += 1
            while k < n and j[k][0] == "mot" and j[k][1].lower() in _MOTS_SQL - {"table", "view", "index", "on"}:
                if j[k][1].lower() in ("table", "view", "index"):
                    break
                k += 1
            objet = j[k][1].lower() if k < n and j[k][0] == "mot" else ""
            if m in ("truncate", "lock") or objet in ("table", "view"):
                if objet in ("table", "view"):
                    k += 1
                while True:
                    while k < n and j[k][0] == "mot" and j[k][1].lower() in ("if", "not", "exists", "only"):
                        k += 1
                    nom, k = lire_nom(k)
                    ajouter(nom)
                    if nom and m in ("truncate", "drop", "lock") and k < n and j[k] == ("sym", ","):
                        k += 1
                        continue
                    break
                continue
            if objet == "index":                            # CREATE INDEX i ON t
                while k < n and not (j[k][0] == "mot" and j[k][1].lower() == "on"):
                    k += 1
                nom, k = lire_nom(k + 1)
                ajouter(nom)
                continue
            if m == "comment" and objet == "on":
                k += 1
                if k < n and j[k][0] == "mot" and j[k][1].lower() in ("table", "column"):
                    genre = j[k][1].lower()
                    nom, k = lire_nom(k + 1)
                    if genre == "column" and nom and "." in nom:
                        nom = nom.rsplit(".", 1)[0]
                    ajouter(nom)
                continue
            continue
        k += 1
    return [x for x in tables if x.lower() not in cte][:30]


def tables_requete(instructions, dialecte):
    tables = []
    for s in instructions:
        for t in tables_sql(s, dialecte):
            if t not in tables:
                tables.append(t)
    return tables[:30]


def tables_mongo(cmd):
    if cmd.genre == "collection":
        return [cmd.collection]
    if cmd.genre == "db" and cmd.args and isinstance(cmd.args[0], dict) and cmd.args[0]:
        valeur = list(cmd.args[0].values())[0]
        if isinstance(valeur, str) and valeur and cmd.nom in ("runCommand", "adminCommand"):
            return [valeur]
    if cmd.genre == "db" and cmd.nom in ("createCollection", "createView") and cmd.args \
            and isinstance(cmd.args[0], str):
        return [cmd.args[0]]
    return []


def tables_es(chemin):
    premier = [m for m in chemin.split("?")[0].split("/") if m][:1]
    if not premier or premier[0].startswith("_"):
        return []
    return [urllib.parse.unquote(x) for x in premier[0].split(",") if x][:30]


def type_commande_mongo(cmd):
    if cmd.genre in ("show_dbs", "show_collections"):
        return cmd.genre.replace("_", " ")
    if cmd.genre == "use":
        return "use"
    if cmd.genre == "db":
        if cmd.nom in ("runCommand", "adminCommand") and cmd.args and isinstance(cmd.args[0], dict) and cmd.args[0]:
            return "%s(%s)" % (cmd.nom, list(cmd.args[0].keys())[0])
        return "db.%s" % cmd.nom
    op = cmd.op
    if op == "aggregate":
        texte = json.dumps(cmd.args, default=str)
        if '"$out"' in texte or '"$merge"' in texte:
            return "aggregate ($out/$merge)"
    return op


def type_requete_es(methode, chemin):
    morceaux = [m for m in chemin.split("?")[0].split("/") if m]
    points = [m for m in morceaux if m.startswith("_")]
    if points:
        return "%s %s" % (methode, points[-1])
    if not morceaux:
        return "%s /" % methode
    return "%s %s" % (methode, "index" if len(morceaux) == 1 else "document")


def comptes_du_secret(plat, ns, chemin):
    """Couples utilisateur / champ du mot de passe d'un secret (rapprochés par préfixe : app_user +
    app_password). La valeur du mot de passe n'est pas gardée : seulement le nom de son champ."""
    utilisateurs, mdps = {}, {}
    for k, v in plat.items():
        if v is None or isinstance(v, (dict, list)) or ressemble_connexion(v):
            continue
        feuille = k.split(".")[-1]
        prefixe_parent = ".".join(k.split(".")[:-1])
        m = _RE_MDP.match(feuille)
        if m:
            mdps[(prefixe_parent + "." + m.group(1).lower()).strip(".")] = k
            continue
        m = _RE_UTIL.match(feuille)
        if m and isinstance(v, (str, int)) and str(v).strip():
            utilisateurs[(prefixe_parent + "." + m.group(1).lower()).strip(".")] = (k, str(v).strip())
    comptes = []
    for prefixe, (cle, nom) in sorted(utilisateurs.items()):
        mdp = mdps.get(prefixe)
        if mdp is None and len(utilisateurs) == 1 and len(mdps) == 1:
            mdp = list(mdps.values())[0]
        details = _t("champ « %s »") % cle
        comptes.append(Compte(nom, nom, "kv", ns, chemin, details, cle_mdp=mdp or "", lisible=mdp is not None))
    return comptes


def bases_depuis_secret(ns, montage, chemin, data, v2=False):
    """Bases décrites par un secret KV (souvent une seule, parfois plusieurs URL). Aucun mot de passe n'est
    gardé : les comptes retiennent seulement le champ où le relire."""
    plat = _aplatir_secret(data)
    plat_bas = {k.lower().split(".")[-1]: v for k, v in plat.items()}
    type_explicite = devine_moteur(_premier(plat_bas, _CLES_TYPE))
    indice = type_explicite or devine_moteur(chemin)
    analyses = []
    for k, v in plat.items():
        if ressemble_connexion(v) and not _RE_MDP.match(k.split(".")[-1]):
            a = analyser_chaine(v, indice)
            if a and a["moteur"]:
                a["cle"] = k
                analyses.append(a)
    if not analyses:
        hote = _premier(plat_bas, _CLES_HOTE)
        port = _premier(plat_bas, _CLES_PORT)
        if hote and "://" in hote:
            a = analyser_chaine(hote, indice)
            if a and a["moteur"]:
                a["cle"] = next((k for k, v in plat.items() if k.lower().split(".")[-1] in _CLES_HOTE
                                 and str(v) == hote), "host")
                analyses.append(a)
        elif hote:
            moteur = indice
            if not moteur and port.isdigit():
                for m, p in PORTS_DEFAUT.items():
                    if int(port) == p:
                        moteur = m
            if moteur:
                p = int(port) if port.isdigit() else PORTS_DEFAUT.get(moteur, 0)
                hotes = _hotes(hote, p) if "," in hote else [(hote, p)]
                a = {"moteur": moteur, "hotes": hotes, "base": _premier(plat_bas, _CLES_BASE),
                     "sid": "", "options": {}, "utilisateur": "", "mdp": "", "descripteur": "", "url_es": "",
                     "srv": False, "cle": "host"}
                tls = _vrai(plat_bas.get("ssl") or plat_bas.get("tls") or plat_bas.get("encrypt"))
                if moteur == "oracle":
                    a["base"] = _premier(plat_bas, _CLES_SERVICE) or a["base"]
                    a["sid"] = _premier(plat_bas, _CLES_SID)
                    if tls or str(plat_bas.get("protocol") or "").lower() == "tcps":
                        a["options"]["protocol"] = "tcps"
                if moteur == "mssql":
                    # « hote\instance », champ instance, port : un port écrit l'emporte sur l'instance
                    h, pm, inst = _serveur_mssql(hote, port if port.isdigit() else "",
                                                 _premier(plat_bas, ("instance", "instance_name", "instancename")))
                    a["hotes"] = [(h, pm)]
                    if inst:
                        a["options"]["instance"] = inst
                    if tls:
                        a["options"]["encrypt"] = "true"
                if moteur == "elastic":
                    sch = ("http" if str(plat_bas.get("scheme") or plat_bas.get("protocol") or "").lower() == "http"
                           else "https")
                    a["url_es"] = "%s://%s:%d" % (sch, hote, p)
                if moteur == "redis" and not str(a["base"]).isdigit():
                    a["base"] = ""
                if tls:
                    a["options"]["tls"] = "true"
                analyses.append(a)
    if not analyses:
        return []
    comptes = comptes_du_secret(plat, ns, chemin)
    if not comptes and any(a["moteur"] == "redis" for a in analyses):
        champs = [k for k, v in plat.items() if _RE_MDP.match(k.split(".")[-1]) and v is not None
                  and not isinstance(v, (dict, list)) and not ressemble_connexion(v)]
        if len(champs) == 1:                        # Redis protégé par un mot de passe seul : compte « default »
            comptes = [Compte("default", "default", "kv", ns, chemin, _t("champ « %s » (compte par défaut de Redis)")
                              % champs[0], cle_mdp=champs[0])]
    feuille = chemin.rstrip("/").split("/")[-1]
    bases, vues = [], set()
    for a in analyses:
        cle_unique = (a["moteur"], tuple(a["hotes"]), a["base"], a["sid"])
        if cle_unique in vues:
            continue
        vues.add(cle_unique)
        nom = feuille if len(analyses) == 1 else "%s (%s)" % (feuille, a["cle"])
        b = Base(ns, "kv", montage, chemin, nom, a["moteur"])
        b.kv_v2 = bool(v2)
        b.hotes, b.base, b.sid = a["hotes"], a["base"], a["sid"]
        b.options, b.descripteur, b.url_es, b.srv = a["options"], a["descripteur"], a["url_es"], a["srv"]
        for c in comptes:
            b.ajouter_compte(c.copie())
        if a["utilisateur"]:
            if not any(c.utilisateur == a["utilisateur"] for c in b.comptes):
                b.ajouter_compte(Compte(a["utilisateur"], a["utilisateur"], "chaine", ns, chemin,
                                        _t("dans « %s »") % a["cle"], cle_mdp=a["cle"] if a["mdp"] else "",
                                        lisible=bool(a["mdp"])))
        b.details = {"Secret": "%s%s" % (montage, chemin), _n("Champ de connexion"): a["cle"],
                     _n("Champs du secret"): ", ".join(sorted(plat.keys()))}
        appliquer_certificats(b, data, _t("secret Vault"))
        bases.append(b)
    return bases


def base_depuis_config(ns, montage, nom, cfg):
    """Base décrite par une configuration du moteur « database » de Vault."""
    cfg = cfg or {}
    moteur, libelle = moteur_du_plugin(cfg.get("plugin_name"))
    b = Base(ns, "database", montage, nom, nom, moteur)
    b.libelle_moteur = libelle
    details = cfg.get("connection_details") or {}
    url = details.get("connection_url") or details.get("url") or ""
    a = analyser_chaine(url, moteur) if url else None
    if a:
        if moteur == "inconnu" and a["moteur"]:
            b.moteur, b.libelle_moteur = a["moteur"], NOMS_MOTEURS[a["moteur"]]
        b.hotes, b.base, b.sid = a["hotes"], a["base"], a["sid"]
        b.options, b.descripteur, b.url_es, b.srv = a["options"], a["descripteur"], a["url_es"], a["srv"]
    elif moteur == "elastic" and url:
        b.url_es = url
    elif moteur == "redis":
        base_redis_depuis(details, b)
    if b.moteur == "elastic" and not b.url_es and url:
        b.url_es = url
    if b.moteur == "elastic" and b.url_es and not b.hotes:
        u = urllib.parse.urlsplit(b.url_es)
        b.hotes = [(u.hostname or "", u.port or 9200)]
    admin = details.get("username") or ""
    if admin and "{{" not in admin:
        b.ajouter_compte(Compte(admin, admin, "admin", ns, "", _t("utilisé par Vault pour gérer les comptes"),
                                lisible=False))
    roles = cfg.get("allowed_roles") or []
    b.details = {"Configuration": "%sconfig/%s" % (montage, nom), "Plugin": cfg.get("plugin_name") or "?",
                 _n("Rôles autorisés"): ", ".join(roles) if isinstance(roles, list) else str(roles),
                 _n("Vérification à l'enregistrement"): _n("oui") if cfg.get("verify_connection", True) else _n("non")}
    appliquer_certificats(b, details, _t("configuration Vault"))
    if b.moteur == "inconnu":
        b.notes.append(_t("Moteur non pris en charge par l'outil : fiche seulement."))
    b._roles_autorises = roles if isinstance(roles, list) else []
    return b


# ----------------------------------------------------------------------
# Analyse d'un namespace
# ----------------------------------------------------------------------

def _montages(vault, ns):
    try:
        r = vault.lire("sys/internal/ui/mounts", ns)
        secret = ((r.get("data") or {}).get("secret")) or {}
        if secret:
            return secret
    except HttpError as e:
        if e.status not in (400, 403, 404):
            raise
    r = vault.lire("sys/mounts", ns)
    d = r.get("data") if isinstance(r.get("data"), dict) else r
    return {k: v for k, v in d.items() if isinstance(v, dict) and "type" in v}


def analyser_moteur_database(vault, ns, montage, res):
    bases = {}
    try:
        noms = vault.lister(montage + "config", ns)
    except HttpError as e:
        if e.status != 403:
            raise
        noms = []
        res.notes.append(_t("%s : liste des configurations refusée.") % montage)
    for nom in noms:
        try:
            cfg = (vault.lire("%sconfig/%s" % (montage, nom), ns).get("data")) or {}
        except HttpError as e:
            if e.status != 403:
                raise
            cfg = None
        b = base_depuis_config(ns, montage, nom, cfg)
        if cfg is None:
            b.notes.append(_t("Configuration illisible (accès refusé) : chaîne de connexion inconnue."))
        bases[nom] = b

    def base_pour(db_name, role):
        if db_name and db_name in bases:
            return bases[db_name]
        candidats = [b for b in bases.values() if role in getattr(b, "_roles_autorises", [])
                     or "*" in getattr(b, "_roles_autorises", [])]
        if len(candidats) == 1:
            return candidats[0]
        if db_name:
            b = base_depuis_config(ns, montage, db_name, None)
            b.notes.append(_t("Configuration « %s » non listée : connue seulement par ses rôles.") % db_name)
            bases[db_name] = b
            return b
        return None

    for genre, liste, creds in (("dynamique", "roles", "creds"), ("statique", "static-roles", "static-creds")):
        try:
            roles = vault.lister(montage + liste, ns)
        except HttpError as e:
            if e.status != 403:
                raise
            res.notes.append(_t("%s : liste des %s refusée.") % (montage, liste))
            continue
        for r in roles:
            try:
                d = (vault.lire("%s%s/%s" % (montage, liste, r), ns).get("data")) or {}
            except HttpError as e:
                if e.status != 403:
                    raise
                d = {}
            b = base_pour(d.get("db_name", ""), r)
            if b is None:
                res.notes.append(_t("%s%s/%s : base inconnue.") % (montage, liste, r))
                continue
            if genre == "statique":
                details = (_t("rotation : %s") % duree_lisible(d.get("rotation_period")) if d.get("rotation_period")
                           else _t("rotation planifiée") if d.get("rotation_schedule") else "")
                b.ajouter_compte(Compte(r, d.get("username", ""), "statique", ns, "%s%s/%s" % (montage, creds, r),
                                        details))
            else:
                details = _t("durée : %s") % duree_lisible(d.get("default_ttl")) if d.get("default_ttl") else ""
                b.ajouter_compte(Compte(r, "", "dynamique", ns, "%s%s/%s" % (montage, creds, r), details))
    res.bases.extend(bases.values())


def parcourir_kv(vault, ns, montage, v2, res, budget, filtre):
    pile = [""]
    motif = None
    if filtre:
        try:
            motif = re.compile(filtre, re.I)
        except re.error:
            motif = None
    while pile:
        p = pile.pop()
        try:
            cles = vault.lister(("%smetadata/%s" % (montage, p)) if v2 else (montage + p), ns)
        except HttpError as e:
            if e.status != 403:
                raise
            res.notes.append(_t("%s%s : liste refusée.") % (montage, p))
            continue
        for k in sorted(cles, reverse=True):
            if k.endswith("/"):
                if p.count("/") < 10:
                    pile.append(p + k)
                continue
            chemin = p + k
            if motif and not motif.search(montage + chemin):
                continue
            if res.secrets_lus >= budget:
                res.tronque = True
                return
            try:
                r = vault.lire(("%sdata/%s" % (montage, chemin)) if v2 else (montage + chemin), ns)
            except HttpError as e:
                if e.status in (403, 404):
                    continue
                raise
            res.secrets_lus += 1
            data = r.get("data") or {}
            if v2:
                data = data.get("data") or {}
            res.bases.extend(bases_depuis_secret(ns, montage, chemin, data, v2))


def analyser_namespace(vault, ns, reglages):
    """Bases et comptes d'un namespace. reglages : dict lireKv, maxSecretsKv, filtreKv."""
    res = ResultatNs(ns)
    try:
        montages = _montages(vault, ns)
    except HttpError as e:
        if e.status == 403:
            res.refuse = True
            res.notes.append(_t("Accès refusé : aucun moteur de secrets visible."))
            return res
        raise
    for montage in sorted(montages):
        info = montages[montage] or {}
        genre = info.get("type", "")
        m = montage if montage.endswith("/") else montage + "/"
        try:
            if genre == "database":
                analyser_moteur_database(vault, ns, m, res)
            elif genre in ("kv", "generic") and reglages.get("lireKv", True):
                v2 = str((info.get("options") or {}).get("version") or "1") == "2"
                parcourir_kv(vault, ns, m, v2, res, int(reglages.get("maxSecretsKv") or 300),
                             reglages.get("filtreKv") or "")
        except HttpError as e:
            res.notes.append("%s : %s" % (m, e.message.split("\n")[0]))
    if res.tronque:
        res.notes.append(_t("Lecture des secrets KV arrêtée à %d secrets (réglable dans les paramètres).")
                         % res.secrets_lus)
    return res


# ----------------------------------------------------------------------
# Chaînes de connexion affichées (mot de passe masqué) et identifiants
# ----------------------------------------------------------------------

MASQUE = "\u2022" * 6


def _q(v):
    return urllib.parse.quote(str(v or ""), safe="")


def chaine_connexion(base, utilisateur="", mdp=None, jdbc=False):
    """Chaîne de connexion standard. mdp=None : mot de passe masqué ; mdp="" : pas de mot de passe."""
    hotes = ",".join("%s:%s" % (h, p) if p else h for h, p in base.hotes) or "?"
    if mdp is None:
        secret = MASQUE
    else:
        secret = _q(mdp)
    auth = ""
    if utilisateur:
        auth = _q(utilisateur) + ((":" + secret) if (mdp is None or mdp) else "") + "@"
    opts = "&".join("%s=%s" % (k, _q(v)) for k, v in sorted(base.options.items()) if k not in ("instance",))
    if base.moteur == "postgres":
        if jdbc:
            return "jdbc:postgresql://%s/%s" % (hotes, base.base or "postgres") + ("?" + opts if opts else "")
        return "postgresql://%s%s/%s" % (auth, hotes, base.base or "") + ("?" + opts if opts else "")
    if base.moteur == "mongo":
        if jdbc:
            return ""
        schema = "mongodb+srv" if base.srv else "mongodb"
        return "%s://%s%s/%s" % (schema, auth, hotes, base.base or "") + ("?" + opts if opts else "")
    if base.moteur == "elastic":
        if jdbc:
            return ""
        return base.url_es or ("https://%s" % hotes)
    if base.moteur == "oracle":
        tcps = oracle_tcps(base)
        descripteur = base.descripteur
        if not descripteur and tcps and base.sid and not base.base:
            try:
                descripteur = descripteur_oracle(base.hotes, "", base.sid, True)   # TCPS + SID : pas de forme courte
            except ErreurOutil:
                descripteur = ""
        if descripteur:
            cible = descripteur
        elif base.sid and not base.base:
            cible = "%s:%s" % (hotes, base.sid)
        else:
            cible = "%s%s/%s" % ("tcps://" if tcps else "", hotes, base.base)
        if jdbc:
            if descripteur:
                return "jdbc:oracle:thin:@%s" % descripteur
            if base.sid and not base.base:
                return "jdbc:oracle:thin:@%s:%s" % (hotes, base.sid)
            return "jdbc:oracle:thin:@%s/%s" % ("tcps://" + hotes if tcps else "//" + hotes, base.base)
        if utilisateur:
            return "%s/%s@%s" % (utilisateur, MASQUE if mdp is None else mdp, cible)
        return cible
    if base.moteur == "mssql":
        h = hotes
        inst = base.options.get("instance")
        if inst and base.hotes:
            h0, p0 = base.hotes[0]
            h = "%s\\%s%s" % (h0, inst, (":%s" % p0) if p0 else "")
        if jdbc:
            return "jdbc:sqlserver://%s;databaseName=%s;encrypt=true" % (h.replace(",", ";"), base.base or "master")
        return "sqlserver://%s%s" % (auth, h) + ("?database=%s" % _q(base.base) if base.base else "")
    if base.moteur == "redis":
        if jdbc:
            return ""
        schema = "rediss" if _vrai(base.options.get("tls")) else "redis"
        return "%s://%s%s/%s" % (schema, auth, hotes, base.base or "0")
    return hotes


def relire_mdp_kv(vault, compte):
    """Mot de passe d'un compte trouvé dans un secret KV, relu dans Vault au moment de s'en servir
    (l'analyse ne le garde jamais)."""
    b = compte.base
    montage = b.montage if b is not None else ""
    v2 = bool(b is not None and b.kv_v2)
    r = vault.lire(("%sdata/%s" % (montage, compte.chemin)) if v2 else (montage + compte.chemin), compte.ns)
    data = r.get("data") or {}
    if v2:
        data = data.get("data") or {}
    valeur = _aplatir_secret(data).get(compte.cle_mdp)
    if compte.origine == "chaine":
        a = analyser_chaine(valeur, b.moteur if b is not None else "") if isinstance(valeur, str) else None
        valeur = (a["mdp"] or None) if a else None
    if valeur is None or isinstance(valeur, (dict, list)):
        raise ErreurOutil(_t("Le secret %s%s ne contient plus de mot de passe pour %s (champ « %s »).")
                          % (montage, compte.chemin, compte.libelle(), compte.cle_mdp))
    return str(valeur)


def obtenir_identifiants(vault, compte):
    """(utilisateur, mot de passe, bail, durée) ; lit Vault si besoin. Le bail sert à révoquer
    un compte temporaire (rôle dynamique) à la fermeture de l'onglet."""
    if compte.origine in ("saisi", "manuelle"):
        raise ErreurOutil(_t("Le mot de passe tapé à la main n'est plus en mémoire : relancez la connexion."))
    if compte.origine == "admin":
        raise ErreurOutil(_t("Le mot de passe du compte racine est géré par Vault et n'est pas lisible.\n"
                          "Utilisez un rôle statique ou dynamique de cette base."))
    if compte.origine in ("kv", "chaine"):
        if not compte.a_mdp():
            raise ErreurOutil(_t("Pas de mot de passe dans le secret %s pour %s.") % (compte.chemin, compte.libelle()))
        return compte.utilisateur, relire_mdp_kv(vault, compte), "", 0
    r = vault.lire(compte.chemin, compte.ns)
    d = r.get("data") or {}
    util, mdp = d.get("username") or compte.utilisateur, d.get("password")
    if mdp is None:
        raise ErreurOutil(_t("Vault n'a pas renvoyé de mot de passe pour %s.") % compte.chemin)
    if compte.origine == "statique":
        compte.utilisateur = util
        return util, mdp, "", int(d.get("ttl") or 0)
    return util, mdp, r.get("lease_id") or "", int(r.get("lease_duration") or 0)


# ======================================================================
# Adresses
# ======================================================================

def est_adresse_ip(hote):
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in (hote or "") else socket.AF_INET, (hote or "").strip("[]"))
        return True
    except (OSError, ValueError):
        return False


# ======================================================================
# Requêtes : découpage SQL, lecture seule, commandes MongoDB, requêtes Elasticsearch
# ======================================================================

class RefusLectureSeule(ErreurOutil):
    pass


class RefusReseau(ErreurOutil):
    """Le serveur a annoncé des hôtes que le verrou n'a pas laissés passer."""

    def __init__(self, refus, cause):
        ErreurOutil.__init__(self, _t("Hôtes supplémentaires refusés par le verrou : %s\n(%s)")
                             % (", ".join("%s:%s" % r for r in refus), cause))
        self.refus = refus


def _balayer_sql(texte, dialecte, rappel):
    """Parcourt le SQL en sautant chaînes, identifiants entre guillemets et commentaires.
    rappel(i, car, etat) est appelé pour chaque caractère ; etat vaut « code » ou « litteral »."""
    i, n = 0, len(texte)
    while i < n:
        c = texte[i]
        if c == "-" and texte.startswith("--", i):
            fin = texte.find("\n", i)
            fin = n if fin < 0 else fin
            for k in range(i, fin):
                rappel(k, texte[k], "commentaire")
            i = fin
            continue
        if c == "/" and texte.startswith("/*", i):
            fin = texte.find("*/", i + 2)
            fin = n if fin < 0 else fin + 2
            for k in range(i, fin):
                rappel(k, texte[k], "commentaire")
            i = fin
            continue
        if c in ("'", '"') or (c == "[" and dialecte == "mssql"):
            ferme = "]" if c == "[" else c
            k = i + 1
            while k < n:
                if texte[k] == ferme:
                    if k + 1 < n and texte[k + 1] == ferme:
                        k += 2
                        continue
                    break
                k += 1
            fin = min(n, k + 1)
            for j in range(i, fin):
                rappel(j, texte[j], "litteral")
            i = fin
            continue
        if c == "$" and dialecte == "postgres":
            m = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", texte[i:])
            if m:
                balise = m.group(0)
                fin = texte.find(balise, i + len(balise))
                fin = n if fin < 0 else fin + len(balise)
                for j in range(i, fin):
                    rappel(j, texte[j], "litteral")
                i = fin
                continue
        rappel(i, c, "code")
        i += 1


def decouper_sql(texte, dialecte):
    """Instructions séparées par « ; » (et « GO » pour SQL Server), sans les vides."""
    t = (texte or "").strip()
    if not t:
        return []
    if dialecte == "oracle" and re.match(r"^\s*(begin|declare|create\s+(or\s+replace\s+)?"
                                         r"(procedure|function|package|trigger|type))\b", t, re.I):
        return [re.sub(r"\n\s*/\s*$", "", t).strip()]
    blocs = [t]
    if dialecte == "mssql":
        blocs = re.split(r"(?im)^\s*go\s*;?\s*$", t)
    instructions = []
    for bloc in blocs:
        coupures = []
        _balayer_sql(bloc, dialecte, lambda i, c, etat: coupures.append(i) if (c == ";" and etat == "code") else None)
        debut = 0
        for i in coupures + [len(bloc)]:
            morceau = bloc[debut:i].strip()
            debut = i + 1
            if morceau and code_sql(morceau, dialecte).strip():
                instructions.append(morceau)
    return instructions


def code_sql(texte, dialecte):
    """Le SQL sans commentaires ; chaînes et identifiants entre guillemets remplacés par des blancs."""
    sortie = []

    def rappel(i, c, etat):
        sortie.append(c if etat == "code" else (" " if c != "\n" else "\n"))
    _balayer_sql(texte, dialecte, rappel)
    return "".join(sortie)


PREMIERS_LECTURE = {"select", "with", "show", "explain", "describe", "desc", "values", "table"}
MOTS_ECRITURE = {"insert", "update", "delete", "merge", "drop", "create", "alter", "truncate", "grant",
                 "revoke", "into", "exec", "execute", "call", "openrowset", "opendatasource", "openquery",
                 "xp_cmdshell"}
FONCTIONS_INTERDITES = {
    "postgres": ("pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "set_config", "dblink",
                 "lo_import", "lo_export", "lo_unlink", "nextval", "setval", "pg_switch_wal",
                 "pg_promote", "pg_create_restore_point"),
    "oracle": ("utl_http", "utl_tcp", "utl_smtp", "utl_file", "utl_inaddr", "dbms_scheduler", "dbms_job",
               "dbms_pipe", "dbms_lock", "dbms_aq"),
    "mssql": ("sp_", "xp_"),
}


def verifier_lecture_seule(instructions, dialecte):
    """Refuse tout ce qui n'est pas une lecture (le moteur, lui, est aussi mis en lecture seule
    quand il le permet, et chaque requête se termine par un ROLLBACK)."""
    for s in instructions:
        code = code_sql(s, dialecte).lower()
        mots = re.findall(r"[a-z_][a-z0-9_$#]*", code)
        if not mots:
            continue
        if mots[0] not in PREMIERS_LECTURE:
            raise RefusLectureSeule(_t("Lecture seule : « %s » refusé.\nCochez « Autoriser l'écriture » pour cet "
                                    "onglet si vous devez vraiment modifier la base.") % mots[0].upper())
        interdits = sorted(set(mots) & MOTS_ECRITURE)
        if interdits:
            raise RefusLectureSeule(_t("Lecture seule : « %s » refusé dans la requête.\nCochez « Autoriser "
                                    "l'écriture » pour cet onglet si vous devez vraiment modifier la base.")
                                    % interdits[0].upper())
        for f in FONCTIONS_INTERDITES.get(dialecte, ()):
            if re.search(r"\b%s" % re.escape(f), code):
                raise RefusLectureSeule(_t("Lecture seule : « %s » refusé (fonction qui agit sur le serveur).") % f)


def bloc_sous_curseur(texte, position):
    """Bloc de lignes non vides qui contient la position (séparé par des lignes vides)."""
    lignes = texte.split("\n")
    pos, no = 0, 0
    for k, l in enumerate(lignes):
        if pos + len(l) >= position:
            no = k
            break
        pos += len(l) + 1
    else:
        no = len(lignes) - 1
    if not lignes[no].strip():
        haut = no
        while haut > 0 and not lignes[haut].strip():
            haut -= 1
        no = haut
    debut = no
    while debut > 0 and lignes[debut - 1].strip():
        debut -= 1
    fin = no
    while fin + 1 < len(lignes) and lignes[fin + 1].strip():
        fin += 1
    return "\n".join(lignes[debut:fin + 1]).strip()


# ----------------------------------------------------------------------
# Lecture « relâchée » de valeurs JSON / mongosh : clés sans guillemets, 'chaînes',
# ObjectId("…"), ISODate("…"), /regex/i, virgules finales…
# ----------------------------------------------------------------------

class IdObjet(str):
    """ObjectId quand le pilote MongoDB n'est pas là (démo)."""

    def __repr__(self):
        return "ObjectId('%s')" % str(self)


class Fabrique:
    """Construit les valeurs spéciales ; le connecteur MongoDB remplace par les types bson."""

    def objectid(self, s):
        return IdObjet(s)

    def decimal(self, s):
        return decimal.Decimal(str(s))

    def date(self, s=None):
        if s is None:
            return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        if isinstance(s, (int, float)):
            return datetime.datetime.fromtimestamp(s / 1000.0, datetime.timezone.utc)
        t = str(s).strip().replace("Z", "+00:00")
        if re.match(r"^\d{4}-\d{2}-\d{2}$", t):
            t += "T00:00:00+00:00"
        try:
            d = datetime.datetime.fromisoformat(t)
        except ValueError:
            raise ErreurOutil(_t("Date illisible : %s") % s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=datetime.timezone.utc)
        return d

    def regex(self, motif, options=""):
        drapeaux = 0
        for o in options or "":
            drapeaux |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}.get(o, 0)
        return re.compile(motif, drapeaux)


class LecteurRelache:
    _IDENT = re.compile(r"[A-Za-z_$][\w$]*")
    _NOMBRE = re.compile(r"-?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?")

    def __init__(self, texte, fabrique=None):
        self.t = texte
        self.i = 0
        self.fab = fabrique or Fabrique()

    def erreur(self, quoi):
        avant = self.t[max(0, self.i - 25):self.i]
        apres = self.t[self.i:self.i + 25]
        raise ErreurOutil(_t("Syntaxe : %s (position %d)\n  …%s ⟨ici⟩ %s…") % (quoi, self.i + 1, avant, apres))

    def espaces(self):
        while self.i < len(self.t):
            c = self.t[self.i]
            if c.isspace():
                self.i += 1
            elif self.t.startswith("//", self.i):
                fin = self.t.find("\n", self.i)
                self.i = len(self.t) if fin < 0 else fin
            elif self.t.startswith("/*", self.i):
                fin = self.t.find("*/", self.i + 2)
                self.i = len(self.t) if fin < 0 else fin + 2
            else:
                break

    def voir(self):
        self.espaces()
        return self.t[self.i] if self.i < len(self.t) else ""

    def fini(self):
        return self.voir() == ""

    def essayer(self, c):
        self.espaces()
        if self.t.startswith(c, self.i):
            self.i += len(c)
            return True
        return False

    def attendre(self, c):
        if not self.essayer(c):
            self.erreur(_t("« %s » attendu") % c)

    def ident(self):
        self.espaces()
        m = self._IDENT.match(self.t, self.i)
        if not m:
            self.erreur(_t("nom attendu"))
        self.i = m.end()
        return m.group(0)

    def chaine(self):
        self.espaces()
        q = self.t[self.i]
        self.i += 1
        sortie = []
        while self.i < len(self.t):
            c = self.t[self.i]
            if c == "\\" and self.i + 1 < len(self.t):
                n = self.t[self.i + 1]
                if n == "u" and re.match(r"[0-9a-fA-F]{4}", self.t[self.i + 2:self.i + 6]):
                    sortie.append(chr(int(self.t[self.i + 2:self.i + 6], 16)))
                    self.i += 6
                    continue
                sortie.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0"}.get(n, n))
                self.i += 2
                continue
            if c == q:
                self.i += 1
                return "".join(sortie)
            sortie.append(c)
            self.i += 1
        self.erreur(_t("chaîne non fermée"))

    def regex(self):
        debut = self.i
        self.i += 1
        dans_classe = False
        while self.i < len(self.t):
            c = self.t[self.i]
            if c == "\\":
                self.i += 2
                continue
            if c == "[":
                dans_classe = True
            elif c == "]":
                dans_classe = False
            elif c == "/" and not dans_classe:
                motif = self.t[debut + 1:self.i]
                self.i += 1
                m = re.match(r"[a-z]*", self.t[self.i:])
                self.i += m.end()
                return self.fab.regex(motif, m.group(0))
            self.i += 1
        self.erreur(_t("expression régulière non fermée"))

    def arguments(self):
        self.attendre("(")
        args = []
        if self.essayer(")"):
            return args
        while True:
            args.append(self.valeur())
            if self.essayer(")"):
                return args
            self.attendre(",")
            if self.essayer(")"):
                return args

    def appel_fonction(self, nom):
        args = self.arguments()
        a0 = args[0] if args else None
        bas = nom.lower()
        if bas == "objectid":
            return self.fab.objectid(a0 or "")
        if bas in ("isodate", "date"):
            return self.fab.date(a0)
        if bas in ("numberlong", "numberint", "long", "int32", "int64"):
            return int(a0 or 0)
        if bas in ("numberdecimal", "decimal128"):
            return self.fab.decimal(a0 or "0")
        if bas == "regexp":
            return self.fab.regex(a0 or "", args[1] if len(args) > 1 else "")
        if bas == "uuid":
            return str(a0 or "")
        self.erreur(_t("fonction inconnue : %s()") % nom)

    def valeur(self):
        c = self.voir()
        if c == "{":
            return self.objet()
        if c == "[":
            return self.tableau()
        if c in ("'", '"'):
            return self.chaine()
        if c == "/":
            return self.regex()
        if c and (c.isdigit() or c in "-."):
            m = self._NOMBRE.match(self.t, self.i)
            if not m:
                self.erreur(_t("nombre attendu"))
            self.i = m.end()
            texte = m.group(0)
            return float(texte) if any(x in texte for x in ".eE") else int(texte)
        if not c:
            self.erreur(_t("valeur attendue"))
        mot = self.ident()
        if mot == "new":
            return self.appel_fonction(self.ident())
        if mot in ("true", "false"):
            return mot == "true"
        if mot in ("null", "undefined"):
            return None
        if mot == "NaN":
            return float("nan")
        if mot == "Infinity":
            return float("inf")
        if self.voir() == "(":
            return self.appel_fonction(mot)
        self.erreur(_t("valeur inattendue : %s") % mot)

    def objet(self):
        self.attendre("{")
        d = {}
        while not self.essayer("}"):
            c = self.voir()
            if c in ("'", '"'):
                cle = self.chaine()
            elif c and (c.isdigit() or c == "-"):
                m = self._NOMBRE.match(self.t, self.i)
                self.i = m.end()
                cle = m.group(0)
            else:
                cle = self.ident()
                while self.essayer("."):
                    cle += "." + self.ident()
            self.attendre(":")
            d[cle] = self.valeur()
            if not self.essayer(","):
                self.attendre("}")
                break
        return d

    def tableau(self):
        self.attendre("[")
        l = []
        while not self.essayer("]"):
            l.append(self.valeur())
            if not self.essayer(","):
                self.attendre("]")
                break
        return l


def lire_json_relache(texte, fabrique=None):
    try:
        return json.loads(texte)
    except ValueError:
        pass
    lr = LecteurRelache(texte, fabrique)
    v = lr.valeur()
    if not lr.fini():
        lr.erreur(_t("texte en trop après la valeur"))
    return v


# ----------------------------------------------------------------------
# Commandes MongoDB (façon mongosh)
# ----------------------------------------------------------------------

MONGO_LECTURE = {"find", "findOne", "aggregate", "countDocuments", "estimatedDocumentCount", "count",
                 "distinct", "getIndexes", "stats", "dataSize", "totalSize", "storageSize", "explain"}
MONGO_ECRITURE = {"insertOne", "insertMany", "updateOne", "updateMany", "replaceOne", "deleteOne",
                  "deleteMany", "createIndex", "dropIndex", "drop", "renameCollection"}
MONGO_DB = {"getCollectionNames", "getCollectionInfos", "runCommand", "adminCommand", "stats", "getName",
            "version", "serverStatus", "hostInfo", "listCollections", "currentOp"}
MONGO_MODIFS = {"sort", "limit", "skip", "projection", "project", "toArray", "pretty", "hint", "maxTimeMS",
                "batchSize", "comment", "collation", "allowDiskUse", "itcount", "count", "size"}
MONGO_COMMANDES_LECTURE = {"ping", "buildinfo", "serverstatus", "dbstats", "collstats", "listcollections",
                           "listindexes", "hostinfo", "connectionstatus", "count", "distinct", "find",
                           "aggregate", "ismaster", "hello", "getparameter", "listdatabases", "usersinfo",
                           "rolesinfo", "replsetgetstatus", "getlog", "top", "validate", "datasize",
                           "explain", "getcmdlineopts", "features", "whatsmyuri", "currentop", "profile"}


class CommandeMongo:
    def __init__(self):
        self.genre = ""         # show_dbs, show_collections, use, db, collection
        self.nom = ""           # base (use) ou méthode de db
        self.collection = ""
        self.op = ""
        self.args = []
        self.modifs = []        # [(nom, args)]


def analyser_commande_mongo(texte, fabrique=None):
    t = (texte or "").strip().rstrip(";").strip()
    cmd = CommandeMongo()
    if re.match(r"^show\s+(dbs|databases)$", t, re.I):
        cmd.genre = "show_dbs"
        return cmd
    if re.match(r"^show\s+(collections|tables)$", t, re.I):
        cmd.genre = "show_collections"
        return cmd
    m = re.match(r"^use\s+([^\s;]+)$", t, re.I)
    if m:
        cmd.genre, cmd.nom = "use", m.group(1)
        return cmd
    lr = LecteurRelache(t, fabrique)
    if lr.ident() != "db":
        raise ErreurOutil(_t("Une commande commence par « db. » (ou show dbs, show collections, use <base>).\n"
                          "Exemples :\n  db.getCollection(\"clients\").find({ville: \"Lyon\"}).limit(20)\n"
                          "  db.clients.aggregate([{$group: {_id: \"$ville\", n: {$sum: 1}}}])\n"
                          "  db.clients.countDocuments({})"))
    noms_collection = []
    appels = []
    while not lr.fini():
        if lr.essayer("["):
            noms_collection.append(lr.chaine())
            lr.attendre("]")
            continue
        lr.attendre(".")
        nom = lr.ident()
        if lr.voir() == "(":
            args = lr.arguments()
            if nom == "getCollection" and not appels and not noms_collection:
                if not args or not isinstance(args[0], str):
                    lr.erreur(_t("getCollection(\"nom\") attendu"))
                noms_collection.append(args[0])
            else:
                appels.append((nom, args))
        else:
            if appels:
                lr.erreur(_t("« ( » attendu après %s") % nom)
            noms_collection.append(nom)
    if not appels:
        raise ErreurOutil(_t("Méthode attendue, par exemple .find({}) ou .countDocuments({})."))
    if not noms_collection:
        cmd.genre = "db"
        cmd.nom, cmd.args = appels[0]
        if cmd.nom not in MONGO_DB:
            raise ErreurOutil(_t("Méthode de base inconnue : db.%s()") % cmd.nom)
        return cmd
    cmd.genre = "collection"
    cmd.collection = ".".join(noms_collection)
    cmd.op, cmd.args = appels[0]
    cmd.modifs = appels[1:]
    if cmd.op not in MONGO_LECTURE and cmd.op not in MONGO_ECRITURE:
        raise ErreurOutil(_t("Méthode inconnue ou non prise en charge : %s()") % cmd.op)
    for nom, _a in cmd.modifs:
        if nom not in MONGO_MODIFS:
            raise ErreurOutil(_t("Méthode chaînée non prise en charge : .%s()") % nom)
    return cmd


def verifier_mongo_lecture(cmd):
    if cmd.genre == "collection":
        if cmd.op in MONGO_ECRITURE:
            raise RefusLectureSeule(_t("Lecture seule : %s() refusé.\nCochez « Autoriser l'écriture » pour cet onglet "
                                    "si vous devez vraiment modifier la base.") % cmd.op)
        if cmd.op == "aggregate":
            texte = json.dumps(cmd.args, default=str)
            if '"$out"' in texte or '"$merge"' in texte:
                raise RefusLectureSeule(_t("Lecture seule : $out et $merge écrivent dans une collection."))
    if cmd.genre == "db" and cmd.nom in ("runCommand", "adminCommand"):
        c = cmd.args[0] if cmd.args else None
        nom = (list(c.keys())[0] if isinstance(c, dict) and c else str(c or "")).lower()
        if nom not in MONGO_COMMANDES_LECTURE:
            raise RefusLectureSeule(_t("Lecture seule : commande « %s » refusée.") % nom)
        if nom == "aggregate" and ('"$out"' in json.dumps(c, default=str) or '"$merge"' in json.dumps(c, default=str)):
            raise RefusLectureSeule(_t("Lecture seule : $out et $merge écrivent dans une collection."))


# ----------------------------------------------------------------------
# Requêtes Elasticsearch (façon Kibana Dev Tools)
# ----------------------------------------------------------------------

ES_LECTURE_POST = ("_search", "_count", "_msearch", "_mget", "_sql", "_sql/translate", "_field_caps",
                   "_validate/query", "_search/template", "_msearch/template", "_terms_enum", "_eql/search",
                   "_search/scroll", "_rank_eval", "_mtermvectors", "_analyze", "_search_shards")
_RE_LIGNE_ES = re.compile(r"^\s*(GET|POST|PUT|DELETE|HEAD|PATCH)\s+(\S+)\s*$", re.I)


def analyser_requete_es(texte):
    lignes = [l for l in (texte or "").strip().split("\n")]
    while lignes and (not lignes[0].strip() or lignes[0].strip().startswith("#")):
        lignes.pop(0)
    if not lignes:
        raise ErreurOutil(_t("Requête vide."))
    m = _RE_LIGNE_ES.match(lignes[0])
    if not m:
        raise ErreurOutil(_t("La première ligne doit être « MÉTHODE chemin », par exemple :\n"
                          "  GET mon-index/_search\n  {\"query\": {\"match_all\": {}}}"))
    methode, chemin = m.group(1).upper(), m.group(2).lstrip("/")
    corps_lignes = [l for l in lignes[1:] if not l.strip().startswith("#")]
    corps = "\n".join(corps_lignes).strip()
    ndjson = bool(re.search(r"(^|/)(_bulk|_msearch)(/|\?|$)", chemin))
    donnees = None
    if corps:
        if ndjson:
            morceaux = []
            for l in corps.split("\n"):
                if l.strip():
                    morceaux.append(json.dumps(lire_json_relache(l.strip()), ensure_ascii=False))
            donnees = ("\n".join(morceaux) + "\n").encode("utf-8")
        else:
            donnees = json.dumps(lire_json_relache(corps), ensure_ascii=False, default=str).encode("utf-8")
    return methode, chemin, donnees, ndjson


def es_est_lecture(methode, chemin):
    p = chemin.split("?")[0].rstrip("/")
    if methode in ("GET", "HEAD"):
        return True
    if methode == "POST":
        for e in ES_LECTURE_POST:
            if p == e or p.endswith("/" + e):
                return True
        if re.search(r"(^|/)(_explain|_termvectors)(/|$)", p) or re.search(r"(^|/)_pit$", p):
            return True
    return False


def bloc_es_sous_curseur(texte, position):
    """Requête (ligne « MÉTHODE chemin » + corps) qui contient la position."""
    lignes = texte.split("\n")
    pos, no = 0, len(lignes) - 1
    for k, l in enumerate(lignes):
        if pos + len(l) >= position:
            no = k
            break
        pos += len(l) + 1
    debut = no
    while debut > 0 and not _RE_LIGNE_ES.match(lignes[debut]):
        debut -= 1
    if not _RE_LIGNE_ES.match(lignes[debut]):
        for k in range(no, len(lignes)):
            if _RE_LIGNE_ES.match(lignes[k]):
                debut = k
                break
    fin = debut + 1
    while fin < len(lignes) and not _RE_LIGNE_ES.match(lignes[fin]):
        fin += 1
    return "\n".join(lignes[debut:fin]).strip()


# ======================================================================
# Résultats
# ======================================================================

class Resultat:
    def __init__(self, colonnes=None, lignes=None, message="", tronque=False, json_texte="", duree=0.0,
                 titre=""):
        self.colonnes = list(colonnes or [])
        self.lignes = lignes or []
        self.message = message
        self.tronque = tronque
        self.json_texte = json_texte
        self.duree = duree
        self.titre = titre
        self.lignes_concernees = None   # INSERT/UPDATE/DELETE : nombre de lignes (journal d'audit)


def _nom_type(v):
    return type(v).__name__


def valeur_simple(v):
    """Valeur affichable et triable (types simples) ; aucune donnée n'est altérée au-delà de l'affichage."""
    if v is None or isinstance(v, (bool, int, float, str)):
        if isinstance(v, str) and len(v) > 200000:
            return v[:200000] + "…"
        return v
    if isinstance(v, decimal.Decimal):
        return v
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat()
    if isinstance(v, datetime.timedelta):
        return str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return "0x" + b[:64].hex().upper() + ("…" if len(b) > 64 else "") + _t(" (%d octets)") % len(b)
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(vers_json(v), ensure_ascii=False)
    nom = _nom_type(v)
    if nom == "ObjectId" or isinstance(v, IdObjet):
        return str(v)
    if hasattr(v, "read") and callable(v.read):
        try:
            return valeur_simple(v.read())
        except Exception as e:
            return _t("<illisible : %s>") % e
    return str(v)


def vers_json(v):
    """Conversion récursive en types JSON (ObjectId, dates, Decimal128, binaires…)."""
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, float):
        return v if v == v and v not in (float("inf"), float("-inf")) else str(v)
    if isinstance(v, dict):
        return {str(k): vers_json(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [vers_json(x) for x in v]
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, (datetime.datetime, datetime.date)):
        return {"$date": v.isoformat()}
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"$binary": base64.b64encode(bytes(v)[:4096]).decode("ascii")}
    if isinstance(v, re.Pattern):
        return {"$regex": v.pattern}
    nom = _nom_type(v)
    if nom == "ObjectId" or isinstance(v, IdObjet):
        return {"$oid": str(v)}
    if nom in ("Int64",):
        return int(v)
    if nom in ("Decimal128",):
        return str(v)
    if nom == "Regex":
        return {"$regex": getattr(v, "pattern", str(v))}
    return str(v)


def json_joli(valeur):
    return json.dumps(vers_json(valeur), indent=2, ensure_ascii=False)


def resultat_documents(docs, tronque=False, message="", duree=0.0):
    colonnes = []
    vues = set()
    for d in docs[:2000]:
        if isinstance(d, dict):
            for k in d.keys():
                if k not in vues:
                    vues.add(k)
                    colonnes.append(k)
    if "_id" in vues:
        colonnes.remove("_id")
        colonnes.insert(0, "_id")
    if not colonnes:
        colonnes = [_t("valeur")]
        lignes = [[valeur_simple(d)] for d in docs]
    else:
        lignes = [[valeur_simple(d.get(c)) if isinstance(d, dict) else None for c in colonnes] for d in docs]
    return Resultat(colonnes, lignes, message or _t("%d document(s)") % len(docs), tronque,
                    json_joli(docs), duree)


def resultat_cle_valeur(donnee, message="", duree=0.0):
    lignes = []

    def parcourir(v, chemin):
        if len(lignes) >= 5000:
            return
        if isinstance(v, dict) and v:
            for k, x in v.items():
                parcourir(x, "%s.%s" % (chemin, k) if chemin else str(k))
        elif isinstance(v, list) and v and len(v) <= 50 and all(isinstance(x, dict) for x in v):
            for i, x in enumerate(v):
                parcourir(x, "%s[%d]" % (chemin, i))
        else:
            lignes.append([chemin or "(valeur)", valeur_simple(v)])
    parcourir(donnee, "")
    return Resultat([_t("clé"), _t("valeur")], lignes, message, False, json_joli(donnee), duree)


def resultats_es(rep, chemin, duree):
    """Mise en forme d'une réponse Elasticsearch : résultats, _cat, _sql, ou clé/valeur."""
    if isinstance(rep, list):
        if rep and all(isinstance(x, dict) for x in rep):
            return resultat_documents(rep, message=_t("%d ligne(s)") % len(rep), duree=duree)
        return Resultat([_t("valeur")], [[valeur_simple(x)] for x in rep], _t("%d ligne(s)") % len(rep), False,
                        json_joli(rep), duree)
    if not isinstance(rep, dict):
        return Resultat([_t("réponse")], [[str(rep)]], "", False, str(rep), duree)
    if isinstance(rep.get("hits"), dict) and isinstance(rep["hits"].get("hits"), list):
        hits = rep["hits"]["hits"]
        total = rep["hits"].get("total")
        if isinstance(total, dict):
            total_txt = "%s%s" % (total.get("value"), "+" if total.get("relation") == "gte" else "")
        else:
            total_txt = str(total)
        docs = []
        for h in hits:
            d = {"_index": h.get("_index"), "_id": h.get("_id"), "_score": h.get("_score")}
            source = h.get("_source") or h.get("fields") or {}
            if isinstance(source, dict):
                for k, v in source.items():
                    d[k] = v
            docs.append(d)
        r = resultat_documents(docs, message=_t("%d affiché(s) sur %s trouvé(s) · %s ms côté serveur%s")
                               % (len(hits), total_txt, rep.get("took", "?"),
                                  _t(" · agrégations dans l'onglet JSON") if rep.get("aggregations") else ""),
                               duree=duree)
        r.json_texte = json_joli(rep)
        if not hits and rep.get("aggregations"):
            agg = resultat_cle_valeur(rep.get("aggregations"), r.message, duree)
            agg.json_texte = r.json_texte
            return agg
        return r
    if "columns" in rep and "rows" in rep:
        cols = [c.get("name", "?") for c in rep.get("columns") or []]
        lignes = [[valeur_simple(v) for v in row] for row in rep.get("rows") or []]
        return Resultat(cols, lignes, _t("%d ligne(s)") % len(lignes), bool(rep.get("cursor")), json_joli(rep), duree)
    if "count" in rep and len(rep) <= 3:
        return Resultat(["count"], [[rep.get("count")]], "", False, json_joli(rep), duree)
    return resultat_cle_valeur(rep, "", duree)


# ======================================================================
# Connecteurs vers les bases (réels)
# ======================================================================

class Noeud:
    """Élément de l'explorateur d'objets. genre : schemas, schema, table, vue, colonne, bases, base,
    collection, champ, index, alias, info."""

    def __init__(self, nom, genre, chemin=(), info="", feuille=False):
        self.nom = nom
        self.genre = genre
        self.chemin = tuple(chemin)
        self.info = info
        self.feuille = feuille


class Connecteur:
    langage = "sql"
    dialecte = ""
    demo = False

    def __init__(self, base, utilisateur, mdp, reglages, net=None):
        self.base = base
        self.utilisateur = utilisateur
        self._mdp = mdp
        self.reglages = reglages
        self.net = net
        self.verrou = threading.Lock()
        self.ecriture = False
        self.en_transaction = False
        self.version = ""
        self.base_courante = base.base or ""
        self.audit = {}                 # namespace, Vault, compte Vault : posé à l'ouverture de l'onglet
        self.info_journal = {}          # issue de la dernière exécution (transaction annulée, COMMIT implicite…)
        self.identite_audit = None      # identité Vault de qui a déverrouillé l'écriture
        self.schema_demande = ""        # Oracle : schéma courant choisi à la connexion (compte saisi à la main)
        self.session_audit = base64.b32encode(os.urandom(5)).decode("ascii").lower()

    # --- journal d'audit de l'écriture ---
    def journal(self, evenement, sans_echec=False, **champs):
        """Une ligne du journal d'audit. Sans « sans_echec », une erreur d'écriture du journal remonte
        (ErreurOutil) et l'action demandée n'a pas lieu."""
        ident = self.identite_audit or {}
        ligne = {"uid": ident.get("uid", ""), "namespace": self.audit.get("namespace", self.base.ns),
                 "user_base": self.utilisateur}
        ligne.update(champs)
        ligne.update({"vault": self.audit.get("vault", ""), "vault_display_name": ident.get("display_name", ""),
                      "vault_entity_id": ident.get("entity_id", ""), "vault_auth": ident.get("auth", ""),
                      "compte_vault": self.audit.get("compte", ""), "origine_compte": self.audit.get("origine", ""),
                      "poste": self.audit.get("poste", ""),
                      "base": self.base.nom, "moteur": self.base.moteur,
                      "hote": self.base.hote_principal() or urllib.parse.urlsplit(self.base.url_es or "").netloc,
                      "base_courante": self.base_courante, "session": self.session_audit})
        try:
            journaliser(evenement, ligne)
        except ErreurOutil:
            if not sans_echec:
                raise

    def changer_ecriture(self, oui, vault=None):
        """Déverrouille (journal d'abord : refusé s'il ne peut pas être écrit) ou reverrouille l'écriture."""
        oui = bool(oui)
        if oui == self.ecriture:
            return
        if oui:
            if vault is not None or self.base.source != "manuel" or not self.identite_audit:
                self.identite_audit = identite_vault(vault)     # connexion manuelle sans Vault : identité de la connexion
            self.journal("ecriture_autorisee")
            try:
                self.definir_ecriture(True)
            except Exception as e:
                self.journal("ecriture_echec", sans_echec=True, erreur=message_erreur(e).split("\n")[0][:200])
                raise
        else:
            en_cours = self.en_transaction
            self.definir_ecriture(False)
            if en_cours:
                self.journal("ecriture_retiree", sans_echec=True, transaction_annulee=True)
            else:
                self.journal("ecriture_retiree", sans_echec=True)

    def controler_lecture(self, types, verification, tables=None):
        """Lecture seule : refuse ce qui n'est pas une lecture ; le refus est inscrit au journal."""
        if self.ecriture:
            return
        try:
            verification()
        except RefusLectureSeule as e:
            self.journal("requete_refusee", sans_echec=True, types_requete=types, tables=tables or [],
                         mode="lecture", raison=str(e).split("\n")[0][:200])
            raise

    def executer_journalise(self, types, fonction, tables=None):
        """Toute requête, lecture comprise : son type est inscrit avant (sinon elle n'est pas lancée), puis
        son issue (lignes lues ou concernées, jamais leur contenu)."""
        if not self.identite_audit:
            raise ErreurOutil(_t("Identité Vault inconnue : la requête n'est pas lancée (le journal d'audit doit dire "
                              "qui la fait). Reconnectez-vous à Vault."))
        mode = "ecriture" if self.ecriture else "lecture"
        tables = list(tables or [])
        self.journal("requete", types_requete=types, tables=tables, mode=mode, instructions=len(types))
        self.info_journal = {}
        try:
            resultats = fonction()
        except Exception as e:
            self.journal("resultat", sans_echec=True, types_requete=types, tables=tables, mode=mode,
                         statut="erreur", erreur=message_erreur(e).split("\n")[0][:200], **self.info_journal)
            raise
        champs = {"types_requete": types, "tables": tables, "mode": mode, "statut": "ok"}
        champs.update(self.info_journal)
        lues = [len(r.lignes) for r in resultats if r.colonnes]
        if lues:
            champs["lignes_lues"] = sum(lues)
        comptes = [r.lignes_concernees for r in resultats if getattr(r, "lignes_concernees", None) is not None]
        if comptes:
            champs["lignes_concernees"] = sum(comptes)
        self.journal("resultat", sans_echec=True, **champs)
        return resultats

    def avertissement(self, texte):
        """Question à poser avant d'exécuter (texte), "" s'il n'y en a pas."""
        return ""

    # à fournir
    def ouvrir(self):
        raise NotImplementedError

    def fermer(self):
        pass

    def racines(self):
        return []

    def enfants(self, noeud):
        return []

    def requete_pour(self, noeud, genre="select"):
        return ""

    def executer(self, texte, limite):
        raise NotImplementedError

    def interrompre(self):
        raise ErreurOutil(_t("Ce pilote ne sait pas interrompre une requête en cours."))

    def valider(self):
        pass

    def annuler_transaction(self):
        pass

    def definir_ecriture(self, oui):
        self.ecriture = bool(oui)

    def exemple(self):
        return ""

    def certificats_base(self):
        """Certificats des bases : cert/global.pem (commun à toutes), ceux trouvés dans Vault, plus
        cert/<namespace>/<base>.pem s'il a été déposé depuis la fiche (rechargé à chaque connexion)."""
        morceaux = [p for p in (certificat_commun(self.reglages), self.base.ca_pem) if p]
        chemin, affiche = certificat_de_la_base(self.base)
        if chemin and os.path.lexists(chemin):
            try:
                morceaux.append(lire_certificats_fichier(chemin))
            except ValueError as e:
                raise ErreurOutil(_t("%s\nDéposez un autre fichier dans la fiche de la base (« Certificat de la "
                                  "base… ») : il remplacera %s.") % (e, affiche))
        return "\n".join(morceaux)

    def autorites(self):
        """Fichier PEM pour les pilotes : trousseau + certificat d'entreprise + certificats de la base."""
        return fichier_autorites(self.reglages.get("caFile") or "", self.certificats_base())

    def contexte_ssl(self):
        """Contexte TLS vérifié (jamais CERT_NONE) avec les mêmes autorités."""
        ctx = ssl.create_default_context()
        ca = self.autorites()
        if ca:
            try:
                ctx.load_verify_locations(cafile=ca)
            except Exception as e:
                raise ErreurOutil(_t("Certificats d'autorité illisibles : %s") % e)
        return ctx

    def autoriser_hotes(self):
        for h, p in self.base.hotes:
            if h and p:
                try:
                    resoudre_autorise(h, p)
                except socket.gaierror as e:
                    raise ErreurOutil(_t("Hôte introuvable : %s (%s)") % (h, e))


_RE_ERREUR_TLS = re.compile(r"certific|x509|self[ -]signed|issuer|does not match host ?name|hostname mismatch|"
                            r"ssl_server_dn", re.I)


def aide_tls(base, texte, reglages):
    """Explication et remèdes quand le certificat d'une base est refusé ; "" pour une autre erreur."""
    if not _RE_ERREUR_TLS.search(texte or ""):
        return ""
    t = texte.lower()
    hote = base.hote_principal() or base.cle_certificat() or base.nom
    nom_faux = ("match host" in t or "hostname mismatch" in t or "not valid for" in t or "dn_match" in t
                or "server_dn" in t)
    lignes = ["", _t("Certificat TLS de la base :")]
    if nom_faux:
        lignes.append(_t("le certificat présenté ne porte pas le nom « %s ». L'inventaire donne peut-être une adresse IP "
                      "ou un alias au lieu du nom inscrit dans le certificat.") % hote)
    else:
        lignes.append(_t("le certificat de %s est signé par une autorité que l'outil ne connaît pas (autorité propre "
                      "au service DBaaS, autorité interne, ou certificat autosigné).") % hote)
    chemin_commun, _origine = certificat_bases_utilise(reglages)
    commun = bool(chemin_commun) and fichier_ordinaire(chemin_commun)
    if commun:
        lignes.append(_t("Certificat des bases (%s/%s), utilisé mais insuffisant.")
                      % (DOSSIER_CERTIFICATS, FICHIER_CERTIFICAT_COMMUN))
    if base.ca_pem:
        lignes.append(_t("Autorité trouvée dans Vault (%s), utilisée mais insuffisante.") % base.ca_source)
    try:
        chemin_base, affiche_base = certificat_de_la_base(base)
    except ErreurOutil:
        chemin_base, affiche_base = "", ""
    if chemin_base and fichier_ordinaire(chemin_base):
        lignes.append(_t("Certificat déposé pour cette base (%s), utilisé mais insuffisant.") % affiche_base)
    lignes.append("")
    lignes.append(_t("Que faire :"))
    if not commun:
        lignes.append(_t("  • déposez le certificat d'autorité commun à toutes les bases (PEM, celui d'IBM Cloud "
                      "Databases) dans %s/%s, à côté du script ;") % (DOSSIER_CERTIFICATS, FICHIER_CERTIFICAT_COMMUN))
    if base.source == "manuel":
        lignes.append(_t("  • fenêtre « Connexion manuelle » › Certificat : joindre l'autorité de cette base (.pem, .crt) ;"))
    else:
        lignes.append(_t("  • fiche de la base › « Certificat de la base… » : déposer le certificat d'autorité fourni par "
                      "le service (.pem, .crt ; IBM Cloud Databases : « ca_certificate_base64 » décodé) ; il est "
                      "rangé dans %s et rechargé à chaque connexion ;") % (affiche_base or "cert/<namespace>/<base>.pem"))
    lignes.append(_t("  • ou, pour une autorité d'entreprise : fenêtre de connexion à Vault › Avancé › certificat ;"))
    if base.moteur == "postgres":
        demande = sslmode_demande(base.options)
        if demande in ("require", "verify-ca") and reglages.get("verifierTlsBases", True):
            lignes.append(_t("  • Vault demande seulement sslmode=%s ; l'outil le renforce en verify-full. Pour s'en tenir "
                          "à %s : Paramètres › décocher « Vérifier le certificat des bases ».") % (demande, demande))
    return "\n".join(lignes)


def aide_connexion(base, texte):
    """Explication des échecs connus d'Oracle (mode thin) et de SQL Server ; "" sinon."""
    t = texte or ""
    lignes = []
    if base.moteur == "oracle":
        if "DPY-3001" in t:
            lignes.append(_t("Le serveur Oracle exige son chiffrement natif (Native Network Encryption). Le pilote "
                          "oracledb en mode « thin » ne le connaît pas, et le mode « thick » (bibliothèque C) est "
                          "bloqué par le verrou. Demandez un accès TCPS (TLS) à la base."))
        if re.search(r"DPY-30(10|15)", t):
            lignes.append(_t("Le compte utilise un ancien format de mot de passe Oracle (10G) que le mode thin refuse. "
                          "Le DBA doit renouveler le mot de passe du compte (format 11G/12C)."))
        if re.search(r"ORA-12514|DPY-6001", t):
            lignes.append(_t("Le listener ne connaît pas ce service : vérifiez le nom de service dans Vault."))
        if re.search(r"ORA-12505|DPY-6003", t):
            lignes.append(_t("Le listener ne connaît pas ce SID : vérifiez le SID dans Vault (ou donnez un nom de "
                          "service)."))
    elif base.moteur == "mssql":
        inst = base.options.get("instance")
        port = base.hotes[0][1] if base.hotes else 0
        if inst and not port and re.search(r"20009|Unable to connect", t, re.I):
            lignes.append(_t("Instance nommée « %s » sans port : l'outil demande son port au service SQL Browser "
                          "(UDP 1434), souvent filtré. Faites ajouter le port dans Vault (hote\\%s,port ou "
                          "hote:port).") % (inst, inst))
        if mssql_chiffre(base.options) and re.search(r"20002|20017|connection failed", t, re.I):
            lignes.append(_t("Le chiffrement est exigé (encrypt) : le serveur ne le propose peut-être pas, ou "
                          "n'accepte pas la version de TLS de pymssql."))
    elif base.moteur == "redis":
        tls = _vrai(base.options.get("tls"))
        if tls and re.search(r"handshake|timed out|WRONG_VERSION|wrong version|record layer|EOF occurred", t, re.I):
            lignes.append(_t("Le serveur ne répond pas en TLS : ce Redis n'est peut-être pas chiffré (connexion manuelle : "
                          "décochez TLS ; Vault : « tls » de la configuration)."))
        elif not tls and re.search(r"connexion Redis coupée|Redis connection closed|reset|Connection aborted|closed",
                                   t, re.I):
            lignes.append(_t("Le serveur a coupé la connexion : ce port attend peut-être TLS (connexion manuelle : cochez TLS)."))
        if "WRONGPASS" in t or "NOAUTH" in t:
            lignes.append(_t("Mot de passe ou compte refusé. Redis sans ACL (version 5 ou compte « default ») : laissez "
                          "l'utilisateur vide."))
    return ("\n\n" + "\n".join(lignes)) if lignes else ""


def _ouvrir_avec_verrou(fonction):
    """Lance l'ouverture ; si le verrou a refusé des hôtes annoncés par le serveur, le signale."""
    refus_recents()
    try:
        return fonction()
    except ErreurOutil:
        raise
    except Exception as e:
        refus = refus_recents()
        if refus:
            raise RefusReseau(refus, message_erreur(e))
        raise


POINT_EXECUTION = "dbaas_explorer_exec"
_DDL_ORACLE = {"CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "RENAME", "COMMENT", "AUDIT", "NOAUDIT",
               "PURGE", "FLASHBACK", "ANALYZE"}


def est_ddl_oracle(instruction):
    return type_instruction_sql(instruction, "oracle").split(" ")[0] in _DDL_ORACLE


def controle_transaction(instruction, dialecte):
    """« commit » / « rollback » pour un COMMIT / ROLLBACK tapé, « autre » pour BEGIN, SAVEPOINT, SET
    TRANSACTION…, None pour une instruction ordinaire (bloc PL/SQL ou T-SQL BEGIN…END compris)."""
    mots = re.findall(r"[a-z_][a-z0-9_$#]*", code_sql(instruction, dialecte).lower())
    if not mots:
        return None
    v, suite = mots[0], mots[1:]
    w = suite[0] if suite else ""
    if v == "commit" or (dialecte == "postgres" and v == "end"):
        return "commit" if all(m in ("work", "tran", "transaction") for m in suite) else "autre"
    if v in ("rollback", "abort"):
        return "rollback" if all(m in ("work", "tran", "transaction") for m in suite) else "autre"
    if v in ("savepoint", "release") or (v == "start" and w == "transaction") or (v == "set" and w == "transaction"):
        return "autre"
    if v == "save" and w in ("tran", "transaction"):
        return "autre"
    if v == "begin" and (dialecte == "postgres" or w in ("tran", "transaction", "distributed")):
        return "autre"
    if v == "prepare" and w == "transaction":
        return "autre"
    return None


class ConnecteurSql(Connecteur):
    langage = "sql"
    cnx = None

    def _meta(self, sql, params=None):
        with self.verrou:
            if getattr(self, "ferme", False):
                raise ErreurOutil(_t("Connexion fermée."))
            cur = self.cnx.cursor()
            try:
                cur.execute(sql, params) if params is not None else cur.execute(sql)
                lignes = cur.fetchall()
            finally:
                try:
                    cur.close()
                except Exception:
                    pass
                if not self.en_transaction:
                    try:
                        self.cnx.rollback()
                    except Exception:
                        pass
        return lignes

    def _avant_lecture(self, cur):
        pass

    def _adapter(self, sql):
        return sql

    def executer(self, texte, limite):
        instructions = decouper_sql(texte, self.dialecte)
        if not instructions:
            raise ErreurOutil(_t("Rien à exécuter."))
        types = [type_instruction_sql(s, self.dialecte) for s in instructions]
        tables = tables_requete(instructions, self.dialecte)
        self.controler_lecture(types, lambda: verifier_lecture_seule(instructions, self.dialecte), tables)
        if self.ecriture:
            ctl = [controle_transaction(s, self.dialecte) for s in instructions]
            if any(ctl):
                return self._transaction_tapee(instructions, ctl, types, tables)
        return self.executer_journalise(types, lambda: self._executer_sql(instructions, limite), tables)

    def _transaction_tapee(self, instructions, ctl, types, tables):
        """COMMIT ou ROLLBACK tapé seul : fait comme les boutons (et inscrit au journal). BEGIN, SAVEPOINT,
        SET TRANSACTION… ou COMMIT au milieu d'autres instructions : refusé, l'outil gère la transaction."""
        if len(instructions) == 1 and ctl[0] in ("commit", "rollback"):
            if not self.identite_audit:
                raise ErreurOutil(_t("Identité Vault inconnue : rien n'est lancé. Reconnectez-vous à Vault."))
            if ctl[0] == "commit":
                self.valider()
                return [Resultat(message=_t("COMMIT effectué : les modifications sont enregistrées."))]
            self.annuler_transaction()
            return [Resultat(message=_t("ROLLBACK effectué : les modifications non validées sont annulées."))]
        self.journal("requete_refusee", sans_echec=True, types_requete=types, tables=tables, mode="ecriture",
                     raison=_t("instruction de transaction"))
        raise ErreurOutil(_t("« %s » refusé : l'outil gère lui-même la transaction (retour au point d'avant "
                          "l'exécution en cas d'erreur, inscription au journal).\nUtilisez « Valider (COMMIT) » ou "
                          "« Annuler (ROLLBACK) », ou tapez COMMIT ou ROLLBACK seul.")
                          % next(t for t, c in zip(types, ctl) if c))

    # --- transaction en écriture : chaque exécution est « tout ou rien » ---
    # Avant chaque exécution (un clic sur « Exécuter »), un point de sauvegarde. Si une instruction échoue,
    # retour à ce point : rien de cette exécution n'est appliqué, les exécutions précédentes restent en
    # attente de COMMIT et la transaction continue (plus besoin de décocher puis recocher l'écriture).
    # Si le serveur a abandonné toute la transaction, ROLLBACK complet et nouvelle transaction, avec un
    # message clair. Oracle : statement par statement déjà atomique, mais le DDL valide tout seul.
    _SQL_POINT = {"postgres": ("SAVEPOINT %s", "ROLLBACK TO SAVEPOINT %s", "RELEASE SAVEPOINT %s"),
                  "oracle": ("SAVEPOINT %s", "ROLLBACK TO SAVEPOINT %s", ""),
                  "mssql": ("SAVE TRANSACTION %s", "ROLLBACK TRANSACTION %s", "")}

    def _point(self, cur, etape):
        sql = self._SQL_POINT.get(self.dialecte, ("", "", ""))[etape]
        if sql:
            cur.execute(sql % POINT_EXECUTION)
        return bool(sql)

    def _transaction_ouverte(self, cur):
        """Le serveur a-t-il des modifications non validées ? True / False, None si on ne sait pas."""
        try:
            if self.dialecte == "postgres":
                version = getattr(getattr(self.cnx, "info", None), "server_version", None) or \
                    getattr(self.cnx, "server_version", 0)
                if int(version or 0) < 100000:
                    return None                         # une requête qui échoue ferait échouer la transaction
                cur.execute("SELECT txid_current_if_assigned() IS NOT NULL")
                return bool(cur.fetchone()[0])
            if self.dialecte == "oracle":
                cur.execute("SELECT DBMS_TRANSACTION.LOCAL_TRANSACTION_ID FROM dual")
                return cur.fetchone()[0] is not None
        except Exception:
            return None
        return None

    def _apres_erreur(self, cur, point_pose, etat_avant):
        """Remet la transaction en état après une erreur. Renvoie (issue, explication)."""
        if point_pose:
            try:
                self._point(cur, 1)
                try:
                    self._point(cur, 2)
                except Exception:
                    pass
                self.en_transaction = etat_avant
                return "execution_annulee", (
                    _t("Rien de cette exécution n'est appliqué (retour au point d'avant l'exécution). ")
                    + (_t("Les modifications précédentes restent en attente de « Valider (COMMIT) ».")
                       if etat_avant else _t("Aucune modification en attente."))
                    + _t(" L'écriture reste autorisée : corrigez et relancez."))
            except Exception:
                pass
        try:
            self.cnx.rollback()
        except Exception as e:
            self.en_transaction = False
            return "connexion_perdue", (_t("La connexion à la base semble perdue (%s) : les modifications non validées "
                                        "sont perdues. Fermez l'onglet et reconnectez-vous.")
                                        % message_erreur(e).split("\n")[0][:120])
        self.en_transaction = False
        return "transaction_annulee", (
            _t("Le serveur a abandonné toute la transaction : ROLLBACK complet, les modifications non validées sont "
            "perdues%s. Une nouvelle transaction démarre ; l'écriture reste autorisée.")
            % (_t(" (sauf ce qu'une instruction DDL d'Oracle avait déjà validé)") if self.dialecte == "oracle" else ""))

    def _executer_sql(self, instructions, limite):
        resultats = []
        ecriture = self.ecriture
        self.info_journal = {}
        with self.verrou:
            cur = self.cnx.cursor()
            etat_avant = self.en_transaction
            point_pose = False
            try:
                if not ecriture:
                    self._avant_lecture(cur)
                else:
                    try:
                        point_pose = self._point(cur, 0)
                    except Exception:
                        point_pose = False
                modifie = False
                for k, s in enumerate(instructions):
                    t0 = time.time()
                    try:
                        cur.execute(self._adapter(s))
                    except Exception as e:
                        texte = message_erreur(e)
                        if len(instructions) > 1:
                            texte = _t("Instruction %d/%d : %s") % (k + 1, len(instructions), texte)
                        if not ecriture:
                            if len(instructions) > 1:
                                raise ErreurOutil(texte)
                            raise
                        issue, explication = self._apres_erreur(cur, point_pose, etat_avant)
                        self.info_journal = {"transaction": issue}
                        raise ErreurOutil("%s\n\n%s" % (texte, explication))
                    if cur.description:
                        colonnes = [str(d[0]) for d in cur.description]
                        lignes = cur.fetchmany(limite + 1)
                        tronque = len(lignes) > limite
                        lignes = [[valeur_simple(v) for v in l] for l in lignes[:limite]]
                        resultats.append(Resultat(colonnes, lignes, _t("%d ligne(s)%s") % (
                            len(lignes), _t(" (limite atteinte)") if tronque else ""), tronque,
                            duree=time.time() - t0))
                    else:
                        rc = getattr(cur, "rowcount", -1)
                        msg = (_t("%d ligne(s) concernée(s)") % rc) if rc is not None and rc >= 0 else _t("Instruction exécutée")
                        if ecriture and self.dialecte == "oracle" and est_ddl_oracle(s):
                            msg += _t(" · Oracle a validé la transaction tout seul (COMMIT implicite du DDL)")
                            self.info_journal["commit_implicite"] = True
                            modifie = False
                        elif ecriture:
                            modifie = True
                        r = Resultat(message=msg, duree=time.time() - t0)
                        if isinstance(rc, int) and rc >= 0:
                            r.lignes_concernees = rc
                        resultats.append(r)
                if ecriture:
                    if point_pose:
                        try:
                            self._point(cur, 2)
                        except Exception:
                            pass
                    etat = self._transaction_ouverte(cur)
                    if etat is None:
                        etat = (etat_avant and not self.info_journal.get("commit_implicite")) or modifie
                    self.en_transaction = etat
                    if not etat and self.dialecte == "postgres":
                        try:
                            self.cnx.rollback()         # rien à valider : pas de session « idle in transaction »
                        except Exception:
                            pass
            finally:
                try:
                    cur.close()
                except Exception:
                    pass
                if not ecriture:
                    try:
                        self.cnx.rollback()
                    except Exception:
                        pass
        return resultats

    def definir_ecriture(self, oui):
        with self.verrou:
            if not oui and self.en_transaction:
                try:
                    self.cnx.rollback()                 # rien ne reste en suspens en lecture seule
                finally:
                    self.en_transaction = False
            self.ecriture = bool(oui)

    def valider(self):
        with self.verrou:
            if self.ecriture:
                self.journal("commit")                  # pas de COMMIT sans trace
            try:
                self.cnx.commit()
            except Exception as e:
                if self.ecriture:
                    self.journal("commit_echec", sans_echec=True, erreur=message_erreur(e).split("\n")[0][:200])
                raise
            self.en_transaction = False

    def annuler_transaction(self):
        with self.verrou:
            self.cnx.rollback()
            self.en_transaction = False
            if self.ecriture:
                self.journal("rollback", sans_echec=True)

    def fermer(self):
        with self.verrou:
            self.ferme = True
            try:
                if self.en_transaction:
                    self.cnx.rollback()
            except Exception:
                pass
            try:
                self.cnx.close()
            except Exception:
                pass

    @staticmethod
    def guillemets(nom):
        return '"%s"' % str(nom).replace('"', '""')


def sslmode_demande(options):
    """sslmode écrit dans la chaîne, « prefer » sinon (comme libpq)."""
    return str(options.get("sslmode") or "").strip().lower() or "prefer"


def _version_libpq(mod):
    try:
        if hasattr(mod, "pq"):
            return int(mod.pq.version())
        return int(mod.extensions.libpq_version())
    except Exception:
        return 0


class ConnecteurPostgres(ConnecteurSql):
    dialecte = "postgres"

    def ouvrir(self):
        mod = pilote("postgres")
        if mod is None:
            raise ErreurOutil(message_pilote_absent("postgres"))
        self.autoriser_hotes()
        o = self.base.options
        kw = {"host": ",".join(h for h, _p in self.base.hotes), "port": ",".join(str(p) for _h, p in self.base.hotes),
              "dbname": self.base_courante or "postgres", "user": self.utilisateur, "password": self._mdp,
              "connect_timeout": 10, "application_name": APP_NAME}
        demande = sslmode_demande(o)
        sslmode = demande
        if self.reglages.get("verifierTlsBases", True) and sslmode in ("require", "verify-ca"):
            sslmode = "verify-full"
        kw["sslmode"] = sslmode
        self.tls = (demande, sslmode)
        nom = (self.reglages.get("nomsTlsBases") or {}).get(self.base.cle_certificat()) or ""
        if nom and len(self.base.hotes) == 1 and est_adresse_ip(self.base.hotes[0][0]):
            # Vault donne l'IP, le certificat porte le nom : on se connecte à l'IP en vérifiant le nom
            kw["host"], kw["hostaddr"] = nom, self.base.hotes[0][0]
        if sslmode in ("verify-full", "verify-ca"):
            ca = self.autorites()
            if ca:
                kw["sslrootcert"] = ca
            elif _version_libpq(mod) >= 160000:
                kw["sslrootcert"] = "system"        # autorités du système (libpq 16 et plus)
        for k in ("target_session_attrs", "options", "sslnegotiation"):
            if o.get(k):
                kw[k] = o[k]
        self._psycopg3 = PILOTES["postgres"]["nom"] == "psycopg"
        self.cnx = _ouvrir_avec_verrou(lambda: mod.connect(**kw))
        self._session(lecture=True)
        self.version = (self._meta("SHOW server_version")[0][0])
        self.version = "PostgreSQL %s" % self.version

    def _session(self, lecture):
        try:
            self.cnx.rollback()
        except Exception:
            pass
        if self._psycopg3:
            self.cnx.autocommit = False
            self.cnx.read_only = bool(lecture)
        else:
            self.cnx.set_session(readonly=bool(lecture), autocommit=False)

    def definir_ecriture(self, oui):
        with self.verrou:
            self._session(lecture=not oui)
            self.en_transaction = False
            self.ecriture = bool(oui)

    def interrompre(self):
        self.cnx.cancel()

    def racines(self):
        lignes = self._meta("SELECT nspname FROM pg_namespace WHERE nspname !~ '^pg_' "
                            "AND nspname <> 'information_schema' ORDER BY 1")
        noeuds = [Noeud(n, "schema", (n,)) for (n,) in lignes]
        noeuds.append(Noeud(_t("Bases du serveur"), "bases"))
        return noeuds

    def enfants(self, noeud):
        if noeud.genre == "bases":
            lignes = self._meta("SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1")
            return [Noeud(n, "base", (n,), _t("base courante") if n == self.base_courante else "", True) for (n,) in lignes]
        if noeud.genre == "schema":
            lignes = self._meta("SELECT c.relname, c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                "WHERE n.nspname = %(s)s AND c.relkind IN ('r','v','m','p','f') ORDER BY 1",
                                {"s": noeud.chemin[0]})
            return [Noeud(n, "vue" if k in ("v", "m") else "table", noeud.chemin + (n,),
                          {"v": "vue", "m": _t("vue matérialisée"), "p": _t("partitionnée"), "f": "externe"}.get(k, ""))
                    for n, k in lignes]
        if noeud.genre in ("table", "vue"):
            lignes = self._meta("SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull "
                                "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
                                "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %(s)s "
                                "AND c.relname = %(t)s AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
                                {"s": noeud.chemin[0], "t": noeud.chemin[1]})
            return [Noeud(n, "colonne", noeud.chemin + (n,), t + (" not null" if nn else ""), True)
                    for n, t, nn in lignes]
        return []

    def requete_pour(self, noeud, genre="select"):
        s, t = noeud.chemin[0], noeud.chemin[1]
        nom = "%s.%s" % (self.guillemets(s), self.guillemets(t))
        if genre == "count":
            return "SELECT count(*) FROM %s;" % nom
        return "SELECT * FROM %s LIMIT 100;" % nom

    def exemple(self):
        return (_t("-- %s · lecture seule\nSELECT current_user AS compte, current_database() AS base, now() AS maintenant;\n") % self.version)


_RE_VALEUR_TNS = re.compile(r"^[A-Za-z0-9_.\-$#:%\[\]]+$")


def oracle_tcps(base):
    if base.descripteur:
        return bool(re.search(r"PROTOCOL\s*=\s*TCPS", base.descripteur, re.I))
    return (base.options.get("protocol") or "").lower() == "tcps"


def nom_schema_oracle(texte):
    """Nom de schéma Oracle sûr pour ALTER SESSION : SCHEMA_X (mis en majuscules) ou "Nom Exact" entre
    guillemets. ErreurOutil sinon (rien d'autre ne peut entrer dans l'instruction)."""
    t = str(texte or "").strip()
    if re.match(r"^[A-Za-z][A-Za-z0-9_$#]{0,127}$", t):
        return t.upper()
    if re.match(r'^"[^"\x00-\x1f]{1,128}"$', t):
        return t
    raise ErreurOutil(_t("Nom de schéma Oracle invalide : %s\nLettres, chiffres, _ $ # (ou un nom exact entre "
                      "guillemets).") % t[:60])


def descripteur_oracle(hotes, service="", sid="", tcps=False, delai=10):
    """Descripteur Oracle Net construit à la main : garde TCPS avec un SID (makedsn ne sait faire que TCP)
    et tous les hôtes (repli de l'un à l'autre). Les valeurs ne peuvent rien ajouter au descripteur."""
    if not hotes:
        raise ErreurOutil(_t("Adresse de la base Oracle inconnue."))
    if not service and not sid:
        raise ErreurOutil(_t("Ni service ni SID connu pour cette base Oracle."))
    for valeur in [h for h, _p in hotes] + [service, sid]:
        if valeur and not _RE_VALEUR_TNS.match(str(valeur)):
            raise ErreurOutil(_t("Valeur refusée dans l'adresse Oracle : %r") % (valeur,))
    proto = "TCPS" if tcps else "TCP"
    adresses = "".join("(ADDRESS=(PROTOCOL=%s)(HOST=%s)(PORT=%d))" % (proto, str(h).strip("[]"), int(p or 1521))
                       for h, p in hotes)
    if len(hotes) > 1:
        adresses = "(ADDRESS_LIST=(FAILOVER=ON)(LOAD_BALANCE=OFF)%s)" % adresses
    donnees = ("(SERVICE_NAME=%s)" % service) if service else ("(SID=%s)" % sid)
    return "(DESCRIPTION=(CONNECT_TIMEOUT=%d)(RETRY_COUNT=0)%s(CONNECT_DATA=%s))" % (delai, adresses, donnees)


class ConnecteurOracle(ConnecteurSql):
    dialecte = "oracle"

    def ouvrir(self):
        od = pilote("oracle")
        if od is None:
            raise ErreurOutil(message_pilote_absent("oracle"))
        self.autoriser_hotes()
        b = self.base
        tcps = oracle_tcps(b)
        if b.descripteur:
            dsn = b.descripteur
        elif len(b.hotes) == 1 and b.base:
            h, p = b.hotes[0]
            dsn = "%s%s:%s/%s" % ("tcps://" if tcps else "", h, p or 1521, b.base)    # Easy Connect, comme avant
        elif len(b.hotes) == 1 and b.sid and not tcps:
            h, p = b.hotes[0]
            dsn = od.makedsn(h, p or 1521, sid=b.sid)
        else:
            # TCPS avec un SID (makedsn ne sait faire que TCP), ou plusieurs hôtes : descripteur complet
            dsn = descripteur_oracle(b.hotes, b.base, b.sid, tcps)
        try:
            od.defaults.fetch_lobs = False
        except Exception:
            pass
        kw = {"user": self.utilisateur, "password": self._mdp, "dsn": dsn, "tcp_connect_timeout": 10}
        if tcps:
            kw["ssl_context"] = self.contexte_ssl()
        while True:
            try:
                self.cnx = _ouvrir_avec_verrou(lambda: od.connect(**kw))
                break
            except TypeError as e:
                # ancien pilote : paramètre inconnu. Sans ssl_context, TLS reste vérifié (autorités du système).
                m = re.search(r"keyword argument '(\w+)'", str(e))
                if not m or m.group(1) not in ("tcp_connect_timeout", "ssl_context") or m.group(1) not in kw:
                    raise
                kw.pop(m.group(1))
        self.cnx.autocommit = False
        if self.schema_demande:
            nom = nom_schema_oracle(self.schema_demande)
            try:
                cur = self.cnx.cursor()
                try:
                    cur.execute("ALTER SESSION SET CURRENT_SCHEMA = %s" % nom)
                finally:
                    cur.close()
            except Exception as e:
                raise ErreurOutil(_t("Schéma « %s » refusé par Oracle : %s") % (nom, message_erreur(e)))
        self.version = "Oracle %s" % getattr(self.cnx, "version", "?")
        try:
            self.schema = self._meta("SELECT SYS_CONTEXT('USERENV','CURRENT_SCHEMA') FROM dual")[0][0]
        except Exception:
            self.schema = (self.utilisateur or "").upper()

    def _avant_lecture(self, cur):
        cur.execute("SET TRANSACTION READ ONLY")

    def avertissement(self, texte):
        """Oracle valide tout seul la transaction avant et après une instruction DDL : on prévient avant."""
        if not self.ecriture:
            return ""
        types = [type_instruction_sql(s, "oracle") for s in decouper_sql(texte, "oracle")]
        ddl = []
        for t in types:
            if (t.split(" ")[0] in _DDL_ORACLE or (t.startswith("PL/SQL") and re.search(r"COMMIT|ROLLBACK", t))) \
                    and t not in ddl:
                ddl.append(t)
        if not ddl:
            return ""
        return (_t("Sur Oracle, %s valide la transaction tout seul (COMMIT implicite) : impossible à annuler ensuite "
                "avec « Annuler (ROLLBACK) ».%s\n\nExécuter quand même ?")
                % (", ".join(ddl), _t("\nLes modifications en attente seront validées en même temps.")
                   if self.en_transaction else ""))

    def _adapter(self, sql):
        s = sql.strip()
        if re.match(r"^\s*(begin|declare)\b", s, re.I) or re.search(r"\bend\s*;\s*$", s, re.I):
            return s
        return s.rstrip(";").strip()

    def interrompre(self):
        self.cnx.cancel()

    # Arbre des objets. Un compte applicatif a souvent un schéma vide : ses tables appartiennent à un autre
    # schéma (droits accordés), souvent atteintes par des synonymes. On liste donc les schémas qui ont des
    # tables ou des vues VISIBLES pour ce compte (pas tous les comptes de la base), le schéma courant en tête ;
    # sous un schéma, ses tables, ses vues et ses synonymes (vers la vraie table).
    _SCHEMAS_ORACLE = ("SYS", "SYSTEM", "XDB", "MDSYS", "CTXSYS", "ORDSYS", "ORDDATA", "ORDPLUGINS", "OUTLN",
                       "DBSNMP", "APPQOSSYS", "WMSYS", "EXFSYS", "OLAPSYS", "LBACSYS", "DVSYS", "DVF", "AUDSYS",
                       "GSMADMIN_INTERNAL", "OJVMSYS", "SI_INFORMTN_SCHEMA", "MDDATA", "SPATIAL_CSW_ADMIN_USR",
                       "SPATIAL_WFS_ADMIN_USR", "FLOWS_FILES", "ANONYMOUS", "XS$NULL", "DBSFWUSER", "REMOTE_SCHEDULER_AGENT",
                       "GGSYS", "SYSBACKUP", "SYSDG", "SYSKM", "SYSRAC", "SYS$UMF", "DIP", "ORACLE_OCM", "TSMSYS")

    def _systeme(self):
        """Condition SQL « owner n'est pas un schéma d'Oracle » (12c+ : colonne oracle_maintained)."""
        if self.version_majeure() >= 12:
            return "NOT IN (SELECT username FROM all_users WHERE oracle_maintained = 'Y')"
        return "NOT IN (%s)" % ", ".join("'%s'" % n for n in self._SCHEMAS_ORACLE)

    def version_majeure(self):
        try:
            return int(str(getattr(self.cnx, "version", "") or "0").split(".")[0])
        except ValueError:
            return 0

    def racines(self):
        systeme = self._systeme()
        lignes = self._meta("SELECT owner FROM all_tables WHERE owner %s UNION SELECT owner FROM all_views "
                            "WHERE owner %s ORDER BY 1" % (systeme, systeme))
        noms = [n for (n,) in lignes if n]
        if self.schema in noms:
            noms.remove(self.schema)
        noms.insert(0, self.schema)
        return [Noeud(n, "schema", (n,), _t("schéma courant") if n == self.schema else "") for n in noms]

    def enfants(self, noeud):
        if noeud.genre == "schema":
            lignes = self._meta(
                "SELECT table_name, 'T', NULL, NULL FROM all_tables WHERE owner = :o AND NVL(dropped, 'NO') = 'NO' "
                "UNION ALL SELECT view_name, 'V', NULL, NULL FROM all_views WHERE owner = :o "
                "UNION ALL SELECT synonym_name, 'S', table_owner, table_name FROM all_synonyms "
                "WHERE owner = :o AND db_link IS NULL AND table_owner %s ORDER BY 1" % self._systeme(),
                {"o": noeud.chemin[0]})
            noeuds = []
            for n, k, proprio, cible in lignes:
                if k == "S":
                    noeuds.append(Noeud(n, "table", (proprio, cible), _t("synonyme → %s.%s") % (proprio, cible)))
                else:
                    noeuds.append(Noeud(n, "vue" if k == "V" else "table", noeud.chemin + (n,),
                                        "vue" if k == "V" else ""))
            return noeuds
        if noeud.genre in ("table", "vue"):
            lignes = self._meta("SELECT column_name, data_type || CASE WHEN data_type IN ('VARCHAR2','CHAR',"
                                "'NVARCHAR2','NCHAR') THEN '(' || char_length || ')' END, nullable "
                                "FROM all_tab_columns WHERE owner = :o AND table_name = :t ORDER BY column_id",
                                {"o": noeud.chemin[0], "t": noeud.chemin[1]})
            return [Noeud(n, "colonne", noeud.chemin + (n,), (t or "") + (" not null" if nn == "N" else ""), True)
                    for n, t, nn in lignes]
        return []

    def requete_pour(self, noeud, genre="select"):
        nom = "%s.%s" % (self.guillemets(noeud.chemin[0]), self.guillemets(noeud.chemin[1]))
        if genre == "count":
            return "SELECT COUNT(*) FROM %s" % nom
        if 0 < self.version_majeure() < 12:
            return "SELECT * FROM %s WHERE ROWNUM <= 100" % nom      # FETCH FIRST : Oracle 12c et plus
        return "SELECT * FROM %s FETCH FIRST 100 ROWS ONLY" % nom

    def exemple(self):
        return (_t("-- %s · lecture seule\nSELECT USER AS compte, SYS_CONTEXT('USERENV','DB_NAME') AS base, SYSDATE AS maintenant FROM dual\n")
                % self.version)


def mssql_chiffre(options):
    """Chiffrement exigé par la chaîne de connexion (encrypt=true/strict/mandatory, ou tls/ssl du secret)."""
    return _vrai(options.get("encrypt")) or _vrai(options.get("tls")) or _vrai(options.get("ssl"))


class ConnecteurMssql(ConnecteurSql):
    dialecte = "mssql"

    def ouvrir(self):
        ms = pilote("mssql")
        if ms is None:
            raise ErreurOutil(message_pilote_absent("mssql"))
        self.autoriser_hotes()
        h, p = self.base.hotes[0] if self.base.hotes else ("", 0)
        if not h:
            raise ErreurOutil(_t("Adresse du serveur SQL Server inconnue."))
        o = self.base.options
        kw = {"user": self.utilisateur, "password": self._mdp, "database": self.base_courante or "",
              "login_timeout": 10, "appname": APP_NAME, "autocommit": False}
        inst = o.get("instance") or ""
        if inst and not p:
            kw["server"] = "%s\\%s" % (h, inst)         # port de l'instance demandé à SQL Browser (UDP 1434)
        else:
            kw["server"], kw["port"] = h, str(p or 1433)  # pymssql ignore le port s'il reçoit une instance
        if mssql_chiffre(o):
            kw["encryption"] = "require"
        if re.sub(r"\s", "", str(o.get("applicationintent") or "")).lower() == "readonly":
            kw["read_only"] = True                      # réplique en lecture d'un groupe de disponibilité
        try:
            self.cnx = _ouvrir_avec_verrou(lambda: ms.connect(**kw))
        except TypeError as e:
            if "encryption" in str(e) or "read_only" in str(e):
                raise ErreurOutil(_t("pymssql %s est trop ancien pour les options de cette base (chiffrement "
                                  "demandé par Vault).\nMettez-le à jour : %s")
                                  % ((PILOTES.get("mssql") or {}).get("version", ""), commande_pip("-U pymssql")))
            raise
        v = self._meta("SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(32)), DB_NAME()")[0]
        self.version = "SQL Server %s" % v[0]
        self.base_courante = v[1] or self.base_courante

    def interrompre(self):
        c = getattr(self.cnx, "_conn", None)
        if c is None or not hasattr(c, "cancel"):
            raise ErreurOutil(_t("pymssql ne sait pas interrompre cette requête."))
        c.cancel()

    @staticmethod
    def guillemets(nom):
        return "[%s]" % str(nom).replace("]", "]]")

    def racines(self):
        lignes = self._meta("SELECT s.name FROM sys.schemas s WHERE s.schema_id IN (SELECT DISTINCT schema_id "
                            "FROM sys.objects WHERE type IN ('U','V')) ORDER BY 1")
        noeuds = [Noeud(n, "schema", (n,)) for (n,) in lignes]
        noeuds.append(Noeud(_t("Bases du serveur"), "bases"))
        return noeuds

    def enfants(self, noeud):
        if noeud.genre == "bases":
            lignes = self._meta("SELECT name FROM sys.databases WHERE HAS_DBACCESS(name) = 1 ORDER BY name")
            return [Noeud(n, "base", (n,), _t("base courante") if n == self.base_courante else "", True) for (n,) in lignes]
        if noeud.genre == "schema":
            lignes = self._meta("SELECT o.name, o.type FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id "
                                "WHERE s.name = %(s)s AND o.type IN ('U','V') ORDER BY o.name", {"s": noeud.chemin[0]})
            return [Noeud(n, "vue" if k.strip() == "V" else "table", noeud.chemin + (n,),
                          "vue" if k.strip() == "V" else "") for n, k in lignes]
        if noeud.genre in ("table", "vue"):
            lignes = self._meta(
                "SELECT c.name, t.name + CASE WHEN t.name IN ('varchar','nvarchar','char','nchar','varbinary') "
                "THEN '(' + CASE WHEN c.max_length = -1 THEN 'max' ELSE CAST(CASE WHEN t.name IN ('nvarchar','nchar') "
                "THEN c.max_length / 2 ELSE c.max_length END AS varchar(10)) END + ')' ELSE '' END, c.is_nullable "
                "FROM sys.columns c JOIN sys.types t ON t.user_type_id = c.user_type_id "
                "JOIN sys.objects o ON o.object_id = c.object_id JOIN sys.schemas s ON s.schema_id = o.schema_id "
                "WHERE s.name = %(s)s AND o.name = %(t)s ORDER BY c.column_id",
                {"s": noeud.chemin[0], "t": noeud.chemin[1]})
            return [Noeud(n, "colonne", noeud.chemin + (n,), (t or "") + ("" if nn else " not null"), True)
                    for n, t, nn in lignes]
        return []

    def requete_pour(self, noeud, genre="select"):
        nom = "%s.%s" % (self.guillemets(noeud.chemin[0]), self.guillemets(noeud.chemin[1]))
        if genre == "count":
            return "SELECT COUNT(*) FROM %s;" % nom
        return "SELECT TOP 100 * FROM %s;" % nom

    def exemple(self):
        return (_t("-- %s · lecture seule\nSELECT SUSER_SNAME() AS compte, DB_NAME() AS base, SYSDATETIME() AS maintenant;\n")
                % self.version)


class ConnecteurMongoBase(Connecteur):
    """Partie commune au vrai MongoDB et à la démo : analyse et contrôle des commandes."""
    langage = "mongo"
    dialecte = "mongo"

    def fabrique(self):
        return Fabrique()

    def executer(self, texte, limite):
        cmd = analyser_commande_mongo(texte, self.fabrique())
        types, tables = [type_commande_mongo(cmd)], tables_mongo(cmd)
        self.controler_lecture(types, lambda: verifier_mongo_lecture(cmd), tables)
        return self.executer_journalise(types, lambda: self._executer_mongo(cmd, limite), tables)

    def _executer_mongo(self, cmd, limite):
        t0 = time.time()
        if cmd.genre == "use":
            self.base_courante = cmd.nom
            return [Resultat(message=_t("Base courante : %s") % cmd.nom)]
        with self.verrou:
            r = self._executer(cmd, limite)
        r.duree = time.time() - t0
        return [r]

    def racines(self):
        with self.verrou:
            noms = self._bases()
        return [Noeud(n, "base", (n,), _t("base courante") if n == self.base_courante else "") for n in noms]

    def enfants(self, noeud):
        with self.verrou:
            if noeud.genre == "base":
                return [Noeud(c, "collection", (noeud.chemin[0], c)) for c in sorted(self._collections(noeud.chemin[0]))]
            if noeud.genre == "collection":
                champs = self._champs(noeud.chemin[0], noeud.chemin[1])
                return [Noeud(k, "champ", noeud.chemin + (k,), t, True) for k, t in champs]
        return []

    def requete_pour(self, noeud, genre="select"):
        self.base_courante = noeud.chemin[0]
        nom = json.dumps(noeud.chemin[1], ensure_ascii=False)
        if genre == "count":
            return "db.getCollection(%s).countDocuments({})" % nom
        return "db.getCollection(%s).find({}).limit(50)" % nom

    def exemple(self):
        return (_t("// %s · lecture seule · base courante : %s\n// db.getCollection(\"nom\").find({champ: \"valeur\"}).limit(20)\n"
                "show collections\n") % (self.version, self.base_courante or "?"))

    @staticmethod
    def _type_champ(v):
        n = _nom_type(v)
        return {"str": "string", "int": "int", "float": "double", "bool": "bool", "dict": "object",
                "list": "array", "NoneType": "null", "datetime": "date", "IdObjet": "objectId",
                "ObjectId": "objectId"}.get(n, n)


class ConnecteurMongo(ConnecteurMongoBase):
    def fabrique(self):
        fab = Fabrique()
        try:
            from bson.objectid import ObjectId
            from bson.decimal128 import Decimal128
            fab.objectid = lambda s: ObjectId(s)
            fab.decimal = lambda s: Decimal128(str(s))
        except Exception:
            pass
        return fab

    def ouvrir(self):
        pm = pilote("mongo")
        if pm is None:
            raise ErreurOutil(message_pilote_absent("mongo"))
        b = self.base
        if b.srv:
            raise ErreurOutil(_t("Les adresses mongodb+srv:// demandent une résolution DNS que le verrou ne permet pas.\n"
                              "Demandez la liste des hôtes du cluster (mongodb://hote1:27017,hote2:27017/…)."))
        self.autoriser_hotes()
        o = b.options
        source = o.get("authsource") or b.base or "admin"
        kw = {"host": ["%s:%d" % (h, p) for h, p in b.hotes], "username": self.utilisateur, "password": self._mdp,
              "authSource": source, "serverSelectionTimeoutMS": 8000, "connectTimeoutMS": 8000,
              "appname": APP_NAME}
        if o.get("replicaset"):
            kw["replicaSet"] = o["replicaset"]
        elif len(b.hotes) == 1:
            kw["directConnection"] = True
        if o.get("authmechanism"):
            kw["authMechanism"] = o["authmechanism"]
        if o.get("readpreference"):
            kw["readPreference"] = o["readpreference"]
        if str(o.get("tls") or o.get("ssl") or "").lower() in ("true", "1", "yes"):
            kw["tls"] = True
            ca = self.autorites()
            if ca:
                kw["tlsCAFile"] = ca

        def connecter():
            client = pm.MongoClient(**kw)
            try:
                info = client[source].command("buildInfo")
            except Exception:
                client.close()
                raise
            return client, info
        self.client, info = _ouvrir_avec_verrou(connecter)
        self.version = "MongoDB %s" % info.get("version", "?")
        if not self.base_courante:
            self.base_courante = source

    def fermer(self):
        try:
            self.client.close()
        except Exception:
            pass

    def _bases(self):
        try:
            noms = self.client.list_database_names()
        except Exception:
            noms = []
        if self.base_courante and self.base_courante not in noms:
            noms.insert(0, self.base_courante)
        return noms

    def _collections(self, db):
        return self.client[db].list_collection_names()

    def _champs(self, db, coll):
        doc = self.client[db][coll].find_one() or {}
        return [(k, self._type_champ(v)) for k, v in doc.items()]

    def _executer(self, cmd, limite):
        db = self.client[self.base_courante or "admin"]
        if cmd.genre == "show_dbs":
            return Resultat(["base"], [[n] for n in self._bases()])
        if cmd.genre == "show_collections":
            return Resultat(["collection"], [[n] for n in sorted(db.list_collection_names())])
        if cmd.genre == "db":
            a0 = cmd.args[0] if cmd.args else None
            if cmd.nom in ("getCollectionNames", "listCollections"):
                return Resultat(["collection"], [[n] for n in sorted(db.list_collection_names())])
            if cmd.nom == "getCollectionInfos":
                return resultat_documents(list(db.list_collections()))
            if cmd.nom in ("runCommand", "adminCommand"):
                cible = self.client.admin if cmd.nom == "adminCommand" else db
                c = a0 if isinstance(a0, dict) else {str(a0): 1}
                return resultat_cle_valeur(cible.command(c))
            if cmd.nom == "stats":
                return resultat_cle_valeur(db.command("dbStats"))
            if cmd.nom in ("serverStatus", "hostInfo"):
                return resultat_cle_valeur(db.command(cmd.nom))
            if cmd.nom == "version":
                return Resultat(["version"], [[db.command("buildInfo").get("version")]])
            if cmd.nom == "getName":
                return Resultat(["base"], [[db.name]])
            if cmd.nom == "currentOp":
                return resultat_cle_valeur(self.client.admin.command("currentOp"))
            raise ErreurOutil(_t("db.%s() non pris en charge.") % cmd.nom)
        coll = db[cmd.collection]
        a = cmd.args
        modifs = dict(cmd.modifs)
        if cmd.op in ("find", "findOne"):
            filtre = a[0] if a else {}
            proj = a[1] if len(a) > 1 else (modifs.get("projection") or modifs.get("project") or [None])[0]
            if cmd.op == "findOne":
                d = coll.find_one(filtre, proj)
                return resultat_documents([d] if d else [])
            cur = coll.find(filtre, proj)
            if "sort" in modifs and modifs["sort"]:
                s = modifs["sort"][0]
                cur = cur.sort(list(s.items()) if isinstance(s, dict) else s)
            if "skip" in modifs and modifs["skip"]:
                cur = cur.skip(int(modifs["skip"][0]))
            demande = int(modifs["limit"][0]) if modifs.get("limit") else 0
            if "count" in modifs or "itcount" in modifs or "size" in modifs:
                return Resultat(["count"], [[coll.count_documents(filtre)]])
            n = min(demande, limite) if demande > 0 else limite
            docs = list(cur.limit(n + 1))
            tronque = len(docs) > n and (demande <= 0 or demande > limite)
            return resultat_documents(docs[:n], tronque)
        if cmd.op == "aggregate":
            pipeline = list(a[0]) if a else []
            ecrit = any(isinstance(e, dict) and ("$out" in e or "$merge" in e) for e in pipeline)
            if not ecrit:
                pipeline.append({"$limit": limite + 1})
            docs = list(coll.aggregate(pipeline, allowDiskUse=bool(modifs.get("allowDiskUse"))))
            return resultat_documents(docs[:limite], len(docs) > limite)
        if cmd.op in ("countDocuments", "count"):
            return Resultat(["count"], [[coll.count_documents(a[0] if a else {})]])
        if cmd.op == "estimatedDocumentCount":
            return Resultat(["count"], [[coll.estimated_document_count()]])
        if cmd.op == "distinct":
            valeurs = coll.distinct(a[0], a[1] if len(a) > 1 else {})
            return Resultat([str(a[0])], [[valeur_simple(v)] for v in valeurs[:limite]], _t("%d valeur(s)") % len(valeurs),
                            len(valeurs) > limite, json_joli(valeurs))
        if cmd.op == "getIndexes":
            return resultat_documents(list(coll.list_indexes()))
        if cmd.op in ("stats", "dataSize", "totalSize", "storageSize"):
            return resultat_cle_valeur(db.command("collStats", cmd.collection))
        if cmd.op == "explain":
            return resultat_cle_valeur(db.command("explain", {"find": cmd.collection, "filter": a[0] if a else {}}))
        # écriture (onglet déverrouillé)
        if cmd.op == "insertOne":
            r = coll.insert_one(a[0])
            return Resultat(message=_t("1 document inséré (_id %s)") % r.inserted_id)
        if cmd.op == "insertMany":
            r = coll.insert_many(a[0])
            return Resultat(message=_t("%d document(s) inséré(s)") % len(r.inserted_ids))
        if cmd.op in ("updateOne", "updateMany", "replaceOne"):
            fn = {"updateOne": coll.update_one, "updateMany": coll.update_many, "replaceOne": coll.replace_one}[cmd.op]
            opts = a[2] if len(a) > 2 and isinstance(a[2], dict) else {}
            r = fn(a[0], a[1], upsert=bool(opts.get("upsert")))
            return Resultat(message=_t("%d trouvé(s), %d modifié(s)%s") % (r.matched_count, r.modified_count,
                                                                       _t(", 1 créé") if r.upserted_id else ""))
        if cmd.op in ("deleteOne", "deleteMany"):
            r = (coll.delete_one if cmd.op == "deleteOne" else coll.delete_many)(a[0] if a else {})
            return Resultat(message=_t("%d document(s) supprimé(s)") % r.deleted_count)
        if cmd.op == "createIndex":
            nom = coll.create_index(list(a[0].items()))
            return Resultat(message=_t("Index créé : %s") % nom)
        raise ErreurOutil(_t("%s() n'est pas pris en charge par l'outil.") % cmd.op)


class ConnecteurEsBase(Connecteur):
    """Partie commune à Elasticsearch réel et à la démo (seule la méthode http change)."""
    langage = "es"
    dialecte = "es"

    def http(self, methode, chemin, corps=None, ndjson=False):
        raise NotImplementedError

    def racines(self):
        cache = self.reglages.get("masquerIndexSysteme", True)
        with self.verrou:
            indices = self.http("GET", "_cat/indices?format=json&h=index,health,status,docs.count,store.size&s=index")
            try:
                alias = self.http("GET", "_cat/aliases?format=json&h=alias,index&s=alias")
            except Exception:
                alias = []
        noeuds = []
        for i in indices or []:
            nom = i.get("index", "")
            if cache and nom.startswith("."):
                continue
            noeuds.append(Noeud(nom, "index", (nom,), _t("%s · %s doc · %s") % (
                i.get("health", "?"), i.get("docs.count", "?"), i.get("store.size", "?"))))
        vus = set()
        for a in alias or []:
            nom = a.get("alias", "")
            if nom in vus or (cache and nom.startswith(".")):
                continue
            vus.add(nom)
            noeuds.append(Noeud(nom, "alias", (nom,), "alias → %s" % a.get("index", "?")))
        return noeuds

    def enfants(self, noeud):
        if noeud.genre not in ("index", "alias"):
            return []
        with self.verrou:
            rep = self.http("GET", "%s/_mapping" % urllib.parse.quote(noeud.chemin[0], safe=",*"))
        champs = []

        def parcourir(props, prefixe):
            for k, v in sorted((props or {}).items()):
                nom = "%s.%s" % (prefixe, k) if prefixe else k
                if isinstance(v, dict) and "properties" in v:
                    parcourir(v["properties"], nom)
                elif isinstance(v, dict):
                    champs.append((nom, v.get("type", "object")))
        for _idx, m in (rep or {}).items():
            parcourir(((m or {}).get("mappings") or {}).get("properties"), "")
            break
        return [Noeud(n, "champ", noeud.chemin + (n,), t, True) for n, t in champs]

    def requete_pour(self, noeud, genre="select"):
        if genre == "count":
            return "GET %s/_count" % noeud.chemin[0]
        return "GET %s/_search\n{\n  \"query\": {\"match_all\": {}},\n  \"size\": 50\n}" % noeud.chemin[0]

    def exemple(self):
        return (_t("# %s · lecture seule\nGET _cluster/health\n\nGET _cat/indices?v&s=index\n") % self.version)

    def executer(self, texte, limite):
        methode, chemin, corps, ndjson = analyser_requete_es(texte)
        types, tables = [type_requete_es(methode, chemin)], tables_es(chemin)

        def verifier():
            if not es_est_lecture(methode, chemin):
                raise RefusLectureSeule(_t("Lecture seule : %s %s refusé.\nCochez « Autoriser l'écriture » pour cet "
                                        "onglet si vous devez vraiment modifier le cluster.") % (methode, chemin))
        self.controler_lecture(types, verifier, tables)
        if re.match(r"^_cat(/|$)", chemin) and "format=" not in chemin:
            chemin += ("&" if "?" in chemin else "?") + "format=json"
            chemin = re.sub(r"([?&])v(&|$)", r"\1", chemin).replace("?&", "?").rstrip("&")

        def faire():
            t0 = time.time()
            with self.verrou:
                rep = self.http(methode, chemin, corps, ndjson)
            return [resultats_es(rep, chemin, time.time() - t0)]
        return self.executer_journalise(types, faire, tables)


class ConnecteurElastic(ConnecteurEsBase):
    def ouvrir(self):
        if not self.base.url_es:
            raise ErreurOutil(_t("Adresse Elasticsearch inconnue pour cette base."))
        u = urllib.parse.urlsplit(self.base.url_es)
        if u.scheme == "http" and not self.reglages.get("_http_ok"):
            raise ErreurOutil(_t("L'adresse est en http : le mot de passe circulerait en clair."))
        self._auth = "Basic " + base64.b64encode(("%s:%s" % (self.utilisateur, self._mdp)).encode("utf-8")).decode("ascii")
        self._ctx = self.contexte_ssl() if u.scheme == "https" and self.certificats_base() else None
        with self.verrou:
            info = self.http("GET", "")
        self.version = "Elasticsearch %s" % ((info.get("version") or {}).get("number", "?"))
        if (info.get("version") or {}).get("distribution") == "opensearch":
            self.version = "OpenSearch %s" % info["version"].get("number", "?")

    def http(self, methode, chemin, corps=None, ndjson=False):
        url = self.base.url_es.rstrip("/") + "/" + chemin.lstrip("/")
        entetes = {"Authorization": self._auth, "Accept": "application/json",
                   "User-Agent": "%s/%s" % (APP_NAME.replace(" ", "-"), VERSION)}
        if corps is not None:
            entetes["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
        status, _h, brut = self.net.requete(methode, url, entetes, corps, delai=60,
                                            contexte=getattr(self, "_ctx", None))
        try:
            rep = json.loads(brut.decode("utf-8")) if brut else {}
        except Exception:
            rep = {"réponse": brut.decode("utf-8", "replace")[:20000]}
        if status >= 400:
            raison = ""
            if isinstance(rep, dict) and isinstance(rep.get("error"), dict):
                e = rep["error"]
                cause = (e.get("root_cause") or [{}])[0]
                raison = "%s : %s" % (cause.get("type") or e.get("type", ""), cause.get("reason") or e.get("reason", ""))
            elif isinstance(rep, dict) and rep.get("error"):
                raison = str(rep.get("error"))
            textes = {401: _t("Identifiants refusés (401)"), 403: _t("Droits insuffisants (403)"), 404: _t("Introuvable (404)")}
            raise ErreurOutil("%s%s" % (textes.get(status, _t("Erreur %d") % status), ("\n" + raison) if raison else ""))
        return rep


# ======================================================================
# Redis : client RESP intégré (module socket, aucun pilote à installer), commandes, lecture seule
# ======================================================================

DELAI_REDIS = 600                       # secondes sans réponse avant d'abandonner une commande (BLPOP…)
TAILLE_VALEUR_REDIS_MAX = 16 * 1024 * 1024
MAX_CLES_ARBRE_REDIS = 5000             # clés parcourues (SCAN) pour un niveau de l'arbre
SEPARATEUR_REDIS = b":"
NOM_CLIENT_REDIS = b"dbaas-explorer"


class SimpleRedis(str):
    """Réponse « +OK », « +PONG »… (chaîne simple)."""


class ErreurReponseRedis(str):
    """Réponse d'erreur « -ERR … », « -WRONGTYPE … », « -MOVED … » (renvoyée, pas levée)."""


class OctetsTronques(bytes):
    """Valeur plus grosse que TAILLE_VALEUR_REDIS_MAX : début seulement (le reste est lu puis jeté)."""
    taille = 0


class ClientRedis:
    """Une connexion RESP2 à un nœud Redis. Les erreurs du serveur sont renvoyées (ErreurReponseRedis) ;
    une erreur de connexion lève une exception, et la connexion ne doit plus servir."""

    def __init__(self, hote, port, contexte=None, delai=15):
        self.hote, self.port = hote, port
        sock = socket.create_connection((hote, port), timeout=delai)
        try:
            if contexte is not None:
                sock = contexte.wrap_socket(sock, server_hostname=hote.strip("[]"))
            sock.settimeout(DELAI_REDIS)
            self.lecteur = sock.makefile("rb")
        except Exception:
            sock.close()
            raise
        self.sock = sock

    def couper(self):
        """Interruption depuis un autre fil : la lecture en cours échoue."""
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass

    def fermer(self):
        for f in (self.lecteur.close, self.sock.close):
            try:
                f()
            except Exception:
                pass

    def envoyer(self, *commandes):
        morceaux = []
        for args in commandes:
            morceaux.append(b"*%d\r\n" % len(args))
            for a in args:
                a = a if isinstance(a, bytes) else str(a).encode("utf-8")
                morceaux.append(b"$%d\r\n%s\r\n" % (len(a), a))
        self.sock.sendall(b"".join(morceaux))

    def _ligne(self):
        ligne = self.lecteur.readline(1024 * 1024)
        if not ligne.endswith(b"\r\n"):
            raise ConnectionError(_t("connexion Redis coupée"))
        return ligne[:1], ligne[1:-2]

    def _octets(self, n):
        if n <= TAILLE_VALEUR_REDIS_MAX:
            data = self.lecteur.read(n + 2)
            if len(data) != n + 2:
                raise ConnectionError(_t("connexion Redis coupée"))
            return data[:-2]
        debut = self.lecteur.read(TAILLE_VALEUR_REDIS_MAX)
        reste = n + 2 - len(debut)
        while reste > 0:
            bloc = self.lecteur.read(min(reste, 1024 * 1024))
            if not bloc:
                raise ConnectionError(_t("connexion Redis coupée"))
            reste -= len(bloc)
        v = OctetsTronques(debut)
        v.taille = n
        return v

    def lire(self):
        t, reste = self._ligne()
        if t == b"+":
            return SimpleRedis(reste.decode("utf-8", "replace"))
        if t == b"-":
            return ErreurReponseRedis(reste.decode("utf-8", "replace"))
        if t in (b":", b"("):
            return int(reste)
        if t in (b"$", b"=", b"!"):
            n = int(reste)
            if n < 0:
                return None
            data = self._octets(n)
            if t == b"=":
                return bytes(data[4:])                       # « txt: » ou « mkd: »
            if t == b"!":
                return ErreurReponseRedis(data.decode("utf-8", "replace"))
            return data
        if t in (b"*", b"~", b">"):
            n = int(reste)
            return None if n < 0 else [self.lire() for _ in range(n)]
        if t == b"%":
            n = int(reste)
            plat = []
            for _ in range(n):
                plat += [self.lire(), self.lire()]
            return plat
        if t == b"|":                                         # attributs (RESP3) : ignorés
            for _ in range(int(reste) * 2):
                self.lire()
            return self.lire()
        if t == b"_":
            return None
        if t == b",":
            return float(reste)
        if t == b"#":
            return reste == b"t"
        raise ConnectionError(_t("réponse Redis illisible : %r") % (t + reste)[:40])


_ECHAPPEMENTS_REDIS = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "a": "\a", "\\": "\\", '"': '"'}
_HEXA = "0123456789abcdefABCDEF"


def decouper_ligne_redis(ligne):
    """Arguments d'une commande Redis tapée comme dans redis-cli : séparés par des espaces ; "…" avec \\n \\t
    \\" \\\\ \\xHH ; '…' avec \\' seulement. Renvoie des octets."""
    args, i, n = [], 0, len(ligne)
    while True:
        while i < n and ligne[i].isspace():
            i += 1
        if i >= n:
            return args
        arg, entre = bytearray(), ""
        while True:
            if i >= n:
                if entre:
                    raise ErreurOutil(_t("Guillemet non fermé : %s") % ligne.strip()[:200])
                break
            c = ligne[i]
            if entre:
                if entre == '"' and c == "\\" and i + 1 < n:
                    s, hexa = ligne[i + 1], ligne[i + 2:i + 4]
                    if s == "x" and len(hexa) == 2 and all(h in _HEXA for h in hexa):
                        arg.append(int(hexa, 16))
                        i += 4
                    else:
                        arg += _ECHAPPEMENTS_REDIS.get(s, s).encode("utf-8")
                        i += 2
                    continue
                if entre == "'" and c == "\\" and ligne[i + 1:i + 2] == "'":
                    arg += b"'"
                    i += 2
                    continue
                if c == entre:
                    i += 1
                    if i < n and not ligne[i].isspace():
                        raise ErreurOutil(_t("Après un guillemet fermant, il faut un espace : %s") % ligne.strip()[:200])
                    break
                arg += c.encode("utf-8")
                i += 1
            else:
                if c.isspace():
                    break
                if c in "\"'":
                    entre = c
                else:
                    arg += c.encode("utf-8")
                i += 1
        args.append(bytes(arg))


def analyser_commandes_redis(texte):
    """Une commande par ligne ; lignes vides et commentaires (# ou //) ignorés."""
    commandes = []
    for ligne in str(texte or "").split("\n"):
        t = ligne.strip()
        if not t or t.startswith("#") or t.startswith("//"):
            continue
        args = decouper_ligne_redis(t)
        if args:
            commandes.append(args)
    if len(commandes) > 500:
        raise ErreurOutil(_t("Plus de 500 commandes à la fois : exécutez-les en plusieurs fois."))
    return commandes


def texte_arg(a):
    return a.decode("utf-8", "replace") if isinstance(a, (bytes, bytearray)) else str(a)


_REDIS_CONTENEURS = {"CONFIG", "CLIENT", "OBJECT", "MEMORY", "XINFO", "ACL", "CLUSTER", "COMMAND", "SLOWLOG",
                     "LATENCY", "SCRIPT", "FUNCTION", "MODULE", "PUBSUB", "XGROUP", "DEBUG"}


def nom_commande_redis(args):
    nom = texte_arg(args[0]).upper() if args else ""
    if nom in _REDIS_CONTENEURS and len(args) > 1:
        return nom, texte_arg(args[1]).upper()
    return nom, ""


def type_commande_redis(args):
    nom, sous = nom_commande_redis(args)
    return ("%s %s" % (nom, sous)).strip()[:60]


_REDIS_LECTURE = set("""
GET MGET GETRANGE SUBSTR STRLEN LCS GETBIT BITCOUNT BITPOS BITFIELD_RO
EXISTS TYPE TTL PTTL EXPIRETIME PEXPIRETIME SCAN KEYS RANDOMKEY DBSIZE DUMP SORT_RO
HGET HMGET HGETALL HKEYS HVALS HLEN HEXISTS HSTRLEN HSCAN HRANDFIELD HTTL HPTTL HEXPIRETIME HPEXPIRETIME
LRANGE LLEN LINDEX LPOS
SMEMBERS SCARD SISMEMBER SMISMEMBER SRANDMEMBER SSCAN SINTER SUNION SDIFF SINTERCARD
ZRANGE ZRANGEBYSCORE ZREVRANGE ZREVRANGEBYSCORE ZRANGEBYLEX ZREVRANGEBYLEX ZSCORE ZMSCORE ZCARD ZCOUNT
ZLEXCOUNT ZRANK ZREVRANK ZSCAN ZRANDMEMBER ZINTER ZUNION ZDIFF ZINTERCARD
XRANGE XREVRANGE XLEN XPENDING XREAD
PFCOUNT GEOPOS GEODIST GEOHASH GEOSEARCH GEORADIUS_RO GEORADIUSBYMEMBER_RO
EVAL_RO EVALSHA_RO FCALL_RO
INFO PING ECHO TIME LASTSAVE ROLE SELECT MULTI EXEC DISCARD
JSON.GET JSON.MGET JSON.TYPE JSON.STRLEN JSON.ARRLEN JSON.ARRINDEX JSON.OBJKEYS JSON.OBJLEN JSON.RESP JSON.DEBUG
FT._LIST FT.INFO FT.SEARCH FT.AGGREGATE FT.EXPLAIN FT.TAGVALS FT.SYNDUMP FT.DICTDUMP
TS.GET TS.MGET TS.RANGE TS.REVRANGE TS.MRANGE TS.MREVRANGE TS.INFO TS.QUERYINDEX
BF.EXISTS BF.MEXISTS BF.INFO BF.CARD CF.EXISTS CF.MEXISTS CF.COUNT CF.INFO
""".split())

_REDIS_LECTURE_SOUS = {
    "CONFIG": {"GET", "HELP"},
    "CLIENT": {"LIST", "INFO", "GETNAME", "ID", "TRACKINGINFO", "GETREDIR", "HELP"},
    "OBJECT": {"ENCODING", "FREQ", "IDLETIME", "REFCOUNT", "HELP"},
    "MEMORY": {"USAGE", "STATS", "DOCTOR", "MALLOC-STATS", "HELP"},
    "XINFO": {"STREAM", "GROUPS", "CONSUMERS", "HELP"},
    "ACL": {"WHOAMI", "CAT", "USERS", "HELP"},
    "CLUSTER": {"INFO", "NODES", "SLOTS", "SHARDS", "KEYSLOT", "COUNTKEYSINSLOT", "GETKEYSINSLOT", "MYID",
                "MYSHARDID", "LINKS", "REPLICAS", "SLAVES", "HELP"},
    "COMMAND": {"COUNT", "INFO", "DOCS", "LIST", "GETKEYS", "GETKEYSANDFLAGS", "HELP"},
    "SLOWLOG": {"GET", "LEN", "HELP"},
    "LATENCY": {"LATEST", "HISTORY", "DOCTOR", "GRAPH", "HISTOGRAM", "HELP"},
    "SCRIPT": {"EXISTS", "HELP"},
    "FUNCTION": {"LIST", "STATS", "DUMP", "HELP"},
    "MODULE": {"LIST", "HELP"},
    "PUBSUB": {"CHANNELS", "NUMSUB", "NUMPAT", "SHARDCHANNELS", "SHARDNUMSUB", "HELP"},
}

_REDIS_INTERDITES = {
    "SUBSCRIBE": _n("la connexion resterait à écouter le canal (utilisez redis-cli)"),
    "PSUBSCRIBE": _n("la connexion resterait à écouter le canal (utilisez redis-cli)"),
    "SSUBSCRIBE": _n("la connexion resterait à écouter le canal (utilisez redis-cli)"),
    "UNSUBSCRIBE": _n("pas d'abonnement dans l'outil"), "PUNSUBSCRIBE": _n("pas d'abonnement dans l'outil"),
    "SUNSUBSCRIBE": _n("pas d'abonnement dans l'outil"),
    "MONITOR": _n("la connexion resterait à recopier tout le trafic du serveur (utilisez redis-cli)"),
    "SYNC": _n("commande de réplication"), "PSYNC": _n("commande de réplication"), "REPLCONF": _n("commande de réplication"),
    "AUTH": _n("l'identité est celle du compte choisi à la connexion (journal d'audit)"),
    "HELLO": _n("l'outil parle le protocole RESP2, avec le compte choisi à la connexion"),
    "RESET": _n("l'outil gère l'état de la connexion (base courante, compte)"),
    "QUIT": _n("fermez l'onglet"),
    "WATCH": _n("une surveillance de clé ne peut pas durer d'une exécution à l'autre : MULTI … EXEC dans la même "
             "exécution suffit"),
    "UNWATCH": _n("pas de WATCH dans l'outil"),
}
_REDIS_INTERDITES_SOUS = {("CLIENT", "REPLY"): _n("la connexion ne répondrait plus"),
                          ("CLIENT", "TRACKING"): _n("messages poussés que l'outil n'attend pas"),
                          ("CLIENT", "CACHING"): _n("messages poussés que l'outil n'attend pas")}

_REDIS_DANGER = {"FLUSHDB", "FLUSHALL", "SWAPDB", "SHUTDOWN", "DEBUG", "REPLICAOF", "SLAVEOF", "FAILOVER",
                 "CONFIG SET", "CONFIG RESETSTAT", "CONFIG REWRITE", "SCRIPT FLUSH", "FUNCTION FLUSH",
                 "FUNCTION DELETE", "CLUSTER RESET", "CLUSTER FAILOVER", "CLUSTER FORGET", "CLIENT KILL",
                 "ACL SETUSER", "ACL DELUSER", "ACL LOAD", "MODULE LOAD", "MODULE UNLOAD", "MODULE LOADEX"}

# Commandes dont le résultat entier dit combien d'éléments ont été touchés (journal : lignes_concernees)
_REDIS_COMPTE_TOUCHES = {"DEL", "UNLINK", "HDEL", "SREM", "ZREM", "LREM", "SADD", "ZADD", "HSET", "XDEL", "XTRIM",
                         "ZREMRANGEBYSCORE", "ZREMRANGEBYRANK", "ZREMRANGEBYLEX", "MSETNX", "PERSIST", "EXPIRE",
                         "PEXPIRE", "EXPIREAT", "PEXPIREAT", "SMOVE", "COPY", "RENAMENX", "JSON.DEL", "JSON.FORGET"}

_REDIS_SANS_CLE = set("""
INFO PING ECHO TIME DBSIZE LASTSAVE ROLE SELECT SCAN KEYS RANDOMKEY FLUSHDB FLUSHALL SWAPDB SAVE BGSAVE BGREWRITEAOF
SHUTDOWN CONFIG CLIENT ACL CLUSTER COMMAND SLOWLOG LATENCY SCRIPT FUNCTION MODULE PUBSUB PUBLISH SPUBLISH WAIT
WAITAOF DEBUG REPLICAOF SLAVEOF FAILOVER MULTI EXEC DISCARD READONLY READWRITE ASKING LOLWUT MEMORY
""".split())
_REDIS_TOUTES_CLES = {"MGET", "DEL", "UNLINK", "EXISTS", "TOUCH", "SINTER", "SUNION", "SDIFF", "PFCOUNT",
                      "SINTERSTORE", "SUNIONSTORE", "SDIFFSTORE", "RENAME", "RENAMENX", "COPY", "SMOVE", "LMOVE",
                      "RPOPLPUSH", "JSON.MGET"}


def cle_principale_redis(args):
    """Première clé de la commande (routage dans un cluster), ou None."""
    nom, sous = nom_commande_redis(args)
    if nom in ("OBJECT", "XINFO") or (nom, sous) == ("MEMORY", "USAGE"):
        return args[2] if len(args) > 2 else None
    if nom in _REDIS_SANS_CLE or nom.startswith("FT.") or nom in ("TS.MGET", "TS.MRANGE", "TS.MREVRANGE",
                                                                   "TS.QUERYINDEX"):
        return None
    if nom in ("EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO", "FCALL", "FCALL_RO"):
        if len(args) > 3 and args[2].isdigit() and int(args[2]) > 0:
            return args[3]
        return None
    if nom in ("XREAD", "XREADGROUP"):
        for k, a in enumerate(args):
            if a.upper() == b"STREAMS" and k + 1 < len(args):
                return args[k + 1]
        return None
    return args[1] if len(args) > 1 else None


def famille_cle_redis(cle):
    """Ce que le journal d'audit retient d'une clé : sa famille (« session:* »), jamais la clé entière, qui
    peut contenir un identifiant de personne ou un jeton de session."""
    i = cle.find(SEPARATEUR_REDIS)
    if i <= 0:
        return "*"
    return texte_arg(cle[:i])[:80] + ":*"


def cles_redis(args):
    """Familles de clés touchées par une commande (journal d'audit)."""
    nom, _sous = nom_commande_redis(args)
    if nom == "MSET" or nom == "MSETNX":
        cles = args[1::2]
    elif nom in _REDIS_TOUTES_CLES:
        cles = args[1:-1] if nom == "JSON.MGET" else args[1:]
    else:
        c = cle_principale_redis(args)
        cles = [c] if c is not None else []
    return sorted({famille_cle_redis(c) for c in cles[:200]})


def verifier_redis_permise(commandes):
    """Commandes que l'outil refuse toujours (elles casseraient la connexion ou son identité)."""
    ouvert = False
    for args in commandes:
        nom, sous = nom_commande_redis(args)
        raison = _REDIS_INTERDITES.get(nom) or _REDIS_INTERDITES_SOUS.get((nom, sous))
        if raison:
            raison = _t(raison)
            raise ErreurOutil(_t("%s n'est pas possible dans l'outil : %s.") % (type_commande_redis(args), raison))
        if nom == "MULTI":
            ouvert = True
        elif nom in ("EXEC", "DISCARD"):
            ouvert = False
    if ouvert:
        raise ErreurOutil(_t("MULTI sans EXEC (ni DISCARD) dans la même exécution : la connexion resterait en "
                          "transaction. Sélectionnez tout le bloc MULTI … EXEC."))


def verifier_redis_lecture(commandes):
    for args in commandes:
        nom, sous = nom_commande_redis(args)
        if nom in _REDIS_LECTURE or sous in _REDIS_LECTURE_SOUS.get(nom, ()):
            continue
        raise RefusLectureSeule(_t("Lecture seule : %s refusé.\nCochez « Autoriser l'écriture » pour cet onglet si vous "
                                "devez vraiment modifier la base.") % type_commande_redis(args))


def slot_redis(cle):
    """Slot d'une clé dans un Redis Cluster (CRC16 XMODEM modulo 16384, étiquettes {…} comprises)."""
    debut = cle.find(b"{")
    if debut >= 0:
        fin = cle.find(b"}", debut + 1)
        if fin > debut + 1:
            cle = cle[debut + 1:fin]
    crc = 0
    for octet in cle:
        crc ^= octet << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc % 16384


def echapper_motif_redis(octets):
    """Préfixe littéral dans un motif MATCH (* ? [ ] \\ échappés)."""
    sortie = bytearray()
    for o in octets:
        if o in b"*?[]\\":
            sortie.append(0x5C)
        sortie.append(o)
    return bytes(sortie)


def citer_redis(octets):
    """Argument écrit pour redis-cli : tel quel s'il est simple, sinon entre guillemets avec échappements."""
    if isinstance(octets, str):
        octets = octets.encode("utf-8")
    try:
        t = octets.decode("utf-8")
        if t and re.match(r"^[^\s\"'\\]+$", t) and t.isprintable():
            return t
    except UnicodeDecodeError:
        t = None
    sortie = []
    if t is not None:
        for c in t:
            if c in '"\\':
                sortie.append("\\" + c)
            elif c == "\n":
                sortie.append("\\n")
            elif c == "\r":
                sortie.append("\\r")
            elif c == "\t":
                sortie.append("\\t")
            elif not c.isprintable():
                sortie.append("".join("\\x%02x" % o for o in c.encode("utf-8")))
            else:
                sortie.append(c)
    else:
        for o in octets:
            if 32 <= o < 127 and o not in (0x22, 0x5C):
                sortie.append(chr(o))
            else:
                sortie.append("\\x%02x" % o)
    return '"%s"' % "".join(sortie)


def texte_redis(v):
    """Octets d'une réponse -> texte (UTF-8), sinon façon redis-cli : \\xHH."""
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
        try:
            t = b.decode("utf-8")
        except UnicodeDecodeError:
            t = "".join(chr(o) if 32 <= o < 127 and o != 0x5C else "\\x%02x" % o for o in b)
        if isinstance(v, OctetsTronques):
            t += _t("… (tronqué : %d octets en tout)") % v.taille
        return t
    return v


def cle_vers_chemin(cle):
    """Clé (octets) -> texte réversible pour l'arbre de la page."""
    try:
        return "t:" + cle.decode("utf-8")
    except UnicodeDecodeError:
        return "x:" + cle.hex()


def chemin_vers_cle(t):
    t = str(t or "")
    if t.startswith("x:"):
        try:
            return bytes.fromhex(t[2:])
        except ValueError:
            raise ErreurOutil(_t("Clé illisible."))
    return t[2:].encode("utf-8") if t.startswith("t:") else t.encode("utf-8")


def vers_json_redis(v):
    if isinstance(v, (bytes, bytearray)):
        return texte_redis(v)
    if isinstance(v, list):
        return [vers_json_redis(x) for x in v]
    if isinstance(v, ErreurReponseRedis):
        return "(error) " + v
    if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
        return str(v)
    return v


def cellule_redis(v):
    if isinstance(v, ErreurReponseRedis):
        return "(error) " + v
    if isinstance(v, (bytes, bytearray)):
        return texte_redis(v)
    if isinstance(v, list):
        return json.dumps(vers_json_redis(v), ensure_ascii=False)
    return v


def analyser_info_redis(texte):
    """Réponse de INFO -> [(section, clé, valeur)]."""
    lignes, section = [], ""
    for ligne in texte_redis(texte or b"").splitlines():
        ligne = ligne.strip()
        if ligne.startswith("#"):
            section = ligne.lstrip("# ").strip()
        elif ":" in ligne:
            k, v = ligne.split(":", 1)
            lignes.append((section, k, v))
    return lignes


_PARAMETRES_SECRETS_REDIS = {"requirepass", "masterauth", "masteruser", "tls-key-file-pass",
                             "tls-client-key-file-pass"}


def _paires(plat):
    return [(plat[i], plat[i + 1] if i + 1 < len(plat) else None) for i in range(0, len(plat), 2)]


def _tableau_documents(docs, premieres):
    colonnes = list(premieres)
    for d in docs[:2000]:
        for k in d:
            if k not in colonnes:
                colonnes.append(k)
    return colonnes, [[d.get(c) for c in colonnes] for d in docs]


def resultat_redis(args, rep, limite, duree=0.0, tronque=False, note=""):
    """Mise en forme d'une réponse Redis : valeur seule, liste, paires (HGETALL, WITHSCORES…), flux, INFO…"""
    nom, sous = nom_commande_redis(args)
    cmd = ("%s %s" % (nom, sous)).strip()
    maj = [texte_arg(a).upper() for a in args]
    titre = " ".join(texte_redis(a) for a in args)[:60]
    colonnes, lignes, message, json_texte = [], [], "", ""

    def fin(r):
        if note:
            r.message = ("%s · %s" % (r.message, note)) if r.message else note
        r.titre = titre
        return r

    if rep is None:
        return fin(Resultat(message="(nil)", duree=duree))
    if isinstance(rep, SimpleRedis):
        return fin(Resultat(message=str(rep), duree=duree))
    if isinstance(rep, bool):
        rep = int(rep)
    if isinstance(rep, (int, float)):
        texte = "(integer) %s" % rep if isinstance(rep, int) else str(rep)
        if nom in _REDIS_LECTURE or sous in _REDIS_LECTURE_SOUS.get(nom, ()):
            return fin(Resultat([_t("valeur")], [[rep]], texte, duree=duree))
        r = Resultat(message=texte, duree=duree)        # écriture : compte rendu, pas une lecture (journal)
        if isinstance(rep, int) and nom in _REDIS_COMPTE_TOUCHES:
            r.lignes_concernees = rep
        return fin(r)
    if isinstance(rep, (bytes, bytearray)):
        texte = texte_redis(rep)
        if nom == "INFO":
            lignes = [list(x) for x in analyser_info_redis(rep)]
            return fin(Resultat(["section", _t("clé"), _t("valeur")], lignes, _t("%d valeur(s)") % len(lignes), False, "", duree))
        if cmd in ("CLIENT LIST", "CLIENT INFO"):
            docs = [dict(m.split("=", 1) for m in l.split() if "=" in m) for l in texte.splitlines() if l.strip()]
            colonnes, lignes = _tableau_documents(docs, [])
            return fin(Resultat(colonnes, lignes, _t("%d client(s)") % len(lignes), False, "", duree))
        if cmd == "CLUSTER NODES":
            noms = ["id", "adresse", _t("rôles"), _t("maître"), _t("ping_envoyé"), _t("pong_reçu"), _t("époque"), "lien", "slots"]
            for l in texte.splitlines():
                m = l.split()
                if m:
                    lignes.append(m[:8] + [" ".join(m[8:])])
            return fin(Resultat(noms, lignes, _t("%d nœud(s)") % len(lignes), False, "", duree))
        if nom in ("MEMORY", "LATENCY", "CLUSTER") and "\n" in texte:
            lignes = [[l] for l in texte.splitlines()]
            return fin(Resultat([_t("ligne")], lignes, "", False, "", duree))
        t = texte.strip()
        if t[:1] in "{[":
            try:
                json_texte = json.dumps(json.loads(t), indent=2, ensure_ascii=False)
            except ValueError:
                json_texte = ""
        message = _t("%d octet(s)") % (rep.taille if isinstance(rep, OctetsTronques) else len(rep))
        return fin(Resultat([_t("valeur")], [[texte]], message, False, json_texte, duree))
    if not isinstance(rep, list):
        return fin(Resultat([_t("valeur")], [[cellule_redis(rep)]], "", False, "", duree))

    json_texte = json.dumps(vers_json_redis(rep), indent=2, ensure_ascii=False)
    paires = None
    if nom in ("SCAN", "SSCAN", "HSCAN", "ZSCAN") and len(rep) == 2 and isinstance(rep[1], list):
        curseur = texte_redis(rep[0])
        message = _t("curseur suivant : %s%s") % (curseur, _t(" (parcours terminé)") if curseur == "0"
                                              else _t(" (relancez avec ce curseur pour la suite)"))
        rep = rep[1]
        if nom == "HSCAN":
            paires = (_t("champ"), _t("valeur"))
        elif nom == "ZSCAN":
            paires = (_t("membre"), "score")
        else:
            colonnes = [_t("clé") if nom == "SCAN" else _t("membre")]
            lignes = [[cellule_redis(x)] for x in rep]
    elif nom == "HGETALL" or cmd == "MEMORY STATS" or (nom == "HRANDFIELD" and "WITHVALUES" in maj):
        paires = (_t("champ"), _t("valeur"))
    elif cmd == "CONFIG GET":
        paires = (_t("paramètre"), _t("valeur"))
    elif "WITHSCORES" in maj or nom in ("ZPOPMIN", "ZPOPMAX"):
        paires = (_t("membre"), "score")
    elif cmd == "XINFO STREAM" and "FULL" not in maj:
        paires = (_t("champ"), _t("valeur"))
    elif nom in ("KEYS", "SMEMBERS", "SINTER", "SUNION", "SDIFF", "SRANDMEMBER", "HKEYS"):
        colonnes = [_t("champ") if nom == "HKEYS" else _t("clé") if nom == "KEYS" else _t("membre")]
        lignes = [[cellule_redis(x)] for x in rep]
    elif nom in ("MGET", "JSON.MGET", "HMGET", "SMISMEMBER", "ZMSCORE"):
        noms = {"MGET": args[1:], "JSON.MGET": args[1:-1], "HMGET": args[2:], "SMISMEMBER": args[2:],
                "ZMSCORE": args[2:]}.get(nom, args[1:])
        entete = {"HMGET": _t("champ"), "SMISMEMBER": _t("membre"), "ZMSCORE": _t("membre")}.get(nom, _t("clé"))
        colonnes = [entete, _t("valeur")]
        lignes = [[texte_redis(n), cellule_redis(v)] for n, v in zip(noms, rep)]
    elif nom in ("XRANGE", "XREVRANGE"):
        docs = []
        for e in rep:
            if isinstance(e, list) and len(e) == 2:
                d = {"id": texte_redis(e[0])}
                for k, v in _paires(e[1] or []):
                    d[texte_redis(k)] = cellule_redis(v)
                docs.append(d)
        colonnes, lignes = _tableau_documents(docs, ["id"])
        message = _t("%d entrée(s)") % len(lignes)
    elif nom in ("XREAD", "XREADGROUP"):
        docs = []
        for flux in rep:
            if isinstance(flux, list) and len(flux) == 2:
                for e in flux[1] or []:
                    if isinstance(e, list) and len(e) == 2:
                        d = {"flux": texte_redis(flux[0]), "id": texte_redis(e[0])}
                        for k, v in _paires(e[1] or []):
                            d[texte_redis(k)] = cellule_redis(v)
                        docs.append(d)
        colonnes, lignes = _tableau_documents(docs, ["flux", "id"])
        message = _t("%d entrée(s)") % len(lignes)
    elif cmd in ("XINFO GROUPS", "XINFO CONSUMERS") and all(isinstance(x, list) for x in rep):
        docs = [{texte_redis(k): cellule_redis(v) for k, v in _paires(x)} for x in rep]
        colonnes, lignes = _tableau_documents(docs, [])
    else:
        colonnes = ["#", _t("valeur")]
        lignes = [[k + 1, cellule_redis(x)] for k, x in enumerate(rep)]
    if paires:
        colonnes = list(paires)
        for k, v in _paires(rep):
            v = cellule_redis(v)
            if cmd == "CONFIG GET" and texte_redis(k).lower() in _PARAMETRES_SECRETS_REDIS and v:
                v = MASQUE
            lignes.append([cellule_redis(k), v])
        if cmd == "CONFIG GET":
            json_texte = ""
    if len(lignes) > limite:
        lignes, tronque = lignes[:limite], True
    message = message or _t("%d élément(s)") % len(lignes)
    return fin(Resultat(colonnes, lignes, message, tronque, json_texte, duree))


def _entier_redis(a):
    try:
        return int(texte_arg(a))
    except ValueError:
        return None


class ConnecteurRedis(Connecteur):
    """Redis (et Valkey) : client RESP intégré, cluster compris (routage par slot, MOVED / ASK)."""
    langage = "redis"
    dialecte = "redis"

    def __init__(self, base, utilisateur, mdp, reglages, net=None):
        Connecteur.__init__(self, base, utilisateur, mdp, reglages, net)
        self.base_courante = base.base if str(base.base or "").isdigit() else "0"
        self.clients = {}                 # (hôte, port) -> ClientRedis
        self.principal = None
        self.cluster = False
        self.slots = []                   # [(début, fin, (hôte, port))] : maîtres du cluster
        self.actif = None
        self.coupe = False
        self._ctx = None

    # --- connexions ---
    def ouvrir(self):
        b = self.base
        if not b.hotes:
            raise ErreurOutil(_t("Adresse Redis inconnue pour cette base."))
        h, p = b.hotes[0]
        self.principal = (h, int(p or 6379))
        self.autoriser_hotes()
        self._ctx = self.contexte_ssl() if _vrai(b.options.get("tls")) else None
        with self.verrou:
            client = self._client(self.principal, choisir_base=False)
            rep = self._appel(client, [b"INFO", b"server"])
            if isinstance(rep, ErreurReponseRedis):             # INFO refusé par les ACL : HELLO 2 donne l'essentiel
                rep = self._appel(client, [b"HELLO", b"2"])
                plat = rep if isinstance(rep, list) else []
                info = {texte_redis(k): texte_redis(v) for k, v in _paires(plat) if not isinstance(v, list)}
                info = {"redis_mode": info.get("mode", "standalone"), "redis_version": info.get("version", "?"),
                        "server_name": info.get("server", "")}
            else:
                info = {k: v for _s, k, v in analyser_info_redis(rep)}
            mode = info.get("redis_mode", "standalone")
            if mode == "sentinel":
                raise ErreurOutil(_t("%s:%s est un Sentinel Redis, pas un serveur de données : connectez-vous au maître "
                                  "(son adresse : SENTINEL GET-MASTER-ADDR-BY-NAME dans redis-cli).") % self.principal)
            self.cluster = mode == "cluster"
            nom = "Valkey" if (info.get("server_name") == "valkey" or "valkey_version" in info) else "Redis"
            self.version = "%s %s%s" % (nom, info.get("valkey_version") or info.get("redis_version") or "?",
                                        _t(" (cluster)") if self.cluster else "")
            if self.cluster:
                self.base_courante = "0"
                self._lire_slots(client)
            elif self.base_courante != "0":
                self._ok(self._appel(client, [b"SELECT", self.base_courante.encode()]))

    def _authentifier(self, client):
        util, mdp = self.utilisateur or "", self._mdp or ""
        if mdp or util not in ("", "default"):
            nomme = util and util != "default"
            r = self._brut(client, [b"AUTH", util, mdp] if nomme else [b"AUTH", mdp])
            if isinstance(r, ErreurReponseRedis) and nomme and "wrong number of arguments" in r.lower():
                r = self._brut(client, [b"AUTH", mdp])            # Redis 5 : mot de passe seul, sans ACL
            if isinstance(r, ErreurReponseRedis):
                raise ErreurOutil(_t("Redis refuse les identifiants de %s : %s") % (util or "default", r))
        self._brut(client, [b"CLIENT", b"SETNAME", NOM_CLIENT_REDIS])   # visible dans CLIENT LIST ; refus sans gravité

    def _brut(self, client, args):
        client.envoyer(args)
        return client.lire()

    def _client(self, adresse, choisir_base=True):
        c = self.clients.get(adresse)
        if c is None:
            c = ClientRedis(adresse[0], adresse[1], self._ctx)
            try:
                self._authentifier(c)
                if choisir_base and not self.cluster and self.base_courante != "0":
                    r = self._brut(c, [b"SELECT", self.base_courante.encode()])
                    if isinstance(r, ErreurReponseRedis):
                        self.base_courante = "0"
            except Exception:
                c.fermer()
                raise
            self.clients[adresse] = c
        return c

    def _oublier(self, client):
        for k, v in list(self.clients.items()):
            if v is client:
                del self.clients[k]
        client.fermer()

    def _appel(self, client, args):
        return self._pipeline(client, [args])[0]

    def _pipeline(self, client, commandes):
        self.actif = client
        try:
            client.envoyer(*commandes)
            return [client.lire() for _ in commandes]
        except Exception as e:
            self._oublier(client)
            if self.coupe:
                raise ErreurOutil(_t("Commande interrompue. La connexion est rouverte à la commande suivante."))
            if isinstance(e, (OSError, ConnectionError, ValueError)):
                raise ErreurOutil(_t("Connexion Redis perdue (%s) : elle est rouverte à la commande suivante.")
                                  % message_erreur(e))
            raise
        finally:
            self.actif = None

    @staticmethod
    def _ok(r):
        if isinstance(r, ErreurReponseRedis):
            raise ErreurOutil("(error) %s" % r)
        return r

    def interrompre(self):
        self.coupe = True
        c = self.actif
        if c is None:
            raise ErreurOutil(_t("Aucune commande en cours."))
        c.couper()

    def fermer(self):
        for c in list(self.clients.values()):
            try:
                c.envoyer([b"QUIT"])
            except Exception:
                pass
            c.fermer()
        self.clients = {}

    # --- cluster ---
    @staticmethod
    def _autorise(adresse):
        cle = (_cle_hote(adresse[0]), int(adresse[1]))
        return cle in _RESEAU["hotes"] or cle in _RESEAU["ips"]

    def _hote_annonce(self, h):
        h = texte_redis(h) if h is not None else ""
        return h if h and h != "?" else self.principal[0]

    def _lire_slots(self, client=None):
        rep = self._appel(client or self._client(self.principal), [b"CLUSTER", b"SLOTS"])
        if isinstance(rep, ErreurReponseRedis):
            raise ErreurOutil(_t("Redis Cluster : CLUSTER SLOTS refusé (%s).") % rep)
        slots, refus = [], []
        for plage in rep or []:
            if not isinstance(plage, list) or len(plage) < 3 or not isinstance(plage[2], list):
                continue
            adresse = (self._hote_annonce(plage[2][0]), int(plage[2][1]))
            if not self._autorise(adresse) and adresse not in refus:
                refus.append(adresse)
            slots.append((int(plage[0]), int(plage[1]), adresse))
        if refus:
            raise RefusReseau(refus, _t("nœuds annoncés par Redis Cluster"))
        self.slots = sorted(slots)

    def _maitres(self):
        if not self.cluster:
            return [self.principal]
        vus = []
        for _d, _f, a in self.slots:
            if a not in vus:
                vus.append(a)
        return vus or [self.principal]

    def _adresse_pour(self, args):
        if not self.cluster:
            return self.principal
        cle = cle_principale_redis(args)
        if cle is None:
            return self.principal
        s = slot_redis(cle)
        for debut, fin, adresse in self.slots:
            if debut <= s <= fin:
                return adresse
        return self.principal

    def _commande(self, args, adresse=None):
        """Une commande, routée vers le bon nœud du cluster ; suit MOVED et ASK (hôtes autorisés seulement)."""
        adresse = adresse or self._adresse_pour(args)
        demander = False
        r = None
        for _essai in range(4):
            client = self._client(adresse)
            if demander:
                r = self._pipeline(client, [[b"ASKING"], args])[1]
            else:
                r = self._appel(client, args)
            m = re.match(r"^(MOVED|ASK) \d+ (\S*):(\d+)$", r) if (self.cluster and isinstance(r, ErreurReponseRedis)) else None
            if not m:
                return r
            cible = (self._hote_annonce(m.group(2).encode()), int(m.group(3)))
            if not self._autorise(cible):
                raise ErreurOutil(_t("Redis Cluster renvoie vers %s:%s, hôte que l'inventaire ne donne pas. Fermez l'onglet "
                                  "et reconnectez-vous : l'outil proposera de l'autoriser.") % cible)
            demander = m.group(1) == "ASK"
            if not demander:
                try:
                    self._lire_slots()
                except ErreurOutil:
                    pass
            adresse = cible
        return r

    # --- base courante (SELECT) ---
    def _choisir_base(self, db):
        db = str(db or "0")
        if self.cluster or db == self.base_courante:
            return
        self._ok(self._commande([b"SELECT", db.encode()]))
        self.base_courante = db

    # --- parcours des clés ---
    def _scan(self, motif, maximum, type_=None):
        """Clés de la base courante (tous les maîtres d'un cluster) qui suivent le motif : (clés, complet)."""
        cles, vues = [], set()
        for adresse in self._maitres():
            curseur = b"0"
            while True:
                args = [b"SCAN", curseur, b"MATCH", motif, b"COUNT", b"1000"]
                if type_:
                    args += [b"TYPE", type_]
                rep = self._ok(self._commande(args, adresse))
                curseur = rep[0]
                for k in rep[1] or []:
                    if k not in vues:
                        vues.add(k)
                        cles.append(k)
                if len(cles) > maximum:
                    return cles[:maximum], False
                if curseur == b"0":
                    break
        return cles, True

    def _parcourir(self, nom, cle, maximum):
        """SMEMBERS / HGETALL lus par SSCAN / HSCAN : le serveur n'est pas bloqué sur une grosse clé."""
        sous = b"HSCAN" if nom == "HGETALL" else b"SSCAN"
        curseur, plat, vus = b"0", [], set()
        tronque = False
        while True:
            rep = self._commande([sous, cle, curseur, b"COUNT", b"1000"])
            if isinstance(rep, ErreurReponseRedis):
                return rep, False
            curseur = rep[0]
            elements = rep[1] or []
            pas = 2 if sous == b"HSCAN" else 1
            for i in range(0, len(elements), pas):
                if elements[i] in vus:
                    continue
                vus.add(elements[i])
                plat += elements[i:i + pas]
            if len(vus) > maximum:
                plat, tronque = plat[:maximum * pas], True
                break
            if curseur == b"0":
                break
        return plat, tronque

    def _types(self, cles):
        """TYPE de chaque clé, en lots (pipeline), nœud par nœud dans un cluster."""
        types = {}
        groupes = {}
        for k in cles:
            groupes.setdefault(self._adresse_pour([b"TYPE", k]), []).append(k)
        for adresse, liste in groupes.items():
            client = self._client(adresse)
            for i in range(0, len(liste), 500):
                lot = liste[i:i + 500]
                for k, t in zip(lot, self._pipeline(client, [[b"TYPE", k] for k in lot])):
                    types[k] = texte_redis(t) if not isinstance(t, ErreurReponseRedis) else "?"
        return types

    def racines(self):
        with self.verrou:
            if self.cluster:
                total = 0
                for a in self._maitres():
                    n = self._commande([b"DBSIZE"], a)
                    total += n if isinstance(n, int) else 0
                return [Noeud("db0", "base", ("0",), _t("%d clé(s) · %d maître(s) · base courante")
                              % (total, len(self._maitres())))]
            rep = self._commande([b"INFO", b"keyspace"])
            comptes = {}
            if not isinstance(rep, ErreurReponseRedis):
                for _s, k, v in analyser_info_redis(rep):
                    m = re.search(r"keys=(\d+)", v)
                    if k.startswith("db") and k[2:].isdigit() and m:
                        comptes[int(k[2:])] = int(m.group(1))
            indices = sorted(set(comptes) | {int(self.base_courante)})
        return [Noeud("db%d" % i, "base", (str(i),), _t("%d clé(s)%s") % (comptes.get(i, 0),
                      _t(" · base courante") if str(i) == self.base_courante else "")) for i in indices]

    def enfants(self, noeud):
        if noeud.genre not in ("base", "prefixe") or not noeud.chemin:
            return []
        db = noeud.chemin[0]
        prefixe = chemin_vers_cle(noeud.chemin[1]) if noeud.genre == "prefixe" and len(noeud.chemin) > 1 else b""
        with self.verrou:
            courante = self.base_courante
            if db != courante:
                self._choisir_base(db)
            try:
                cles, complet = self._scan(echapper_motif_redis(prefixe) + b"*", MAX_CLES_ARBRE_REDIS)
                groupes, feuilles = {}, []
                for k in cles:
                    reste = k[len(prefixe):]
                    i = reste.find(SEPARATEUR_REDIS)
                    if i >= 0:
                        seg = reste[:i + 1]
                        groupes[seg] = groupes.get(seg, 0) + 1
                    else:
                        feuilles.append(k)
                feuilles.sort()
                types = self._types(feuilles[:2000])
            finally:
                if db != courante:
                    self._choisir_base(courante)
        noeuds = [Noeud(texte_redis(seg), "prefixe", (db, cle_vers_chemin(prefixe + seg)),
                        (_t("%d clé(s)") % n) if complet else (_t("%d+ clé(s)") % n))
                  for seg, n in sorted(groupes.items())]
        for k in feuilles:
            noeuds.append(Noeud(texte_redis(k[len(prefixe):]) or texte_redis(k), "cle", (db, cle_vers_chemin(k)),
                                types.get(k, ""), True))
        if not complet:
            noeuds.append(Noeud(_t("… parcours limité à %d clés") % MAX_CLES_ARBRE_REDIS, "info", (),
                                _t("KEYS motif* pour chercher plus loin"), True))
        return noeuds

    def requete_pour(self, noeud, genre="select"):
        db = noeud.chemin[0] if noeud.chemin else self.base_courante
        with self.verrou:
            self._choisir_base(db)
        if noeud.genre == "base":
            return "DBSIZE" if genre == "count" else "SCAN 0 COUNT 100"
        cle = chemin_vers_cle(noeud.chemin[1]) if len(noeud.chemin) > 1 else b""
        if noeud.genre == "prefixe":
            return "KEYS %s" % citer_redis(echapper_motif_redis(cle) + b"*")
        type_ = noeud.info
        if not type_:
            with self.verrou:
                type_ = texte_redis(self._ok(self._commande([b"TYPE", cle])))
        c = citer_redis(cle)
        if genre == "count":
            modele = {"string": "STRLEN %s", "hash": "HLEN %s", "list": "LLEN %s", "set": "SCARD %s",
                      "zset": "ZCARD %s", "stream": "XLEN %s", "ReJSON-RL": "JSON.TYPE %s"}.get(type_, "MEMORY USAGE %s")
        else:
            modele = {"string": "GET %s", "hash": "HGETALL %s", "list": "LRANGE %s 0 99", "set": "SMEMBERS %s",
                      "zset": "ZRANGE %s 0 99 WITHSCORES", "stream": "XRANGE %s - + COUNT 100",
                      "ReJSON-RL": "JSON.GET %s"}.get(type_, "TYPE %s")
        return (modele % c) + ("\nTTL %s" % c if genre != "count" else "")

    def exemple(self):
        return (_t("# %s · lecture seule · base %s\n# Une commande par ligne : Entrée (⌘ ou Ctrl) exécute la ligne sous le "
                "curseur ou la sélection ;\n# avec Maj, tout l'éditeur. KEYS est exécuté par SCAN (le serveur n'est "
                "pas bloqué).\nINFO keyspace\nSCAN 0 COUNT 100\n") % (self.version, self.base_courante))

    def avertissement(self, texte):
        if not self.ecriture:
            return ""
        try:
            commandes = analyser_commandes_redis(texte)
        except ErreurOutil:
            return ""
        graves = [type_commande_redis(a) for a in commandes
                  if type_commande_redis(a) in _REDIS_DANGER or nom_commande_redis(a)[0] in _REDIS_DANGER]
        if not graves:
            return ""
        return (_t("Commande qui touche toute la base ou le serveur Redis (%s) :\n  %s\n\nElle est immédiate, sans retour "
                "possible. Continuer ?") % (self.base.nom, "\n  ".join(sorted(set(graves)))))

    # --- exécution ---
    def executer(self, texte, limite):
        commandes = analyser_commandes_redis(texte)
        if not commandes:
            raise ErreurOutil(_t("Aucune commande à exécuter."))
        verifier_redis_permise(commandes)
        if self.cluster and any(nom_commande_redis(a)[0] == "MULTI" for a in commandes):
            raise ErreurOutil(_t("MULTI … EXEC n'est pas pris en charge par l'outil sur un Redis Cluster."))
        types = [type_commande_redis(a) for a in commandes]
        tables = sorted({f for a in commandes for f in cles_redis(a)})[:50]
        self.controler_lecture(types, lambda: verifier_redis_lecture(commandes), tables)
        return self.executer_journalise(types, lambda: self._executer_redis(commandes, limite), tables)

    def _executer_redis(self, commandes, limite):
        self.coupe = False
        resultats, simples, touchees = [], [], []
        en_multi = False
        for n, args in enumerate(commandes):
            t0 = time.time()
            with self.verrou:
                try:
                    r = self._une_commande(args, limite, t0, en_multi)
                except ErreurOutil as e:
                    if en_multi:
                        try:
                            self._commande([b"DISCARD"])
                        except Exception:
                            pass
                    raise ErreurOutil("%s%s" % (e, _t("\n\n(%d commande(s) exécutée(s) avant celle-ci)") % n if n else ""))
            nom = nom_commande_redis(args)[0]
            en_multi = (en_multi or nom == "MULTI") and nom not in ("EXEC", "DISCARD")
            if len(commandes) > 1 and (not r.colonnes or (len(r.colonnes) == 1 and len(r.lignes) == 1
                                                          and not r.json_texte)):
                simples.append([n + 1, r.titre, r.lignes[0][0] if r.colonnes else r.message])
                if r.lignes_concernees is not None:
                    touchees.append(r.lignes_concernees)
            else:
                resultats.append(r)
        if simples:
            r = Resultat(["#", _t("commande"), _t("réponse")], simples, _t("%d commande(s)") % len(commandes))
            r.titre = _t("Réponses")
            if touchees:
                r.lignes_concernees = sum(touchees)
            resultats.insert(0, r)
        return resultats

    def _une_commande(self, args, limite, t0, en_multi=False):
        nom, _sous = nom_commande_redis(args)
        maj = [texte_arg(a).upper() for a in args]
        if en_multi:                                     # dans MULTI : le serveur répond QUEUED, rien à adapter
            rep = self._commande(args)
            if isinstance(rep, ErreurReponseRedis):
                raise ErreurOutil("(error) %s%s" % (rep, aide_erreur_redis(rep)))
            return resultat_redis(args, rep, limite, time.time() - t0)
        if nom == "KEYS" and len(args) == 2:
            cles, complet = self._scan(args[1], limite)
            return resultat_redis(args, cles, limite, time.time() - t0, not complet,
                                  _t("KEYS exécuté par SCAN (le serveur n'est pas bloqué)"))
        if nom in ("SMEMBERS", "HGETALL") and len(args) == 2:
            plat, tronque = self._parcourir(nom, args[1], limite)
            if isinstance(plat, ErreurReponseRedis):
                raise ErreurOutil("(error) %s" % plat)
            return resultat_redis(args, plat, limite, time.time() - t0, tronque,
                                  _t("lu par %s") % ("HSCAN" if nom == "HGETALL" else "SSCAN"))
        envoi = list(args)
        if nom in ("LRANGE", "ZRANGE", "ZREVRANGE") and len(args) >= 4 and not ({"BYSCORE", "BYLEX", "LIMIT"} & set(maj)):
            debut, fin = _entier_redis(args[2]), _entier_redis(args[3])
            if debut is not None and fin is not None and debut >= 0 and (fin < 0 or fin - debut + 1 > limite):
                envoi[3] = str(debut + limite).encode()
        elif nom in ("XRANGE", "XREVRANGE") and "COUNT" not in maj:
            envoi += [b"COUNT", str(limite + 1).encode()]
        elif nom in ("ZRANGEBYSCORE", "ZREVRANGEBYSCORE", "ZRANGEBYLEX", "ZREVRANGEBYLEX") and "LIMIT" not in maj:
            envoi += [b"LIMIT", b"0", str(limite + 1).encode()]
        rep = self._commande(envoi)
        if isinstance(rep, ErreurReponseRedis):
            raise ErreurOutil("(error) %s%s" % (rep, aide_erreur_redis(rep)))
        tronque = False
        if envoi != list(args) and isinstance(rep, list):
            pas = 2 if "WITHSCORES" in maj else 1
            if len(rep) > limite * pas:
                rep, tronque = rep[:limite * pas], True
        if nom == "SELECT" and isinstance(rep, SimpleRedis):
            self.base_courante = texte_arg(args[1]) if len(args) > 1 else self.base_courante
        return resultat_redis(args, rep, limite, time.time() - t0, tronque)


def aide_erreur_redis(texte):
    t = str(texte or "")
    if t.startswith("NOPERM"):
        return _t("\nLe compte n'a pas le droit d'exécuter cette commande (ACL Redis).")
    if t.startswith("CROSSSLOT"):
        return _t("\nRedis Cluster : toutes les clés d'une même commande doivent être dans le même slot (étiquette {…}).")
    if t.startswith("WRONGTYPE"):
        return _t("\nTYPE clé donne le type de la valeur, et donc les commandes qui s'y appliquent.")
    return ""


def base_redis_depuis(details, base):
    """Base Redis décrite par la configuration du plugin Redis de Vault (host, port, tls, ca_cert)."""
    hote = str(details.get("host") or "").strip()
    port = str(details.get("port") or "").strip()
    if not hote:
        url = str(details.get("url") or details.get("connection_url") or "").strip()
        if url and "://" not in url:
            base.hotes = _hotes(url, 6379)[:1]
        return
    base.hotes = [(hote, int(port) if port.isdigit() else 6379)]
    if _vrai(details.get("tls")):
        base.options["tls"] = "true"
    if _vrai(details.get("insecure_tls")):
        base.notes.append(_t("Vault ne vérifie pas le certificat (insecure_tls) ; l'outil le vérifie toujours."))


def connecteur_pour(base, utilisateur, mdp, reglages, net):
    classes = {"postgres": ConnecteurPostgres, "oracle": ConnecteurOracle, "mssql": ConnecteurMssql,
               "mongo": ConnecteurMongo, "elastic": ConnecteurElastic, "redis": ConnecteurRedis}
    cls = classes.get(base.moteur)
    if cls is None:
        raise ErreurOutil(_t("Moteur non pris en charge : %s") % base.libelle_moteur)
    if not base.hotes and not base.url_es:
        raise ErreurOutil(_t("Adresse de la base inconnue (configuration illisible dans Vault)."))
    return cls(base, utilisateur, mdp, reglages, net)



# ======================================================================
# Flask (après la vérification de Flask)
# ======================================================================

if __name__ == "__main__":
    _code_cli = ligne_de_commande_sans_flask()
    if _code_cli is not None:
        sys.exit(_code_cli)
    if not verifier_flask():
        sys.exit(1)

from flask import Flask, Response, redirect, request
from werkzeug.serving import make_server

MAX_HISTORIQUE = 40
ANALYSES_PARALLELES = 3
PORT_DEFAUT = 8765
FICHIER_CSS = "dbaasexplorer.css"
ACTUEL = "__actuel__"
TAILLE_JSON_MAX = 3000000

ICONES_OUTILS = {"dbaas": "icone-dbaasexplorer.png"}


def fichier_icone(outil):
    """Image d'un outil : dans le dossier « icones » rangé à côté du script, sinon à côté du script ;
    "" si elle n'y est pas."""
    nom = ICONES_OUTILS.get(outil, "")
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "icones", nom), os.path.join(here, nom)):
        if nom and fichier_ordinaire(path):
            return path
    return ""


def chemin_css():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), FICHIER_CSS)


# ----------------------------------------------------------------------
# Mise en forme des résultats pour le navigateur
# ----------------------------------------------------------------------

def texte_cellule(v):
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            return str(v)
        return repr(round(v, 10)) if abs(v) < 1e15 else repr(v)
    return str(v)


def cellule_json(v):
    """null, true/false, ["123.4"] pour un nombre (aligné à droite, trié comme un nombre), sinon le texte."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float, decimal.Decimal)):
        return [texte_cellule(v)]
    return texte_cellule(v)


def resultat_json(r):
    texte = r.json_texte or ""
    if len(texte) >= TAILLE_JSON_MAX:
        texte = texte[:TAILLE_JSON_MAX] + "\n…"
    return {"colonnes": [str(c) for c in r.colonnes], "lignes": [[cellule_json(v) for v in l] for l in r.lignes],
            "message": r.message or "", "tronque": bool(r.tronque), "json": texte, "duree": float(r.duree or 0),
            "titre": str(getattr(r, "titre", "") or "")}


GENRES_NOEUDS = {"schemas", "schema", "table", "vue", "colonne", "bases", "base", "collection", "champ", "index",
                 "alias", "info", "prefixe", "cle"}


def noeud_json(n, conn=None):
    d = {"nom": str(n.nom), "genre": n.genre, "chemin": [str(x) for x in n.chemin], "info": str(n.info or ""),
         "feuille": bool(n.feuille)}
    if conn is not None and conn.langage == "sql" and len(n.chemin) >= 2:
        d["complet"] = ".".join(conn.guillemets(x) for x in n.chemin[:2])
    elif conn is not None and conn.langage == "redis" and n.genre == "cle" and len(n.chemin) >= 2:
        d["complet"] = citer_redis(chemin_vers_cle(n.chemin[1]))       # clé entière, écrite pour l'éditeur
    return d


def noeud_depuis_json(d):
    if not isinstance(d, dict) or d.get("genre") not in GENRES_NOEUDS:
        raise ErreurOutil(_t("Objet inconnu."))
    chemin = d.get("chemin") or []
    if not isinstance(chemin, list) or len(chemin) > 6 or not all(isinstance(x, str) for x in chemin):
        raise ErreurOutil(_t("Objet inconnu."))
    return Noeud(str(d.get("nom") or ""), d["genre"], chemin, str(d.get("info") or ""), bool(d.get("feuille")))


# ----------------------------------------------------------------------
# État du serveur (une seule « fenêtre » : un seul utilisateur, sur ce poste)
# ----------------------------------------------------------------------

class Onglet:
    """Onglet de connexion à une base (côté serveur : la connexion, son compte, son historique)."""

    def __init__(self, oid, base, compte, connecteur, bail="", duree=0):
        self.id = oid
        self.base = base
        self.compte = compte
        self.conn = connecteur
        self.bail = bail
        self.bail_ns = compte.ns
        self.ouvert_le = time.time()
        self.duree = duree
        self.occupe = False
        self.historique = []
        self.editeur = connecteur.exemple()

    def titre(self):
        return "%s · %s" % (self.base.nom + (" / " + self.conn.base_courante if self.conn.base_courante
                                              and self.conn.base_courante != self.base.base
                                              and self.conn.langage == "sql" else ""), self.conn.utilisateur)

    def etat(self):
        c = self.conn
        e = c.ecriture
        transac = e and c.langage == "sql"
        bandeau = ""
        if e:
            bandeau = (_t("Écriture autorisée sur %s avec le compte %s : les requêtes modifient réellement la base "
                       "(journal d'audit : %s).") % (self.base.nom, c.utilisateur, FICHIER_JOURNAL))
            if transac:
                bandeau += (_t(" Transaction manuelle : rien n'est enregistré avant « Valider (COMMIT) »%s. Une "
                            "exécution en erreur est annulée en entier, la transaction continue.")
                            % (_t(" — modifications en attente") if c.en_transaction else ""))
        courant = (_t(" · base : %s") % c.base_courante) if c.base_courante else ""
        if c.dialecte == "oracle" and getattr(c, "schema", ""):
            courant += _t(" · schéma : %s") % c.schema
        question = (_t("Autoriser l'écriture sur %s (%s) avec le compte %s ?\n\n"
                    "Les requêtes pourront modifier ou supprimer des données réelles.%s\n\n"
                    "L'autorisation ne vaut que pour cet onglet. Elle est inscrite au journal d'audit "
                    "(%s, à côté du script) avec votre identité (Vault, ou le compte de la base sans Vault), le "
                    "namespace et le compte de la base, "
                    "comme le type de chaque requête.")
                    % (self.base.nom, _t(self.base.libelle_moteur), c.utilisateur,
                       _t("\nSQL : transaction manuelle, rien n'est enregistré avant « Valider (COMMIT) ». Une exécution "
                       "en erreur est annulée en entier et la transaction continue : pas besoin de décocher.")
                       if c.langage == "sql" else
                       _t("\nMongoDB, Elasticsearch et Redis n'ont pas de transaction : chaque modification est immédiate."),
                       FICHIER_JOURNAL))
        return {"id": self.id, "titre": self.titre(), "moteur": self.base.moteur, "langage": c.langage,
                "ecriture": e, "en_transaction": bool(c.en_transaction), "transac": transac, "occupe": self.occupe,
                "info": "%s%s" % (c.version, courant),
                "expire": (self.ouvert_le + self.duree) if (self.bail and self.duree) else None,
                "bandeau": bandeau, "infobulle": "%s\n%s" % (chaine_connexion(self.base, c.utilisateur), c.version),
                "historique": list(self.historique), "editeur": self.editeur, "question_ecriture": question,
                "base_nom": self.base.nom, "base_courante": c.base_courante or ""}


class Session:
    """Session d'un navigateur : son Vault, son inventaire, ses onglets de connexion. Rien n'est partagé entre deux
    sessions, sauf config.json (en mode local) et les certificats rangés dans cert/."""

    def __init__(self, config, net):
        self.id = secrets.token_urlsafe(32)         # cookie HttpOnly, SameSite=Strict
        self.csrf = secrets.token_urlsafe(32)       # dans la page, renvoyé dans l'en-tête X-CSRF de chaque appel
        self.cree = self.vu = time.time()
        self.poste = ""                             # adresse IP du navigateur (journal d'audit)
        self.langue = LANGUE_DEFAUT[0]              # « en » ou « fr » : choisie dans la page (cookie dbaas_langue)
        self.config = config
        self.net = net
        self.verrou = threading.RLock()
        self.bases = {}                 # id -> Base (toutes les analyses de la session)
        self.onglets = {}               # id -> Onglet
        self.compteur = 0
        self.reprises = {}              # connexions en attente d'une autorisation d'hôtes (mémoire seulement)
        self.generation = 0
        self.version_inv = 0
        self.reinitialiser()

    def reinitialiser(self):
        self.vault = None
        self.autres_vaults = {}         # adresse -> {"vault": VaultApi, "namespaces": [...]}
        self.ns_ajoutes = []            # namespaces ajoutés à la main, pour cette session seulement
        self.generation += 1
        self.file = []
        self.actifs = 0
        self.total = 0
        self.faits = 0
        self.resultats = {}             # (vid, ns) -> ResultatNs
        self.ordre = []                 # (vid, ns) dans l'ordre d'arrivée dans l'arbre
        self.en_attente = set()
        self.version_inv += 1


SERVEUR = {"srv": None, "port": 0, "partage": False, "expiration": 8 * 3600, "config": None}
SESSIONS = {}                                   # id -> Session
VERROU_SESSIONS = threading.Lock()
VERROU_CONFIG = threading.Lock()
MAX_SESSIONS = 300
EXPIRATION_SANS_VAULT = 15 * 60                 # session sans Vault ni onglet ouvert (page de connexion)


def session_utilisee(S):
    """Connectée à Vault, ou avec des onglets ouverts (connexion manuelle sans Vault)."""
    return S.vault is not None or bool(S.onglets)


class ConfigSession:
    """Réglages d'une session sur le serveur partagé : lus dans config.json au début de la session, modifiés pour
    elle seule (jamais écrits). Seule la liste des adresses de Vault retenues est commune et enregistrée."""

    def __init__(self, commun):
        self.commun = commun
        self.data = json.loads(json.dumps(commun.data))

    def get(self, cle):
        return self.data.get(cle, Config.DEFAUT.get(cle))

    def set(self, cle, valeur):
        if cle in Config.DEFAUT:
            self.data[cle] = valeur

    def adresses(self):
        return self.commun.adresses()

    def adresse(self, url):
        return self.commun.adresse(url)

    def retenir_adresse(self, url, en_tete=True):
        with VERROU_CONFIG:
            self.commun.retenir_adresse(url, en_tete)
            self.commun.enregistrer()

    def oublier_adresse(self, url):
        with VERROU_CONFIG:
            self.commun.oublier_adresse(url)
            self.commun.enregistrer()

    def enregistrer(self):
        pass                                    # réglages de session : jamais écrits


def enregistrer_config(S):
    with VERROU_CONFIG:
        S.config.enregistrer()


def nouvelle_session():
    """Serveur partagé : réglages propres à la session ; local : config.json commun, enregistré."""
    commun = SERVEUR["config"]
    config = ConfigSession(commun) if SERVEUR["partage"] else commun
    return Session(config, Network(config))


def fermer_session(S):
    """Ferme les connexions de la session (transactions annulées, comptes temporaires révoqués)."""
    with S.verrou:
        S.generation += 1                       # arrête les analyses en cours
    fermer_tous_onglets(S)


def fermer_toutes_sessions():
    with VERROU_SESSIONS:
        sessions = list(SESSIONS.values())
        SESSIONS.clear()
    for S in sessions:
        fermer_session(S)


def nettoyer_sessions():
    """Sessions abandonnées (plus de nouvelles du navigateur) : fermées. La page envoie un signe de vie par minute."""
    while True:
        time.sleep(60)
        maintenant = time.time()
        with VERROU_SESSIONS:
            perimees = [S for S in SESSIONS.values()
                        if maintenant - S.vu > (SERVEUR["expiration"] if session_utilisee(S) else EXPIRATION_SANS_VAULT)]
            for S in perimees:
                SESSIONS.pop(S.id, None)
        for S in perimees:
            try:
                fermer_session(S)
            except Exception:
                traceback.print_exc()


def vault_de(S, base):
    return base.vault if base is not None and base.vault is not None else S.vault


def config_client(S):
    c = S.config
    return {"caFile": chemin_court(c.get("caFile") or ""), "proxyMode": c.get("proxyMode"), "proxy": c.get("proxy") or "",
            "separateur": c.get("separateur") or ";", "limiteLignes": int(c.get("limiteLignes") or 1000)}


def entete_vault(S):
    v = S.vault
    if v is None:
        return ""
    info = getattr(v, "info_jeton", None) or {}
    ttl = info.get("ttl")
    jeton = (_t(" · jeton valide encore %s") % duree_lisible(ttl)) if ttl else ""
    ns = (_t(" · namespace de départ %s") % v.ns_depart) if v.ns_depart else ""
    autres = (_t(" · + %d autre(s) Vault") % len(S.autres_vaults)) if S.autres_vaults else ""
    return "Vault %s%s%s%s" % (v.hote, ns, jeton, autres)


# ----------------------------------------------------------------------
# Analyse de Vault en tâche de fond (3 namespaces à la fois, débit de Vault limité)
# ----------------------------------------------------------------------

def reglages_analyse(S):
    c = S.config
    return {"lireKv": c.get("lireKv"), "maxSecretsKv": c.get("maxSecretsKv"), "filtreKv": c.get("filtreKv")}


def _preparer(S, namespaces, vid):
    for ns in namespaces:
        if (vid, ns) not in S.ordre:
            S.ordre.append((vid, ns))
        S.en_attente.add((vid, ns))


def analyser(S):
    E = S
    with E.verrou:
        E.generation += 1
        gen = E.generation
        E.file, E.actifs, E.resultats, E.ordre, E.en_attente = [], 0, {}, [], set()
        vault = E.vault
        # seulement les namespaces saisis : jamais de liste des namespaces de Vault
        namespaces = [vault.ns_depart] + [n for n in E.ns_ajoutes if n != vault.ns_depart]
        _preparer(S, namespaces, "")
        E.file = [(vault, "", n) for n in namespaces]
        for url, autre in E.autres_vaults.items():
            _preparer(S, autre["namespaces"], url)
            E.file += [(autre["vault"], url, n) for n in autre["namespaces"]]
        E.total = len(E.file)
        E.faits = 0
        E.version_inv += 1
    _lancer_travailleurs(S, gen)


def _lancer_travailleurs(S, gen):
    E = S
    with E.verrou:
        while gen == E.generation and E.actifs < ANALYSES_PARALLELES and E.actifs < len(E.file):
            E.actifs += 1
            threading.Thread(target=_travailleur, args=(S, gen), daemon=True).start()


def _travailleur(S, gen):
    E = S
    _LANGUE.valeur = S.langue                   # remarques de l'analyse dans la langue de la session
    reglages = reglages_analyse(S)
    while True:
        with E.verrou:
            if gen != E.generation or not E.file:
                if gen == E.generation:
                    E.actifs -= 1
                return
            vault, vid, ns = E.file.pop(0)
        try:
            r = analyser_namespace(vault, ns, reglages)
        except Exception as e:
            if not isinstance(e, (HttpError, ErreurOutil)):
                traceback.print_exc()
            r = ResultatNs(ns)
            r.refuse = isinstance(e, HttpError) and e.status == 403
            r.notes.append(message_erreur(e).split("\n")[0])
        r.vault, r.vid = vault, vid
        for b in r.bases:
            b.vault = vault
        with E.verrou:
            if gen != E.generation:
                return
            E.faits += 1
            E.en_attente.discard((vid, ns))
            if not vid or vid in E.autres_vaults:      # Vault retiré pendant l'analyse : résultat ignoré
                E.resultats[(vid, ns)] = r
                for b in r.bases:
                    E.bases[b.id] = b
            E.version_inv += 1


def texte_avancement(S):
    E = S
    bases = [b for r in E.resultats.values() for b in r.bases]
    if E.faits < E.total:
        if not E.faits:
            return _t("Analyse : 0/%d namespace(s)…") % E.total
        return _t("Analyse : %d/%d namespaces · %d base(s) trouvée(s)…") % (E.faits, E.total, len(bases))
    return _t("%d base(s), %d compte(s) dans %d namespace(s)") % (len(bases), sum(len(b.comptes) for b in bases), E.total)


# ----------------------------------------------------------------------
# Inventaire et fiche (JSON pour le navigateur ; jamais de mot de passe)
# ----------------------------------------------------------------------

def _version_ui(vault):
    return getattr(vault, "_version_ui", None)


def base_inventaire_json(S, b):
    vault = vault_de(S, b)
    racine, version = getattr(vault, "base", ""), _version_ui(vault)
    comptes = []
    for k, c in enumerate(b.comptes):
        libelle_origine = _t(LIBELLES_ORIGINE.get(c.origine, c.origine))
        comptes.append({
            "k": k, "libelle": c.libelle() or c.nom, "nom": c.nom, "utilisateur": c.utilisateur, "chemin": c.chemin,
            "origine": c.origine, "libelle_origine": libelle_origine, "type_court": libelle_origine.split(" (")[0],
            "connectable": c.connectable(),
            "infobulle": "%s\n%s%s" % (libelle_origine, c.chemin or c.nom, ("\n" + c.details) if c.details else ""),
            "url_vault": url_vault_ui(racine, b, c, version)})
    return {"id": b.id, "nom": b.nom, "moteur": b.moteur, "libelle_moteur": _t(b.libelle_moteur), "hote": b.hote_principal(),
            "hote_aff": b.hote_principal() or b.url_es or "?",
            "infobulle": "%s\n%s" % (b.chemin_vault(), chaine_connexion(b)), "recherche": b.texte_recherche(),
            "chaine_copie": chaine_connexion(b, mdp=""), "chemin_vault": b.chemin_vault(), "source": b.source,
            "url_vault": url_vault_ui(racine, b, None, version), "comptes": comptes}


def inventaire_json(S):
    E = S
    with E.verrou:
        namespaces = []
        for vid, ns in E.ordre:
            r = E.resultats.get((vid, ns))
            if r is None:
                namespaces.append({"vid": vid, "ns": ns, "etat": "analyse", "notes": [], "bases": []})
                continue
            bases = sorted(r.bases, key=lambda x: (x.moteur == "inconnu", x.nom.lower()))
            namespaces.append({"vid": vid, "ns": ns, "etat": "refuse" if r.refuse else "ok", "notes": list(r.notes),
                               "bases": [base_inventaire_json(S, b) for b in bases]})
        return {"version": E.version_inv, "fini": E.faits >= E.total, "avancement": texte_avancement(S),
                "namespaces": namespaces, "entete": entete_vault(S)}


def texte_mdp(c):
    if c.origine == "admin":
        return _t("non lisible")
    if c.origine == "dynamique":
        return _t("généré à la connexion")
    if c.a_mdp():
        return MASQUE
    return "absent"


def infobulle_vault(base, c):
    cible = {"statique": _t("identifiants du rôle statique (mot de passe lisible dans Vault)"),
             "dynamique": _t("page du rôle dynamique (« Generate credentials » crée un compte temporaire)")}
    return _t("Ouvre dans le navigateur la page de Vault : %s.") % (
        cible.get(c.origine, "") if c is not None and base.source == "database" and c.origine in cible
        else (_t("configuration de la connexion") if base.source == "database" else _t("secret KV")))


def etat_certificat_commun(avec_statut=False):
    """État de cert/global.pem (affichage seulement : jamais son contenu). Avec avec_statut : (statut, texte),
    statut « absent », « ok » ou « illisible »."""
    chemin = chemin_certificat_commun()
    if not os.path.lexists(chemin):
        r = ("absent", _t("absent"))
    else:
        try:
            r = ("ok", _t("%d certificat(s)") % lire_certificats_fichier(chemin).count("BEGIN CERTIFICATE"))
        except ValueError as e:
            r = ("illisible", _t("illisible (%s)") % e)
    return r if avec_statut else r[1]


def etat_certificat_base(base):
    """cert/<namespace>/<base>.pem : chemin affiché, présence, détail (jamais son contenu)."""
    try:
        chemin, affiche = certificat_de_la_base(base)
    except ErreurOutil as e:
        return {"fichier": "", "present": False, "detail": str(e)}
    if not chemin:
        return {"fichier": "", "present": False, "detail": ""}
    if not os.path.lexists(chemin):
        return {"fichier": affiche, "present": False, "detail": _t("aucun certificat déposé")}
    try:
        n = lire_certificats_fichier(chemin).count("BEGIN CERTIFICATE")
        date = datetime.datetime.fromtimestamp(os.stat(chemin).st_mtime).strftime("%d/%m/%Y %H:%M")
        return {"fichier": affiche, "present": True, "detail": _t("%d certificat(s), déposé le %s") % (n, date)}
    except (ValueError, OSError) as e:
        return {"fichier": affiche, "present": True, "detail": _t("illisible : %s") % e}


def ligne_tls(S, base):
    """Autorités utilisées pour vérifier le certificat de la base, et certificat déposé pour elle."""
    config = S.config
    morceaux = []
    if base.moteur == "postgres":
        demande = sslmode_demande(base.options)
        utilise = demande
        if config.get("verifierTlsBases") and demande in ("require", "verify-ca"):
            utilise = "verify-full"
        morceaux.append(_t("sslmode %s") % (demande if demande == utilise else _t("%s (Vault) → %s") % (demande, utilise)))
        if utilise not in ("verify-full", "verify-ca"):
            morceaux.append(_t("certificat non vérifié par libpq dans ce mode"))
    elif base.moteur == "oracle":
        morceaux.append(_t("TCPS (TLS)") if oracle_tcps(base) else _t("TCP sans TLS (protocole demandé par Vault)"))
    elif base.moteur == "redis":
        morceaux.append(_t("TLS, certificat vérifié") if _vrai(base.options.get("tls")) else _t("sans TLS (Vault ne le demande pas)"))
    elif base.moteur == "mssql":
        morceaux.append((_t("chiffrement exigé (encrypt)") if mssql_chiffre(base.options)
                         else _t("chiffrement par défaut de pymssql")) + _t(" · pymssql ne vérifie pas le certificat du serveur"))
    sources = [x for x in (nom_magasin_systeme(),) if x]
    statut_commun, _texte = etat_certificat_commun(avec_statut=True)
    if statut_commun != "absent":
        sources.append("%s/%s%s" % (DOSSIER_CERTIFICATS, FICHIER_CERTIFICAT_COMMUN,
                                    "" if statut_commun == "ok" else _t(" ILLISIBLE")))
    if config.get("caFile"):
        sources.append(_t("certificat d'entreprise"))
    if base.ca_pem:
        sources.append(base.ca_source)
    etat = etat_certificat_base(base)
    if etat["present"]:
        sources.append(etat["fichier"])
    if base.moteur != "mssql" and not (base.moteur == "oracle" and not oracle_tcps(base)) \
            and not (base.moteur == "redis" and not _vrai(base.options.get("tls"))):
        morceaux.append(_t("autorités : ") + (" + ".join(sources) or _t("celles du système par défaut")))
    nom = (config.get("nomsTlsBases") or {}).get(base.cle_certificat()) or ""
    if nom:
        morceaux.append(_t("nom vérifié : %s") % nom)
    return {"texte": " · ".join(morceaux), "fichier": etat["fichier"], "present": etat["present"],
            "detail": etat["detail"],
            "infobulle": _t("Certificat d'autorité (public) fourni par le service DBaaS pour cette base.\nRangé dans %s "
                         "à côté du script, rechargé à chaque connexion ; le site ne le sert jamais.")
                         % (etat["fichier"] or "cert/<namespace>/<base>.pem")}


def fiche_json(S, base):
    vault = vault_de(S, base)
    racine, version = getattr(vault, "base", ""), _version_ui(vault)
    lignes = []
    if base.vault is not None and base.vault is not S.vault:
        lignes.append({"libelle": _t("Vault"), "valeur": base.vault.base, "copier": base.vault.base})
    lignes.append({"libelle": _t("Chemin Vault"), "valeur": base.chemin_vault(), "copier": base.chemin_vault()})
    if base.hotes:
        lignes.append({"libelle": _t("Hôte(s)"), "valeur": base.hotes_texte()})
    if base.base or base.sid:
        libelle = {"oracle": _t("Service") if base.base else "SID", "elastic": _t("Index")}.get(base.moteur, _t("Base"))
        lignes.append({"libelle": libelle, "valeur": base.base or base.sid})
    if base.options:
        lignes.append({"libelle": _t("Options"), "valeur": ", ".join("%s=%s" % kv for kv in sorted(base.options.items()))})
    comptes, chaines, copies = [], {"-1": chaine_connexion(base, "")}, {"-1": chaine_connexion(base, "", mdp="")}
    for k, c in enumerate(base.comptes):
        chaines[str(k)] = chaine_connexion(base, c.utilisateur)
        copies[str(k)] = chaine_connexion(base, c.utilisateur, mdp="")
        comptes.append({"k": k, "nom": c.nom, "utilisateur": c.utilisateur or _t("(généré à la connexion)"),
                        "type": _t(LIBELLES_ORIGINE.get(c.origine, c.origine)), "details": c.details or "",
                        "mdp": texte_mdp(c), "connectable": c.connectable(), "url_vault": url_vault_ui(racine, base, c, version),
                        "infobulle_vault": infobulle_vault(base, c)})
    ok = [c["k"] for c in comptes if c["connectable"]]
    return {"id": base.id, "nom": base.nom, "moteur": base.moteur, "libelle_moteur": _t(base.libelle_moteur),
            "hote_aff": base.hote_principal() or base.url_es or "?",
            "sous_titre": _t("%s · namespace %s · %s") % (_t(base.libelle_moteur), nom_ns(base.ns),
                                                      _t("moteur database de Vault") if base.source == "database" else _t("secret KV")),
            "lignes": lignes, "chaines": chaines, "copies": copies, "jdbc": chaine_connexion(base, jdbc=True),
            "details": [[_t(k), _t(v) if v in ("oui", "non") else str(v)] for k, v in base.details.items() if v],
            "tls": ligne_tls(S, base) if base.moteur in ("postgres", "mongo", "oracle", "elastic", "redis") else None,
            "notes": list(base.notes), "comptes": comptes,
            "compte_defaut": ok[0] if ok else (0 if comptes else None),
            "peut_autre": base.moteur != "inconnu", "source": base.source,
            "url_vault": url_vault_ui(racine, base, None, version), "infobulle_vault": infobulle_vault(base, None)}


# ----------------------------------------------------------------------
# Connexions aux bases
# ----------------------------------------------------------------------

_RE_HOTE_SAISI = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.\-]+)$")
_RE_NOM_SAISI = re.compile(r"^[A-Za-z0-9_.$#\-]+$")


def _decoder_fichier(contenu_b64, nom):
    """Contenu d'un fichier envoyé par la page (base64). ValueError s'il est illisible, vide ou trop gros."""
    try:
        brut = base64.b64decode(str(contenu_b64 or ""), validate=True)
    except ValueError:
        raise ValueError(_t("Fichier illisible : %s") % nom)
    if not brut:
        raise ValueError(_t("Fichier vide : %s") % nom)
    if len(brut) > TAILLE_CERTIFICAT_MAX:
        raise ValueError(_t("Fichier trop gros (2 Mo au plus) : %s") % nom)
    return brut


def ranger_certificat(chemin, pems):
    """Écrit cert/<namespace>/<base>.pem (certificats publics, en PEM). L'ancien fichier est gardé en .bak."""
    os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
    if os.path.lexists(chemin):
        os.replace(chemin, chemin + ".bak")
    tmp = "%s.%s.tmp" % (chemin, secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(pems)
    os.replace(tmp, chemin)


def base_manuelle(v):
    """Base qui n'est pas dans l'inventaire, d'après les champs de la fenêtre « Connexion manuelle ».
    ValueError (message pour la fenêtre) si un champ est invalide. Rien n'est enregistré."""
    def texte(cle):
        return str(v.get(cle) or "").strip()

    def port(defaut):
        t = texte("port")
        if not t:
            return defaut
        if not t.isdigit() or not 0 < int(t) < 65536:
            raise ValueError(_t("Port invalide : %s") % t)
        return int(t)
    m = texte("moteur")
    if m not in MOTEURS:
        raise ValueError(_t("Moteur inconnu."))
    b = Base("", "manuel", "", "", "", m)
    if m == "elastic":
        u = urllib.parse.urlsplit(texte("url"))
        try:
            port_url = u.port
        except ValueError:
            raise ValueError(_t("Adresse attendue : https://hote:9200 (sans compte dans l'adresse)."))
        if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password \
                or not _RE_HOTE_SAISI.match(u.hostname):
            raise ValueError(_t("Adresse attendue : https://hote:9200 (sans compte dans l'adresse)."))
        b.url_es = "%s://%s%s" % (u.scheme, u.netloc, u.path.rstrip("/"))
        b.hotes = [(u.hostname, port_url or 9200)]
    elif m == "mongo":
        morceaux = [x.strip() for x in texte("hotes").split(",") if x.strip()]
        if not morceaux or not all(re.match(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.\-]+)(:\d{1,5})?$", x) for x in morceaux):
            raise ValueError(_t("Hôtes attendus : hote1:27017,hote2:27017 (rien d'autre)."))
        b.hotes = _hotes(",".join(morceaux), 27017)
        b.base = texte("source_auth") or "admin"
        b.options["authsource"] = b.base
        if texte("replica"):
            if not _RE_NOM_SAISI.match(texte("replica")):
                raise ValueError(_t("Nom de replica set invalide."))
            b.options["replicaset"] = texte("replica")
        if v.get("tls"):
            b.options["tls"] = "true"
    else:
        h = texte("hote")
        if not h or not _RE_HOTE_SAISI.match(h):
            raise ValueError(_t("Hôte invalide : un nom de serveur ou une adresse IP, sans espace ni port."))
        if m == "postgres":
            b.hotes = [(h, port(5432))]
            b.base = texte("nom_base") or "postgres"
            mode = texte("sslmode")
            b.options["sslmode"] = mode if mode in ("verify-full", "require", "prefer", "disable") else "require"
        elif m == "oracle":
            tcps = texte("protocole") != "tcp"
            b.hotes = [(h, port(2484 if tcps else 1521))]
            valeur = texte("service")
            if not valeur or not _RE_VALEUR_TNS.match(valeur):
                raise ValueError(_t("Indiquez le nom de service ou le SID Oracle (lettres, chiffres, . _ $ # -)."))
            if texte("genre_svc") == "sid":
                b.sid = valeur
            else:
                b.base = valeur
            if texte("schema"):
                try:
                    nom_schema_oracle(texte("schema"))
                except ErreurOutil as e:
                    raise ValueError(str(e))
            if tcps:
                b.options["protocol"] = "tcps"
        elif m == "redis":
            b.hotes = [(h, port(6379))]
            numero = texte("nom_base") or "0"
            if not numero.isdigit() or int(numero) > 100000:
                raise ValueError(_t("Base Redis : un numéro (0, 1, 2…)."))
            b.base = numero
            if v.get("tls"):
                b.options["tls"] = "true"
        elif m == "mssql":
            inst = texte("instance")
            if inst and not _RE_NOM_SAISI.match(inst):
                raise ValueError(_t("Nom d'instance invalide."))
            b.hotes = [(h, port(0 if inst else 1433))]
            if inst:
                b.options["instance"] = inst
            b.base = texte("nom_base")
            if v.get("tls"):
                b.options["encrypt"] = "true"
    ca = str(v.get("ca_contenu") or "")
    if ca and m != "mssql" and not (m == "redis" and not v.get("tls")):                              # joint à cette connexion, en mémoire, jamais rangé
        nom = os.path.basename(str(v.get("ca_nom") or _t("le fichier joint")))[:200]
        brut = _decoder_fichier(ca, nom)                 # ValueError : message dans la fenêtre
        b.ca_pem = certificats_depuis_octets(brut, nom)
        b.ca_source = _t("fichier joint à cette connexion (%s)") % nom
    b.nom = _t("%s (manuelle)") % (b.hote_principal() or b.url_es)
    b.vault = None
    return b


def identite_sans_vault(utilisateur):
    """Connexion manuelle sans Vault : le journal d'audit retient le compte de la base, qui l'a authentifiée, et
    l'adresse du poste (champ « poste »)."""
    return {"uid": str(utilisateur or "")[:200], "display_name": "", "entity_id": "",
            "auth": "aucune : connexion manuelle sans Vault (compte de la base)"}


def ouvrir_connexion(S, vault, base, compte, identifiants, reglages, schema, origine, base_courante):
    """Lit le compte dans Vault (ou prend celui tapé), ouvre la connexion et l'inscrit au journal.
    (connecteur, bail, durée) ; en cas d'échec, connexion fermée et compte temporaire révoqué."""
    if vault is None and base.source == "manuel" and identifiants is not None:
        identite = identite_sans_vault(identifiants[0])     # connexion manuelle sans Vault
    else:
        identite = identite_vault(vault)        # avant de lire le compte : sans identité, rien
    if identifiants is not None:
        util, mdp, bail, duree = identifiants[0], identifiants[1], "", 0
    else:
        util, mdp, bail, duree = obtenir_identifiants(vault, compte)
    c = connecteur_pour(base, util, mdp, reglages, S.net)
    c.audit = {"namespace": compte.ns or base.ns, "vault": getattr(vault, "hote", ""), "poste": S.poste,
               "compte": "" if compte.origine in ("saisi", "manuelle") else compte.nom, "origine": compte.origine}
    c.identite_audit = identite
    if schema:
        c.schema_demande = schema
    elif origine is not None:
        c.schema_demande = origine.conn.schema_demande
    if base_courante:
        c.base_courante = base_courante
    try:
        c.ouvrir()
        c.journal("connexion", version=c.version,    # journal impossible à écrire : pas d'onglet
                  **({"schema": c.schema} if getattr(c, "schema", "") else {}))
    except Exception:
        try:
            c.fermer()
        except Exception:
            pass
        if bail:
            try:
                vault.revoquer(bail, compte.ns)
            except Exception:
                pass
        raise
    return c, bail, duree


def connecter(S, p):
    """p : base, compte, identifiants, schema, origine (Onglet), base_courante, confirmations.
    Renvoie {onglet}, {question, drapeau} (confirmation à demander), {refus, reprise, question}, {info} ou {erreur}."""
    E = S
    base, compte, confirmations = p["base"], p["compte"], p.get("confirmations") or []
    if base.moteur == "inconnu":
        return {"info": _t("%s : moteur non pris en charge par l'outil.") % _t(base.libelle_moteur)}
    vault = vault_de(S, base)
    if vault is None and base.source != "manuel":
        raise ErreurOutil(_t("Pas de connexion à Vault."))
    if (vault is None or not vault.demo) and pilote(base.moteur) is None:
        return {"erreur": message_pilote_absent(base.moteur)}
    if not compte.connectable():
        return {"info": _t("Le mot de passe de %s n'est pas lisible : choisissez un autre compte.") % compte.libelle()}
    reglages = dict(E.config.data)
    if base.moteur == "elastic" and base.url_es.startswith("http://"):
        if "http" not in confirmations:
            return {"question": _t("%s est en http : le mot de passe circulera en clair. Continuer ?") % base.url_es,
                    "drapeau": "http", "defaut": "non"}
        reglages["_http_ok"] = True
    identifiants, origine = p.get("identifiants"), p.get("origine")
    if identifiants is None and origine is not None:
        identifiants = (origine.conn.utilisateur, origine.conn._mdp)
    elif identifiants is None and compte.origine == "dynamique" and "dynamique" not in confirmations:
        return {"question": _t("Vault va créer un compte temporaire sur %s (rôle %s%s).\n%s\n\nContinuer ?")
                % (base.nom, compte.nom, ", " + compte.details if compte.details else "",
                   _t("Il sera révoqué à la fermeture de l'onglet.") if E.config.get("revoquerBaux")
                   else _t("Il expirera à la fin de sa durée de vie.")), "drapeau": "dynamique", "defaut": "oui"}
    try:
        c, bail, duree = ouvrir_connexion(S, vault, base, compte, identifiants, reglages, p.get("schema") or "",
                                          origine, p.get("base_courante"))
    except RefusReseau as e:
        cle = secrets.token_urlsafe(16)
        with E.verrou:
            E.reprises = {k: r for k, r in E.reprises.items() if r["quand"] > time.time() - 600}
            E.reprises[cle] = dict(p, refus=list(e.refus), quand=time.time())
        return {"reprise": cle, "refus": ["%s:%s" % r for r in e.refus],
                "question": _t("Le serveur renvoie vers d'autres hôtes que %s (cluster, Oracle RAC…) :\n%s\n\n"
                            "Les autoriser pour cette session ?") % (
                                _t("celui saisi") if base.source == "manuel" else _t("ceux de l'inventaire"),
                                "\n".join("  %s:%s" % r for r in e.refus))}
    except Exception as e:
        if isinstance(e, HttpError) and e.status == 403:
            return {"erreur": _t("Vault refuse de donner les identifiants de %s :\n%s")
                              % (compte.libelle() or compte.nom, message_erreur(e))}
        texte = message_erreur(e)
        return {"erreur": _t("Connexion impossible à %s avec %s :\n\n%s%s%s") % (
            base.nom, compte.libelle() or compte.nom, texte, aide_tls(base, texte, E.config.data),
            aide_connexion(base, texte))}
    with E.verrou:
        E.compteur += 1
        o = Onglet(E.compteur, base, compte, c, bail, duree)
        E.onglets[o.id] = o
    return {"onglet": o.etat(), "statut": _t("Connecté à %s (%s)") % (base.nom, c.version)}


def fermer_onglet_serveur(S, o, synchrone=False):
    """Ferme la connexion ; révoque le compte temporaire éventuel (bail Vault)."""
    conn, bail, ns = o.conn, o.bail, o.bail_ns
    vault, revoquer = vault_de(S, o.base), bool(S.config.get("revoquerBaux"))

    def travail():
        ecriture, en_cours = conn.ecriture, conn.en_transaction
        conn.fermer()
        conn._mdp = ""                              # mot de passe oublié dès la fermeture
        if ecriture and en_cours:
            conn.journal("fermeture", sans_echec=True, transaction_annulee=True)
        else:
            conn.journal("fermeture", sans_echec=True)
        if bail and revoquer and vault is not None:
            try:
                vault.revoquer(bail, ns)
            except Exception:
                pass
    if synchrone:
        try:
            travail()
        except Exception:
            pass
    else:
        threading.Thread(target=travail).start()   # pas « daemon » : la révocation va au bout avant l'arrêt


def fermer_tous_onglets(S):
    with S.verrou:
        onglets = list(S.onglets.values())
        S.onglets.clear()
    for o in onglets:
        fermer_onglet_serveur(S, o, synchrone=True)


# ----------------------------------------------------------------------
# Protection du serveur web local
# ----------------------------------------------------------------------

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


def _egal(a, b):
    return hmac.compare_digest(str(a or "").encode("utf-8"), str(b or "").encode("utf-8"))


def nom_cookie():
    return "dbaas_session_%d" % SERVEUR["port"]


URLS_PUBLIQUES = []     # adresses déclarées au lancement (--url-publique) : un proxy nginx devant l'outil


def analyser_url_publique(texte):
    """« http://hote.intra:443 », « https://hote.intra/dbaas/ » -> {base, origine, hotes, https}.
    ValueError si ce n'est pas une adresse http(s) simple (schéma obligatoire, ni compte, ni paramètres)."""
    t = str(texte or "").strip()
    u = urllib.parse.urlsplit(t)
    try:
        port = u.port
    except ValueError:
        raise ValueError(_t("Adresse publique invalide (port) : %s") % t)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError(_t("Adresse publique attendue : http(s)://serveur[:port][/chemin] (schéma compris) : %s") % t)
    hote = u.hostname.lower()
    hote = "[%s]" % hote if ":" in hote else hote
    defaut = 443 if u.scheme == "https" else 80
    port = port or defaut
    origine = "%s://%s%s" % (u.scheme, hote, "" if port == defaut else ":%d" % port)
    return {"base": origine + (u.path.rstrip("/") + "/"), "origine": origine,
            "hotes": {hote, "%s:%d" % (hote, port)}, "https": u.scheme == "https"}


def hotes_autorises():
    hotes = {"127.0.0.1:%d" % SERVEUR["port"], "localhost:%d" % SERVEUR["port"]}
    for u in URLS_PUBLIQUES:
        hotes |= u["hotes"]
    return hotes


def hote_autorise():
    """En-tête Host attendu (contre le « DNS rebinding ») : 127.0.0.1 ou localhost sur notre port, ou une adresse
    déclarée par --url-publique (nginx peut transmettre l'une ou l'autre)."""
    return (request.host or "").lower() in hotes_autorises()


def origine_autorisee():
    o = request.headers.get("Origin")
    autorisees = {"http://127.0.0.1:%d" % SERVEUR["port"], "http://localhost:%d" % SERVEUR["port"]}
    autorisees |= {u["origine"] for u in URLS_PUBLIQUES}
    return not o or o.lower() in autorisees


def requete_https():
    """La page est-elle servie en https par le proxy ? (cookie « Secure »)"""
    if (request.headers.get("X-Forwarded-Proto") or "").lower() == "https":
        return True
    hote = (request.host or "").lower()
    return any(u["https"] and hote in u["hotes"] for u in URLS_PUBLIQUES)


def session_courante():
    """Session du navigateur (cookie), ou None si elle n'existe pas ou plus."""
    cle = request.cookies.get(nom_cookie()) or ""
    with VERROU_SESSIONS:
        return SESSIONS.get(cle) if cle else None


def poste_client():
    """Adresse IP du navigateur : X-Real-IP posé par nginx, sinon l'adresse de la connexion (127.0.0.1 en local)."""
    return (request.headers.get("X-Real-IP") or request.remote_addr or "")[:64]


def reponse_json(donnees, statut=200):
    return Response(json.dumps(donnees, ensure_ascii=False, default=str), status=statut,
                    mimetype="application/json")


def page_simple(texte, statut):
    return Response("<!DOCTYPE html><html lang=\"%s\"><meta charset=\"utf-8\"><title>%s</title><p>%s</p></html>"
                    % (langue_courante(), APP_NAME, html.escape(texte)), status=statut, mimetype="text/html")


COOKIE_LANGUE = "dbaas_langue"


def langue_du_cookie():
    l = (request.cookies.get(COOKIE_LANGUE) or "").strip().lower()
    return l if l in LANGUES else ""


@app.before_request
def langue_de_la_requete():
    """Langue des textes de cette requête : celle de la session, sinon celle du cookie, sinon la langue par défaut."""
    S = session_courante()
    _LANGUE.valeur = S.langue if S is not None else (langue_du_cookie() or None)


@app.teardown_request
def fin_de_requete(_erreur=None):
    _LANGUE.valeur = None


@app.after_request
def entetes_securite(rep):
    rep.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    rep.headers["X-Frame-Options"] = "DENY"
    rep.headers["X-Content-Type-Options"] = "nosniff"
    rep.headers["Referrer-Policy"] = "no-referrer"
    rep.headers["Cache-Control"] = "no-store"
    rep.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    rep.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return rep


def api(chemin, methodes=("GET",)):
    """Route d'API : session du navigateur (cookie), jeton anti-CSRF de la session (en-tête X-CSRF), Host et Origin
    contrôlés. La route reçoit la session en premier paramètre. Les erreurs connues reviennent en {erreur: message}
    (texte brut, affiché tel quel par la page)."""
    def deco(fonction):
        def vue(**kw):
            if not hote_autorise() or not origine_autorisee():
                return reponse_json({"erreur": _t("Accès refusé (adresse non autorisée).")}, 403)
            S = session_courante()
            if S is None:
                return reponse_json({"erreur": _t("Session expirée ou fermée : la page va se recharger."),
                                     "expiree": True}, 403)
            if not _egal(request.headers.get("X-CSRF"), S.csrf):
                return reponse_json({"erreur": _t("Accès refusé.")}, 403)
            if request.method == "POST" and not request.is_json:
                return reponse_json({"erreur": _t("Requête refusée.")}, 415)
            S.vu = time.time()
            S.poste = poste_client()
            try:
                rep = fonction(S, **kw)
            except (ErreurOutil, HttpError) as e:
                rep = {"erreur": message_erreur(e)}
            except Exception as e:
                traceback.print_exc()
                rep = {"erreur": message_erreur(e)}
            return rep if isinstance(rep, Response) else reponse_json(rep)
        app.add_url_rule(chemin, "api_" + fonction.__name__, vue, methods=list(methodes))
        return fonction
    return deco


def corps():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}


def confirmations():
    return [str(x) for x in (corps().get("confirmations") or []) if isinstance(x, str)][:10]


# ----------------------------------------------------------------------
# Pages
# ----------------------------------------------------------------------

@app.route("/")
def r_page():
    """Page de l'outil. Un navigateur sans session en reçoit une, vide : sans jeton Vault valide, elle ne permet
    rien. Pas de clé d'accès : chaque session est indépendante et se protège par le jeton Vault de son utilisateur."""
    if not hote_autorise():
        return Response(_t("Hôte refusé."), status=403, mimetype="text/plain")
    if request.args.get("cle") is not None:        # ancienne adresse à clé (versions 2.0 à 2.3)
        return redirect("./", 303)
    S = session_courante()
    nouvelle = S is None
    if nouvelle:
        with VERROU_SESSIONS:
            if len(SESSIONS) >= MAX_SESSIONS:       # d'abord les sessions restées sur la page de connexion, les plus anciennes
                for vieille in sorted((x for x in SESSIONS.values() if not session_utilisee(x)), key=lambda x: x.vu)[:50]:
                    SESSIONS.pop(vieille.id, None)
            if len(SESSIONS) >= MAX_SESSIONS:
                return page_simple(_t("Trop de sessions ouvertes sur ce serveur : réessayez dans quelques minutes."), 503)
            S = nouvelle_session()
            S.langue = langue_du_cookie() or LANGUE_DEFAUT[0]
            SESSIONS[S.id] = S
    S.vu = time.time()
    _LANGUE.valeur = S.langue
    page = (PAGE_HTML.replace("@CSRF@", html.escape(S.csrf, quote=True))
            .replace("@LANGUE@", S.langue)
            .replace("@CHARGEMENT@", html.escape(_t("Chargement…")))
            .replace("@NOSCRIPT@", html.escape(_t("JavaScript est nécessaire pour utiliser DBaaS Explorer.")))
            .replace("@VERSION@", html.escape(VERSION, quote=True))
            .replace("@ICONE@", '<link rel="icon" href="icone.png">' if fichier_icone("dbaas") else ""))
    rep = Response(page, mimetype="text/html")
    if nouvelle:
        rep.set_cookie(nom_cookie(), S.id, httponly=True, samesite="Strict", path="/", secure=requete_https())
    return rep


@app.route("/traductions.js")
def r_traductions():
    """Textes de la page en anglais (clé : le texte français), pour _t() côté navigateur."""
    if not hote_autorise():
        return Response("", status=403)
    return Response("var TRADUCTIONS_EN = %s;\n" % json.dumps(TRADUCTIONS_JS_EN, ensure_ascii=False),
                    mimetype="text/javascript")


@app.route("/app.js")
def r_script():
    if not hote_autorise():
        return Response("", status=403)
    return Response(SCRIPT_JS, mimetype="text/javascript")


@app.route("/" + FICHIER_CSS)
def r_css():
    if not hote_autorise():
        return Response("", status=403)
    try:
        with open(chemin_css(), "r", encoding="utf-8") as f:
            texte = f.read()
    except OSError:
        texte = "/* %s introuvable à côté du script */" % FICHIER_CSS
    return Response(texte, mimetype="text/css")


@app.route("/favicon.ico")
def r_favicon():
    return Response("", status=204)


@app.route("/icone.png")
def r_icone():
    chemin = fichier_icone("dbaas")
    if not hote_autorise() or not chemin:
        return Response("", status=404)
    with open(chemin, "rb") as f:
        return Response(f.read(), mimetype="image/png")


# ----------------------------------------------------------------------
# API : état, Vault, inventaire
# ----------------------------------------------------------------------

@api("/api/etat")
def r_etat(S):
    E = S
    with E.verrou:
        d = {"connecte": E.vault is not None,
             "app": {"nom": APP_NAME, "version": VERSION, "date": VERSION_DATE},
             "icone": bool(fichier_icone("dbaas")), "adresses": E.config.adresses(),
             "proxy_auto": re.sub(r"//[^@/]*@", "//", _PROXY_AUTO["url"]) if _PROXY_AUTO["url"] else "",
             "proxy_pac": _PROXY_AUTO.get("pac") or "",
             "config": config_client(S), "journal": FICHIER_JOURNAL, "partage": SERVEUR["partage"],
             "expiration": int(SERVEUR["expiration"] // 60),
             "manuelle_sans_vault": bool(E.config.get("connexionManuelleSansVault")), "langue": S.langue}
        if E.vault is not None:
            d["vault"] = {"hote": E.vault.hote, "base": E.vault.base, "ns_depart": E.vault.ns_depart}
            d["entete"] = entete_vault(S)
            d["autres_vaults"] = list(E.autres_vaults)
        d["onglets"] = [o.etat() for o in sorted(E.onglets.values(), key=lambda o: o.id)]
    return d


def _verifier_jeton(vault, refus403):
    try:
        info = vault.jeton()
    except HttpError as e:
        if e.status == 403:
            raise ErreurOutil((refus403 + "\n" + (e.detail or "")).strip())
        raise
    vault.info_jeton = info
    version_vault(vault)            # lue une fois (sys/seal-status) : format des liens « Ouvrir dans Vault »


@api("/api/vault/connexion", ("POST",))
def r_vault_connexion(S):
    E, d = S, corps()
    url = normaliser_url_vault(str(d.get("url") or ""))
    ns = norm_ns(str(d.get("ns") or ""))
    jeton = str(d.get("jeton") or "").strip()
    if not url:
        return {"erreur": _t("Indiquez l'adresse de Vault."), "champ": "url"}
    if not ns:
        return {"erreur": _t("Indiquez le namespace à analyser (obligatoire) : l'outil ne liste jamais les namespaces "
                          "de Vault."), "champ": "ns"}
    if not jeton:
        return {"erreur": _t("Indiquez un jeton."), "champ": "jeton"}
    if url.startswith("http://") and "http" not in confirmations():
        return {"question": _t("L'adresse est en http : le jeton et les mots de passe lus circuleront en clair sur le "
                            "réseau. Continuer ?"), "drapeau": "http", "defaut": "non"}
    if not SERVEUR["partage"]:                  # serveur partagé : certificat d'entreprise et proxy dans config.json
        ca = str(d.get("ca") or "").strip()
        if ca and not fichier_ordinaire(ca):
            return {"erreur": _t("Certificat d'entreprise introuvable, ou pas un fichier ordinaire : %s") % ca,
                    "champ": "ca", "avance": True}
        mode = str(d.get("proxy_mode") or "auto")
        E.config.set("caFile", os.path.abspath(os.path.expanduser(ca)) if ca else "")
        E.config.set("proxyMode", mode if mode in ("auto", "aucun", "manuel") else "auto")
        E.config.set("proxy", str(d.get("proxy") or "").strip())
    vault = VaultApi(url, jeton, ns, E.net)
    _verifier_jeton(vault, _t("Jeton refusé par Vault (403) : jeton invalide ou expiré, ou namespace de départ incorrect."))
    with E.verrou:
        E.vault = vault
    E.config.retenir_adresse(url)
    enregistrer_config(S)
    analyser(S)
    return {"ok": True}


@api("/api/vault/oublier", ("POST",))
def r_vault_oublier(S):
    url = normaliser_url_vault(str(corps().get("url") or ""))
    if S.config.adresse(url):
        S.config.oublier_adresse(url)
        enregistrer_config(S)
    return {"adresses": S.config.adresses()}


def _vault_requis(S):
    if S.vault is None:
        raise ErreurOutil(_t("Pas de connexion à Vault : rechargez la page."))


@api("/api/analyser", ("POST",))
def r_analyser(S):
    _vault_requis(S)
    analyser(S)
    return {"ok": True}


@api("/api/inventaire")
def r_inventaire(S):
    _vault_requis(S)
    try:
        depuis = int(request.args.get("depuis", "-1"))
    except ValueError:
        depuis = -1
    with S.verrou:
        if depuis == S.version_inv:
            return {"inchange": True, "version": depuis}
        return inventaire_json(S)


@api("/api/namespaces", ("POST",))
def r_namespaces(S):
    """Namespace à ajouter : du Vault de la connexion, ou d'un autre Vault (jeton en mémoire seulement)."""
    _vault_requis(S)
    E, d = S, corps()
    brut = str(d.get("vault") or "")
    adresse = ACTUEL if brut == ACTUEL else normaliser_url_vault(brut)
    if adresse and adresse == E.vault.base:
        adresse = ACTUEL
    nom = norm_ns(str(d.get("ns") or ""))
    if not adresse:
        return {"erreur": _t("Indiquez l'adresse du Vault."), "champ": "vault"}
    if not nom:
        return {"erreur": _t("Indiquez le namespace à ajouter (chemin complet)."), "champ": "ns"}
    if adresse == ACTUEL:
        vault = E.vault
    elif adresse in E.autres_vaults:
        vault = E.autres_vaults[adresse]["vault"]
    else:
        jeton = str(d.get("jeton") or "").strip()
        if not jeton:
            return {"erreur": _t("Indiquez le jeton de ce Vault."), "champ": "jeton"}
        if adresse.startswith("http://") and "http" not in confirmations():
            return {"question": _t("L'adresse est en http : le jeton et les mots de passe lus circuleront en clair sur "
                                "le réseau. Continuer ?"), "drapeau": "http", "defaut": "non"}
        vault = VaultApi(adresse, jeton, nom, E.net)
        _verifier_jeton(vault, _t("Jeton refusé par ce Vault (403) : jeton invalide ou expiré, ou namespace incorrect."))
        E.config.retenir_adresse(adresse, en_tete=False)
        enregistrer_config(S)
    with E.verrou:
        principal = vault is E.vault
        url = getattr(vault, "base", "")
        vid = "" if principal else url
        if not principal:
            autre = E.autres_vaults.setdefault(url, {"vault": vault, "namespaces": []})
            autre["vault"] = vault
        elif nom not in E.ns_ajoutes:
            E.ns_ajoutes.append(nom)
        gen = E.generation
        nouveaux = [n for n in [nom] if (vid, n) not in E.resultats and (vid, n) not in E.en_attente
                    and (vault, vid, n) not in E.file]
        if not principal:
            E.autres_vaults[url]["namespaces"] += [n for n in nouveaux if n not in E.autres_vaults[url]["namespaces"]]
        if not nouveaux:
            return {"statut": _t("Namespace déjà dans l'inventaire."), "entete": entete_vault(S)}
        _preparer(S, nouveaux, vid)
        E.file += [(vault, vid, n) for n in nouveaux]
        E.total += len(nouveaux)
        E.version_inv += 1
    _lancer_travailleurs(S, gen)
    return {"ok": True, "entete": entete_vault(S)}


@api("/api/vaults/retirer", ("POST",))
def r_retirer_vault(S):
    _vault_requis(S)
    E, url = S, str(corps().get("url") or "")
    with E.verrou:
        if any(o.base.vault is not None and getattr(o.base.vault, "base", "") == url for o in E.onglets.values()):
            return {"info": _t("Fermez d'abord les onglets ouverts sur les bases de ce Vault.")}
        E.autres_vaults.pop(url, None)
        avant = len(E.file)
        E.file = [t for t in E.file if t[1] != url]
        E.total -= avant - len(E.file)
        E.faits += len([k for k in E.en_attente if k[0] == url])   # analyses en cours : leur résultat sera ignoré
        E.ordre = [k for k in E.ordre if k[0] != url]
        E.resultats = {k: r for k, r in E.resultats.items() if k[0] != url}
        E.en_attente = set(k for k in E.en_attente if k[0] != url)
        E.version_inv += 1
    return {"ok": True, "entete": entete_vault(S)}


def base_ou_erreur(S, bid):
    try:
        b = S.bases.get(int(bid))
    except (TypeError, ValueError):
        b = None
    if b is None:
        raise ErreurOutil(_t("Base introuvable dans l'inventaire : relancez l'analyse (F5)."))
    return b


@api("/api/bases/<int:bid>")
def r_base(S, bid):
    return fiche_json(S, base_ou_erreur(S, bid))


@api("/api/bases/<int:bid>/certificat", ("POST",))
def r_base_certificat(S, bid):
    """Dépôt du certificat d'autorité d'une base : rangé dans cert/<namespace>/<base>.pem (certificats publics
    seulement, en PEM), rechargé à chaque connexion. Aucune route ne sert ce dossier."""
    base = base_ou_erreur(S, bid)
    d = corps()
    nom = os.path.basename(str(d.get("nom") or "fichier"))[:200]
    chemin, affiche = certificat_de_la_base(base)
    if not chemin:
        return {"erreur": _t("Une connexion manuelle ne range pas de certificat : joignez-le dans sa fenêtre.")}
    try:
        pems = certificats_depuis_octets(_decoder_fichier(d.get("contenu"), nom), nom)
    except ValueError as e:
        return {"erreur": str(e)}
    remplace = os.path.lexists(chemin)
    ranger_certificat(chemin, pems)
    return {"statut": _t("%d certificat(s) rangé(s) dans %s%s ; rechargé(s) à chaque connexion à cette base.")
                      % (pems.count("BEGIN CERTIFICATE"), affiche, _t(" (l'ancien est gardé en .bak)") if remplace else ""),
            "fiche": fiche_json(S, base)}


@api("/api/bases/<int:bid>/certificat/retirer", ("POST",))
def r_base_certificat_retirer(S, bid):
    """Le certificat déposé n'est plus utilisé : renommé en .bak (pas effacé)."""
    base = base_ou_erreur(S, bid)
    chemin, affiche = certificat_de_la_base(base)
    if chemin and os.path.lexists(chemin):
        os.replace(chemin, chemin + ".bak")
        statut = _t("%s retiré : gardé en %s.bak.") % (affiche, affiche)
    else:
        statut = _t("Aucun certificat déposé pour cette base.")
    return {"statut": statut, "fiche": fiche_json(S, base)}


# ----------------------------------------------------------------------
# API : connexions et onglets
# ----------------------------------------------------------------------

def onglet_ou_erreur(S, oid):
    try:
        o = S.onglets.get(int(oid))
    except (TypeError, ValueError):
        o = None
    if o is None:
        raise ErreurOutil(_t("Cet onglet est fermé."))
    return o


@api("/api/connecter", ("POST",))
def r_connecter(S):
    d = corps()
    if not isinstance(d.get("manuelle"), dict):
        _vault_requis(S)                        # la connexion manuelle se passe de Vault…
    elif S.vault is None and not S.config.get("connexionManuelleSansVault"):
        return {"erreur": _t("La connexion manuelle sans Vault est désactivée sur ce serveur "
                          "(« connexionManuelleSansVault » dans config.json) : connectez-vous d'abord à Vault.")}
    p = {"confirmations": confirmations(), "identifiants": None, "schema": "", "origine": None, "base_courante": None}
    if isinstance(d.get("manuelle"), dict):
        v = d["manuelle"]
        try:
            base = base_manuelle(v)
        except ValueError as e:
            return {"erreur_saisie": str(e)}
        util = str(v.get("util") or "").strip()
        if not util and base.moteur == "redis":
            util = "default"                    # Redis : mot de passe seul (compte par défaut)
        if not util:
            return {"erreur_saisie": _t("Indiquez l'utilisateur.")}
        p.update(base=base, compte=Compte(util, util, "manuelle", "", details=_t("connexion manuelle")),
                 identifiants=(util, str(v.get("mdp") or "")),
                 schema=str(v.get("schema") or "").strip() if base.moteur == "oracle" else "")
    elif d.get("origine") is not None:
        origine = onglet_ou_erreur(S, d.get("origine"))
        p.update(base=origine.base, compte=origine.compte, origine=origine,
                 base_courante=str(d.get("base_courante") or "") or None)
    else:
        base = base_ou_erreur(S, d.get("base"))
        ident = d.get("identifiants")
        if isinstance(ident, dict):
            util = str(ident.get("utilisateur") or "").strip()
            if not util:
                return {"erreur_saisie": _t("Indiquez l'utilisateur.")}
            schema = str(ident.get("schema") or "").strip() if base.moteur == "oracle" else ""
            if schema:
                try:
                    nom_schema_oracle(schema)
                except ErreurOutil as e:
                    return {"erreur_saisie": str(e)}
            p.update(base=base, compte=Compte(util, util, "saisi", base.ns, details=_t("saisi à la main")),
                     identifiants=(util, str(ident.get("mdp") or "")), schema=schema)
        else:
            try:
                compte = base.comptes[int(d.get("compte"))]
            except (TypeError, ValueError, IndexError):
                raise ErreurOutil(_t("Compte introuvable : relancez l'analyse (F5)."))
            p.update(base=base, compte=compte)
    return connecter(S, p)


@api("/api/reprise", ("POST",))
def r_reprise(S):
    """Après « Le serveur renvoie vers d'autres hôtes… » : autorise ces hôtes et relance la connexion, ou abandonne
    (le mot de passe tapé éventuel est alors oublié)."""
    E, d = S, corps()
    with E.verrou:
        p = E.reprises.pop(str(d.get("reprise") or ""), None)
    if p is None:
        return {"erreur": _t("Demande expirée : relancez la connexion.")}
    if not d.get("autoriser"):
        return {"abandon": True}
    for h, port in p["refus"]:
        try:
            resoudre_autorise(h, port)
        except Exception as e:
            return {"erreur": message_erreur(e)}
    p = dict(p)
    p.pop("refus", None)
    p.pop("quand", None)
    return connecter(S, p)


@api("/api/onglets/<int:oid>")
def r_onglet(S, oid):
    return {"etat": onglet_ou_erreur(S, oid).etat()}


@api("/api/onglets/<int:oid>/racines")
def r_racines(S, oid):
    o = onglet_ou_erreur(S, oid)
    return {"noeuds": [noeud_json(n, o.conn) for n in o.conn.racines()]}


@api("/api/onglets/<int:oid>/enfants", ("POST",))
def r_enfants(S, oid):
    o = onglet_ou_erreur(S, oid)
    noeud = noeud_depuis_json(corps().get("noeud"))
    return {"noeuds": [noeud_json(n, o.conn) for n in o.conn.enfants(noeud)]}


@api("/api/onglets/<int:oid>/modele", ("POST",))
def r_modele(S, oid):
    o = onglet_ou_erreur(S, oid)
    d = corps()
    genre = "count" if d.get("genre") == "count" else "select"
    texte = o.conn.requete_pour(noeud_depuis_json(d.get("noeud")), genre)
    return {"texte": texte, "etat": o.etat()}


def ligne_sous_curseur(texte, position):
    position = min(max(0, position), len(texte))
    debut = texte.rfind("\n", 0, position) + 1
    fin = texte.find("\n", position)
    return texte[debut:] if fin < 0 else texte[debut:fin]


def texte_a_executer(langage, d):
    """Sélection, sinon bloc sous le curseur (Redis : la ligne) ; tout l'éditeur avec « tout »."""
    texte = str(d.get("texte") or "")
    selection = d.get("selection")
    tout = bool(d.get("tout"))
    if isinstance(selection, str) and selection.strip() and not tout:
        t = selection
    elif tout:
        t = texte
    else:
        try:
            position = max(0, int(d.get("position") or 0))
        except (TypeError, ValueError):
            position = 0
        if langage == "redis":
            t = ligne_sous_curseur(texte, position)
        else:
            t = bloc_es_sous_curseur(texte, position) if langage == "es" else bloc_sous_curseur(texte, position)
    t = t.strip()
    if t and langage not in ("sql", "redis") and tout and t.count("\n\n") > 0:
        t = bloc_es_sous_curseur(t, 0) if langage == "es" else bloc_sous_curseur(t, 0)
    return t


def _occuper(S, o):
    with S.verrou:
        if o.occupe:
            raise ErreurOutil(_t("Une requête est déjà en cours dans cet onglet."))
        o.occupe = True


@api("/api/onglets/<int:oid>/executer", ("POST",))
def r_executer(S, oid):
    o = onglet_ou_erreur(S, oid)
    d = corps()
    if isinstance(d.get("texte"), str):
        o.editeur = d["texte"][:5000000]
    texte = texte_a_executer(o.conn.langage, d)
    if not texte:
        return {"rien": True, "etat": o.etat()}
    question = o.conn.avertissement(texte)
    if question and "ddl" not in confirmations():
        return {"question": question, "drapeau": "ddl", "defaut": "non"}
    _occuper(S, o)
    if texte not in o.historique[-1:]:
        o.historique.append(texte)
        del o.historique[:-MAX_HISTORIQUE]
    t0 = time.time()
    try:
        resultats = o.conn.executer(texte, int(S.config.get("limiteLignes") or 1000))
        rep = {"resultats": [resultat_json(r) for r in resultats]}
    except Exception as e:
        if not isinstance(e, (HttpError, ErreurOutil)):
            traceback.print_exc()
        rep = {"erreur": message_erreur(e)}
    o.occupe = False
    rep.update(duree=time.time() - t0, etat=o.etat())
    return rep


@api("/api/onglets/<int:oid>/interrompre", ("POST",))
def r_interrompre(S, oid):
    onglet_ou_erreur(S, oid).conn.interrompre()
    return {"ok": True}


@api("/api/onglets/<int:oid>/editeur", ("POST",))
def r_editeur(S, oid):
    texte = corps().get("texte")
    if isinstance(texte, str):
        onglet_ou_erreur(S, oid).editeur = texte[:5000000]
    return {"ok": True}


@api("/api/onglets/<int:oid>/ecriture", ("POST",))
def r_ecriture(S, oid):
    """Déverrouille (journal d'abord) ou reverrouille l'écriture de cet onglet."""
    o = onglet_ou_erreur(S, oid)
    oui = bool(corps().get("oui"))
    _occuper(S, o)
    erreur = ""
    try:
        o.conn.changer_ecriture(oui, vault_de(S, o.base))
    except Exception as e:
        erreur = message_erreur(e)
    o.occupe = False
    return {"erreur": erreur, "etat": o.etat()} if erreur else {"etat": o.etat()}


@api("/api/onglets/<int:oid>/commit", ("POST",))
def r_commit(S, oid):
    o = onglet_ou_erreur(S, oid)
    o.conn.valider()
    return {"etat": o.etat()}


@api("/api/onglets/<int:oid>/rollback", ("POST",))
def r_rollback(S, oid):
    o = onglet_ou_erreur(S, oid)
    o.conn.annuler_transaction()
    return {"etat": o.etat()}


@api("/api/onglets/<int:oid>/fermer", ("POST",))
def r_fermer(S, oid):
    o = onglet_ou_erreur(S, oid)
    if o.conn.en_transaction:
        return {"transaction": True, "etat": o.etat()}
    with S.verrou:
        S.onglets.pop(o.id, None)
    fermer_onglet_serveur(S, o)
    return {"ok": True}


# ----------------------------------------------------------------------
# API : paramètres, aide, déconnexion, arrêt
# ----------------------------------------------------------------------

def _entier(valeur, mini, maxi, defaut):
    try:
        return max(mini, min(maxi, int(valeur)))
    except (TypeError, ValueError):
        return defaut


@api("/api/parametres", ("GET", "POST"))
def r_parametres(S):
    c = S.config
    if request.method == "POST":
        d = corps()
        filtre = str(d.get("filtreKv") or "").strip()
        if filtre:
            try:
                re.compile(filtre)
            except re.error as e:
                return {"erreur": _t("Expression régulière invalide : %s") % e}
        avant = (c.get("lireKv"), c.get("maxSecretsKv"), c.get("filtreKv"))
        c.set("lireKv", bool(d.get("lireKv")))
        c.set("maxSecretsKv", _entier(d.get("maxSecretsKv"), 10, 20000, 300))
        c.set("filtreKv", filtre)
        c.set("limiteLignes", _entier(d.get("limiteLignes"), 10, 200000, 1000))
        c.set("verifierTlsBases", bool(d.get("verifierTlsBases")))
        c.set("revoquerBaux", bool(d.get("revoquerBaux")))
        c.set("masquerIndexSysteme", bool(d.get("masquerIndexSysteme")))
        sep = str(d.get("separateur") or ";")
        c.set("separateur", sep if sep in (";", ",", "tab") else ";")
        enregistrer_config(S)
        apres = (c.get("lireKv"), c.get("maxSecretsKv"), c.get("filtreKv"))
        return {"ok": True, "relancer": avant != apres and S.vault is not None, "config": config_client(S)}
    pilotes = []
    for m in MOTEURS:
        info = PILOTES.get(m) or {"nom": PAQUETS_PIP.get(m, "?"), "version": "", "erreur": _t("non chargé")}
        pilotes.append({"moteur": m, "libelle": _t(NOMS_MOTEURS[m]), "nom": _t(info.get("nom", "")),
                        "version": info.get("version", ""), "present": bool(info.get("module")),
                        "erreur": info.get("erreur", "")})
    return {"lireKv": bool(c.get("lireKv")), "maxSecretsKv": int(c.get("maxSecretsKv") or 300),
            "filtreKv": c.get("filtreKv") or "", "limiteLignes": int(c.get("limiteLignes") or 1000),
            "certificat_commun": "%s/%s : %s" % (DOSSIER_CERTIFICATS, FICHIER_CERTIFICAT_COMMUN, etat_certificat_commun()),
            "ca_info": _t("Commun à toutes les bases, en plus des autorités du système. Il ne se change pas ici : déposez "
                       "le fichier PEM dans %s, puis relancez la connexion. Un certificat propre à une base se dépose "
                       "dans sa fiche.") % chemin_court(chemin_certificat_commun()),
            "verifierTlsBases": bool(c.get("verifierTlsBases")), "revoquerBaux": bool(c.get("revoquerBaux")),
            "masquerIndexSysteme": bool(c.get("masquerIndexSysteme")), "separateur": c.get("separateur") or ";",
            "pilotes": pilotes, "commande_pip": COMMANDE_PIP, "partage": SERVEUR["partage"]}


TEXTE_SYNTAXE = (
    _n("SQL (PostgreSQL, Oracle, SQL Server)\n"
    "  ⌘Entrée / Ctrl+Entrée exécute la sélection, sinon le bloc sous le curseur (lignes séparées par une\n"
    "  ligne vide) ; avec Maj, exécute tout l'éditeur (instructions séparées par « ; », « GO »).\n"
    "  Lecture seule : seules les requêtes SELECT / WITH / SHOW / EXPLAIN / VALUES passent, la\n"
    "  session est en lecture seule quand la base le permet, et chaque requête finit par un ROLLBACK.\n\n"
    "MongoDB (façon mongosh)\n"
    "  show dbs · show collections · use crm\n"
    "  db.getCollection(\"clients\").find({ville: \"Lyon\", ca: {$gt: 1000}}, {nom: 1}).sort({nom: 1}).limit(20)\n"
    "  db.clients.aggregate([{$match: {actif: true}}, {$group: {_id: \"$ville\", n: {$sum: 1}}}])\n"
    "  db.clients.countDocuments({}) · db.clients.distinct(\"ville\") · db.runCommand({ping: 1})\n"
    "  Valeurs : ObjectId(\"…\"), ISODate(\"2026-01-01\"), /regex/i, clés sans guillemets.\n\n"
    "Elasticsearch (façon Kibana Dev Tools)\n"
    "  GET index/_search\n  {\"query\": {\"match\": {\"message\": \"erreur\"}}, \"size\": 20}\n\n"
    "  GET _cat/indices · GET _cluster/health · POST _sql {\"query\": \"SELECT …\"}\n"
    "  Lecture seule : GET, et POST vers _search, _count, _msearch, _sql, _mget…\n\n"
    "Redis (façon redis-cli)\n"
    "  Une commande par ligne : ⌘Entrée / Ctrl+Entrée exécute la ligne sous le curseur (ou la sélection),\n"
    "  avec Maj tout l'éditeur. Arguments entre \"…\" (\\n, \\\", \\xHH) ou '…' ; # en début de ligne : commentaire.\n"
    "  GET clé · HGETALL clé · LRANGE clé 0 99 · ZRANGE clé 0 9 WITHSCORES · XRANGE flux - + COUNT 10\n"
    "  SCAN 0 MATCH session:* COUNT 1000 · TYPE clé · TTL clé · INFO keyspace · SELECT 2\n"
    "  KEYS, SMEMBERS et HGETALL sont lus par SCAN / SSCAN / HSCAN : le serveur n'est pas bloqué ; les\n"
    "  listes sont limitées au nombre de lignes des Paramètres.\n"
    "  Lecture seule : commandes de lecture seulement (GET, SCAN, INFO, CONFIG GET…). En écriture, chaque\n"
    "  commande est immédiate ; MULTI … EXEC dans la même exécution. FLUSHDB, CONFIG SET… demandent une\n"
    "  confirmation. SUBSCRIBE, MONITOR, AUTH, WATCH sont refusés (la connexion ne s'y prête pas).\n"
    "  Arbre : clés regroupées par préfixe (séparateur « : »), 5000 clés parcourues par niveau.\n\n"
    "Raccourcis : F5 analyse Vault · ⌘F / Ctrl+F recherche dans l'inventaire · Alt+W ferme l'onglet."))


@api("/api/aide")
def r_aide(S):
    pilotes = "\n".join("%s : %s %s" % (_t(NOMS_MOTEURS[m]), _t((PILOTES.get(m) or {}).get("nom", "?")),
                                        (PILOTES.get(m) or {}).get("version", "") if (PILOTES.get(m) or {}).get("module")
                                        else "(absent)") for m in MOTEURS)
    return {"a_propos": _t("%s\n\nPilotes :\n%s\n\nInventaire des bases rangées dans Vault, connexion et requêtes.\n"
                        "Jeton et mots de passe en mémoire seulement ; lecture seule par défaut.\n"
                        "Serveur local : 127.0.0.1:%d.") % (version_details(), pilotes, SERVEUR["port"]),
            "syntaxe": _t(TEXTE_SYNTAXE)}


@api("/api/deconnexion", ("POST",))
def r_deconnexion(S):
    fermer_tous_onglets(S)
    with S.verrou:
        S.reinitialiser()
        S.reprises = {}
    return {"ok": True}


@api("/api/langue", ("POST",))
def r_langue(S):
    """Langue de la session (en, fr), retenue dans un cookie pour les visites suivantes ; l'inventaire est relu pour
    que ses remarques changent de langue."""
    l = str(corps().get("langue") or "").strip().lower()
    if l not in LANGUES:
        return {"erreur": _t("Langue inconnue : %s (en ou fr)") % l[:10]}
    S.langue = l
    _LANGUE.valeur = l
    if S.vault is not None:
        analyser(S)
    rep = reponse_json({"ok": True})
    rep.set_cookie(COOKIE_LANGUE, l, max_age=400 * 24 * 3600, samesite="Strict", path="/", secure=requete_https())
    return rep


@api("/api/vivant", ("POST",))
def r_vivant(S):
    """Signe de vie de la page (une fois par minute) : la session reste ouverte tant qu'une page l'affiche."""
    return {"ok": True}


@api("/api/quitter", ("POST",))
def r_quitter(S):
    if SERVEUR["partage"]:
        return {"erreur": _t("Sur le serveur partagé, l'outil ne s'arrête pas depuis la page : « Déconnexion » ferme "
                          "votre session seulement.")}
    fermer_toutes_sessions()
    srv = SERVEUR.get("srv")
    if srv is not None:
        threading.Timer(0.3, srv.shutdown).start()
    return {"ok": True}


# ----------------------------------------------------------------------
# Page servie au navigateur (le script et la feuille de style sont des fichiers à part pour la CSP)
# ----------------------------------------------------------------------

PAGE_HTML = """<!DOCTYPE html>
<html lang="@LANGUE@">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="csrf" content="@CSRF@">
<title>DBaaS Explorer</title>
@ICONE@
<link rel="stylesheet" href="dbaasexplorer.css?v=@VERSION@">
<script src="traductions.js?v=@VERSION@" defer></script>
<script src="app.js?v=@VERSION@" defer></script>
</head>
<body>
<div id="app" class="app"><div class="chargement">@CHARGEMENT@</div></div>
<noscript><p class="erreur-fatale">@NOSCRIPT@</p></noscript>
</body>
</html>
"""

SCRIPT_JS = r""""use strict";
(function () {

/* ======================================================================
   Constantes
   ====================================================================== */

const CSRF = document.querySelector('meta[name="csrf"]').getAttribute("content");
/* Langue de la page (anglais par défaut, ou français) : le texte français sert de clé, traduit par _t() ;
   TRADUCTIONS_EN vient de traductions.js. « {0} », « {1} »… : valeurs insérées dans le texte traduit. */
const LANGUE = document.documentElement.getAttribute("lang") === "fr" ? "fr" : "en";
function _t(texte, ...valeurs) {
  let r = texte;
  if (LANGUE !== "fr" && typeof TRADUCTIONS_EN !== "undefined" && Object.prototype.hasOwnProperty.call(TRADUCTIONS_EN, texte))
    r = TRADUCTIONS_EN[texte];
  if (valeurs.length) r = r.replace(/\{(\d+)\}/g, (m, i) => (+i < valeurs.length ? String(valeurs[+i]) : m));
  return r;
}
async function changerLangue(l) {
  const d = await api("/api/langue", {langue: l});
  if (d.erreur) return avertir(d.erreur);
  location.reload();
}
function choixLangue() {
  const lien = (l, nom) => el("button", {type: "button", class: "btn plat" + (l === LANGUE ? " actif" : ""), text: nom,
                                       title: l === "fr" ? "Afficher l'outil en français" : "Show the tool in English",
                                       onclick: () => { if (l !== LANGUE) changerLangue(l); }});
  return el("div", {class: "langues"}, lien("en", "English"), lien("fr", "Français"));
}
const MAC = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || "");
const MOD = MAC ? "⌘" : "Ctrl+";
const MOTEURS = ["postgres", "mongo", "elastic", "oracle", "mssql", "redis"];
const NOMS_MOTEURS = {postgres: "PostgreSQL", mongo: "MongoDB", elastic: "Elasticsearch", oracle: "Oracle", redis: "Redis",
                      mssql: "SQL Server", inconnu: _t("Autres")};
const SIGLES = {postgres: "PG", mongo: "MG", elastic: "ES", oracle: "OR", mssql: "MS", redis: "RD", inconnu: "?"};
const PORTS_DEFAUT = {postgres: "5432", mongo: "27017", elastic: "9200", oracle: "1521", mssql: "1433", redis: "6379"};
const ICONES_NOEUDS = {schema: "schema", table: "table", vue: "vue", colonne: "colonne", bases: "bases", base: "base",
                       collection: "collection", champ: "champ", index: "index", alias: "alias", prefixe: "schema",
                       cle: "cle"};
const HAUTEUR_LIGNE = 24;
const ACTUEL = "__actuel__";

const E = {etat: null, inv: null, versionInv: -1, finVu: null, sondage: null, lblVault: null, manuelleRatee: null};
let compteur = 0;

/* ======================================================================
   Utilitaires
   ====================================================================== */

function el(tag, props, ...enfants) {
  const e = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2), v);
      else if (k in e && typeof v !== "string") e[k] = v;
      else e.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of enfants.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

function vider(e) { e.replaceChildren(); return e; }

function hoteUrl(u) { try { return new URL(u).host; } catch (e) { return u; } }

function dureeLisible(s) {
  s = Math.floor(s);
  if (s <= 0) return _t("sans limite");
  if (s < 120) return s + " s";
  if (s < 7200) return Math.floor(s / 60) + " min";
  if (s < 172800) return Math.floor(s / 3600) + " h " + String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  return _t("{0} jours", Math.floor(s / 86400));
}

function texte(v) {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (Array.isArray(v)) return String(v[0]);
  return String(v);
}

let sessionFermee = false;

async function api(chemin, corps) {
  const opts = {method: corps === undefined ? "GET" : "POST", headers: {"X-CSRF": CSRF},
                credentials: "same-origin", cache: "no-store"};
  if (corps !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(corps);
  }
  let rep;
  try {
    rep = await fetch(chemin.replace(/^\//, ""), opts);      // relatif : marche aussi derrière un proxy
  } catch (e) {
    throw new Error(_t("Le serveur de DBaaS Explorer ne répond plus (arrêté ?). Relancez l'outil."));
  }
  if (rep.status === 403) {
    let d = {};
    try { d = await rep.json(); } catch (e) { d = {}; }
    if (d.expiree) {
      // Session fermée côté serveur (inactivité, déconnexion, redémarrage) : on recharge, l'appel ne revient pas.
      if (!sessionFermee) {
        sessionFermee = true;
        boite(_t("Votre session est fermée (inactivité, ou redémarrage de l'outil) : ses connexions ont été fermées.\nLa page va se recharger."), {icone: "avertissement"}).then(() => location.reload());
      }
      return new Promise(() => null);
    }
    throw new Error(d.erreur || _t("Accès refusé par le serveur de l'outil."));
  }
  try {
    return await rep.json();
  } catch (e) {
    throw new Error(_t("Réponse illisible du serveur de l'outil ({0}).", rep.status));
  }
}

/* Appel qui peut demander une confirmation (question/drapeau) avant d'aller au bout. */
async function avecConfirmations(chemin, corps) {
  corps.confirmations = corps.confirmations || [];
  for (;;) {
    const d = await api(chemin, corps);
    if (!d.question) return d;
    const oui = await question(d.question, d.defaut !== "non");
    if (!oui) return {abandon: true};
    corps.confirmations.push(d.drapeau);
  }
}

let minuteurStatut = null;
function statut(t, ms) {
  const s = document.getElementById("statut-texte");
  if (!s) return;
  s.textContent = t || "";
  clearTimeout(minuteurStatut);
  if (ms) minuteurStatut = setTimeout(() => { s.textContent = ""; }, ms);
}

let occupations = 0;
function occupe(oui) {
  occupations = Math.max(0, occupations + (oui ? 1 : -1));
  document.body.classList.toggle("occupe", occupations > 0);
}

async function copierTexte(t) {
  try {
    await navigator.clipboard.writeText(t);
    statut(_t("Copié dans le presse-papiers."), 2500);
  } catch (e) {
    const z = el("textarea", {class: "hors-ecran"});
    z.value = t;
    document.body.append(z);
    z.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e2) { ok = false; }
    z.remove();
    statut(ok ? _t("Copié dans le presse-papiers.") : _t("Copie impossible."), 2500);
  }
}

/* ======================================================================
   Icônes dessinées (SVG constants, aucune image, aucun logo)
   ====================================================================== */

const SVG = {
  base: '<ellipse cx="10" cy="4.6" rx="6" ry="2.1"/><path d="M4 4.6v10.8c0 1.2 2.7 2.1 6 2.1s6-.9 6-2.1V4.6"/>',
  ns: '<path d="M2 5h6l2 2h8v9H2z"/>',
  compte: '<circle cx="10" cy="6.8" r="3.2"/><path d="M3.6 17.6c.4-6.4 12.4-6.4 12.8 0"/>',
  cle: '<circle cx="6.4" cy="10" r="3.2"/><path d="M9.6 10H18M15.6 10v3.2M13.2 10v2.4"/>',
  sablier: '<path d="M5 3h10M5 17h10M6 3l8 14M14 3L6 17"/>',
  interdit: '<circle cx="10" cy="10" r="6.8"/><path d="M5.2 14.8l9.6-9.6"/>',
  table: '<rect x="2.8" y="4" width="14.4" height="12" rx="1.2"/><path d="M2.8 8h14.4M2.8 12h14.4M8 4v12"/>',
  vue: '<rect x="2.8" y="4" width="14.4" height="12" rx="1.2"/><path d="M2.8 8h14.4M2.8 12h14.4M8 4v12"/>' +
       '<circle cx="15.6" cy="15.2" r="2" fill="currentColor"/>',
  schema: '<rect x="2.4" y="3.6" width="6.8" height="5.2" rx="1"/><rect x="10.8" y="11.2" width="6.8" height="5.2" rx="1"/>' +
          '<path d="M5.8 8.8v5h5"/>',
  colonne: '<rect x="7.2" y="2.8" width="5.6" height="14.4" rx="1"/><path d="M7.2 7.6h5.6"/>',
  collection: '<rect x="3.2" y="3.6" width="11.2" height="7.2" rx="1"/><rect x="4.8" y="6.8" width="11.2" height="7.2" rx="1"/>' +
              '<rect x="6.4" y="10" width="11.2" height="7.2" rx="1"/>',
  index: '<circle cx="8.4" cy="8.4" r="4.8"/><path d="M12 12l5.2 5.2"/>',
  alias: '<circle cx="8.4" cy="8.4" r="4.8"/><path d="M12 12l5.2 5.2"/>',
  champ: '<circle cx="10" cy="10" r="2.4" fill="currentColor"/>',
  bases: '<ellipse cx="6.2" cy="5" rx="4.2" ry="1.5"/><path d="M2 5v9c0 .8 1.9 1.5 4.2 1.5"/>' +
         '<ellipse cx="13.8" cy="7" rx="4.2" ry="1.5"/><path d="M9.6 7v9c0 .8 1.9 1.5 4.2 1.5s4.2-.7 4.2-1.5V7"/>',
  executer: '<path d="M5.6 3.2l11.2 6.8-11.2 6.8z" fill="currentColor" stroke="none"/>',
  stop: '<rect x="4.8" y="4.8" width="10.4" height="10.4" rx="1.5" fill="currentColor" stroke="none"/>',
  actualiser: '<path d="M16.2 7.6A6.4 6.4 0 1 0 16.4 12"/><path d="M16.8 2.6l.2 5.6-5.4-1.4z" fill="currentColor"/>',
  copier: '<rect x="6.4" y="2.4" width="10" height="11.2" rx="1.2"/><path d="M13.2 13.6v2.8a1.2 1.2 0 0 1-1.2 1.2H4.4a1.2 1.2 0 0 1-1.2-1.2V7.6a1.2 1.2 0 0 1 1.2-1.2h2"/>',
  deconnexion: '<path d="M10 2.4v7.2"/><path d="M6.2 5a6.4 6.4 0 1 0 7.6 0"/>',
  parametres: '<circle cx="10" cy="10" r="2.6"/><circle cx="10" cy="10" r="5.2"/>' +
              '<path d="M10 2v2.6M10 15.4V18M2 10h2.6M15.4 10H18M4.3 4.3l1.9 1.9M13.8 13.8l1.9 1.9M4.3 15.7l1.9-1.9M13.8 6.2l1.9-1.9"/>',
  info: '<circle cx="10" cy="10" r="7.2"/><path d="M10 9v5"/><circle cx="10" cy="6.4" r=".6" fill="currentColor"/>',
  menu: '<path d="M3.5 5.5h13M3.5 10h13M3.5 14.5h13"/>',
  avertissement: '<path d="M10 2.8l7.6 13.4H2.4z"/><path d="M10 8v4"/><circle cx="10" cy="14.2" r=".6" fill="currentColor"/>',
  question: '<circle cx="10" cy="10" r="7.2"/><path d="M7.8 7.8a2.3 2.3 0 1 1 3.2 2.1c-.7.3-1 .8-1 1.5v.4"/>' +
            '<circle cx="10" cy="14.2" r=".6" fill="currentColor"/>',
};

function icone(nom, classe) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 20 20");
  s.setAttribute("aria-hidden", "true");
  s.setAttribute("class", "ic" + (classe ? " " + classe : ""));
  s.innerHTML = SVG[nom] || "";
  return s;
}

function pastille(moteur, taille) {
  const m = moteur in SIGLES ? moteur : "inconnu";
  return el("span", {class: "pastille m-" + m + (taille ? " " + taille : ""), text: SIGLES[m], "aria-hidden": "true"});
}

function bouton(t, o) {
  o = o || {};
  const b = el("button", {type: "button", title: o.infobulle || null, onclick: o.onclick || null,
    class: "btn" + (o.accent ? " accent" : "") + (o.plat ? " plat" : "") + (o.danger ? " danger" : "") +
           (o.classe ? " " + o.classe : "")});
  if (o.icone) b.append(icone(o.icone[0], o.icone[1]));
  if (t) b.append(el("span", {class: "btn-texte", text: t}));
  return b;
}

function texteBouton(b, t) { const s = b.querySelector(".btn-texte"); if (s) s.textContent = t; }

const TAILLE_CERTIFICAT_MAX = 2000000;

function lireBase64(fichier) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => { const u = String(r.result || ""); resolve(u.includes(",") ? u.slice(u.indexOf(",") + 1) : ""); };
    r.onerror = () => reject(new Error(_t("Fichier illisible : {0}", fichier.name)));
    r.readAsDataURL(fichier);
  });
}

function champFichier() {
  return el("input", {type: "file", class: "champ-fichier",
                      accept: ".pem,.crt,.cer,.der,.txt,.b64,application/x-x509-ca-cert,application/x-pem-file"});
}

function boutonCopier(valeur, infobulle) {
  return bouton("", {plat: true, classe: "btn-icone", icone: ["copier", "c-texte2"], infobulle: infobulle || _t("Copier"),
                     onclick: () => copierTexte(typeof valeur === "function" ? valeur() : valeur)});
}

/* Séparateur déplaçable : change la taille de « cible » (premier panneau). */
function poignee(sens, cible, mini) {
  const p = el("div", {class: "poignee " + sens});
  p.addEventListener("pointerdown", ev => {
    ev.preventDefault();
    p.setPointerCapture(ev.pointerId);
    const depart = sens === "h" ? ev.clientX : ev.clientY;
    const r = cible.getBoundingClientRect();
    const taille = sens === "h" ? r.width : r.height;
    const bouger = e => {
      const d = (sens === "h" ? e.clientX : e.clientY) - depart;
      cible.style.flexBasis = Math.max(mini || 80, taille + d) + "px";
    };
    const fin = () => {
      p.removeEventListener("pointermove", bouger);
      p.removeEventListener("pointerup", fin);
      p.removeEventListener("pointercancel", fin);
    };
    p.addEventListener("pointermove", bouger);
    p.addEventListener("pointerup", fin);
    p.addEventListener("pointercancel", fin);
  });
  return p;
}

/* ======================================================================
   Boîtes de message et fenêtres (toujours en texte brut)
   ====================================================================== */

function boite(t, o) {
  o = o || {};
  const boutons = o.boutons || [{libelle: "OK", valeur: true, accent: true, defaut: true, echap: true}];
  return new Promise(resolve => {
    const d = el("dialog", {class: "boite"});
    let fini = false;
    const fin = v => {
      if (fini) return;
      fini = true;
      d.close();
      d.remove();
      resolve(v);
    };
    const bas = el("div", {class: "dialogue-bas"});
    let aFocus = null;
    for (const b of boutons) {
      const bt = bouton(b.libelle, {accent: b.accent, danger: b.danger, onclick: () => fin(b.valeur)});
      bas.append(bt);
      if (b.defaut) aFocus = bt;
    }
    d.addEventListener("cancel", ev => {
      ev.preventDefault();
      const echap = boutons.find(b => b.echap);
      fin(echap ? echap.valeur : null);
    });
    const ic = o.icone || "info";
    d.append(el("div", {class: "boite-haut"}, icone(ic, ic === "avertissement" ? "c-ambre" : "c-accent"),
                el("div", {class: "boite-texte", text: t})), bas);
    document.body.append(d);
    d.showModal();
    if (aFocus) aFocus.focus();
  });
}

const avertir = t => boite(t, {icone: "avertissement"});
const informer = t => boite(t, {icone: "info"});
const question = (t, defautOui) => boite(t, {icone: "question", boutons: [
  {libelle: _t("Oui"), valeur: true, accent: !!defautOui, defaut: !!defautOui},
  {libelle: _t("Non"), valeur: false, defaut: !defautOui, echap: true}]});

function dialogue(titre, o) {
  o = o || {};
  const d = el("dialog", {class: "dialogue" + (o.classe ? " " + o.classe : "")});
  const corps = el("div", {class: "dialogue-corps"});
  const bas = el("div", {class: "dialogue-bas"});
  d.append(el("div", {class: "dialogue-titre", text: titre}), corps, bas);
  document.body.append(d);
  d.addEventListener("close", () => d.remove());
  return {d, corps, bas, ouvrir: () => d.showModal(), fermer: () => { if (d.open) d.close(); }};
}

function formulaire() { return el("div", {class: "formulaire"}); }

function ligneForm(form, libelle, ...champs) {
  const l = el("div", {class: "form-libelle", text: libelle});
  const v = el("div", {class: "form-valeur"}, ...champs);
  form.append(l, v);
  return [l, v];
}

function champ(o) {
  o = o || {};
  return el("input", {type: o.type || "text", class: "champ" + (o.classe ? " " + o.classe : ""),
                      placeholder: o.placeholder || "", value: o.valeur || null, spellcheck: "false",
                      autocomplete: o.type === "password" ? "new-password" : "off", autocapitalize: "off"});
}

function caseACocher(libelle, coche) {
  const c = el("input", {type: "checkbox", checked: !!coche});
  const l = el("label", {class: "case"}, c, el("span", {text: libelle}));
  return {c, l};
}

function selection(options, valeur) {
  const s = el("select", {class: "champ"}, ...options.map(([v, t]) => el("option", {value: v, text: t})));
  if (valeur !== undefined) s.value = valeur;
  return s;
}

/* ======================================================================
   Menu contextuel
   ====================================================================== */

let menuOuvert = null;
function fermerMenu() { if (menuOuvert) { menuOuvert.remove(); menuOuvert = null; } }

function construireMenu(items) {
  const m = el("div", {class: "menu", role: "menu"});
  for (const it of items) {
    if (it === "-") { m.append(el("div", {class: "menu-sep"})); continue; }
    const ligne = el("div", {class: "menu-item" + (it.actif === false ? " inactif" : "") + (it.sous ? " a-sous" : ""),
                             role: "menuitem"}, el("span", {text: it.libelle}));
    if (it.sous) ligne.append(construireMenu(it.sous));
    else if (it.actif !== false) {
      ligne.addEventListener("click", ev => { ev.stopPropagation(); fermerMenu(); it.action(); });
    }
    m.append(ligne);
  }
  return m;
}

function menu(x, y, items) {
  fermerMenu();
  const m = construireMenu(items);
  document.body.append(m);
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(x, window.innerWidth - r.width - 4)) + "px";
  m.style.top = Math.max(4, Math.min(y, window.innerHeight - r.height - 4)) + "px";
  menuOuvert = m;
}

document.addEventListener("mousedown", ev => { if (menuOuvert && !menuOuvert.contains(ev.target)) fermerMenu(); }, true);
window.addEventListener("blur", fermerMenu);
window.addEventListener("resize", fermerMenu);

/* ======================================================================
   Coloration : requêtes (SQL, mongosh, Kibana, redis-cli) et JSON
   ====================================================================== */

const MOTS_SQL = ("select from where and or not in is null like ilike between join inner left right full outer cross on " +
  "group by order having limit offset fetch first next rows only top distinct as case when then else end " +
  "union all intersect except exists insert into values update set delete merge create alter drop table " +
  "view index schema database grant revoke truncate with recursive asc desc count sum avg min max " +
  "begin commit rollback declare exec execute call returning over partition window nulls true false " +
  "show explain analyze describe use go cast coalesce nvl dual sysdate current_date current_timestamp").split(" ");
const RE_MOTS_SQL = new RegExp("\\b(" + MOTS_SQL.join("|") + ")\\b", "gi");
const RE_LIGNE_ES = /^(\s*)(GET|POST|PUT|DELETE|HEAD|PATCH)(\s+)(\S+)\s*$/i;

function echapper(t) { return t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }

function appliquer(cl, re, ligne, classe, filtre) {
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(ligne)) !== null) {
    if (!m[0].length) { re.lastIndex++; continue; }
    if (filtre && !filtre(m)) continue;
    for (let i = m.index; i < m.index + m[0].length; i++) cl[i] = classe;
  }
}

function ligneHtml(ligne, cl) {
  let sortie = "", debut = 0;
  for (let i = 1; i <= ligne.length; i++) {
    if (i === ligne.length || cl[i] !== cl[debut]) {
      const s = echapper(ligne.slice(debut, i)), c = cl[debut];
      sortie += c ? '<span class="s-' + c + '">' + s + "</span>" : s;
      debut = i;
    }
  }
  return sortie;
}

function surlignerRequete(t, langage) {
  return t.split("\n").map(ligne => {
    const cl = new Array(ligne.length).fill(null);
    if (langage === "sql") appliquer(cl, RE_MOTS_SQL, ligne, "cle");
    else if (langage === "mongo") {
      appliquer(cl, /\b(db|show|use)\b|\.(\w+)\s*(?=\()/g, ligne, "methode");
      appliquer(cl, /\$\w+/g, ligne, "cle");
    } else if (langage === "redis") {
      appliquer(cl, /^\s*[A-Za-z][\w.\-]*/g, ligne, "methode");
    } else {
      const m = RE_LIGNE_ES.exec(ligne);
      if (m) {
        const d1 = m[1].length, d2 = d1 + m[2].length + m[3].length;
        for (let i = d1; i < d1 + m[2].length; i++) cl[i] = "methode";
        for (let i = d2; i < d2 + m[4].length; i++) cl[i] = "cle";
      }
      appliquer(cl, /"(?:[^"\\]|\\.)*"(?=\s*:)/g, ligne, "cle");
    }
    appliquer(cl, /-?\b\d+(\.\d+)?\b/g, ligne, "nombre");
    appliquer(cl, /'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.)*"(?!\s*:)/g, ligne, "chaine",
              m => !(langage === "sql" && m[0][0] === '"'));
    appliquer(cl, langage === "sql" ? /--.*$/g : (langage === "mongo" ? /\/\/.*$/g :
                  (langage === "redis" ? /^\s*(#|\/\/).*$/g : /^\s*#.*$/g)), ligne, "comm");
    return ligneHtml(ligne, cl);
  }).join("\n");
}

function surlignerJson(t) {
  return t.split("\n").map(ligne => {
    const cl = new Array(ligne.length).fill(null);
    appliquer(cl, /-?\b\d+(\.\d+)?([eE][+-]?\d+)?\b/g, ligne, "nombre");
    appliquer(cl, /\b(true|false|null)\b/g, ligne, "mot");
    appliquer(cl, /"(?:[^"\\]|\\.)*"/g, ligne, "chaine");
    appliquer(cl, /"(?:[^"\\]|\\.)*"(?=\s*:)/g, ligne, "cle");
    return ligneHtml(ligne, cl);
  }).join("\n");
}

function zoneTexte(t, json, retour) {
  const z = el("pre", {class: "zone-texte" + (retour === false ? " sans-retour" : "")});
  if (json && t.length < 400000) z.innerHTML = surlignerJson(t);   // texte échappé, balises de couleur seulement
  else z.textContent = t;
  return z;
}

/* ======================================================================
   Arbre (inventaire, explorateur d'objets)
   ====================================================================== */

class Arbre {
  constructor(o) {
    this.o = o;
    this.racines = [];
    this.lignes = [];
    this.selId = null;
    this.selection = null;
    this.ouverts = new Map();
    this.noeud = el("div", {class: "arbre" + (o.classe ? " " + o.classe : ""), tabindex: "0"});
    this.entete = el("div", {class: "arbre-entete"}, ...o.colonnes.map(c => el("div", {class: "arbre-col", text: c})));
    this.entete.style.gridTemplateColumns = o.largeurs;
    this.corps = el("div", {class: "arbre-corps"});
    this.noeud.append(this.entete, this.corps);
    this.noeud.addEventListener("keydown", ev => this.clavier(ev));
  }

  definir(racines) { this.racines = racines; this.rendu(); }

  estOuvert(n) {
    if (this.ouverts.has(n.id)) return this.ouverts.get(n.id);
    return !!n.ouvertDefaut;
  }

  rendu() {
    const frag = document.createDocumentFragment();
    this.lignes = [];
    this.selection = null;
    const parcourir = (liste, prof) => {
      for (const n of liste) {
        if (n.cache) continue;
        this.lignes.push(n);
        if (n.id === this.selId) this.selection = n;
        frag.append(this.ligne(n, prof));
        if (!n.feuille && n.enfants && this.estOuvert(n)) parcourir(n.enfants, prof + 1);
      }
    };
    parcourir(this.racines, 0);
    this.corps.replaceChildren(frag);
  }

  ligne(n, prof) {
    const l = el("div", {class: "arbre-ligne" + (n.id === this.selId ? " sel" : "") + (n.grise ? " grise" : "") +
                                (n.gras ? " gras" : "") + (n.classe ? " " + n.classe : "")});
    l.style.gridTemplateColumns = this.o.largeurs;
    const c0 = el("div", {class: "arbre-cell c0"});
    c0.style.paddingLeft = (4 + prof * 16) + "px";
    const aEnfants = !n.feuille && (n.enfants === null || n.enfants === undefined || n.enfants.length > 0);
    const tw = el("span", {class: "twisty", text: aEnfants ? (this.estOuvert(n) ? "▾" : "▸") : ""});
    if (aEnfants) tw.addEventListener("click", ev => { ev.stopPropagation(); this.basculer(n); });
    c0.append(tw);
    if (n.pastille) c0.append(pastille(n.pastille));
    else if (n.icone) c0.append(icone(n.icone[0], n.icone[1]));
    c0.append(el("span", {class: "arbre-texte", text: n.cols[0]}));
    if (n.infobulles && n.infobulles[0]) c0.title = n.infobulles[0];
    l.append(c0);
    for (let i = 1; i < this.o.colonnes.length; i++) {
      const c = el("div", {class: "arbre-cell" + (n.classesCols && n.classesCols[i] ? " " + n.classesCols[i] : "")});
      if (n.iconesCols && n.iconesCols[i]) c.append(icone(n.iconesCols[i][0], n.iconesCols[i][1]));
      c.append(el("span", {class: "arbre-texte", text: n.cols[i] || ""}));
      if (n.infobulles && n.infobulles[i]) c.title = n.infobulles[i];
      l.append(c);
    }
    l.addEventListener("mousedown", ev => { if (ev.button === 0) this.choisir(n); });
    l.addEventListener("dblclick", ev => { if (ev.target !== tw && this.o.surDouble) this.o.surDouble(n); });
    l.addEventListener("contextmenu", ev => {
      ev.preventDefault();
      this.choisir(n);
      if (this.o.surMenu) this.o.surMenu(n, ev);
    });
    n._ligne = l;
    return l;
  }

  choisir(n) {
    if (this.selId === n.id && this.selection === n) return;
    if (this.selection && this.selection._ligne) this.selection._ligne.classList.remove("sel");
    this.selId = n.id;
    this.selection = n;
    if (n._ligne) n._ligne.classList.add("sel");
    if (this.o.surSelection) this.o.surSelection(n);
  }

  basculer(n, ouvrir) {
    if (n.feuille) return;
    const o = ouvrir === undefined ? !this.estOuvert(n) : ouvrir;
    this.ouverts.set(n.id, o);
    if (o && this.o.surDeplier) this.o.surDeplier(n);
    this.rendu();
  }

  clavier(ev) {
    if (!this.lignes.length) return;
    const i = this.lignes.indexOf(this.selection);
    const aller = k => {
      const n = this.lignes[Math.max(0, Math.min(this.lignes.length - 1, k))];
      if (n) { this.choisir(n); if (n._ligne) n._ligne.scrollIntoView({block: "nearest"}); }
    };
    if (ev.key === "ArrowDown") { ev.preventDefault(); aller(i + 1); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); aller(i < 0 ? 0 : i - 1); }
    else if (ev.key === "ArrowRight" && this.selection) { ev.preventDefault(); this.basculer(this.selection, true); }
    else if (ev.key === "ArrowLeft" && this.selection) { ev.preventDefault(); this.basculer(this.selection, false); }
    else if (ev.key === "Enter" && this.selection && this.o.surDouble) { ev.preventDefault(); this.o.surDouble(this.selection); }
  }
}

/* ======================================================================
   Grille de résultats (affichage par fenêtre : seules les lignes visibles sont dessinées)
   ====================================================================== */

let mesureur = null;
function largeurTexte(t, gras) {
  if (!mesureur) mesureur = document.createElement("canvas").getContext("2d");
  mesureur.font = (gras ? "600 " : "") + "13px -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif";
  return mesureur.measureText(t).width;
}

class Grille {
  constructor(res) {
    this.colonnes = res.colonnes;
    this.lignes = res.lignes.slice();
    this.tri = {col: -1, desc: false};
    this.plages = [];
    this.ancre = null;
    this.glisse = false;
    this.noeud = el("div", {class: "grille", tabindex: "0"});
    this.table = el("table", {class: "grille-table"});
    this.colgroup = el("colgroup");
    this.thead = el("thead");
    this.tbody = el("tbody");
    this.table.append(this.colgroup, this.thead, this.tbody);
    this.noeud.append(this.table);
    this.largeurs = this.colonnes.map((nom, c) => {
      let w = largeurTexte(nom, true) + 34;
      for (const l of this.lignes.slice(0, 60)) {
        if (c < l.length) w = Math.max(w, largeurTexte(texte(l[c]).slice(0, 60)) + 18);
      }
      return Math.round(Math.min(w, 360));
    });
    this.largeurNum = Math.max(40, Math.round(largeurTexte(String(this.lignes.length)) + 18));
    this.construireEntete();
    this.attente = false;
    this.noeud.addEventListener("scroll", () => this.planifier());
    this.observateur = new ResizeObserver(() => this.planifier());
    this.observateur.observe(this.noeud);
    this.tbody.addEventListener("mousedown", ev => this.clic(ev));
    this.tbody.addEventListener("mouseover", ev => this.survol(ev));
    this.tbody.addEventListener("dblclick", ev => {
      const p = this.position(ev);
      if (p && p.c >= 0) dialogueValeur(this.colonnes[p.c], this.lignes[p.r][p.c]);
    });
    this.noeud.addEventListener("contextmenu", ev => this.menu(ev));
    this.noeud.addEventListener("keydown", ev => {
      const mod = ev.metaKey || ev.ctrlKey;
      if (mod && (ev.key === "c" || ev.key === "C")) { ev.preventDefault(); this.copier(false); }
      else if (mod && (ev.key === "a" || ev.key === "A")) { ev.preventDefault(); this.toutSelectionner(); }
    });
  }

  construireEntete() {
    vider(this.colgroup);
    this.colgroup.append(el("col", {class: "c-num"}));
    this.colgroup.lastChild.style.width = this.largeurNum + "px";
    this.largeurs.forEach(w => { const c = el("col"); c.style.width = w + "px"; this.colgroup.append(c); });
    this.majLargeur();
    const tr = el("tr");
    const coin = el("th", {class: "num coin", title: _t("Tout sélectionner")});
    coin.addEventListener("click", () => this.toutSelectionner());
    tr.append(coin);
    this.colonnes.forEach((nom, c) => {
      const indic = this.tri.col === c ? (this.tri.desc ? " ▼" : " ▲") : "";
      const th = el("th", {title: nom}, el("span", {class: "th-texte", text: nom + indic}));
      const poi = el("span", {class: "poignee-col"});
      poi.addEventListener("click", ev => ev.stopPropagation());
      poi.addEventListener("pointerdown", ev => this.redimensionner(ev, c, poi));
      th.append(poi);
      th.addEventListener("click", () => this.trier(c));
      tr.append(th);
    });
    vider(this.thead).append(tr);
  }

  majLargeur() {
    this.table.style.width = (this.largeurNum + this.largeurs.reduce((s, w) => s + w, 0)) + "px";
  }

  redimensionner(ev, c, poi) {
    ev.preventDefault();
    ev.stopPropagation();
    poi.setPointerCapture(ev.pointerId);
    const x0 = ev.clientX, w0 = this.largeurs[c];
    const col = this.colgroup.children[c + 1];
    const bouger = e => {
      this.largeurs[c] = Math.max(30, Math.round(w0 + e.clientX - x0));
      col.style.width = this.largeurs[c] + "px";
      this.majLargeur();
    };
    const fin = () => { poi.removeEventListener("pointermove", bouger); poi.removeEventListener("pointerup", fin); };
    poi.addEventListener("pointermove", bouger);
    poi.addEventListener("pointerup", fin);
  }

  planifier() {
    if (this.attente) return;
    this.attente = true;
    requestAnimationFrame(() => this.rendu());
  }

  detruire() { this.observateur.disconnect(); }

  rendu() {
    this.attente = false;
    if (!this.noeud.isConnected || this.noeud.offsetParent === null) return;
    const n = this.lignes.length;
    const haut = this.noeud.scrollTop, vue = this.noeud.clientHeight || 400;
    const premier = Math.max(0, Math.floor(haut / HAUTEUR_LIGNE) - 10);
    const dernier = Math.min(n, Math.ceil((haut + vue) / HAUTEUR_LIGNE) + 10);
    const frag = document.createDocumentFragment();
    if (premier > 0) frag.append(this.espace(premier * HAUTEUR_LIGNE));
    for (let i = premier; i < dernier; i++) frag.append(this.ligne(i));
    if (dernier < n) frag.append(this.espace((n - dernier) * HAUTEUR_LIGNE));
    this.tbody.replaceChildren(frag);
  }

  espace(h) {
    const tr = el("tr", {class: "espace"});
    const td = el("td", {colspan: String(this.colonnes.length + 1)});
    tr.style.height = h + "px";
    td.style.height = h + "px";
    tr.append(td);
    return tr;
  }

  ligne(i) {
    const row = this.lignes[i];
    const tr = el("tr", {class: i % 2 ? "impaire" : ""});
    tr._i = i;
    tr.append(el("th", {class: "num", text: String(i + 1)}));
    for (let c = 0; c < this.colonnes.length; c++) {
      const v = c < row.length ? row[c] : null;
      const td = document.createElement("td");
      const t = texte(v);
      if (v === null || v === undefined) td.className = "null";
      else if (Array.isArray(v)) td.className = "nombre";
      let aff = t.replace(/\n/g, " ↵ ");
      if (aff.length > 300) aff = aff.slice(0, 300) + "…";
      td.textContent = aff;
      if (t.length > 40) td.title = t.slice(0, 3000);
      if (this.estSelectionnee(i, c)) td.classList.add("sel");
      tr.append(td);
    }
    return tr;
  }

  position(ev) {
    const cell = ev.target.closest("td, th");
    if (!cell || !cell.parentElement || cell.parentElement._i === undefined) return null;
    return {r: cell.parentElement._i, c: cell.cellIndex - 1};
  }

  estSelectionnee(r, c) {
    for (const p of this.plages) if (r >= p.r1 && r <= p.r2 && c >= p.c1 && c <= p.c2) return true;
    return false;
  }

  plage(a, b) {
    return {r1: Math.min(a.r, b.r), r2: Math.max(a.r, b.r), c1: Math.min(a.c, b.c), c2: Math.max(a.c, b.c)};
  }

  clic(ev) {
    const p = this.position(ev);
    if (!p) return;
    const ajout = MAC ? ev.metaKey : ev.ctrlKey;
    const derniere = this.colonnes.length - 1;
    if (p.c < 0) {                                              // numéro de ligne : toute la ligne
      if (ev.button !== 0) return;
      const pl = ev.shiftKey && this.ancre ? {r1: Math.min(this.ancre.r, p.r), r2: Math.max(this.ancre.r, p.r), c1: 0, c2: derniere}
                                           : {r1: p.r, r2: p.r, c1: 0, c2: derniere};
      this.plages = ajout ? this.plages.concat([pl]) : [pl];
      if (!ev.shiftKey) this.ancre = {r: p.r, c: 0};
    } else {
      if (ev.button === 2 && this.estSelectionnee(p.r, p.c)) return;
      if (ev.shiftKey && this.ancre) {
        const pl = this.plage(this.ancre, p);
        this.plages = ajout ? this.plages.slice(0, -1).concat([pl]) : [pl];
      } else if (ajout) {
        const k = this.plages.findIndex(x => x.r1 === p.r && x.r2 === p.r && x.c1 === p.c && x.c2 === p.c);
        if (k >= 0) this.plages.splice(k, 1); else this.plages.push(this.plage(p, p));
        this.ancre = p;
      } else {
        this.plages = [this.plage(p, p)];
        this.ancre = p;
        this.glisse = ev.button === 0;
        if (this.glisse) window.addEventListener("mouseup", () => { this.glisse = false; }, {once: true});
      }
    }
    ev.preventDefault();
    this.noeud.focus({preventScroll: true});
    this.majSelection();
  }

  survol(ev) {
    if (!this.glisse || !this.ancre) return;
    const p = this.position(ev);
    if (!p || p.c < 0) return;
    this.plages = [this.plage(this.ancre, p)];
    this.majSelection();
  }

  toutSelectionner() {
    if (!this.lignes.length) return;
    this.plages = [{r1: 0, r2: this.lignes.length - 1, c1: 0, c2: this.colonnes.length - 1}];
    this.majSelection();
  }

  majSelection() {
    for (const tr of this.tbody.children) {
      if (tr._i === undefined) continue;
      for (let c = 0; c < this.colonnes.length; c++) {
        const td = tr.children[c + 1];
        if (td) td.classList.toggle("sel", this.estSelectionnee(tr._i, c));
      }
    }
  }

  trier(c) {
    const desc = this.tri.col === c ? !this.tri.desc : false;
    this.tri = {col: c, desc};
    const cle = v => {
      if (v === null || v === undefined) return [0, 0];
      if (typeof v === "boolean") return [1, v ? 1 : 0];
      if (Array.isArray(v)) { const f = parseFloat(v[0]); return [1, isNaN(f) ? 0 : f]; }
      return [2, String(v).toLowerCase()];
    };
    const cmp = (a, b) => {
      const x = cle(a[c]), y = cle(b[c]);
      if (x[0] !== y[0]) return x[0] - y[0];
      return x[1] < y[1] ? -1 : (x[1] > y[1] ? 1 : 0);
    };
    this.lignes.sort(desc ? (a, b) => cmp(b, a) : cmp);
    this.plages = [];
    this.ancre = null;
    this.construireEntete();
    this.rendu();
  }

  copier(entetes) {
    if (!this.plages.length) return;
    const rangs = new Set(), cols = new Set();
    for (const p of this.plages) {
      for (let r = p.r1; r <= p.r2; r++) rangs.add(r);
      for (let c = p.c1; c <= p.c2; c++) cols.add(c);
    }
    const lr = [...rangs].sort((a, b) => a - b), lc = [...cols].sort((a, b) => a - b);
    const sortie = [];
    if (entetes) sortie.push(lc.map(c => this.colonnes[c]).join("\t"));
    for (const r of lr) {
      sortie.push(lc.map(c => this.estSelectionnee(r, c)
        ? texte(this.lignes[r][c]).replace(/\t/g, " ").replace(/\n/g, " ") : "").join("\t"));
    }
    copierTexte(sortie.join("\n"));
  }

  exporterCsv() {
    let sep = (E.etat && E.etat.config && E.etat.config.separateur) || ";";
    if (sep === "tab") sep = "\t";
    const champCsv = t => (/[\r\n"]/.test(t) || t.includes(sep)) ? '"' + t.replace(/"/g, '""') + '"' : t;
    const sortie = [this.colonnes.map(champCsv).join(sep)];
    for (const l of this.lignes) {
      sortie.push(this.colonnes.map((_, c) => {
        const v = l[c];
        return v === null || v === undefined ? "" : champCsv(texte(v));
      }).join(sep));
    }
    const blob = new Blob(["﻿" + sortie.join("\r\n") + "\r\n"], {type: "text/csv;charset=utf-8"});
    const url = URL.createObjectURL(blob);
    const a = el("a", {href: url, download: "resultat.csv", class: "hors-ecran"});
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 20000);
    statut(_t("{0} ligne(s) exportée(s) dans resultat.csv (dossier des téléchargements)", this.lignes.length), 8000);
  }

  menu(ev) {
    ev.preventDefault();
    const p = this.position(ev);
    const items = [{libelle: _t("Copier"), action: () => this.copier(false)},
                   {libelle: _t("Copier avec les en-têtes"), action: () => this.copier(true)}];
    if (p && p.c >= 0) items.push({libelle: _t("Voir la valeur…"), action: () => dialogueValeur(this.colonnes[p.c], this.lignes[p.r][p.c])});
    items.push("-", {libelle: _t("Exporter en CSV…"), action: () => this.exporterCsv()});
    menu(ev.clientX, ev.clientY, items);
  }
}

function dialogueValeur(titre, v) {
  let t = texte(v), json = false;
  if (typeof v === "string" && (v[0] === "{" || v[0] === "[")) {
    try { t = JSON.stringify(JSON.parse(v), null, 2); json = true; } catch (e) { json = false; }
  }
  const dl = dialogue(titre, {classe: "grand"});
  dl.corps.append(zoneTexte(t, json));
  dl.bas.append(el("span", {class: "discret", text: _t("{0} caractères", t.length)}), el("span", {class: "espaceur"}),
                bouton(_t("Copier"), {onclick: () => copierTexte(t)}),
                bouton(_t("Fermer"), {accent: true, onclick: () => dl.fermer()}));
  dl.ouvrir();
}

/* ======================================================================
   Résultats d'un onglet : grilles, JSON, messages, erreur
   ====================================================================== */

class VueResultats {
  constructor() {
    this.barre = el("div", {class: "volets-barre"});
    this.contenu = el("div", {class: "volets-contenu"});
    this.etat = el("div", {class: "discret etat-resultats"});
    this.btnCsv = bouton(_t("Exporter en CSV…"), {plat: true, onclick: () => this.exporter()});
    this.btnCsv.disabled = true;
    this.messages = el("pre", {class: "messages"});
    this.erreur = el("div", {class: "boite-erreur"});
    this.noeud = el("div", {class: "resultats"}, this.barre, this.contenu,
                    el("div", {class: "rangee bas-resultats"}, this.etat, this.btnCsv));
    this.grilles = [];
    this.items = [];
    this.courant = 0;
    this.reconstruire([]);
  }

  journal(t) {
    const h = new Date().toTimeString().slice(0, 8);
    this.messages.append(document.createTextNode((this.messages.textContent ? "\n" : "") + "[" + h + "] " + t));
  }

  reconstruire(items) {
    for (const it of this.items) if (it.grille && !items.includes(it)) it.grille.detruire();
    this.items = items.concat([{titre: _t("Messages"), noeud: this.messages}]);
    vider(this.barre);
    vider(this.contenu);
    this.items.forEach((it, i) => {
      it.tete = el("button", {type: "button", class: "volet-tete", text: it.titre, onclick: () => this.activer(i)});
      this.barre.append(it.tete);
      it.noeud.classList.add("volet");
      this.contenu.append(it.noeud);
    });
    this.activer(0);
  }

  activer(i) {
    this.courant = i;
    this.items.forEach((it, k) => { it.tete.classList.toggle("actif", k === i); it.noeud.hidden = k !== i; });
    this.rafraichir();
  }

  rafraichir() {
    const it = this.items[this.courant];
    if (it && it.grille) it.grille.planifier();
  }

  occupe(t) { this.etat.textContent = t; }

  afficher(resultats, duree) {
    this.grilles = [];
    const items = [];
    let json = "";
    const nb = resultats.filter(r => r.colonnes.length).length;
    for (const r of resultats) {
      if (r.colonnes.length) {
        const g = new Grille(r);
        this.grilles.push(g);
        items.push({titre: nb === 1 ? _t("Résultat") : (r.titre || _t("Résultat {0}", this.grilles.length)), noeud: g.noeud, grille: g});
      }
      if (r.json) json = r.json;
      this.journal(r.message ? r.message + " · " + r.duree.toFixed(2) + " s" : "OK · " + r.duree.toFixed(2) + " s");
    }
    if (json) items.push({titre: "JSON", noeud: zoneTexte(json, true, false)});
    this.reconstruire(items);
    const avecGrille = resultats.filter(r => r.colonnes.length);
    if (avecGrille.length) {
      const r = avecGrille[avecGrille.length - 1];
      this.etat.textContent = _t("{0} ligne(s){1} · {2} s{3}", r.lignes.length, r.tronque ? _t(" — limite atteinte, d'autres lignes existent") : "", duree.toFixed(2), r.message && !r.message.includes("ligne") ? " · " + r.message : "");
    } else {
      this.etat.textContent = resultats.filter(r => r.message).map(r => r.message).join(" · ") + " · " + duree.toFixed(2) + " s";
    }
    this.btnCsv.disabled = !this.grilles.length;
  }

  afficherErreur(message) {
    this.journal(_t("ERREUR : {0}", message));
    this.grilles = [];
    this.erreur.textContent = message;
    this.reconstruire([{titre: _t("Erreur"), noeud: this.erreur}]);
    this.etat.textContent = _t("Erreur");
    this.btnCsv.disabled = true;
  }

  exporter() {
    const it = this.items[this.courant];
    if (it && it.grille) it.grille.exporterCsv();
    else if (this.grilles.length) this.grilles[this.grilles.length - 1].exporterCsv();
  }
}

/* ======================================================================
   Éditeur de requêtes (zone de texte + coloration superposée)
   ====================================================================== */

const INVITES = {
  sql: _t("SELECT …   ({0}Entrée exécute la sélection ou le bloc sous le curseur)", MOD),
  mongo: _t("db.getCollection(\"nom\").find({})   ({0}Entrée)", MOD),
  es: _t("GET index/_search\n{ \"query\": { \"match_all\": {} } }   ({0}Entrée)", MOD),
  redis: _t("GET clé · HGETALL clé · SCAN 0 MATCH motif* COUNT 100   ({0}Entrée exécute la ligne sous le curseur)", MOD),
};

class Editeur {
  constructor(langage, t, onglet) {
    this.langage = langage;
    this.onglet = onglet;
    this.attente = false;
    this.minuteur = null;
    this.pre = el("pre", {class: "editeur-couleurs", "aria-hidden": "true"});
    this.ta = el("textarea", {class: "editeur-texte", spellcheck: "false", autocomplete: "off", autocorrect: "off",
                              autocapitalize: "off", wrap: "off", placeholder: INVITES[langage] || ""});
    this.noeud = el("div", {class: "editeur"}, this.pre, this.ta);
    this.ta.value = t;
    this.ta.addEventListener("input", () => { this.planifier(); this.sauverPlusTard(); });
    this.ta.addEventListener("scroll", () => this.synchro());
    this.ta.addEventListener("keydown", ev => this.clavier(ev));
    this.surligner();
  }

  get valeur() { return this.ta.value; }

  planifier() {
    if (this.attente) return;
    this.attente = true;
    requestAnimationFrame(() => this.surligner());
  }

  surligner() {
    this.attente = false;
    const t = this.ta.value;
    if (t.length > 150000) this.pre.textContent = t + "\n";
    else this.pre.innerHTML = surlignerRequete(t, this.langage) + "\n";   // texte échappé, balises de couleur seulement
    this.synchro();
  }

  synchro() {
    this.pre.scrollTop = this.ta.scrollTop;
    this.pre.scrollLeft = this.ta.scrollLeft;
  }

  sauverPlusTard() {
    clearTimeout(this.minuteur);
    this.minuteur = setTimeout(() => {
      api(this.onglet.url + "/editeur", {texte: this.ta.value}).catch(() => null);
    }, 1500);
  }

  inserer(t) {
    this.ta.focus();
    let ok = false;
    try { ok = document.execCommand("insertText", false, t); } catch (e) { ok = false; }
    if (!ok) {
      this.ta.setRangeText(t, this.ta.selectionStart, this.ta.selectionEnd, "end");
      this.ta.dispatchEvent(new Event("input"));
    }
  }

  clavier(ev) {
    const seul = !ev.shiftKey && !ev.ctrlKey && !ev.metaKey && !ev.altKey;
    if (ev.key === "Tab" && seul) {
      ev.preventDefault();
      this.inserer("    ");
    } else if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) {
      ev.preventDefault();
      this.onglet.executer(ev.shiftKey);
    } else if (ev.key === "Enter" && seul) {
      const v = this.ta.value, pos = this.ta.selectionStart;
      const debut = v.lastIndexOf("\n", pos - 1) + 1;
      let fin = v.indexOf("\n", pos);
      if (fin < 0) fin = v.length;
      const retrait = /^\s*/.exec(v.slice(debut, fin))[0].replace(/\n/g, "");
      if (retrait) { ev.preventDefault(); this.inserer("\n" + retrait); }
    }
  }

  selectionTexte() {
    const a = this.ta.selectionStart, b = this.ta.selectionEnd;
    return a !== b ? this.ta.value.slice(a, b) : "";
  }

  /* Position du curseur en caractères Unicode (comme Python), pas en unités UTF-16. */
  positionCurseur() {
    const avant = this.ta.value.slice(0, this.ta.selectionStart);
    return avant.length - (avant.match(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g) || []).length;
  }

  ajouter(t, selectionner) {
    const actuel = this.ta.value.replace(/\s+$/, "");
    const debut = actuel.length + (actuel ? 2 : 0);
    this.ta.value = actuel + (actuel ? "\n\n" : "") + t + "\n";
    this.ta.focus();
    if (selectionner) this.ta.setSelectionRange(debut, debut + t.length);
    else this.ta.setSelectionRange(this.ta.value.length, this.ta.value.length);
    this.ta.scrollTop = this.ta.scrollHeight;
    this.surligner();
    this.sauverPlusTard();
  }
}

/* ======================================================================
   Onglet de connexion : explorateur d'objets, éditeur, résultats
   ====================================================================== */

class OngletUI {
  constructor(etat) {
    this.id = etat.id;
    this.etat = etat;
    this.langage = etat.langage;
    this.url = "/api/onglets/" + etat.id;
    this.occupe = false;

    this.btnExec = bouton(_t("Exécuter"), {accent: true, icone: ["executer", "c-blanc"],
      infobulle: _t("{0}Entrée)", (etat.langage === "redis" ? _t("Sélection, ou ligne sous le curseur (") : _t("Sélection, ou bloc sous le curseur (")) +
                 MOD), onclick: () => this.executer(false)});
    this.btnTout = bouton(_t("Tout exécuter"), {infobulle: _t("Tout le contenu de l'éditeur ({0}Maj+Entrée)", MOD),
      onclick: () => this.executer(true)});
    this.btnStop = bouton(_t("Arrêter"), {icone: ["stop", "c-err"], infobulle: _t("Interrompre la requête en cours"),
      onclick: () => this.interrompre()});
    this.btnHist = bouton(_t("Historique"), {onclick: () => this.menuHistorique()});
    this.badge = el("span", {class: "badge lecture", text: _t("LECTURE SEULE")});
    this.chk = el("input", {type: "checkbox"});
    this.chk.addEventListener("change", () => this.basculerEcriture());
    this.lblChk = el("label", {class: "case ecriture",
      title: _t("Lecture seule par défaut. Cocher demande une confirmation et ne vaut que pour cet onglet.")},
      this.chk, el("span", {text: _t("Autoriser l'écriture")}));
    this.btnValider = bouton(_t("Valider (COMMIT)"), {onclick: () => this.valider()});
    this.btnAnnuler = bouton(_t("Annuler (ROLLBACK)"), {danger: true, onclick: () => this.annulerTransaction()});
    this.info = el("div", {class: "info-connexion discret"});
    const barre = el("div", {class: "barre-outils"}, this.btnExec, this.btnTout, this.btnStop, this.btnHist,
                     el("span", {class: "espace12"}), this.badge, this.lblChk, this.btnValider, this.btnAnnuler, this.info);
    this.bandeau = el("div", {class: "bandeau-ecriture"});

    this.arbre = new Arbre({colonnes: [_t("Nom"), _t("Détail")], largeurs: "minmax(110px, 1.7fr) minmax(40px, 1fr)",
                            classe: "arbre-objets", surDouble: n => this.doubleObjet(n),
                            surMenu: (n, ev) => this.menuObjet(n, ev), surDeplier: n => this.deplier(n)});
    const recharger = bouton("", {plat: true, classe: "btn-icone", icone: ["actualiser", "c-texte2"],
                                  infobulle: _t("Recharger les objets"), onclick: () => this.chargerRacines()});
    this.gauche = el("div", {class: "objets"},
                     el("div", {class: "rangee"}, el("div", {class: "section", text: _t("Objets")}), el("span", {class: "espaceur"}), recharger),
                     this.arbre.noeud);
    this.editeur = new Editeur(this.langage, etat.editeur || "", this);
    this.resultats = new VueResultats();
    this.zoneEditeur = el("div", {class: "zone-editeur"}, this.editeur.noeud);
    const droite = el("div", {class: "pile-v"}, this.zoneEditeur, poignee("v", this.zoneEditeur, 80), this.resultats.noeud);
    const corps = el("div", {class: "pile-h corps-onglet"}, this.gauche, poignee("h", this.gauche, 160), droite);
    this.pane = el("div", {class: "onglet-connexion"}, barre, this.bandeau, corps);

    this.titreEl = el("span", {class: "onglet-titre"});
    const fermer = el("button", {type: "button", class: "onglet-fermer", title: _t("Fermer l'onglet (Alt+W)"), text: "×"});
    fermer.addEventListener("click", ev => { ev.stopPropagation(); fermerOnglet(this.id); });
    this.tete = el("div", {class: "onglet-tete", role: "tab"}, pastille(etat.moteur), this.titreEl, fermer);
    this.majEtat(etat);
    this.chargerRacines();
  }

  majEtat(etat) {
    if (etat) this.etat = etat;
    const e = this.etat;
    this.badge.textContent = e.ecriture ? _t("ÉCRITURE AUTORISÉE") : _t("LECTURE SEULE");
    this.badge.className = "badge " + (e.ecriture ? "ecriture" : "lecture");
    this.btnValider.hidden = !e.transac;
    this.btnAnnuler.hidden = !e.transac;
    this.btnValider.disabled = !(e.transac && e.en_transaction && !this.occupe);
    this.btnAnnuler.disabled = !(e.transac && e.en_transaction && !this.occupe);
    this.bandeau.textContent = e.bandeau || "";
    this.bandeau.hidden = !e.ecriture;
    this.chk.checked = !!e.ecriture;
    this.lblChk.classList.toggle("coche", !!e.ecriture);
    this.btnExec.disabled = this.occupe;
    this.btnTout.disabled = this.occupe;
    this.btnStop.disabled = !this.occupe;
    this.chk.disabled = this.occupe;
    this.titreEl.textContent = e.titre;
    this.tete.title = e.infobulle || "";
    this.majInfo();
  }

  majInfo() {
    let restant = "";
    if (this.etat.expire) {
      const reste = this.etat.expire - Date.now() / 1000;
      restant = _t(" · compte temporaire, {0}", reste <= 0 ? _t("expiré") : _t("encore {0}", dureeLisible(reste)));
    }
    this.info.textContent = this.etat.info + restant;
    this.info.title = this.info.textContent;
  }

  /* --- explorateur d'objets --- */
  noeudObjet(n) {
    const couleur = ["schema", "base", "bases"].includes(n.genre) ? "mc-" + this.etat.moteur : "c-texte2";
    return {id: "o" + (++compteur), genre: n.genre, obj: n, cols: [n.nom, n.info],
            icone: [ICONES_NOEUDS[n.genre] || "champ", couleur],
            gras: new RegExp("(^|· )(" + _t("base courante") + "|" + _t("schéma courant") + ")$").test(n.info || ""),
            feuille: n.feuille, enfants: n.feuille ? [] : null, infobulles: [null, n.info || null]};
  }

  noeudSimple(t, detail, classe, infobulle) {
    return {id: "o" + (++compteur), cols: [t, detail || ""], feuille: true, grise: classe === "grise",
            classe: classe === "grise" ? "" : (classe || ""), infobulles: infobulle ? [infobulle, infobulle] : null};
  }

  async chargerRacines() {
    this.arbre.definir([this.noeudSimple(_t("Chargement…"), "", "grise")]);
    let d;
    try { d = await api(this.url + "/racines"); } catch (e) { d = {erreur: e.message}; }
    if (d.erreur) {
      this.arbre.definir([this.noeudSimple(_t("Erreur"), "", "c-err", d.erreur)]);
      this.resultats.afficherErreur(d.erreur);
      return;
    }
    const noeuds = d.noeuds.map(n => this.noeudObjet(n));
    this.arbre.definir(noeuds);
    if (noeuds.length <= 3) {
      const n = noeuds.find(x => x.genre === "schema" || x.genre === "base");
      if (n) this.arbre.basculer(n, true);
    }
  }

  deplier(n) {
    if (n.charge || n.feuille || !n.obj) return;
    n.charge = true;
    n.enfants = [this.noeudSimple(_t("Chargement…"), "", "grise")];
    api(this.url + "/enfants", {noeud: n.obj}).catch(e => ({erreur: e.message})).then(d => {
      if (d.erreur) {
        n.enfants = [this.noeudSimple(_t("Erreur"), d.erreur.split("\n")[0], "c-err", d.erreur)];
        n.charge = false;
      } else {
        n.enfants = d.noeuds.map(x => this.noeudObjet(x));
        if (!n.enfants.length) n.enfants = [this.noeudSimple(_t("(vide)"), "", "grise")];
      }
      this.arbre.rendu();
    });
  }

  doubleObjet(n) {
    const o = n.obj;
    if (!o) return;
    if (["table", "vue", "collection", "index", "alias", "cle"].includes(o.genre)) this.lancerModele(o, "select");
    else if (o.genre === "base" && this.langage === "sql") {
      if (o.nom !== this.etat.base_courante) this.ouvrirAutreBase(o.nom);
    } else if (o.genre === "colonne" || o.genre === "champ") this.editeur.inserer(o.nom);
    else if (!n.feuille) this.arbre.basculer(n);
  }

  menuObjet(n, ev) {
    const o = n.obj;
    if (!o) return;
    const items = [];
    if (["table", "vue", "collection", "index", "alias"].includes(o.genre)) {
      items.push({libelle: _t("Afficher les premières lignes"), action: () => this.lancerModele(o, "select")});
      items.push({libelle: _t("Compter"), action: () => this.lancerModele(o, "count")}, "-");
    } else if (this.langage === "redis" && o.genre === "cle") {
      items.push({libelle: _t("Afficher la valeur"), action: () => this.lancerModele(o, "select")});
      items.push({libelle: _t("Taille"), action: () => this.lancerModele(o, "count")}, "-");
    } else if (this.langage === "redis" && o.genre === "prefixe") {
      items.push({libelle: _t("Lister ces clés (KEYS, par SCAN)"), action: () => this.lancerModele(o, "select")}, "-");
    } else if (this.langage === "redis" && o.genre === "base") {
      items.push({libelle: _t("Choisir cette base et lister des clés"), action: () => this.lancerModele(o, "select")});
      items.push({libelle: _t("Nombre de clés (DBSIZE)"), action: () => this.lancerModele(o, "count")}, "-");
    }
    if (o.genre === "base" && this.langage === "sql" && o.nom !== this.etat.base_courante) {
      items.push({libelle: _t("Ouvrir cette base dans un nouvel onglet"), action: () => this.ouvrirAutreBase(o.nom)});
    }
    items.push({libelle: _t("Insérer le nom dans l'éditeur"), action: () => this.editeur.inserer(this.langage === "redis" && o.complet ? o.complet : o.nom)});
    items.push({libelle: _t("Copier le nom"), action: () => copierTexte(o.nom)});
    if (o.complet) items.push({libelle: _t("Copier le nom complet ({0})", o.complet), action: () => copierTexte(o.complet)});
    menu(ev.clientX, ev.clientY, items);
  }

  async lancerModele(noeud, genre) {
    let d;
    try { d = await api(this.url + "/modele", {noeud, genre}); } catch (e) { return avertir(e.message); }
    if (d.erreur) return avertir(d.erreur);
    if (d.etat) this.majEtat(d.etat);
    if (d.texte) {
      this.editeur.ajouter(d.texte, true);
      this.executer(false);
    }
  }

  ouvrirAutreBase(nom) {
    connecter({origine: this.id, base_courante: nom}, {libelle: this.etat.base_nom + " / " + nom, compte: ""});
  }

  /* --- exécution --- */
  async executer(tout) {
    if (this.occupe) return;
    const corps = {texte: this.editeur.valeur, selection: this.editeur.selectionTexte() || null,
                   position: this.editeur.positionCurseur(), tout: !!tout, confirmations: []};
    clearTimeout(this.editeur.minuteur);
    this.occupe = true;
    this.majEtat();
    const avant = this.resultats.etat.textContent;
    this.resultats.occupe(_t("Exécution…"));
    try {
      let d = await api(this.url + "/executer", corps);
      while (d.question) {
        this.occupe = false;
        this.majEtat();
        if (!(await question(d.question, false))) { this.resultats.occupe(avant); return; }
        this.occupe = true;
        this.majEtat();
        corps.confirmations.push(d.drapeau);
        d = await api(this.url + "/executer", corps);
      }
      if (d.rien) this.resultats.occupe(avant);
      else if (d.erreur) this.resultats.afficherErreur(d.erreur);
      else if (d.resultats) this.resultats.afficher(d.resultats, d.duree || 0);
      if (d.etat) this.etat = d.etat;
    } catch (e) {
      this.resultats.afficherErreur(e.message);
    } finally {
      this.occupe = false;
      this.majEtat();
    }
  }

  async interrompre() {
    try {
      const d = await api(this.url + "/interrompre", {});
      this.resultats.occupe(d.erreur ? d.erreur : _t("Interruption demandée…"));
    } catch (e) {
      this.resultats.occupe(e.message);
    }
  }

  menuHistorique() {
    const h = (this.etat.historique || []).slice().reverse();
    const items = h.length ? h.map(t => {
      const court = t.split(/\s+/).filter(Boolean).join(" ");
      return {libelle: court.slice(0, 90) + (court.length > 90 ? "…" : ""), action: () => this.editeur.ajouter(t, false)};
    }) : [{libelle: _t("(vide)"), actif: false}];
    const r = this.btnHist.getBoundingClientRect();
    menu(r.left, r.bottom + 2, items);
  }

  /* --- écriture et transactions --- */
  async basculerEcriture() {
    const coche = this.chk.checked;
    if (coche) {
      const oui = await boite(this.etat.question_ecriture, {icone: "avertissement", boutons: [
        {libelle: _t("Oui"), valeur: true, danger: true}, {libelle: _t("Non"), valeur: false, defaut: true, echap: true}]});
      if (!oui) { this.chk.checked = false; return; }
    } else if (this.etat.en_transaction) {
      if ((await this.demanderFinTransaction(_t("revenir en lecture seule"))) === null) { this.chk.checked = true; return; }
    }
    this.occupe = true;
    this.majEtat();
    let d;
    try { d = await api(this.url + "/ecriture", {oui: coche}); } catch (e) { d = {erreur: e.message}; }
    this.occupe = false;
    if (d.etat) this.etat = d.etat;
    this.majEtat();
    if (d.erreur) avertir(d.erreur);
  }

  /* true = validée, false = annulée, null = l'utilisateur renonce. */
  async demanderFinTransaction(action) {
    const choix = await boite(_t("Une transaction est en cours sur {0}.\nQue faire avant de {1} ?", this.etat.base_nom, action),
      {icone: "avertissement", boutons: [{libelle: _t("Valider (COMMIT)"), valeur: "commit", accent: true},
                                        {libelle: _t("Annuler (ROLLBACK)"), valeur: "rollback", danger: true},
                                        {libelle: _t("Ne rien faire"), valeur: null, defaut: true, echap: true}]});
    if (!choix) return null;
    let d;
    try { d = await api(this.url + "/" + choix, {}); } catch (e) { d = {erreur: e.message}; }
    if (d.erreur) { await avertir(d.erreur); return null; }
    if (d.etat) this.majEtat(d.etat);
    return choix === "commit";
  }

  async valider() {
    let d;
    try { d = await api(this.url + "/commit", {}); } catch (e) { d = {erreur: e.message}; }
    if (d.erreur) return avertir(d.erreur);
    this.resultats.journal(_t("COMMIT effectué"));
    this.resultats.occupe(_t("Modifications enregistrées (COMMIT)."));
    this.majEtat(d.etat);
  }

  async annulerTransaction() {
    let d;
    try { d = await api(this.url + "/rollback", {}); } catch (e) { d = {erreur: e.message}; }
    if (d.erreur) return avertir(d.erreur);
    this.resultats.journal(_t("ROLLBACK effectué"));
    this.resultats.occupe(_t("Modifications annulées (ROLLBACK)."));
    this.majEtat(d.etat);
  }
}

/* ======================================================================
   Onglets de droite : « Fiche » + une connexion par onglet
   ====================================================================== */

const Onglets = {barre: null, contenu: null, ui: new Map(), courant: "fiche", teteFiche: null};

function initialiserOnglets() {
  Onglets.ui.clear();
  Onglets.courant = "fiche";
  Onglets.teteFiche = el("div", {class: "onglet-tete actif", role: "tab"}, icone("info", "c-texte2"),
                         el("span", {class: "onglet-titre", text: _t("Fiche")}));
  Onglets.teteFiche.addEventListener("click", () => activerOnglet("fiche"));
  Onglets.barre.append(Onglets.teteFiche);
  Onglets.contenu.append(Fiche.pane);
}

function ajouterOnglet(etat, activer) {
  const o = new OngletUI(etat);
  Onglets.ui.set(o.id, o);
  o.tete.addEventListener("click", () => activerOnglet(o.id));
  o.tete.addEventListener("auxclick", ev => { if (ev.button === 1) { ev.preventDefault(); fermerOnglet(o.id); } });
  Onglets.barre.append(o.tete);
  o.pane.hidden = true;
  Onglets.contenu.append(o.pane);
  if (activer) activerOnglet(o.id);
  return o;
}

function activerOnglet(id) {
  Onglets.courant = id;
  Onglets.teteFiche.classList.toggle("actif", id === "fiche");
  Fiche.pane.hidden = id !== "fiche";
  for (const o of Onglets.ui.values()) {
    const actif = o.id === id;
    o.tete.classList.toggle("actif", actif);
    o.pane.hidden = !actif;
  }
  const o = Onglets.ui.get(id);
  if (o) {
    o.resultats.rafraichir();
    o.tete.scrollIntoView({block: "nearest", inline: "nearest"});
    setTimeout(() => o.editeur.ta.focus({preventScroll: true}), 0);
  }
}

async function fermerOnglet(id) {
  const o = Onglets.ui.get(id);
  if (!o) return;
  if (o.etat.en_transaction && (await o.demanderFinTransaction(_t("fermer l'onglet"))) === null) return;
  let d;
  try { d = await api(o.url + "/fermer", {}); } catch (e) { return avertir(e.message); }
  if (d.transaction) {
    o.majEtat(d.etat);
    if ((await o.demanderFinTransaction(_t("fermer l'onglet"))) === null) return;
    return fermerOnglet(id);
  }
  if (d.erreur && d.erreur.indexOf(_t("fermé")) < 0) return avertir(d.erreur);
  const liste = [...Onglets.ui.keys()];
  const k = liste.indexOf(id);
  o.tete.remove();
  o.pane.remove();
  Onglets.ui.delete(id);
  if (Onglets.courant === id) {
    const voisins = [...Onglets.ui.keys()];
    activerOnglet(voisins.length ? voisins[Math.min(Math.max(0, k - 1), voisins.length - 1)] : "fiche");
  }
}

/* Avant une déconnexion ou un arrêt : chaque transaction en cours est validée ou annulée, sinon on renonce. */
async function terminerTransactions() {
  for (const o of Onglets.ui.values()) {
    if (o.etat.en_transaction) {
      activerOnglet(o.id);
      if ((await o.demanderFinTransaction(_t("fermer l'onglet"))) === null) return false;
    }
  }
  return true;
}

/* ======================================================================
   Connexion à une base
   ====================================================================== */

/* corps : {base, compte} | {base, identifiants} | {manuelle} | {origine, base_courante}.
   rappels : saisie(message) (erreur de champ), echec(), succes(). Renvoie true si l'onglet est ouvert. */
async function connecter(corps, quoi, rappels) {
  rappels = rappels || {};
  corps.confirmations = [];
  statut(_t("Connexion à {0}{1}…", quoi.libelle, quoi.compte ? _t(" avec {0}", quoi.compte) : ""));
  occupe(true);
  try {
    let d = await api("/api/connecter", corps);
    for (;;) {
      if (d.question && !d.reprise) {
        occupe(false);
        const oui = await question(d.question, d.defaut !== "non");
        occupe(true);
        if (!oui) { statut(""); if (rappels.echec) rappels.echec(); return false; }
        corps.confirmations.push(d.drapeau);
        d = await api("/api/connecter", corps);
        continue;
      }
      if (d.reprise) {
        occupe(false);
        const oui = await question(d.question, false);
        occupe(true);
        d = await api("/api/reprise", {reprise: d.reprise, autoriser: oui});
        if (d.abandon) { statut(""); if (rappels.echec) rappels.echec(); return false; }
        continue;
      }
      break;
    }
    statut("");
    if (d.erreur_saisie) {
      if (rappels.saisie) rappels.saisie(d.erreur_saisie); else await avertir(d.erreur_saisie);
      return false;
    }
    if (d.info) { occupe(false); await informer(d.info); occupe(true); return false; }
    if (d.erreur) {
      occupe(false);
      await avertir(d.erreur);
      occupe(true);
      if (rappels.echec) rappels.echec();
      return false;
    }
    if (document.querySelector("header.entete")) ajouterOnglet(d.onglet, true);
    statut(d.statut, 6000);
    if (rappels.succes) rappels.succes();
    return true;
  } catch (e) {
    statut("");
    occupe(false);
    await avertir(e.message);
    occupe(true);
    if (rappels.echec) rappels.echec();
    return false;
  } finally {
    occupe(false);
  }
}

function connecterCompte(b, c) {
  if (!c.connectable) return informer(_t("Le mot de passe de {0} n'est pas lisible : choisissez un autre compte.", c.libelle || c.nom));
  return connecter({base: b.id, compte: c.k}, {libelle: b.nom, compte: c.libelle || c.nom});
}

function ouvrirVault(url) {
  if (!/^https?:\/\//i.test(url || "")) { informer(_t("Pas de page Vault pour cette base.")); return; }
  window.open(url, "_blank", "noopener,noreferrer");
  statut(_t("Ouvert dans le navigateur : {0}", url), 8000);
}

function dialogueIdentifiants(b) {
  const dl = dialogue(_t("DBaaS Explorer - autre compte"), {classe: "etroit"});
  const util = champ({placeholder: _t("utilisateur de la base")});
  const mdp = champ({type: "password", placeholder: _t("tapé ici, gardé en mémoire le temps de la connexion seulement")});
  const schema = champ({placeholder: _t("facultatif : schéma courant après la connexion (sinon celui du compte)")});
  const err = el("div", {class: "erreur"});
  const form = formulaire();
  ligneForm(form, _t("Utilisateur"), util);
  ligneForm(form, _t("Mot de passe"), mdp);
  if (b.moteur === "oracle") ligneForm(form, _t("Schéma"), schema);
  dl.corps.append(el("p", {class: "discret", text: _t("Se connecter à {0} ({1}, {2}) avec un compte qui n'est pas dans Vault. Rien n'est enregistré : le mot de passe reste en mémoire le temps de la connexion, puis il est oublié.", b.nom, b.libelle_moteur, b.hote_aff || "?")}), form, err);
  const valider = () => {
    if (!util.value.trim()) { err.textContent = _t("Indiquez l'utilisateur."); util.focus(); return; }
    const s = b.moteur === "oracle" ? schema.value.trim() : "";
    if (s && !/^[A-Za-z][A-Za-z0-9_$#]{0,127}$/.test(s) && !/^"[^"\x00-\x1f]{1,128}"$/.test(s)) {
      err.textContent = _t("Nom de schéma Oracle invalide : {0}\nLettres, chiffres, _ $ # (ou un nom exact entre guillemets).", s.slice(0, 60));
      return;
    }
    const ident = {utilisateur: util.value.trim(), mdp: mdp.value, schema: s};
    mdp.value = "";
    dl.fermer();
    connecter({base: b.id, identifiants: ident}, {libelle: b.nom, compte: ident.utilisateur});
  };
  for (const c of [util, mdp, schema]) c.addEventListener("keydown", ev => { if (ev.key === "Enter") { ev.preventDefault(); valider(); } });
  dl.bas.append(bouton(_t("Annuler"), {onclick: () => { mdp.value = ""; dl.fermer(); }}), bouton(_t("Se connecter"), {accent: true, onclick: valider}));
  dl.d.addEventListener("close", () => { mdp.value = ""; });
  dl.ouvrir();
  util.focus();
}

function dialogueManuelle(o) {
  o = o || {};
  const sansVault = !(E.etat && E.etat.connecte);
  const dl = dialogue(_t("DBaaS Explorer - connexion manuelle{0}", sansVault ? _t(" (sans Vault)") : ""), {classe: "moyen"});
  const c = {
    moteur: selection(MOTEURS.map(m => [m, NOMS_MOTEURS[m]])),
    url: champ({placeholder: "https://hote:9200"}),
    hote: champ({placeholder: _t("nom du serveur ou adresse IP")}),
    hotes: champ({placeholder: "hote1:27017,hote2:27017"}),
    port: champ(),
    instance: champ({placeholder: _t("facultatif : instance nommée (sans port, trouvée par SQL Browser)")}),
    genre_svc: selection([["service", _t("Service")], ["sid", "SID"]]),
    service: champ({placeholder: _t("nom du service Oracle (ou SID)")}),
    schema: champ({placeholder: _t("facultatif : schéma courant après la connexion (sinon celui du compte)")}),
    protocole: selection([["tcps", _t("TCPS (TLS)")], ["tcp", _t("TCP (sans TLS)")]]),
    nom_base: champ(),
    source_auth: champ({placeholder: "admin"}),
    replica: champ({placeholder: _t("facultatif : nom du replica set")}),
    sslmode: selection([["verify-full", "verify-full"], ["require", "require"], ["prefer", "prefer"], ["disable", "disable"]], "require"),
    util: champ(),
    mdp: champ({type: "password", placeholder: _t("tapé ici, gardé en mémoire le temps de la connexion seulement")}),
  };
  const caFichier = champFichier();
  const caNom = el("span", {class: "discret"});
  const caRetirer = bouton(_t("Retirer"), {plat: true});
  let caJoint = null, caLecture = null;
  const majCa = () => {
    caNom.textContent = caJoint ? _t("joint : {0}", caJoint.nom) : _t("facultatif : autorité de cette base, en plus de cert/global.pem (rien n'est rangé)");
    caRetirer.hidden = !caJoint;
  };
  caFichier.addEventListener("change", () => {
    const f = caFichier.files[0];
    if (!f) return;
    if (f.size > TAILLE_CERTIFICAT_MAX) { err.textContent = _t("Fichier trop gros (2 Mo au plus) : {0}", f.name); caFichier.value = ""; return; }
    caLecture = lireBase64(f).then(b64 => { caJoint = {nom: f.name, contenu: b64}; majCa(); })
                             .catch(e => { err.textContent = e.message; });
  });
  caRetirer.addEventListener("click", () => { caJoint = null; caFichier.value = ""; majCa(); });
  const tls = caseACocher("TLS", true);
  const form = formulaire();
  const lignes = {};
  const ajouter = (cle, libelle, ...champs) => { lignes[cle] = ligneForm(form, libelle, ...champs); };
  ajouter("moteur", _t("Moteur"), c.moteur);
  ajouter("url", _t("Adresse"), c.url);
  ajouter("hote", _t("Hôte"), c.hote);
  ajouter("hotes", _t("Hôtes"), c.hotes);
  ajouter("port", _t("Port"), c.port);
  ajouter("instance", _t("Instance"), c.instance);
  ajouter("service", _t("Service / SID"), el("div", {class: "rangee pleine"}, c.genre_svc, c.service));
  ajouter("schema", _t("Schéma"), c.schema);
  ajouter("protocole", _t("Protocole"), c.protocole);
  ajouter("nom_base", _t("Base"), c.nom_base);
  ajouter("source_auth", _t("Base d'authentification"), c.source_auth);
  ajouter("replica", _t("Replica set"), c.replica);
  ajouter("sslmode", "sslmode", c.sslmode);
  ajouter("tls", "", tls.l);
  ajouter("util", _t("Utilisateur"), c.util);
  ajouter("mdp", _t("Mot de passe"), c.mdp);
  ajouter("ca", _t("Certificat"), el("div", {class: "pile-champs"}, caFichier, el("div", {class: "rangee"}, caNom, caRetirer)));
  const err = el("div", {class: "erreur"});
  dl.corps.append(el("p", {class: "discret", text: (sansVault
    ? _t("Connexion sans Vault : adresse, compte et mot de passe tapés à la main. Rien n'est enregistré (ni l'adresse, ni le compte, ni le mot de passe). Le journal d'audit inscrit la connexion et les requêtes avec le compte de la base et l'adresse de votre poste, faute d'identité Vault.")
    : _t("Base qui n'est pas dans l'inventaire de Vault. Connexion éphémère : rien n'est enregistré (ni l'adresse, ni le compte, ni le mot de passe) ; le journal d'audit inscrit la connexion et les requêtes, comme pour les autres bases."))}),
    form, err);
  const visibles = {postgres: ["hote", "port", "nom_base", "sslmode", "ca"],
                    oracle: ["hote", "port", "service", "schema", "protocole", "ca"],
                    mssql: ["hote", "port", "instance", "nom_base", "tls"],
                    mongo: ["hotes", "source_auth", "replica", "tls", "ca"],
                    elastic: ["url", "ca"],
                    redis: ["hote", "port", "nom_base", "tls", "ca"]};
  const moteurChange = () => {
    const m = c.moteur.value;
    for (const [cle, [l, v]] of Object.entries(lignes)) {
      const vis = ["moteur", "util", "mdp"].includes(cle) || visibles[m].includes(cle);
      l.hidden = !vis;
      v.hidden = !vis;
    }
    c.port.placeholder = m === "oracle" ? _t("1521 (TCP) ou 2484 (TCPS)") : (PORTS_DEFAUT[m] || "");
    c.nom_base.placeholder = m === "mssql" ? _t("facultatif") : (m === "redis" ? _t("0 (numéro de la base)") : "postgres");
    c.util.placeholder = m === "redis" ? _t("facultatif : default (Redis protégé par un mot de passe seul)") : "";
    tls.l.querySelector("span").textContent = m === "mssql" ? _t("Exiger le chiffrement (pymssql ne vérifie pas le certificat)") :
      (m === "redis" ? _t("TLS (certificat vérifié ; le certificat joint ne sert qu'avec TLS)") : "TLS");
    err.textContent = "";
  };
  c.moteur.addEventListener("change", moteurChange);
  const valeurs = () => {
    const v = {};
    for (const [k, w] of Object.entries(c)) v[k] = w.value;
    v.tls = tls.c.checked;
    v.ca_nom = caJoint ? caJoint.nom : "";
    v.ca_contenu = caJoint ? caJoint.contenu : "";
    return v;
  };
  const remplir = v => {
    for (const [k, w] of Object.entries(c)) if (v[k] !== undefined && v[k] !== null) w.value = v[k];
    tls.c.checked = v.tls !== false;
    caJoint = v.ca_contenu ? {nom: v.ca_nom, contenu: v.ca_contenu} : null;
  };
  let ratee = false, enCours = false, reussie = false;
  if (E.manuelleRatee) { remplir(E.manuelleRatee); ratee = true; }
  moteurChange();
  majCa();
  if (ratee) err.textContent = _t("La connexion précédente n'a pas abouti : corrigez puis relancez.");
  const btnOk = bouton(_t("Se connecter"), {accent: true});
  const valider = async () => {
    if (enCours) return;
    enCours = true;
    btnOk.disabled = true;
    err.textContent = "";
    if (caLecture) await caLecture;
    const v = valeurs();
    await connecter({manuelle: v}, {libelle: (v.hote || v.hotes || v.url || _t("la base")).trim(),
                                    compte: v.util.trim() || (v.moteur === "redis" ? "default" : "")}, {
      saisie: m => { err.textContent = m; },
      echec: () => {
        ratee = true;
        E.manuelleRatee = Object.assign({}, v, {mdp: ""});
        err.textContent = _t("La connexion précédente n'a pas abouti : corrigez puis relancez.");
      },
      succes: () => { reussie = true; E.manuelleRatee = null; dl.fermer(); if (o.surSucces) o.surSucces(); },
    });
    enCours = false;
    btnOk.disabled = false;
  };
  btnOk.addEventListener("click", valider);
  for (const w of Object.values(c)) {
    if (w.tagName === "INPUT") w.addEventListener("keydown", ev => { if (ev.key === "Enter") { ev.preventDefault(); valider(); } });
  }
  dl.d.addEventListener("close", () => {
    if (!reussie && ratee) E.manuelleRatee = Object.assign({}, valeurs(), {mdp: ""});
    c.mdp.value = "";
  });
  dl.bas.append(bouton(_t("Annuler"), {onclick: () => dl.fermer()}), btnOk);
  dl.ouvrir();
  (ratee ? c.mdp : c.moteur).focus();
}

/* ======================================================================
   Inventaire (arbre de gauche)
   ====================================================================== */

const Inv = {arbre: null, recherche: null, moteur: null, avancement: null, noeuds: []};

function construireInventaire() {
  Inv.recherche = el("input", {type: "search", class: "champ recherche", spellcheck: "false", autocomplete: "off",
                               placeholder: _t("Rechercher : nom, hôte, compte, namespace… ({0}F)", MOD)});
  Inv.recherche.addEventListener("input", () => filtrerInventaire());
  Inv.moteur = selection([["", _t("Tous les moteurs")]].concat(MOTEURS.map(m => [m, NOMS_MOTEURS[m]]), [["inconnu", _t("Autres")]]));
  Inv.moteur.addEventListener("change", () => filtrerInventaire());
  Inv.avancement = el("div", {class: "discret"});
  Inv.arbre = new Arbre({colonnes: [_t("Nom"), _t("Moteur"), _t("Hôte")], largeurs: "minmax(120px, 2.3fr) minmax(64px, 1fr) minmax(50px, 1.3fr)",
                         classe: "arbre-inventaire", surSelection: selectionInventaire, surDouble: doubleInventaire,
                         surMenu: menuInventaire});
  return el("div", {class: "panneau-inventaire"}, el("div", {class: "rangee"}, Inv.recherche, Inv.moteur), Inv.avancement, Inv.arbre.noeud);
}

function noeudsInventaire(inv) {
  const racines = [], vaults = new Map(), parNs = new Map();
  const vaultNoeud = vid => {
    if (!vaults.has(vid)) {
      const n = {id: "v:" + vid, genre: "vault", obj: vid, vid, cols: [_t("Vault {0}", hoteUrl(vid)), _t("autre Vault"), ""],
                 icone: ["cle", "c-accent"], gras: true, ouvertDefaut: true, enfants: [],
                 infobulles: [_t("{0}\nJeton en mémoire seulement", vid)]};
      vaults.set(vid, n);
      racines.push(n);
    }
    return vaults.get(vid);
  };
  for (const r of inv.namespaces) {
    const n = {id: "ns:" + r.vid + "|" + r.ns, genre: "ns", obj: r.ns, vid: r.vid, gras: true, ouvertDefaut: true, enfants: [],
               cols: [r.ns ? r.ns.split("/").pop() : _t("(racine)"), "", ""], icone: ["ns", "c-ambre"], classesCols: [], iconesCols: [],
               infobulles: [_t("Namespace {0}{1}", r.ns || _t("(racine)"), r.vid ? _t("\nVault {0}", r.vid) : ""), r.notes.join("\n")]};
    if (r.etat === "analyse") { n.cols[1] = _t("analyse…"); n.iconesCols[1] = ["sablier", "c-texte3"]; n.classesCols[1] = "discret"; }
    else if (r.etat === "refuse") { n.cols[1] = _t("accès refusé"); n.iconesCols[1] = ["interdit", "c-err"]; n.classesCols[1] = "c-err"; }
    else { n.cols[1] = r.bases.length ? _t("{0} base(s)", r.bases.length) : _t("aucune base"); n.classesCols[1] = "discret"; }
    const parentNs = r.ns.includes("/") ? r.ns.split("/").slice(0, -1).join("/") : null;
    let parent = parentNs !== null ? parNs.get(r.vid + "|" + parentNs) : null;
    if (!parent && r.vid) parent = vaultNoeud(r.vid);
    (parent ? parent.enfants : racines).push(n);
    parNs.set(r.vid + "|" + r.ns, n);
    for (const b of r.bases) {
      const nb = {id: "b:" + b.id, genre: "base", obj: b, cols: [b.nom, b.libelle_moteur, b.hote], pastille: b.moteur,
                  grise: b.moteur === "inconnu", infobulles: [b.infobulle], enfants: []};
      for (const c of b.comptes) {
        nb.enfants.push({id: "c:" + b.id + ":" + c.k, genre: "compte", obj: c, base: b, cols: [c.libelle, c.type_court, ""],
                         icone: [c.connectable ? "cle" : "compte", c.connectable ? "c-accent" : "c-texte3"],
                         grise: !c.connectable, infobulles: [c.infobulle], feuille: true});
      }
      if (!nb.enfants.length) nb.feuille = true;
      n.enfants.push(nb);
    }
  }
  return racines;
}

function filtrerInventaire() {
  const mots = Inv.recherche.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const moteur = Inv.moteur.value;
  const visite = n => {
    let visibleEnfant = false;
    for (const e of n.enfants || []) if (visite(e)) visibleEnfant = true;
    let visible;
    if (n.genre === "base") {
      const ok = (!moteur || n.obj.moteur === moteur) && mots.every(m => n.obj.recherche.includes(m));
      if (ok && mots.length) for (const e of n.enfants) e.cache = false;
      visible = ok || (visibleEnfant && (!moteur || n.obj.moteur === moteur));
    } else if (n.genre === "compte") {
      const cible = (n.obj.libelle + " " + n.obj.nom + " " + n.base.recherche).toLowerCase();
      visible = (!moteur || n.base.moteur === moteur) && mots.every(m => cible.includes(m));
    } else if (n.genre === "ns") {
      const propre = mots.length > 0 && !moteur && mots.every(m => (n.obj || _t("(racine)")).toLowerCase().includes(m));
      visible = visibleEnfant || propre || (!mots.length && !moteur);
    } else if (n.genre === "vault") {
      visible = visibleEnfant || (!mots.length && !moteur);
    } else visible = true;
    n.cache = !visible;
    if (mots.length && visible && (n.genre === "ns" || n.genre === "vault")) Inv.arbre.ouverts.set(n.id, true);
    return visible;
  };
  for (const r of Inv.noeuds) visite(r);
  Inv.arbre.definir(Inv.noeuds);
}

function selectionInventaire(n) {
  if (n.genre === "base") {
    if (!Fiche.base || Fiche.base.id !== n.obj.id) afficherFiche(n.obj.id);
  } else if (n.genre === "compte") {
    if (!Fiche.base || Fiche.base.id !== n.base.id) afficherFiche(n.base.id, n.obj.k);
    else choisirCompte(n.obj.k);
  } else if (n.genre === "ns") vueEnsemble(n.obj, n.vid);
  else if (n.genre === "vault") vueEnsemble(null, n.vid);
  activerOnglet("fiche");
}

function doubleInventaire(n) {
  if (n.genre === "compte") { connecterCompte(n.base, n.obj); return; }
  if (n.genre === "base") {
    const ok = n.obj.comptes.filter(c => c.connectable);
    if (ok.length === 1) connecterCompte(n.obj, ok[0]);
  }
  Inv.arbre.basculer(n);
}

function menuInventaire(n, ev) {
  const items = [];
  if (n.genre === "base") {
    const b = n.obj;
    items.push({libelle: _t("Se connecter avec"), sous: b.comptes.length
      ? b.comptes.map(c => ({libelle: (c.libelle || c.nom) + "  (" + c.libelle_origine + ")", actif: c.connectable,
                             action: () => connecterCompte(b, c)}))
      : [{libelle: _t("(aucun compte visible)"), actif: false}]});
    items.push({libelle: _t("Se connecter avec un autre compte…"), actif: b.moteur !== "inconnu", action: () => dialogueIdentifiants(b)});
    items.push({libelle: _t("Copier la chaîne de connexion (sans mot de passe)"), action: () => copierTexte(b.chaine_copie)});
    items.push({libelle: _t("Copier le chemin Vault"), action: () => copierTexte(b.chemin_vault)});
    items.push({libelle: _t("Ouvrir dans Vault"), actif: !!b.url_vault, action: () => ouvrirVault(b.url_vault)});
  } else if (n.genre === "compte") {
    const c = n.obj, b = n.base;
    items.push({libelle: _t("Se connecter"), actif: c.connectable, action: () => connecterCompte(b, c)});
    if (c.utilisateur) items.push({libelle: _t("Copier l'utilisateur"), action: () => copierTexte(c.utilisateur)});
    if (c.chemin) items.push({libelle: _t("Copier le chemin Vault"), action: () => copierTexte(c.chemin)});
    if (b.source === "database" || b.source === "kv") {
      items.push({libelle: _t("Ouvrir dans Vault"), actif: !!c.url_vault, action: () => ouvrirVault(c.url_vault)});
    }
  } else if (n.genre === "ns") {
    items.push({libelle: _t("Copier le nom du namespace"), action: () => copierTexte(n.obj || "")});
  } else if (n.genre === "vault") {
    items.push({libelle: _t("Copier l'adresse"), action: () => copierTexte(n.obj)});
    items.push({libelle: _t("Retirer ce Vault de l'inventaire"), action: () => retirerVault(n.obj)});
  }
  if (items.length) menu(ev.clientX, ev.clientY, items);
}

async function rafraichirInventaire() {
  const d = await api("/api/inventaire?depuis=" + E.versionInv);
  if (d.erreur) { statut(d.erreur); return; }
  if (d.inchange) return;
  E.versionInv = d.version;
  E.inv = d;
  Inv.noeuds = noeudsInventaire(d);
  filtrerInventaire();
  Inv.avancement.textContent = d.avancement;
  if (d.entete && E.lblVault) E.lblVault.textContent = d.entete;
  if (!Fiche.base) vueEnsemble(Fiche.vue.ns, Fiche.vue.vid);
  if (d.fini) {
    if (E.finVu === false) statut(_t("Analyse de Vault terminée"), 5000);
    E.finVu = true;
  } else E.finVu = false;
}

function sonder() {
  clearTimeout(E.sondage);
  const tour = async () => {
    try { await rafraichirInventaire(); } catch (e) { statut(e.message); }
    if (!E.inv || !E.inv.fini) E.sondage = setTimeout(tour, 800);
  };
  tour();
}

async function lancerAnalyse() {
  let d;
  try { d = await api("/api/analyser", {}); } catch (e) { return avertir(e.message); }
  if (d.erreur) return avertir(d.erreur);
  E.finVu = false;
  E.versionInv = -1;
  vueEnsemble();
  sonder();
}

async function retirerVault(url) {
  let d;
  try { d = await api("/api/vaults/retirer", {url}); } catch (e) { return avertir(e.message); }
  if (d.info) return informer(d.info);
  if (d.erreur) return avertir(d.erreur);
  await rafraichirEtat();
  vueEnsemble();
  sonder();
}

async function rafraichirEtat() {
  try {
    const d = await api("/api/etat");
    if (!d.erreur) {
      E.etat = d;
      if (E.lblVault) E.lblVault.textContent = d.connecte ? (d.entete || "") : TEXTE_SANS_VAULT;
    }
  } catch (e) { statut(e.message); }
}

function dialogueNamespace() {
  const et = E.etat;
  const dl = dialogue(_t("DBaaS Explorer - ajouter un namespace"), {classe: "moyen"});
  const options = [[ACTUEL, _t("Vault de la connexion : {0}", et.vault.hote)]];
  const vus = new Set([et.vault.base]);
  for (const u of et.autres_vaults || []) { options.push([u, _t("{0} (jeton déjà saisi)", u)]); vus.add(u); }
  for (const a of et.adresses) if (!vus.has(a.url)) { options.push([a.url, a.url]); vus.add(a.url); }
  options.push(["__autre__", _t("Autre adresse…")]);
  const choix = selection(options, ACTUEL);
  const url = champ({placeholder: "https://autre-vault.exemple.fr:8200"});
  const ns = champ({placeholder: _t("obligatoire : chemin complet, ex. equipe-a/projet")});
  const jeton = champ({type: "password", placeholder: _t("jeton de cet autre Vault (en mémoire seulement)")});
  const form = formulaire();
  ligneForm(form, _t("Vault"), el("div", {class: "pile-champs"}, choix, url));
  ligneForm(form, _t("Namespace"), ns);
  const [lj, vj] = ligneForm(form, _t("Jeton"), jeton);
  const err = el("div", {class: "erreur"});
  dl.corps.append(form, el("p", {class: "discret", text: _t("Un autre Vault garde son propre jeton, en mémoire seulement ; ses namespaces apparaissent sous son nom dans l'inventaire et ses comptes sont lus dans ce Vault-là.")}), err);
  let jetonDemande = false;
  const maj = () => {
    const v = choix.value;
    url.hidden = v !== "__autre__";
    const nouveau = v !== ACTUEL && !(et.autres_vaults || []).includes(v);
    lj.hidden = vj.hidden = !(nouveau || jetonDemande);
  };
  choix.addEventListener("change", () => { jetonDemande = false; maj(); if (choix.value === "__autre__") url.focus(); });
  maj();
  const btnOk = bouton(_t("Ajouter"), {accent: true});
  let enCours = false;
  const valider = async () => {
    if (enCours) return;
    enCours = true;
    btnOk.disabled = true;
    err.className = "erreur info";
    err.textContent = _t("Connexion…");
    const vault = choix.value === "__autre__" ? url.value.trim() : choix.value;
    let d;
    try { d = await avecConfirmations("/api/namespaces", {vault, ns: ns.value, jeton: jeton.value}); }
    catch (e) { d = {erreur: e.message}; }
    enCours = false;
    btnOk.disabled = false;
    err.className = "erreur";
    err.textContent = "";
    if (d.abandon) return;
    if (d.erreur) {
      err.textContent = d.erreur;
      if (d.champ === "jeton") { jetonDemande = true; maj(); jeton.focus(); }
      else if (d.champ === "ns") ns.focus();
      else if (d.champ === "vault") url.focus();
      return;
    }
    jeton.value = "";
    dl.fermer();
    if (d.statut) statut(d.statut, 4000);
    await rafraichirEtat();
    sonder();
  };
  btnOk.addEventListener("click", valider);
  for (const w of [url, ns, jeton]) w.addEventListener("keydown", ev => { if (ev.key === "Enter") { ev.preventDefault(); valider(); } });
  dl.bas.append(bouton(_t("Annuler"), {onclick: () => dl.fermer()}), btnOk);
  dl.d.addEventListener("close", () => { jeton.value = ""; });
  dl.ouvrir();
  ns.focus();
}

/* ======================================================================
   Fiche (premier onglet) : vue d'ensemble, ou fiche de la base sélectionnée
   ====================================================================== */

const Fiche = {pane: null, base: null, compte: null, vue: {ns: null, vid: ""}, lblChaine: null, table: null,
               btnCnx: null, btnVault: null};

function vueEnsemble(ns, vid) {
  ns = ns === undefined ? null : ns;
  vid = vid || "";
  Fiche.base = null;
  Fiche.vue = {ns, vid};
  const p = vider(Fiche.pane);
  const resultats = (E.inv ? E.inv.namespaces : []).filter(r => r.etat !== "analyse");
  const autre = vid ? _t(" · Vault {0}", hoteUrl(vid)) : "";
  let titre, choisis;
  if (ns !== null) {
    titre = _t("Namespace {0}{1}", ns || _t("(racine)"), autre);
    choisis = ns === "" ? resultats.filter(r => r.vid === vid && r.ns === "")
                        : resultats.filter(r => r.vid === vid && (r.ns === ns || r.ns.startsWith(ns + "/")));
  } else if (vid) {
    titre = _t("Vault {0}", hoteUrl(vid));
    choisis = resultats.filter(r => r.vid === vid);
  } else {
    titre = _t("Inventaire de Vault");
    choisis = resultats;
  }
  const bases = choisis.flatMap(r => r.bases);
  const comptes = bases.reduce((s, b) => s + b.comptes.length, 0);
  p.append(el("div", {class: "titre-fiche", text: titre}),
           el("div", {class: "sous-titre", text: _t("{0} base(s), {1} compte(s) visible(s), {2} namespace(s) analysé(s).", bases.length, comptes, choisis.length)}));
  const grille = el("div", {class: "carte grille-moteurs"});
  for (const m of MOTEURS.concat(["inconnu"])) {
    const n = bases.filter(b => b.moteur === m).length;
    if (n) grille.append(el("div", {class: "moteur-compte"}, pastille(m, "grande"), el("span", {text: NOMS_MOTEURS[m] + " : " + n})));
  }
  if (grille.childNodes.length) p.append(grille);
  const notes = choisis.flatMap(r => r.notes.map(n => [r.ns, n]));
  if (notes.length) {
    p.append(el("div", {class: "section", text: _t("Remarques de l'analyse")}));
    for (const [n1, n] of notes.slice(0, 60)) p.append(el("div", {class: "discret note", text: "• " + (n1 || _t("(racine)")) + " : " + n}));
  }
  p.append(el("p", {class: "discret aide", text: _t("Sélectionnez une base dans l'arbre pour voir sa chaîne de connexion et ses comptes. Double-cliquez sur un compte pour vous connecter. Les mots de passe sont lus dans Vault au moment de la connexion et restent en mémoire.")}));
}

async function afficherFiche(id, k) {
  let d;
  try { d = await api("/api/bases/" + id); } catch (e) { return avertir(e.message); }
  if (d.erreur) return avertir(d.erreur);
  rendreFiche(d, k);
}

function rendreFiche(d, k) {
  Fiche.base = d;
  Fiche.compte = (k !== undefined && k !== null) ? k : d.compte_defaut;
  const p = vider(Fiche.pane);
  p.append(el("div", {class: "fiche-haut"}, pastille(d.moteur, "tres-grande"),
              el("div", {class: "fiche-titres"}, el("div", {class: "titre-fiche", text: d.nom}),
                 el("div", {class: "sous-titre", text: d.sous_titre}))));
  const form = el("div", {class: "formulaire fiche-form"});
  const ajouter = (libelle, valeur, copie) => {
    form.append(el("div", {class: "form-libelle", text: libelle}),
                el("div", {class: "form-valeur"}, el("div", {class: "valeur", text: valeur}),
                   copie !== undefined && copie !== null ? boutonCopier(copie) : null));
  };
  for (const l of d.lignes) ajouter(l.libelle, l.valeur, l.copier);
  Fiche.lblChaine = el("div", {class: "valeur"});
  form.append(el("div", {class: "form-libelle", text: _t("Chaîne de connexion")}),
              el("div", {class: "form-valeur"}, Fiche.lblChaine,
                 boutonCopier(() => d.copies[String(Fiche.compte === null || Fiche.compte === undefined ? -1 : Fiche.compte)],
                              _t("Copier sans mot de passe"))));
  if (d.jdbc) ajouter("JDBC", d.jdbc, d.jdbc);
  for (const [cle, v] of d.details) ajouter(cle, v);
  if (d.tls) {
    const v = el("div", {class: "pile-champs"}, el("div", {class: "valeur", text: d.tls.texte}),
                 d.tls.fichier ? el("div", {class: "discret", text: _t("Certificat de la base : {0} — {1}", d.tls.fichier, d.tls.detail)})
                               : null);
    const choisir = bouton(_t("Certificat de la base…"), {plat: true, infobulle: d.tls.infobulle, onclick: () => dialogueCertificatBase(d)});
    choisir.disabled = !d.tls.fichier;
    const retirer = d.tls.present ? bouton(_t("Retirer"), {plat: true, infobulle: _t("Ne plus utiliser {0} (gardé en .bak)", d.tls.fichier), onclick: () => retirerCertificatBase(d)}) : null;
    form.append(el("div", {class: "form-libelle", text: "TLS"}), el("div", {class: "form-valeur"}, v, choisir, retirer));
  }
  p.append(form);
  for (const n of d.notes) p.append(el("div", {class: "bandeau", text: n}));

  p.append(el("div", {class: "section", text: _t("Comptes visibles ({0})", d.comptes.length)}));
  const tbody = el("tbody");
  Fiche.table = tbody;
  for (const c of d.comptes) {
    const tr = el("tr", {class: c.connectable ? "" : "grise"},
      el("td", {}, el("span", {class: "cellule-ic"}, icone(c.connectable ? "cle" : "compte", c.connectable ? "c-accent" : "c-texte3"),
                      el("span", {text: c.nom}))),
      el("td", {text: c.utilisateur}), el("td", {text: c.type}), el("td", {text: c.details}), el("td", {text: c.mdp}));
    tr._k = c.k;
    tr.addEventListener("mousedown", () => choisirCompte(c.k));
    tr.addEventListener("dblclick", () => connecterFiche());
    tbody.append(tr);
  }
  p.append(el("div", {class: "tableau-cadre"}, el("table", {class: "tableau"},
    el("thead", {}, el("tr", {}, ...[_t("Compte"), _t("Utilisateur"), _t("Type"), _t("Détails"), _t("Mot de passe")].map(t => el("th", {text: t})))),
    tbody)));
  Fiche.btnCnx = bouton(_t("Se connecter"), {accent: true, onclick: () => connecterFiche()});
  const autre = bouton(_t("Autre compte…"), {infobulle: _t("Se connecter avec un utilisateur et un mot de passe tapés à la main (rien n'est enregistré)"),
                                         onclick: () => dialogueIdentifiants(d)});
  autre.disabled = !d.peut_autre;
  Fiche.btnVault = bouton(_t("Ouvrir dans Vault"), {icone: ["cle", "c-texte2"], onclick: () => {
    const c = d.comptes.find(x => x.k === Fiche.compte);
    ouvrirVault(c ? c.url_vault : d.url_vault);
  }});
  p.append(el("div", {class: "rangee boutons-fiche"}, Fiche.btnCnx, autre, Fiche.btnVault));
  p.append(el("p", {class: "discret aide", text: _t("Rôle statique : mot de passe lu dans Vault (static-creds). Rôle dynamique : Vault crée un compte temporaire à chaque connexion, révoqué à la fermeture de l'onglet. Compte racine : utilisé par Vault lui-même, son mot de passe n'est pas lisible.")}));
  choisirCompte(Fiche.compte);
}

function choisirCompte(k) {
  const d = Fiche.base;
  if (!d) return;
  Fiche.compte = k;
  for (const tr of Fiche.table.children) tr.classList.toggle("sel", tr._k === k);
  Fiche.lblChaine.textContent = d.chaines[String(k === null || k === undefined ? -1 : k)];
  const c = d.comptes.find(x => x.k === k);
  Fiche.btnCnx.disabled = !(c && c.connectable && d.moteur !== "inconnu");
  Fiche.btnVault.disabled = !(d.source === "database" || d.source === "kv");
  Fiche.btnVault.title = c ? c.infobulle_vault : d.infobulle_vault;
}

function connecterFiche() {
  const d = Fiche.base;
  const c = d && d.comptes.find(x => x.k === Fiche.compte);
  if (d && c && c.connectable) connecter({base: d.id, compte: c.k}, {libelle: d.nom, compte: c.nom});
}

function dialogueCertificatBase(d) {
  const dl = dialogue(_t("Certificat d'autorité de {0}", d.nom), {classe: "moyen"});
  const fichier = champFichier();
  const err = el("div", {class: "erreur"});
  dl.corps.append(
    el("p", {class: "discret", text: _t("Certificat d'autorité (public) fourni par le service DBaaS : PEM, CRT, CER, DER ou base64 (IBM Cloud Databases : « ca_certificate_base64 »). Il est rangé dans {0}, à côté du script, et rechargé à chaque connexion à cette base. Seuls les certificats publics sont gardés ; le site ne le sert jamais.", d.tls.fichier)}),
    d.tls.present ? el("p", {class: "discret", text: _t("Certificat actuel : {0}. Il sera gardé en .bak.", d.tls.detail)}) : null,
    el("div", {class: "zone-depot"}, fichier, el("span", {class: "discret", text: _t("ou glissez le fichier ici")})), err);
  const deposer = bouton(_t("Déposer"), {accent: true});
  deposer.disabled = true;
  fichier.addEventListener("change", () => { deposer.disabled = !fichier.files.length; err.textContent = ""; });
  dl.d.addEventListener("dragover", ev => ev.preventDefault());
  dl.d.addEventListener("drop", ev => {
    ev.preventDefault();
    if (ev.dataTransfer && ev.dataTransfer.files.length) {
      fichier.files = ev.dataTransfer.files;
      fichier.dispatchEvent(new Event("change"));
    }
  });
  deposer.addEventListener("click", async () => {
    const f = fichier.files[0];
    if (!f) return;
    if (f.size > TAILLE_CERTIFICAT_MAX) { err.textContent = _t("Fichier trop gros (2 Mo au plus) : {0}", f.name); return; }
    deposer.disabled = true;
    let r;
    try { r = await api("/api/bases/" + d.id + "/certificat", {nom: f.name, contenu: await lireBase64(f)}); }
    catch (e) { r = {erreur: e.message}; }
    deposer.disabled = false;
    if (r.erreur) { err.textContent = r.erreur; return; }
    dl.fermer();
    statut(r.statut, 10000);
    rendreFiche(r.fiche, Fiche.compte);
  });
  dl.bas.append(bouton(_t("Annuler"), {onclick: () => dl.fermer()}), deposer);
  dl.ouvrir();
}

async function retirerCertificatBase(d) {
  if (!(await question(_t("Ne plus utiliser {0} pour {1} ?\nLe fichier est gardé en .bak, il n'est pas effacé.", d.tls.fichier, d.nom), false))) return;
  let r;
  try { r = await api("/api/bases/" + d.id + "/certificat/retirer", {}); } catch (e) { return avertir(e.message); }
  if (r.erreur) return avertir(r.erreur);
  statut(r.statut, 8000);
  rendreFiche(r.fiche, Fiche.compte);
}

/* ======================================================================
   Paramètres, aide
   ====================================================================== */

async function dialogueParametres() {
  let p;
  try { p = await api("/api/parametres"); } catch (e) { return avertir(e.message); }
  if (p.erreur) return avertir(p.erreur);
  const dl = dialogue(_t("DBaaS Explorer - paramètres"), {classe: "moyen"});
  const kv = caseACocher(_t("Lire les secrets KV pour y trouver des bases (sinon : moteurs « database » seulement)"), p.lireKv);
  const maxKv = el("input", {type: "number", class: "champ nombre", min: "10", max: "20000", value: String(p.maxSecretsKv)});
  const filtre = champ({placeholder: _t("facultatif : expression régulière sur le chemin, ex. (db|base|sql|mongo|elastic)"), valeur: p.filtreKv});
  const limite = el("input", {type: "number", class: "champ nombre", min: "10", max: "200000", value: String(p.limiteLignes)});
  const tls = caseACocher(_t("Vérifier le certificat des bases (PostgreSQL « require » devient « verify-full »)"), p.verifierTlsBases);
  const revoquer = caseACocher(_t("Révoquer les comptes temporaires (rôles dynamiques) à la fermeture de l'onglet"), p.revoquerBaux);
  const sys = caseACocher(_t("Masquer les index système d'Elasticsearch (« .kibana », « .security »…)"), p.masquerIndexSysteme);
  const sep = selection([[";", _t("Point-virgule ( ; )")], [",", _t("Virgule ( , )")], ["tab", _t("Tabulation")]], p.separateur);
  const f1 = formulaire();
  ligneForm(f1, "", kv.l);
  ligneForm(f1, _t("Au plus"), maxKv, el("span", {class: "discret", text: _t("secrets par namespace")}));
  ligneForm(f1, _t("Ne lire que"), filtre);
  const f2 = formulaire();
  ligneForm(f2, _t("Résultats affichés"), limite, el("span", {class: "discret", text: _t("lignes / documents")}));
  ligneForm(f2, _t("Certificat des bases"), el("div", {class: "valeur", text: p.certificat_commun}));
  ligneForm(f2, "", el("div", {class: "discret", text: p.ca_info}));
  ligneForm(f2, "", tls.l);
  ligneForm(f2, "", revoquer.l);
  ligneForm(f2, "", sys.l);
  ligneForm(f2, _t("Séparateur CSV"), sep);
  const tb = el("tbody");
  let manquants = false;
  for (const pi of p.pilotes) {
    manquants = manquants || !pi.present;
    tb.append(el("tr", {}, el("td", {}, el("span", {class: "cellule-ic"}, pastille(pi.moteur), el("span", {text: pi.libelle}))),
                 el("td", {text: pi.nom}),
                 el("td", {text: pi.version}),
                 el("td", {class: pi.present ? "c-ok" : "c-err", text: pi.present ? _t("présent") : _t("absent"), title: pi.present ? null : pi.erreur})));
  }
  dl.corps.append(...[p.partage ? el("div", {class: "bandeau", text: _t("Serveur partagé : ces réglages valent pour votre session seulement. Les valeurs de départ viennent de config.json, sur le serveur.")}) : null,
                      el("div", {class: "section", text: _t("Analyse de Vault")}), f1,
                  el("div", {class: "section", text: _t("Bases de données")}), f2,
                  el("div", {class: "section", text: _t("Pilotes")}),
                  el("div", {class: "tableau-cadre"}, el("table", {class: "tableau"},
                     el("thead", {}, el("tr", {}, ...[_t("Moteur"), _t("Pilote"), _t("Version"), _t("État")].map(t => el("th", {text: t})))), tb)),
                  el("div", {class: "rangee"}, el("div", {class: "valeur mono", text: p.commande_pip}), boutonCopier(p.commande_pip)),
                  manquants ? el("div", {class: "discret", text: _t("Installez les pilotes manquants avec cette commande (sans droits administrateur), puis relancez l'outil.")}) : null]
                    .filter(x => x !== null));      // append(null) écrirait « null » dans la fenêtre
  const enregistrer = async () => {
    let d;
    try {
      d = await api("/api/parametres", {lireKv: kv.c.checked, maxSecretsKv: maxKv.value, filtreKv: filtre.value,
                                         limiteLignes: limite.value, verifierTlsBases: tls.c.checked,
                                         revoquerBaux: revoquer.c.checked, masquerIndexSysteme: sys.c.checked, separateur: sep.value});
    } catch (e) { d = {erreur: e.message}; }
    if (d.erreur) return avertir(d.erreur);
    E.etat.config = d.config;
    dl.fermer();
    if (d.relancer && await question(_t("Relancer l'analyse de Vault avec ces réglages ?"), true)) lancerAnalyse();
  };
  dl.bas.append(bouton(_t("Annuler"), {onclick: () => dl.fermer()}), bouton(_t("Enregistrer"), {accent: true, onclick: enregistrer}));
  dl.ouvrir();
}

async function afficherAide(quoi) {
  let d;
  try { d = await api("/api/aide"); } catch (e) { return avertir(e.message); }
  if (d.erreur) return avertir(d.erreur);
  if (quoi === "a_propos") return informer(d.a_propos);
  const dl = dialogue(_t("DBaaS Explorer - syntaxe des requêtes"), {classe: "grand"});
  dl.corps.append(zoneTexte(d.syntaxe, false, false));
  dl.bas.append(bouton(_t("Fermer"), {accent: true, onclick: () => dl.fermer()}));
  dl.ouvrir();
}

/* ======================================================================
   Connexion à Vault (écran d'accueil, ou « Changer de jeton… »)
   ====================================================================== */

function formulaireVault(o) {
  const et = E.etat;
  const idListe = "adresses-vault-" + (++compteur);
  const liste = el("datalist", {id: idListe});
  const remplirListe = adresses => {
    vider(liste);
    for (const a of adresses) liste.append(el("option", {value: a.url, label: _t("Dernière connexion : {0}", a.derniere || "?")}));
  };
  remplirListe(et.adresses);
  const url = champ({placeholder: "https://vault.exemple.fr:8200"});
  url.setAttribute("list", idListe);
  if (et.adresses.length) url.value = (o.vault && o.vault.base) || et.adresses[0].url;
  const ns = champ({placeholder: _t("obligatoire : chemin complet, par exemple equipe-a/projet"), valeur: o.nsActuel || ""});
  const jeton = champ({type: "password", placeholder: "hvs.…"});
  jeton.setAttribute("autocomplete", "off");
  const voir = bouton(_t("Afficher"), {onclick: () => {
    const cache = jeton.type === "password";
    jeton.type = cache ? "text" : "password";
    texteBouton(voir, cache ? _t("Masquer") : _t("Afficher"));
  }});
  const oublier = bouton(_t("Oublier"), {plat: true, infobulle: _t("Retirer cette adresse de la liste")});
  oublier.hidden = !et.adresses.length;
  oublier.addEventListener("click", async () => {
    const u = url.value.trim().replace(/\/+$/, "");
    if (!u || !et.adresses.some(a => a.url === u)) return;
    if (!(await question(_t("Retirer {0} de la liste des adresses retenues ?", u), false))) return;
    let d;
    try { d = await api("/api/vault/oublier", {url: u}); } catch (e) { return avertir(e.message); }
    if (d.erreur) return avertir(d.erreur);
    et.adresses = d.adresses;
    remplirListe(d.adresses);
    url.value = "";
    ns.value = "";
    oublier.hidden = !d.adresses.length;
  });
  const ca = champ({placeholder: _t("facultatif : chemin du certificat de l'autorité d'entreprise (.pem), ex. ~/certificats/entreprise.pem"),
                    valeur: et.config.caFile});
  const proxyMode = selection([["auto", _t("Automatique (réglages du système)")], ["aucun", _t("Aucun")], ["manuel", _t("Adresse ci-dessous")]],
                              et.config.proxyMode || "auto");
  const proxy = champ({placeholder: "http://proxy.exemple.fr:8080", valeur: et.config.proxy});
  const fa = formulaire();
  ligneForm(fa, _t("Certificat"), ca);
  ligneForm(fa, _t("Proxy"), proxyMode);
  ligneForm(fa, _t("Adresse du proxy"), proxy);
  ligneForm(fa, "", el("div", {class: "discret", text: _t("Proxy détecté : {0}", et.proxy_auto || _t("aucun")) +
    (et.proxy_pac ? _t(" (script PAC de Windows non interprété : {0} ; saisissez le proxy ci-dessus)", et.proxy_pac) : "")}));
  const avance = el("div", {class: "carte avance"}, fa);
  avance.hidden = true;
  const btnAvance = bouton(_t("Avancé ▸"), {plat: true, onclick: () => {
    avance.hidden = !avance.hidden;
    texteBouton(btnAvance, avance.hidden ? _t("Avancé ▸") : _t("Avancé ▾"));
  }});
  const erreur = el("div", {class: "erreur"});
  const btnOk = bouton(_t("Se connecter"), {accent: true});
  btnOk.type = "submit";
  const btnAnnuler = bouton(o.dansDialogue ? _t("Annuler") : _t("Quitter"), {onclick: () => o.surAnnuler()});
  btnAnnuler.hidden = !o.dansDialogue && !!et.partage;          // serveur partagé : l'outil ne s'arrête pas d'ici
  const form = formulaire();
  ligneForm(form, _t("Adresse de Vault"), el("div", {class: "rangee pleine"}, url, oublier));
  ligneForm(form, _t("Namespace"), ns);
  ligneForm(form, _t("Jeton"), el("div", {class: "rangee pleine"}, jeton, voir));
  const haut = el("div", {class: "rangee haut-connexion"},
                  et.icone ? el("img", {class: "logo grand", src: "icone.png", alt: ""}) : null,
                  el("div", {}, el("div", {class: "titre", text: "DBaaS Explorer"}),
                     el("div", {class: "sous-titre", text: _t("Bases de données rangées dans HashiCorp Vault - version {0}", et.app.version)})),
                  o.dansDialogue ? null : choixLangue());
  const formEl = el("form", {class: "form-connexion", novalidate: true}, liste, haut,
    o.message ? el("div", {class: "bandeau", text: o.message}) : null, form,
    el("div", {class: "discret", text: _t("Le jeton se copie depuis l'interface de Vault (menu du compte › « Copy token ») ou avec « vault print token ». Il reste en mémoire et n'est jamais enregistré. Les adresses qui ont fonctionné au moins une fois sont retenues dans la liste.")}),
    et.partage ? null : el("div", {}, btnAvance), et.partage ? null : avance, erreur,
    el("div", {class: "dialogue-bas sans-marge"}, btnAnnuler, btnOk),
    o.surManuelle ? el("div", {class: "rangee sans-vault"},
      el("span", {class: "discret", text: _t("Pas de jeton Vault, ou base absente de Vault ?")}),
      bouton(_t("Connexion manuelle…"), {infobulle: _t("Adresse, compte et mot de passe tapés à la main, sans passer par Vault ; rien n'est enregistré"), onclick: () => o.surManuelle()})) : null);
  let enCours = false;
  formEl.addEventListener("submit", async ev => {
    ev.preventDefault();
    if (enCours) return;
    enCours = true;
    btnOk.disabled = true;
    erreur.className = "erreur info";
    erreur.textContent = _t("Connexion à Vault…");
    let d;
    try {
      d = await avecConfirmations("/api/vault/connexion", {url: url.value, ns: ns.value, jeton: jeton.value, ca: ca.value,
                                                           proxy_mode: proxyMode.value, proxy: proxy.value});
    } catch (e) { d = {erreur: e.message}; }
    enCours = false;
    btnOk.disabled = false;
    erreur.className = "erreur";
    erreur.textContent = "";
    if (d.abandon) return;
    if (d.erreur) {
      erreur.textContent = d.erreur;
      if (d.avance) { avance.hidden = false; texteBouton(btnAvance, _t("Avancé ▾")); }
      const cible = {url, ns, jeton, ca}[d.champ];
      if (cible) cible.focus();
      return;
    }
    jeton.value = "";
    o.surSucces();
  });
  const focus = () => (et.adresses.length ? (o.nsActuel ? jeton : ns) : url).focus();
  return {noeud: formEl, focus, oublierJeton: () => { jeton.value = ""; }};
}

function afficherConnexion() {
  clearTimeout(E.sondage);
  const app = vider(document.getElementById("app"));
  const f = formulaireVault({dansDialogue: false,
    surSucces: async () => { await rafraichirEtat(); afficherPrincipal(); },
    surAnnuler: () => quitter(false),
    surManuelle: E.etat.manuelle_sans_vault === false ? null
      : () => dialogueManuelle({surSucces: async () => { await rafraichirEtat(); afficherPrincipal(); }})});
  app.append(el("div", {class: "ecran-connexion"}, el("div", {class: "carte connexion"}, f.noeud)));
  setTimeout(f.focus, 0);
}

function changerJeton() {
  const dl = dialogue(_t("DBaaS Explorer - connexion à Vault"), {classe: "moyen"});
  const f = formulaireVault({dansDialogue: true, message: _t("Saisissez un nouveau jeton."), nsActuel: E.etat.vault.ns_depart,
    vault: E.etat.vault, surAnnuler: () => dl.fermer(),
    surSucces: async () => {
      dl.fermer();
      await rafraichirEtat();
      E.finVu = false;
      E.versionInv = -1;
      vueEnsemble();
      sonder();
    }});
  dl.corps.append(f.noeud);
  dl.bas.remove();
  dl.d.addEventListener("close", f.oublierJeton);
  dl.ouvrir();
  setTimeout(f.focus, 0);
}

function connexionVault() {
  const dl = dialogue(_t("DBaaS Explorer - connexion à Vault"), {classe: "moyen"});
  const f = formulaireVault({dansDialogue: true, message: _t("Les onglets déjà ouverts restent ouverts."),
    surAnnuler: () => dl.fermer(),
    surSucces: async () => { dl.fermer(); await rafraichirEtat(); afficherPrincipal(); }});
  dl.corps.append(f.noeud);
  dl.bas.remove();
  dl.d.addEventListener("close", f.oublierJeton);
  dl.ouvrir();
  setTimeout(f.focus, 0);
}

/* ======================================================================
   Écran principal
   ====================================================================== */

const TEXTE_SANS_VAULT = _t("Sans Vault : connexions manuelles seulement (rien n'est enregistré)");

function menuPrincipal(b) {
  const r = b.getBoundingClientRect();
  menu(r.right - 240, r.bottom + 2, (E.etat.connecte ? [
    {libelle: _t("Changer de jeton…"), action: changerJeton},
    {libelle: _t("Ajouter un namespace…"), action: dialogueNamespace},
  ] : [{libelle: _t("Se connecter à Vault…"), action: connexionVault}]).concat([
    "-",
    {libelle: _t("Syntaxe des requêtes"), action: () => afficherAide("syntaxe")},
    {libelle: _t("Pilotes et paramètres…"), action: dialogueParametres},
    {libelle: _t("À propos de DBaaS Explorer"), action: () => afficherAide("a_propos")},
    "-",
    {libelle: LANGUE === "fr" ? "English" : "Français", action: () => changerLangue(LANGUE === "fr" ? "en" : "fr")},
  ]).concat(E.etat.partage ? [] : ["-", {libelle: _t("Quitter (arrêter l'outil)"), action: () => quitter(true)}]));
}

function vueSansVault() {
  Fiche.base = null;
  vider(Fiche.pane).append(
    el("div", {class: "titre-fiche", text: _t("Connexions manuelles, sans Vault")}),
    el("div", {class: "sous-titre", text: _t("Adresse, compte et mot de passe tapés à la main : rien n'est enregistré.")}),
    el("p", {class: "discret aide", text: _t("Le journal d'audit inscrit chaque connexion et chaque requête avec le compte de la base et l'adresse de votre poste, faute d'identité Vault. Connectez-vous à Vault pour voir l'inventaire des bases : les onglets ouverts restent ouverts.")}),
    el("div", {class: "rangee"}, bouton(_t("Connexion manuelle…"), {accent: true, onclick: () => dialogueManuelle()}),
       bouton(_t("Se connecter à Vault…"), {onclick: () => connexionVault()})));
}

function afficherPrincipal() {
  const et = E.etat;
  const sansVault = !et.connecte;
  const anciens = new Map(Onglets.ui), courant = Onglets.courant;
  const app = vider(document.getElementById("app"));
  E.lblVault = el("div", {class: "discret entete-vault", text: sansVault ? TEXTE_SANS_VAULT : (et.entete || "")});
  const btnMenu = bouton("", {classe: "btn-icone", icone: ["menu", "c-texte2"], infobulle: _t("Menu")});
  btnMenu.addEventListener("click", () => menuPrincipal(btnMenu));
  const entete = el("header", {class: "entete"},
    et.icone ? el("img", {class: "logo", src: "icone.png", alt: ""}) : null,
    el("div", {class: "titres"}, el("div", {class: "section", text: "DBaaS Explorer"}), E.lblVault),
    el("span", {class: "espaceur"}),
    bouton(_t("Connexion manuelle…"), {infobulle: _t("Base qui n'est pas dans l'inventaire : adresse et compte tapés à la main, rien n'est enregistré"),
                                    onclick: () => dialogueManuelle()}),
    sansVault ? bouton(_t("Se connecter à Vault…"), {icone: ["cle", "c-texte2"], onclick: () => connexionVault()})
              : bouton(_t("Analyser"), {icone: ["actualiser", "c-texte2"], infobulle: _t("Relire Vault (F5)"), onclick: () => lancerAnalyse()}),
    bouton(_t("Paramètres"), {icone: ["parametres", "c-texte2"], onclick: () => dialogueParametres()}),
    bouton(_t("Déconnexion"), {icone: ["deconnexion", "c-texte2"], onclick: () => deconnecter()}),
    btnMenu);
  const gauche = sansVault
    ? el("div", {class: "gauche"}, el("div", {class: "panneau-inventaire sans-vault"},
        el("div", {class: "section", text: _t("Pas de connexion à Vault")}),
        el("p", {class: "discret", text: _t("L'inventaire des bases apparaît après la connexion à Vault. Les onglets ouverts restent ouverts.")}),
        el("div", {class: "rangee"}, bouton(_t("Se connecter à Vault…"), {accent: true, onclick: () => connexionVault()})),
        el("div", {class: "rangee"}, bouton(_t("Connexion manuelle…"), {onclick: () => dialogueManuelle()}))))
    : el("div", {class: "gauche"}, construireInventaire(),
        el("div", {class: "rangee"}, bouton(_t("Ajouter un namespace…"), {plat: true,
          infobulle: _t("Autre namespace de ce Vault, ou d'un autre Vault (chemin complet à saisir)"), onclick: () => dialogueNamespace()})));
  if (sansVault) Inv.recherche = null;
  Onglets.barre = el("div", {class: "onglets-barre", role: "tablist"});
  Onglets.contenu = el("div", {class: "onglets-contenu"});
  Fiche.pane = el("div", {class: "fiche"});
  const droite = el("div", {class: "droite"}, Onglets.barre, Onglets.contenu);
  const pied = el("footer", {class: "statut"}, el("span", {id: "statut-texte"}),
                  el("span", {class: "discret", text: et.app.nom + " " + et.app.version + " · " + et.app.date}));
  app.append(entete, el("main", {class: "pile-h corps"}, gauche, poignee("h", gauche, 260), droite), pied);
  initialiserOnglets();
  E.inv = null;
  E.versionInv = -1;
  E.finVu = null;
  if (sansVault) vueSansVault(); else vueEnsemble();
  for (const o of et.onglets || []) {
    const ui = anciens.get(o.id);                // onglet déjà affiché : gardé tel quel (résultats compris)
    if (ui) {
      Onglets.ui.set(ui.id, ui);
      Onglets.barre.append(ui.tete);
      ui.pane.hidden = true;
      Onglets.contenu.append(ui.pane);
      ui.majEtat(o);
    } else ajouterOnglet(o, false);
  }
  const ids = (et.onglets || []).map(o => o.id);
  if (Onglets.ui.has(courant)) activerOnglet(courant);
  else if (sansVault && ids.length) activerOnglet(ids[ids.length - 1]);
  if (!sansVault) sonder();
}

async function deconnecter() {
  if (!(await terminerTransactions())) return;
  occupe(true);
  try {
    const d = await api("/api/deconnexion", {});
    if (d.erreur) { occupe(false); return avertir(d.erreur); }
  } catch (e) { occupe(false); return avertir(e.message); }
  occupe(false);
  E.manuelleRatee = null;
  Onglets.ui.clear();
  await rafraichirEtat();
  afficherConnexion();
}

async function quitter(demander) {
  if (demander && !(await question(_t("Arrêter DBaaS Explorer ?\nLes connexions ouvertes sont fermées et les comptes temporaires révoqués."), true))) return;
  if (!(await terminerTransactions())) return;
  try { await api("/api/quitter", {}); } catch (e) { /* déjà arrêté */ }
  clearTimeout(E.sondage);
  vider(document.getElementById("app")).append(el("div", {class: "ecran-connexion"}, el("div", {class: "carte connexion"},
    el("div", {class: "titre", text: _t("DBaaS Explorer est arrêté")}),
    el("p", {class: "discret", text: _t("Les connexions sont fermées et les comptes temporaires révoqués. Vous pouvez fermer cet onglet ; relancez l'outil pour l'utiliser à nouveau.")}))));
}

/* Raccourcis de la page */
document.addEventListener("keydown", ev => {
  if (ev.key === "Escape") fermerMenu();
  if (!document.querySelector("header.entete") || document.querySelector("dialog[open]")) return;
  const mod = ev.metaKey || ev.ctrlKey;
  const o = Onglets.ui.get(Onglets.courant);
  if (ev.key === "F5") { ev.preventDefault(); if (E.etat && E.etat.connecte) lancerAnalyse(); }
  else if (mod && !ev.shiftKey && !ev.altKey && (ev.key === "f" || ev.key === "F") && Inv.recherche) {
    ev.preventDefault();
    Inv.recherche.focus();
    Inv.recherche.select();
  } else if (mod && ev.key === "Enter" && !ev.defaultPrevented && o) { ev.preventDefault(); o.executer(ev.shiftKey); }
  else if (ev.altKey && ev.code === "KeyW" && o) { ev.preventDefault(); fermerOnglet(o.id); }
});

/* Durée restante des comptes temporaires */
setInterval(() => { for (const o of Onglets.ui.values()) o.majInfo(); }, 30000);

/* Signe de vie : sans nouvelles de la page, le serveur ferme la session (connexions, comptes temporaires). */
setInterval(() => { if (!sessionFermee && E.etat) api("/api/vivant", {}).catch(() => null); }, 60000);

async function demarrer() {
  let d;
  try { d = await api("/api/etat"); } catch (e) { d = {erreur: e.message}; }
  if (d.erreur) {
    vider(document.getElementById("app")).append(el("div", {class: "erreur-fatale", text: d.erreur}));
    return;
  }
  E.etat = d;
  if (d.connecte || (d.onglets && d.onglets.length)) afficherPrincipal(); else afficherConnexion();
}

demarrer();

})();
"""


# ----------------------------------------------------------------------
# Lancement
# ----------------------------------------------------------------------

def fichier_session():
    return os.path.join(dossier_config(), "session-web.json")


def ecrire_session(url):
    """Adresse de l'instance en cours, dans un fichier privé (600) : relancé alors qu'il tourne déjà, l'outil
    rouvre simplement le navigateur dessus."""
    try:
        os.makedirs(dossier_config(), mode=0o700, exist_ok=True)
        tmp = fichier_session() + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"url": url, "pid": os.getpid()}, f)
        os.replace(tmp, fichier_session())
    except OSError as e:
        sys.stderr.write(_t("Adresse de session non enregistrée : %s\n") % e)


def lire_session(port):
    try:
        if not fichier_ordinaire(fichier_session()):
            return ""
        with open(fichier_session(), "r", encoding="utf-8") as f:
            url = str(json.load(f).get("url") or "")
        if url.startswith("http://127.0.0.1:%d/" % port):
            return url
    except Exception:
        pass
    return ""


def effacer_session():
    try:
        with open(fichier_session(), "r", encoding="utf-8") as f:
            if json.load(f).get("pid") != os.getpid():
                return
        os.remove(fichier_session())
    except Exception:
        pass


def port_occupe(port):
    if not port:
        return False
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
    except OSError:
        return False
    s.close()
    return True


def ouvrir_navigateur(url):
    """Avant le verrou seulement : il interdit ensuite de lancer un programme."""
    try:
        if sys.platform == "darwin":
            subprocess.run(["/usr/bin/open", url], timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif sys.platform == "win32":
            os.startfile(url)
        else:
            prog = shutil.which("xdg-open")
            if prog:
                subprocess.Popen([prog, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except Exception as e:
        sys.stderr.write(_t("Navigateur non ouvert (%s) : ouvrez l'adresse ci-dessus.\n") % e)


def lire_arguments(args):
    """{port, navigateur, publiques, expiration}. Adresses publiques : --url-publique (répétable, ou séparées par des
    virgules), et la variable d'environnement DBAAS_URL_PUBLIQUE. Expiration : minutes sans signe de vie."""
    r = {"port": PORT_DEFAUT, "navigateur": True, "expiration": None,
         "publiques": [x for x in (os.environ.get("DBAAS_URL_PUBLIQUE") or "").split(",") if x.strip()]}
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--sans-navigateur", "--no-browser"):
            r["navigateur"] = False
            i += 1
            continue
        if "=" in a and a.startswith("--"):
            option, valeur = a.split("=", 1)
            i += 1
        elif a in ("--port", "--url-publique", "--expiration", "--langue") and i + 1 < len(args):
            option, valeur = a, args[i + 1]
            i += 2
        else:
            raise ValueError(_t("Argument inconnu : %s (voir --help)") % a)
        if option == "--url-publique":
            r["publiques"] += [x for x in valeur.split(",") if x.strip()]
        elif option == "--port":
            if not valeur.isdigit() or int(valeur) > 65535:
                raise ValueError(_t("Port invalide : %s") % valeur)
            r["port"] = int(valeur)
        elif option == "--langue":
            if valeur.strip().lower() not in LANGUES:
                raise ValueError(_t("Langue inconnue : %s (en ou fr)") % valeur)
        elif option == "--expiration":
            if not valeur.isdigit() or not 1 <= int(valeur) <= 7 * 24 * 60:
                raise ValueError(_t("Expiration invalide (minutes, de 1 à 10080) : %s") % valeur)
            r["expiration"] = int(valeur)
        else:
            raise ValueError(_t("Argument inconnu : %s (voir --help)") % a)
    r["publiques"] = [analyser_url_publique(x) for x in r["publiques"]]
    return r


def arret_demande(_signal, _cadre):
    raise KeyboardInterrupt                                  # SIGTERM (arrêt du service) : même fin que Ctrl+C


def main():
    try:
        args = lire_arguments(sys.argv[1:])
    except ValueError as e:
        sys.stderr.write("%s\n" % e)
        return 2
    URLS_PUBLIQUES[:] = args["publiques"]
    partage = bool(URLS_PUBLIQUES)                          # derrière un proxy : serveur partagé, multi-utilisateur
    port = args["port"]
    SERVEUR["partage"] = partage
    SERVEUR["expiration"] = 60 * (args["expiration"] or (30 if partage else 8 * 60))
    # Avant le verrou : certificats du trousseau Mac, proxy du système, pilotes des bases, port d'écoute.
    exporter_certificats_systeme()
    detecter_proxy()
    charger_pilotes()
    version_details()                                       # versions lues maintenant, pas après le verrou
    try:
        os.makedirs(dossier_certificats(), mode=0o700, exist_ok=True)   # cert/global.pem s'y dépose à la main
    except OSError as e:
        sys.stderr.write(_t("Dossier %s non créé : %s\n") % (chemin_court(dossier_certificats()), e))
    SERVEUR["config"] = Config()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)  # pas de journal des requêtes dans le terminal
    if port_occupe(port):
        url = lire_session(port)
        if url and not partage:
            print(_t("%s tourne déjà : %s (navigateur rouvert dessus)") % (APP_NAME, url))
            if args["navigateur"]:
                ouvrir_navigateur(url)
            return 0
        sys.stderr.write(_t("Le port %d est déjà pris%s : relancez avec --port N.\n")
                         % (port, _t(" (une instance tourne déjà ?)") if url else _t(" par un autre programme")))
        return 1
    try:
        srv = make_server("127.0.0.1", port, app, threaded=True)
    except (OSError, SystemExit) as e:
        sys.stderr.write(_t("Impossible d'écouter sur 127.0.0.1:%d (%s) : relancez avec --port N.\n") % (port, e))
        return 1
    SERVEUR["srv"], SERVEUR["port"] = srv, srv.server_port
    url = "http://127.0.0.1:%d/" % srv.server_port
    ecrire_session(url)
    if not fichier_ordinaire(chemin_css()):
        sys.stderr.write(_t("Attention : %s introuvable à côté du script, la page sera sans mise en forme.\n") % FICHIER_CSS)
    if partage:
        print(_t("%s %s, serveur partagé (une session par navigateur, fermée après %d min sans nouvelles) :")
              % (APP_NAME, VERSION, SERVEUR["expiration"] // 60))
        for u in URLS_PUBLIQUES:
            print("  %s" % u["base"])
        print(_t("Écoute locale pour le proxy : %s (Ctrl+C ou arrêt du service pour arrêter)") % url)
    else:
        print(_t("%s %s, local : %s\n(« Quitter » dans le menu ☰ de la page, ou Ctrl+C ici, pour arrêter.)")
              % (APP_NAME, VERSION, url))
    sys.stdout.flush()
    if args["navigateur"] and not partage:
        ouvrir_navigateur(url)
    for nom_signal in ("SIGTERM", "SIGBREAK"):            # SIGBREAK : Ctrl+Pause sous Windows, ou arrêt par NSSM
        try:
            signal.signal(getattr(signal, nom_signal), arret_demande)
        except (AttributeError, ValueError, OSError):
            pass
    threading.Thread(target=nettoyer_sessions, daemon=True).start()
    installer_verrou()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        fermer_toutes_sessions()                            # connexions fermées, comptes temporaires révoqués
        effacer_session()
        try:
            srv.server_close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
