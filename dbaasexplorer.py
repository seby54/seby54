#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DBaaS Explorer - inventaire des bases de données rangées dans HashiCorp Vault, connexion et requêtes.

Ce que fait l'outil :
  1. Connexion à Vault : adresse + namespace (obligatoire) + jeton (jeton en mémoire uniquement). Les
     adresses qui ont fonctionné au moins une fois sont retenues (liste déroulante) ; les namespaces
     ne le sont jamais : on les saisit à chaque lancement.
  2. Analyse du namespace saisi (et de ceux ajoutés à la main), sans jamais lister les autres :
     - moteurs « database » : configurations (chaîne de connexion), rôles statiques et dynamiques ;
     - moteurs KV (v1 et v2) : secrets qui décrivent une base (URL, JDBC, hôte/port, comptes).
  3. Fiche de chaque base : chaîne de connexion (mot de passe masqué), hôtes, comptes visibles. Les mots de
     passe des secrets KV ne sont pas gardés pendant l'analyse : ils sont relus dans Vault à l'usage.
  4. Connexion aux bases PostgreSQL, MongoDB, Elasticsearch, Oracle et SQL Server avec les comptes
     lus dans Vault (aucun mot de passe n'est demandé ni enregistré). Certificat d'autorité commun à
     toutes les bases : Paramètres › « Certificat des bases » (à défaut, dbaasexplorer.pem à côté du script) ;
     un certificat propre à une base se choisit dans sa fiche.
  5. Explorateur d'objets (bases, schémas, tables, vues, colonnes, collections, index) et éditeur
     de requêtes (SQL, commandes façon mongosh, requêtes façon Kibana Dev Tools).
     Lecture seule par défaut ; « Autoriser l'écriture » se coche onglet par onglet, avec confirmation.
     En écriture (SQL), chaque exécution est « tout ou rien » : en cas d'erreur, retour au point d'avant
     l'exécution, la transaction continue ; COMMIT par « Valider (COMMIT) » ou en tapant COMMIT seul.
  6. Journal d'audit dbaasexplorer.log (à côté du script, une ligne JSON par événement), avec l'identité
     Vault, le namespace et le compte de la base : connexions, type et tables de chaque requête (lecture
     comprise) et son issue, refus de la lecture seule, déverrouillage de l'écriture, COMMIT, ROLLBACK.
     Journal impossible à écrire : ni connexion, ni requête, ni déverrouillage.

Pilotes (dans le venv, sans droits administrateur) :
  ~/mac/explorer/venv/bin/pip install "psycopg[binary]" pymongo oracledb pymssql
Elasticsearch passe par http.client (bibliothèque standard), sans pilote.

Lancement :
  ~/mac/explorer/venv/bin/python ~/mac/explorer/dbaasexplorer.py
  python dbaasexplorer.py --version       version

Raccourcis : F5 relance l'analyse de Vault, Ctrl+F cherche dans l'inventaire, Ctrl+Entrée exécute
la sélection (ou le bloc sous le curseur), Ctrl+Maj+Entrée exécute tout, Ctrl+W ferme l'onglet.

Python 3.9+, PySide6-Essentials (QtCore, QtGui, QtWidgets), bibliothèque standard et les pilotes ci-dessus.
"""

APP_NAME = "DBaaS Explorer"
ORG_NAME = "explorateur-maison"
VERSION = "1.6"           # à augmenter à chaque modification
VERSION_DATE = "07/12/2026"

import base64
import csv
import datetime
import decimal
import hashlib
import http.client
import importlib
import json
import math
import os
import re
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


# ======================================================================
# Version, PySide6
# ======================================================================

def version_details():
    try:
        import PySide6
        pyside = PySide6.__version__
    except Exception:
        pyside = "absent"
    return "%s %s du %s\nPython %s\nPySide6 %s" % (
        APP_NAME, VERSION, VERSION_DATE, sys.version.split()[0], pyside)


def verifier_pyside():
    """Vérifie que PySide6 est présent et compatible avec ce Python."""
    try:
        import PySide6
    except ImportError:
        sys.stderr.write(
            "PySide6 est absent. Installez-le dans le venv :\n"
            "  ~/mac/explorer/venv/bin/pip install \"PySide6-Essentials<6.12\"\n")
        return False
    info = tuple(getattr(PySide6, "__version_info__", (0, 0))[:2])
    if sys.version_info < (3, 12) and info >= (6, 12):
        sys.stderr.write(
            "PySide6 %s plante avec Python %d.%d (« deallocating None »).\n"
            "Installez une version antérieure :\n"
            "  ~/mac/explorer/venv/bin/pip install \"PySide6-Essentials<6.12\"\n"
            % (PySide6.__version__, sys.version_info[0], sys.version_info[1]))
        return False
    return True


def ligne_de_commande_sans_qt():
    if "--version" in sys.argv[1:]:
        print("%s %s du %s" % (APP_NAME, VERSION, VERSION_DATE))
        return 0
    return None


# ======================================================================
# Verrou anti-exfiltration (audit hook, impossible à retirer)
# ======================================================================
# Les pilotes sont importés AVANT la pose du verrou : un module déjà chargé ne déclenche plus
# l'événement « import ». Aucune bibliothèque C ne peut plus être chargée ensuite (ctypes), ce que les
# pilotes ne font pas en se connectant (vérifié). Les connexions faites en Python (Vault, Elasticsearch, MongoDB, Oracle)
# ne vont que vers des hôtes autorisés à l'avance ; libpq (PostgreSQL) et FreeTDS (SQL Server)
# sont du code C que le verrou ne voit pas : ils ne reçoivent que l'hôte choisi dans l'inventaire (FreeTDS
# interroge aussi SQL Browser, UDP 1434, de ce même hôte pour une instance nommée donnée sans port).

_RESEAU = {"hotes": set(), "ips": set(), "refus": []}
_VERROU = {"pose": False}

_MODULES_INTERDITS = (
    "urllib.request", "requests", "httpx", "urllib3", "ftplib", "smtplib", "poplib", "imaplib",
    "telnetlib", "nntplib", "webbrowser", "multiprocessing", "xmlrpc",
    "socketserver", "http.server", "http.cookiejar", "PySide6.QtNetwork", "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick", "PySide6.QtWebSockets",
    "PySide6.QtWebChannel", "PySide6.QtRemoteObjects", "PySide6.QtHttpServer", "ctypes",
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
                raise RuntimeError("Verrou : import de %s interdit" % nom)
    elif evenement in _EVENEMENTS_INTERDITS:
        raise RuntimeError("Verrou : %s interdit" % evenement)
    elif evenement == "socket.getaddrinfo":
        hote, port = _cle_hote(args[0]), _port(args[1])
        if (hote, port) in _RESEAU["hotes"] or (hote, port) in _RESEAU["ips"]:
            return
        _noter_refus(hote, port)
        raise RuntimeError("Verrou : résolution de %s:%s non autorisée" % (hote, port))
    elif evenement == "socket.connect":
        adresse = args[1]
        if isinstance(adresse, tuple) and len(adresse) >= 2:
            if (_cle_hote(adresse[0]), _port(adresse[1])) in _RESEAU["ips"]:
                return
        raise RuntimeError("Verrou : connexion vers %r non autorisée" % (adresse,))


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

MOTEURS = ("postgres", "mongo", "elastic", "oracle", "mssql")
NOMS_MOTEURS = {"postgres": "PostgreSQL", "mongo": "MongoDB", "elastic": "Elasticsearch",
                "oracle": "Oracle", "mssql": "SQL Server", "inconnu": "Inconnu"}
SIGLES = {"postgres": "PG", "mongo": "MG", "elastic": "ES", "oracle": "OR", "mssql": "MS", "inconnu": "?"}
PORTS_DEFAUT = {"postgres": 5432, "mongo": 27017, "elastic": 9200, "oracle": 1521, "mssql": 1433}
PAQUETS_PIP = {"postgres": "\"psycopg[binary]\"", "mongo": "pymongo", "oracle": "oracledb", "mssql": "pymssql"}
COMMANDE_PIP = ("~/mac/explorer/venv/bin/pip install %s"
                % " ".join(PAQUETS_PIP[m] for m in ("postgres", "mongo", "oracle", "mssql")))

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
    PILOTES["elastic"] = {"module": True, "nom": "http.client (intégré)", "version": sys.version.split()[0],
                          "erreur": ""}


def pilote(moteur):
    return (PILOTES.get(moteur) or {}).get("module")


def message_pilote_absent(moteur):
    info = PILOTES.get(moteur) or {}
    return ("Pilote %s absent pour %s.\nInstallez-le dans le venv (sans droits administrateur) :\n"
            "  ~/mac/explorer/venv/bin/pip install %s\npuis relancez l'outil.\n\nDétail : %s"
            % (info.get("nom", "?"), NOMS_MOTEURS.get(moteur, moteur), PAQUETS_PIP.get(moteur, "?"),
               info.get("erreur", "")))


# ======================================================================
# Avant le verrou : certificats du trousseau Mac, proxy du système
# ======================================================================

_CERTS = {"pem": [], "fichiers": {}, "dossier": ""}
_PROXY_AUTO = {"url": "", "exclusions": []}


def exporter_certificats_mac():
    if sys.platform != "darwin":
        return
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
    _PROXY_AUTO["url"] = url
    _PROXY_AUTO["exclusions"] = exclusions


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
              "nomsTlsBases": {}, "certificatBases": ""}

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
            sys.stderr.write("Réglages non enregistrés : %s\n" % e)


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
                raise HttpError(0, "Certificat d'entreprise introuvable, ou pas un fichier ordinaire : %s\n"
                                   "Corrigez-le dans la fenêtre de connexion › Avancé." % chemin_court(ca))
            try:
                ctx.load_verify_locations(cafile=os.path.expanduser(ca))
            except Exception as e:
                raise HttpError(0, "Certificat d'entreprise illisible (%s) : %s" % (chemin_court(ca), e))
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
            for e in _PROXY_AUTO["exclusions"]:
                e = e.lower().strip()
                if e.startswith("*."):
                    e = e[1:]
                if e and (h == e.lstrip(".") or (e.startswith(".") and h.endswith(e))
                          or h.endswith("." + e)):
                    return None
            if h in ("localhost", "127.0.0.1", "::1"):
                return None
        return self._analyser_proxy(url)

    def requete(self, methode, url, entetes=None, corps=None, delai=30, sans_proxy=False, contexte=None,
                proxy_force=""):
        """proxy_force : « hote:port » imposé pour cette requête."""
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise HttpError(0, "Adresse invalide : %s" % url)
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
            raise HttpError(0, "Serveur introuvable : %s (%s)" % (proxy[0] if proxy else hote, e))
        try:
            conn.request(methode, chemin, body=corps, headers=entetes or {})
            rep = conn.getresponse()
            donnees = rep.read()
            return rep.status, {k.lower(): v for k, v in rep.getheaders()}, donnees
        except ssl.SSLCertVerificationError as e:
            raise HttpError(0, "Certificat du serveur refusé : %s\n"
                               "Indiquez le certificat de l'entreprise dans « Avancé »." % e.verify_message)
        except ssl.SSLError as e:
            raise HttpError(0, "Erreur TLS : %s" % e)
        except socket.timeout:
            raise HttpError(0, "Délai dépassé en attendant %s" % hote)
        except (OSError, http.client.HTTPException) as e:
            if proxy and "407" in str(e):
                raise HttpError(0, "Le proxy %s demande une authentification (407) : l'outil ne la gère pas "
                                   "(mot de passe jamais demandé). Essayez un autre proxy de l'entreprise." % proxy[0])
            if proxy and "Tunnel connection failed" in str(e):
                raise HttpError(0, "Le proxy %s refuse d'aller vers %s : %s" % (proxy[0], hote, e))
            raise HttpError(0, "Connexion impossible à %s : %s" % (hote, e))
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
        400: "Requête refusée par Vault (400)",
        403: "Accès refusé par Vault (403)",
        404: "Chemin introuvable dans Vault (404)",
        405: "Opération non permise par Vault (405)",
        412: "Vault n'est pas encore à jour (412), réessayez",
        429: "Trop de requêtes : Vault demande de patienter (429)",
        500: "Erreur interne de Vault (500)",
        502: "Vault injoignable derrière le relais (502)",
        503: "Vault est scellé ou indisponible (503)",
    }
    msg = textes.get(status) or ("Réponse inattendue de Vault (%d)" % status)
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
            raise HttpError(status, "Vault redirige vers une autre adresse (%d) : indiquez l'adresse du nœud "
                                    "actif ou du répartiteur." % status)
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
        return "sans limite"
    if s < 120:
        return "%d s" % s
    if s < 7200:
        return "%d min" % (s // 60)
    if s < 172800:
        return "%d h %02d" % (s // 3600, (s % 3600) // 60)
    return "%d jours" % (s // 86400)


# ======================================================================
# Inventaire : bases et comptes trouvés dans Vault
# ======================================================================

LIBELLES_ORIGINE = {
    "saisi": "Compte saisi à la main",
    "manuelle": "Connexion manuelle",
    "statique": "Rôle statique",
    "dynamique": "Rôle dynamique (compte temporaire)",
    "kv": "Secret KV",
    "chaine": "Dans la chaîne de connexion",
    "admin": "Compte racine de Vault",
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
            "postgresql+psycopg": "postgres", "postgresql+psycopg2": "postgres"}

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
    return ""


def moteur_du_plugin(plugin):
    p = (plugin or "").lower()
    if "mongodbatlas" in p:
        return "inconnu", "MongoDB Atlas (non pris en charge)"
    for cle, moteur in (("postgres", "postgres"), ("redshift", "postgres"), ("mongo", "mongo"),
                        ("elastic", "elastic"), ("opensearch", "elastic"), ("oracle", "oracle"),
                        ("mssql", "mssql"), ("sqlserver", "mssql")):
        if cle in p:
            return moteur, NOMS_MOTEURS[moteur]
    nom = re.sub(r"-database-plugin.*$", "", p) or "?"
    return "inconnu", "%s (non pris en charge)" % nom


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
        base.ca_source = "%s, champ%s « %s »" % (origine, "s" if len(champs) > 1 else "", " », « ".join(champs))


def lire_certificats_fichier(chemin):
    """Certificats publics d'un fichier .pem / .crt / .cer (PEM, DER, ou base64 d'un PEM).
    ValueError si le fichier n'en contient aucun."""
    chemin = os.path.expanduser(chemin)
    if not fichier_ordinaire(chemin):
        raise ValueError("Fichier de certificat introuvable, ou pas un fichier ordinaire : %s" % chemin_court(chemin))
    try:
        with open(chemin, "rb") as f:
            brut = f.read(2000000)
    except OSError as e:
        raise ValueError("Fichier de certificat illisible (%s) : %s" % (chemin_court(chemin), e.strerror or e))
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
        raise ValueError("Aucun certificat dans %s (formats acceptés : PEM, DER, base64)." % chemin_court(chemin))
    return "\n".join(pems) + "\n"


FICHIER_CERTIFICAT_COMMUN = "dbaasexplorer.pem"


def chemin_certificat_commun():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), FICHIER_CERTIFICAT_COMMUN)


def certificat_bases_utilise(reglages=None):
    """(chemin, origine) du certificat d'autorité commun à toutes les bases : celui choisi dans les
    Paramètres (« parametres »), sinon dbaasexplorer.pem à côté du script (« script »), sinon ("", "")."""
    choisi = str((reglages or {}).get("certificatBases") or "").strip()
    if choisi:
        return os.path.expanduser(choisi), "parametres"
    chemin = chemin_certificat_commun()
    if os.path.lexists(chemin):
        return chemin, "script"
    return "", ""


def certificat_commun(reglages=None):
    """Certificat(s) d'autorité commun(s) à toutes les bases (le même partout chez IBM Cloud Databases).
    "" s'il n'y en a pas ; ErreurOutil s'il est introuvable ou illisible."""
    chemin, origine = certificat_bases_utilise(reglages)
    if not chemin:
        return ""
    try:
        return lire_certificats_fichier(chemin)
    except ValueError as e:
        if origine == "parametres":
            raise ErreurOutil("%s\nParamètres › « Certificat des bases » : choisissez le certificat d'autorité des "
                              "bases (PEM), ou videz le champ." % e)
        raise ErreurOutil("%s\nRemplacez %s (à côté du script) par le certificat d'autorité des bases au format "
                          "PEM." % (e, FICHIER_CERTIFICAT_COMMUN))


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
    return ("Journal d'audit impossible à écrire : %s\n(%s)\n\nRien n'est lancé : chaque connexion, chaque requête "
            "(lecture comprise) et chaque déverrouillage de l'écriture doivent y être inscrits."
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
                raise ErreurOutil(_message_journal(chemin, "ce n'est pas un fichier ordinaire"))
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
            raise ErreurOutil("Identité Vault inconnue : l'écriture reste verrouillée.")
        try:
            info = vault.jeton()
        except Exception as e:
            raise ErreurOutil("Impossible de lire votre identité Vault (auth/token/lookup-self) :\n%s\n\nL'écriture "
                              "reste verrouillée : le journal d'audit doit dire qui l'autorise." % message_erreur(e))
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
        raise ErreurOutil("Vault ne donne ni identifiant ni nom pour ce jeton : l'écriture reste verrouillée "
                          "(le journal d'audit doit dire qui l'autorise).")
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
        details = "champ « %s »" % cle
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
                if tls:
                    a["options"]["tls"] = "true"
                analyses.append(a)
    if not analyses:
        return []
    comptes = comptes_du_secret(plat, ns, chemin)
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
                                        "dans « %s »" % a["cle"], cle_mdp=a["cle"] if a["mdp"] else "",
                                        lisible=bool(a["mdp"])))
        b.details = {"Secret": "%s%s" % (montage, chemin), "Champ de connexion": a["cle"],
                     "Champs du secret": ", ".join(sorted(plat.keys()))}
        appliquer_certificats(b, data, "secret Vault")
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
    if b.moteur == "elastic" and not b.url_es and url:
        b.url_es = url
    if b.moteur == "elastic" and b.url_es and not b.hotes:
        u = urllib.parse.urlsplit(b.url_es)
        b.hotes = [(u.hostname or "", u.port or 9200)]
    admin = details.get("username") or ""
    if admin and "{{" not in admin:
        b.ajouter_compte(Compte(admin, admin, "admin", ns, "", "utilisé par Vault pour gérer les comptes",
                                lisible=False))
    roles = cfg.get("allowed_roles") or []
    b.details = {"Configuration": "%sconfig/%s" % (montage, nom), "Plugin": cfg.get("plugin_name") or "?",
                 "Rôles autorisés": ", ".join(roles) if isinstance(roles, list) else str(roles),
                 "Vérification à l'enregistrement": "oui" if cfg.get("verify_connection", True) else "non"}
    appliquer_certificats(b, details, "configuration Vault")
    if b.moteur == "inconnu":
        b.notes.append("Moteur non pris en charge par l'outil : fiche seulement.")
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
        res.notes.append("%s : liste des configurations refusée." % montage)
    for nom in noms:
        try:
            cfg = (vault.lire("%sconfig/%s" % (montage, nom), ns).get("data")) or {}
        except HttpError as e:
            if e.status != 403:
                raise
            cfg = None
        b = base_depuis_config(ns, montage, nom, cfg)
        if cfg is None:
            b.notes.append("Configuration illisible (accès refusé) : chaîne de connexion inconnue.")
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
            b.notes.append("Configuration « %s » non listée : connue seulement par ses rôles." % db_name)
            bases[db_name] = b
            return b
        return None

    for genre, liste, creds in (("dynamique", "roles", "creds"), ("statique", "static-roles", "static-creds")):
        try:
            roles = vault.lister(montage + liste, ns)
        except HttpError as e:
            if e.status != 403:
                raise
            res.notes.append("%s : liste des %s refusée." % (montage, liste))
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
                res.notes.append("%s%s/%s : base inconnue." % (montage, liste, r))
                continue
            if genre == "statique":
                details = ("rotation : %s" % duree_lisible(d.get("rotation_period")) if d.get("rotation_period")
                           else "rotation planifiée" if d.get("rotation_schedule") else "")
                b.ajouter_compte(Compte(r, d.get("username", ""), "statique", ns, "%s%s/%s" % (montage, creds, r),
                                        details))
            else:
                details = "durée : %s" % duree_lisible(d.get("default_ttl")) if d.get("default_ttl") else ""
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
            res.notes.append("%s%s : liste refusée." % (montage, p))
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
            res.notes.append("Accès refusé : aucun moteur de secrets visible.")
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
        res.notes.append("Lecture des secrets KV arrêtée à %d secrets (réglable dans les paramètres)."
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
        raise ErreurOutil("Le secret %s%s ne contient plus de mot de passe pour %s (champ « %s »)."
                          % (montage, compte.chemin, compte.libelle(), compte.cle_mdp))
    return str(valeur)


def obtenir_identifiants(vault, compte):
    """(utilisateur, mot de passe, bail, durée) ; lit Vault si besoin. Le bail sert à révoquer
    un compte temporaire (rôle dynamique) à la fermeture de l'onglet."""
    if compte.origine in ("saisi", "manuelle"):
        raise ErreurOutil("Le mot de passe tapé à la main n'est plus en mémoire : relancez la connexion.")
    if compte.origine == "admin":
        raise ErreurOutil("Le mot de passe du compte racine est géré par Vault et n'est pas lisible.\n"
                          "Utilisez un rôle statique ou dynamique de cette base.")
    if compte.origine in ("kv", "chaine"):
        if not compte.a_mdp():
            raise ErreurOutil("Pas de mot de passe dans le secret %s pour %s." % (compte.chemin, compte.libelle()))
        return compte.utilisateur, relire_mdp_kv(vault, compte), "", 0
    r = vault.lire(compte.chemin, compte.ns)
    d = r.get("data") or {}
    util, mdp = d.get("username") or compte.utilisateur, d.get("password")
    if mdp is None:
        raise ErreurOutil("Vault n'a pas renvoyé de mot de passe pour %s." % compte.chemin)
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
        ErreurOutil.__init__(self, "Hôtes supplémentaires refusés par le verrou : %s\n(%s)"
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
            raise RefusLectureSeule("Lecture seule : « %s » refusé.\nCochez « Autoriser l'écriture » pour cet "
                                    "onglet si vous devez vraiment modifier la base." % mots[0].upper())
        interdits = sorted(set(mots) & MOTS_ECRITURE)
        if interdits:
            raise RefusLectureSeule("Lecture seule : « %s » refusé dans la requête.\nCochez « Autoriser "
                                    "l'écriture » pour cet onglet si vous devez vraiment modifier la base."
                                    % interdits[0].upper())
        for f in FONCTIONS_INTERDITES.get(dialecte, ()):
            if re.search(r"\b%s" % re.escape(f), code):
                raise RefusLectureSeule("Lecture seule : « %s » refusé (fonction qui agit sur le serveur)." % f)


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
            raise ErreurOutil("Date illisible : %s" % s)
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
        raise ErreurOutil("Syntaxe : %s (position %d)\n  …%s ⟨ici⟩ %s…" % (quoi, self.i + 1, avant, apres))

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
            self.erreur("« %s » attendu" % c)

    def ident(self):
        self.espaces()
        m = self._IDENT.match(self.t, self.i)
        if not m:
            self.erreur("nom attendu")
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
        self.erreur("chaîne non fermée")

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
        self.erreur("expression régulière non fermée")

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
        self.erreur("fonction inconnue : %s()" % nom)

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
                self.erreur("nombre attendu")
            self.i = m.end()
            texte = m.group(0)
            return float(texte) if any(x in texte for x in ".eE") else int(texte)
        if not c:
            self.erreur("valeur attendue")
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
        self.erreur("valeur inattendue : %s" % mot)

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
        lr.erreur("texte en trop après la valeur")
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
        raise ErreurOutil("Une commande commence par « db. » (ou show dbs, show collections, use <base>).\n"
                          "Exemples :\n  db.getCollection(\"clients\").find({ville: \"Lyon\"}).limit(20)\n"
                          "  db.clients.aggregate([{$group: {_id: \"$ville\", n: {$sum: 1}}}])\n"
                          "  db.clients.countDocuments({})")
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
                    lr.erreur("getCollection(\"nom\") attendu")
                noms_collection.append(args[0])
            else:
                appels.append((nom, args))
        else:
            if appels:
                lr.erreur("« ( » attendu après %s" % nom)
            noms_collection.append(nom)
    if not appels:
        raise ErreurOutil("Méthode attendue, par exemple .find({}) ou .countDocuments({}).")
    if not noms_collection:
        cmd.genre = "db"
        cmd.nom, cmd.args = appels[0]
        if cmd.nom not in MONGO_DB:
            raise ErreurOutil("Méthode de base inconnue : db.%s()" % cmd.nom)
        return cmd
    cmd.genre = "collection"
    cmd.collection = ".".join(noms_collection)
    cmd.op, cmd.args = appels[0]
    cmd.modifs = appels[1:]
    if cmd.op not in MONGO_LECTURE and cmd.op not in MONGO_ECRITURE:
        raise ErreurOutil("Méthode inconnue ou non prise en charge : %s()" % cmd.op)
    for nom, _a in cmd.modifs:
        if nom not in MONGO_MODIFS:
            raise ErreurOutil("Méthode chaînée non prise en charge : .%s()" % nom)
    return cmd


def verifier_mongo_lecture(cmd):
    if cmd.genre == "collection":
        if cmd.op in MONGO_ECRITURE:
            raise RefusLectureSeule("Lecture seule : %s() refusé.\nCochez « Autoriser l'écriture » pour cet onglet "
                                    "si vous devez vraiment modifier la base." % cmd.op)
        if cmd.op == "aggregate":
            texte = json.dumps(cmd.args, default=str)
            if '"$out"' in texte or '"$merge"' in texte:
                raise RefusLectureSeule("Lecture seule : $out et $merge écrivent dans une collection.")
    if cmd.genre == "db" and cmd.nom in ("runCommand", "adminCommand"):
        c = cmd.args[0] if cmd.args else None
        nom = (list(c.keys())[0] if isinstance(c, dict) and c else str(c or "")).lower()
        if nom not in MONGO_COMMANDES_LECTURE:
            raise RefusLectureSeule("Lecture seule : commande « %s » refusée." % nom)
        if nom == "aggregate" and ('"$out"' in json.dumps(c, default=str) or '"$merge"' in json.dumps(c, default=str)):
            raise RefusLectureSeule("Lecture seule : $out et $merge écrivent dans une collection.")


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
        raise ErreurOutil("Requête vide.")
    m = _RE_LIGNE_ES.match(lignes[0])
    if not m:
        raise ErreurOutil("La première ligne doit être « MÉTHODE chemin », par exemple :\n"
                          "  GET mon-index/_search\n  {\"query\": {\"match_all\": {}}}")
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
        return "0x" + b[:64].hex().upper() + ("…" if len(b) > 64 else "") + " (%d octets)" % len(b)
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(vers_json(v), ensure_ascii=False)
    nom = _nom_type(v)
    if nom == "ObjectId" or isinstance(v, IdObjet):
        return str(v)
    if hasattr(v, "read") and callable(v.read):
        try:
            return valeur_simple(v.read())
        except Exception as e:
            return "<illisible : %s>" % e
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
        colonnes = ["valeur"]
        lignes = [[valeur_simple(d)] for d in docs]
    else:
        lignes = [[valeur_simple(d.get(c)) if isinstance(d, dict) else None for c in colonnes] for d in docs]
    return Resultat(colonnes, lignes, message or "%d document(s)" % len(docs), tronque,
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
    return Resultat(["clé", "valeur"], lignes, message, False, json_joli(donnee), duree)


def resultats_es(rep, chemin, duree):
    """Mise en forme d'une réponse Elasticsearch : résultats, _cat, _sql, ou clé/valeur."""
    if isinstance(rep, list):
        if rep and all(isinstance(x, dict) for x in rep):
            return resultat_documents(rep, message="%d ligne(s)" % len(rep), duree=duree)
        return Resultat(["valeur"], [[valeur_simple(x)] for x in rep], "%d ligne(s)" % len(rep), False,
                        json_joli(rep), duree)
    if not isinstance(rep, dict):
        return Resultat(["réponse"], [[str(rep)]], "", False, str(rep), duree)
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
        r = resultat_documents(docs, message="%d affiché(s) sur %s trouvé(s) · %s ms côté serveur%s"
                               % (len(hits), total_txt, rep.get("took", "?"),
                                  " · agrégations dans l'onglet JSON" if rep.get("aggregations") else ""),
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
        return Resultat(cols, lignes, "%d ligne(s)" % len(lignes), bool(rep.get("cursor")), json_joli(rep), duree)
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
            self.identite_audit = identite_vault(vault)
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
            raise ErreurOutil("Identité Vault inconnue : la requête n'est pas lancée (le journal d'audit doit dire "
                              "qui la fait). Reconnectez-vous à Vault.")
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
        raise ErreurOutil("Ce pilote ne sait pas interrompre une requête en cours.")

    def valider(self):
        pass

    def annuler_transaction(self):
        pass

    def definir_ecriture(self, oui):
        self.ecriture = bool(oui)

    def exemple(self):
        return ""

    def certificats_base(self):
        """Certificats des bases : dbaasexplorer.pem à côté du script (commun à toutes), ceux trouvés dans
        Vault, plus le fichier choisi dans la fiche."""
        morceaux = [p for p in (certificat_commun(self.reglages), self.base.ca_pem) if p]
        manuel = (self.reglages.get("certificatsBases") or {}).get(self.base.cle_certificat()) or ""
        if manuel:
            try:
                morceaux.append(lire_certificats_fichier(manuel))
            except ValueError as e:
                raise ErreurOutil("%s\nChoisissez un autre fichier dans la fiche de la base "
                                  "(« Certificat de la base… »)." % e)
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
                raise ErreurOutil("Certificats d'autorité illisibles : %s" % e)
        return ctx

    def autoriser_hotes(self):
        for h, p in self.base.hotes:
            if h and p:
                try:
                    resoudre_autorise(h, p)
                except socket.gaierror as e:
                    raise ErreurOutil("Hôte introuvable : %s (%s)" % (h, e))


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
    lignes = ["", "Certificat TLS de la base :"]
    if nom_faux:
        lignes.append("le certificat présenté ne porte pas le nom « %s ». L'inventaire donne peut-être une adresse IP "
                      "ou un alias au lieu du nom inscrit dans le certificat." % hote)
    else:
        lignes.append("le certificat de %s est signé par une autorité que l'outil ne connaît pas (autorité propre "
                      "au service DBaaS, autorité interne, ou certificat autosigné)." % hote)
    chemin_commun, origine = certificat_bases_utilise(reglages)
    commun = bool(chemin_commun) and fichier_ordinaire(chemin_commun)
    if commun:
        lignes.append("Certificat des bases (%s), utilisé mais insuffisant." % (
            "Paramètres : " + chemin_court(chemin_commun) if origine == "parametres"
            else FICHIER_CERTIFICAT_COMMUN + " à côté du script"))
    if base.ca_pem:
        lignes.append("Autorité trouvée dans Vault (%s), utilisée mais insuffisante." % base.ca_source)
    if (reglages.get("certificatsBases") or {}).get(base.cle_certificat()):
        lignes.append("Certificat choisi pour cette base : %s, utilisé mais insuffisant."
                      % chemin_court(reglages["certificatsBases"][base.cle_certificat()]))
    lignes.append("")
    lignes.append("Que faire :")
    if not commun:
        lignes.append("  • Paramètres › « Certificat des bases » : choisissez le certificat d'autorité commun à "
                      "toutes les bases (PEM, celui d'IBM Cloud Databases) ;")
    if base.source == "manuel":
        lignes.append("  • fenêtre « Connexion manuelle » › Certificat : choisir l'autorité de cette base (.pem, .crt) ;")
    else:
        lignes.append("  • fiche de la base › « Certificat de la base… » : choisir le certificat d'autorité fourni par "
                      "le service (.pem, .crt ; IBM Cloud Databases : « ca_certificate_base64 » décodé) ;")
    lignes.append("  • ou, pour une autorité d'entreprise : fenêtre de connexion à Vault › Avancé › certificat ;")
    if base.moteur == "postgres":
        demande = sslmode_demande(base.options)
        if demande in ("require", "verify-ca") and reglages.get("verifierTlsBases", True):
            lignes.append("  • Vault demande seulement sslmode=%s ; l'outil le renforce en verify-full. Pour s'en tenir "
                          "à %s : Paramètres › décocher « Vérifier le certificat des bases »." % (demande, demande))
    return "\n".join(lignes)


def aide_connexion(base, texte):
    """Explication des échecs connus d'Oracle (mode thin) et de SQL Server ; "" sinon."""
    t = texte or ""
    lignes = []
    if base.moteur == "oracle":
        if "DPY-3001" in t:
            lignes.append("Le serveur Oracle exige son chiffrement natif (Native Network Encryption). Le pilote "
                          "oracledb en mode « thin » ne le connaît pas, et le mode « thick » (bibliothèque C) est "
                          "bloqué par le verrou. Demandez un accès TCPS (TLS) à la base.")
        if re.search(r"DPY-30(10|15)", t):
            lignes.append("Le compte utilise un ancien format de mot de passe Oracle (10G) que le mode thin refuse. "
                          "Le DBA doit renouveler le mot de passe du compte (format 11G/12C).")
        if re.search(r"ORA-12514|DPY-6001", t):
            lignes.append("Le listener ne connaît pas ce service : vérifiez le nom de service dans Vault.")
        if re.search(r"ORA-12505|DPY-6003", t):
            lignes.append("Le listener ne connaît pas ce SID : vérifiez le SID dans Vault (ou donnez un nom de "
                          "service).")
    elif base.moteur == "mssql":
        inst = base.options.get("instance")
        port = base.hotes[0][1] if base.hotes else 0
        if inst and not port and re.search(r"20009|Unable to connect", t, re.I):
            lignes.append("Instance nommée « %s » sans port : l'outil demande son port au service SQL Browser "
                          "(UDP 1434), souvent filtré. Faites ajouter le port dans Vault (hote\\%s,port ou "
                          "hote:port)." % (inst, inst))
        if mssql_chiffre(base.options) and re.search(r"20002|20017|connection failed", t, re.I):
            lignes.append("Le chiffrement est exigé (encrypt) : le serveur ne le propose peut-être pas, ou "
                          "n'accepte pas la version de TLS de pymssql.")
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
                raise ErreurOutil("Connexion fermée.")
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
            raise ErreurOutil("Rien à exécuter.")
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
                raise ErreurOutil("Identité Vault inconnue : rien n'est lancé. Reconnectez-vous à Vault.")
            if ctl[0] == "commit":
                self.valider()
                return [Resultat(message="COMMIT effectué : les modifications sont enregistrées.")]
            self.annuler_transaction()
            return [Resultat(message="ROLLBACK effectué : les modifications non validées sont annulées.")]
        self.journal("requete_refusee", sans_echec=True, types_requete=types, tables=tables, mode="ecriture",
                     raison="instruction de transaction")
        raise ErreurOutil("« %s » refusé : l'outil gère lui-même la transaction (retour au point d'avant "
                          "l'exécution en cas d'erreur, inscription au journal).\nUtilisez « Valider (COMMIT) » ou "
                          "« Annuler (ROLLBACK) », ou tapez COMMIT ou ROLLBACK seul."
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
                    "Rien de cette exécution n'est appliqué (retour au point d'avant l'exécution). "
                    + ("Les modifications précédentes restent en attente de « Valider (COMMIT) »."
                       if etat_avant else "Aucune modification en attente.")
                    + " L'écriture reste autorisée : corrigez et relancez.")
            except Exception:
                pass
        try:
            self.cnx.rollback()
        except Exception as e:
            self.en_transaction = False
            return "connexion_perdue", ("La connexion à la base semble perdue (%s) : les modifications non validées "
                                        "sont perdues. Fermez l'onglet et reconnectez-vous."
                                        % message_erreur(e).split("\n")[0][:120])
        self.en_transaction = False
        return "transaction_annulee", (
            "Le serveur a abandonné toute la transaction : ROLLBACK complet, les modifications non validées sont "
            "perdues%s. Une nouvelle transaction démarre ; l'écriture reste autorisée."
            % (" (sauf ce qu'une instruction DDL d'Oracle avait déjà validé)" if self.dialecte == "oracle" else ""))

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
                            texte = "Instruction %d/%d : %s" % (k + 1, len(instructions), texte)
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
                        resultats.append(Resultat(colonnes, lignes, "%d ligne(s)%s" % (
                            len(lignes), " (limite atteinte)" if tronque else ""), tronque,
                            duree=time.time() - t0))
                    else:
                        rc = getattr(cur, "rowcount", -1)
                        msg = ("%d ligne(s) concernée(s)" % rc) if rc is not None and rc >= 0 else "Instruction exécutée"
                        if ecriture and self.dialecte == "oracle" and est_ddl_oracle(s):
                            msg += " · Oracle a validé la transaction tout seul (COMMIT implicite du DDL)"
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
        noeuds.append(Noeud("Bases du serveur", "bases"))
        return noeuds

    def enfants(self, noeud):
        if noeud.genre == "bases":
            lignes = self._meta("SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1")
            return [Noeud(n, "base", (n,), "base courante" if n == self.base_courante else "", True) for (n,) in lignes]
        if noeud.genre == "schema":
            lignes = self._meta("SELECT c.relname, c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                "WHERE n.nspname = %(s)s AND c.relkind IN ('r','v','m','p','f') ORDER BY 1",
                                {"s": noeud.chemin[0]})
            return [Noeud(n, "vue" if k in ("v", "m") else "table", noeud.chemin + (n,),
                          {"v": "vue", "m": "vue matérialisée", "p": "partitionnée", "f": "externe"}.get(k, ""))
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
        return ("-- %s · lecture seule\nSELECT current_user AS compte, current_database() AS base, now() AS maintenant;\n" % self.version)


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
    raise ErreurOutil("Nom de schéma Oracle invalide : %s\nLettres, chiffres, _ $ # (ou un nom exact entre "
                      "guillemets)." % t[:60])


def descripteur_oracle(hotes, service="", sid="", tcps=False, delai=10):
    """Descripteur Oracle Net construit à la main : garde TCPS avec un SID (makedsn ne sait faire que TCP)
    et tous les hôtes (repli de l'un à l'autre). Les valeurs ne peuvent rien ajouter au descripteur."""
    if not hotes:
        raise ErreurOutil("Adresse de la base Oracle inconnue.")
    if not service and not sid:
        raise ErreurOutil("Ni service ni SID connu pour cette base Oracle.")
    for valeur in [h for h, _p in hotes] + [service, sid]:
        if valeur and not _RE_VALEUR_TNS.match(str(valeur)):
            raise ErreurOutil("Valeur refusée dans l'adresse Oracle : %r" % (valeur,))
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
                raise ErreurOutil("Schéma « %s » refusé par Oracle : %s" % (nom, message_erreur(e)))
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
        return ("Sur Oracle, %s valide la transaction tout seul (COMMIT implicite) : impossible à annuler ensuite "
                "avec « Annuler (ROLLBACK) ».%s\n\nExécuter quand même ?"
                % (", ".join(ddl), "\nLes modifications en attente seront validées en même temps."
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
        return [Noeud(n, "schema", (n,), "schéma courant" if n == self.schema else "") for n in noms]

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
                    noeuds.append(Noeud(n, "table", (proprio, cible), "synonyme → %s.%s" % (proprio, cible)))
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
        return ("-- %s · lecture seule\nSELECT USER AS compte, SYS_CONTEXT('USERENV','DB_NAME') AS base, SYSDATE AS maintenant FROM dual\n"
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
            raise ErreurOutil("Adresse du serveur SQL Server inconnue.")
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
                raise ErreurOutil("pymssql %s est trop ancien pour les options de cette base (chiffrement "
                                  "demandé par Vault).\nMettez-le à jour : ~/mac/explorer/venv/bin/pip install -U "
                                  "pymssql" % (PILOTES.get("mssql") or {}).get("version", ""))
            raise
        v = self._meta("SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(32)), DB_NAME()")[0]
        self.version = "SQL Server %s" % v[0]
        self.base_courante = v[1] or self.base_courante

    def interrompre(self):
        c = getattr(self.cnx, "_conn", None)
        if c is None or not hasattr(c, "cancel"):
            raise ErreurOutil("pymssql ne sait pas interrompre cette requête.")
        c.cancel()

    @staticmethod
    def guillemets(nom):
        return "[%s]" % str(nom).replace("]", "]]")

    def racines(self):
        lignes = self._meta("SELECT s.name FROM sys.schemas s WHERE s.schema_id IN (SELECT DISTINCT schema_id "
                            "FROM sys.objects WHERE type IN ('U','V')) ORDER BY 1")
        noeuds = [Noeud(n, "schema", (n,)) for (n,) in lignes]
        noeuds.append(Noeud("Bases du serveur", "bases"))
        return noeuds

    def enfants(self, noeud):
        if noeud.genre == "bases":
            lignes = self._meta("SELECT name FROM sys.databases WHERE HAS_DBACCESS(name) = 1 ORDER BY name")
            return [Noeud(n, "base", (n,), "base courante" if n == self.base_courante else "", True) for (n,) in lignes]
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
        return ("-- %s · lecture seule\nSELECT SUSER_SNAME() AS compte, DB_NAME() AS base, SYSDATETIME() AS maintenant;\n"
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
            return [Resultat(message="Base courante : %s" % cmd.nom)]
        with self.verrou:
            r = self._executer(cmd, limite)
        r.duree = time.time() - t0
        return [r]

    def racines(self):
        with self.verrou:
            noms = self._bases()
        return [Noeud(n, "base", (n,), "base courante" if n == self.base_courante else "") for n in noms]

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
        return ("// %s · lecture seule · base courante : %s\n// db.getCollection(\"nom\").find({champ: \"valeur\"}).limit(20)\n"
                "show collections\n" % (self.version, self.base_courante or "?"))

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
            raise ErreurOutil("Les adresses mongodb+srv:// demandent une résolution DNS que le verrou ne permet pas.\n"
                              "Demandez la liste des hôtes du cluster (mongodb://hote1:27017,hote2:27017/…).")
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
            raise ErreurOutil("db.%s() non pris en charge." % cmd.nom)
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
            return Resultat([str(a[0])], [[valeur_simple(v)] for v in valeurs[:limite]], "%d valeur(s)" % len(valeurs),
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
            return Resultat(message="1 document inséré (_id %s)" % r.inserted_id)
        if cmd.op == "insertMany":
            r = coll.insert_many(a[0])
            return Resultat(message="%d document(s) inséré(s)" % len(r.inserted_ids))
        if cmd.op in ("updateOne", "updateMany", "replaceOne"):
            fn = {"updateOne": coll.update_one, "updateMany": coll.update_many, "replaceOne": coll.replace_one}[cmd.op]
            opts = a[2] if len(a) > 2 and isinstance(a[2], dict) else {}
            r = fn(a[0], a[1], upsert=bool(opts.get("upsert")))
            return Resultat(message="%d trouvé(s), %d modifié(s)%s" % (r.matched_count, r.modified_count,
                                                                       ", 1 créé" if r.upserted_id else ""))
        if cmd.op in ("deleteOne", "deleteMany"):
            r = (coll.delete_one if cmd.op == "deleteOne" else coll.delete_many)(a[0] if a else {})
            return Resultat(message="%d document(s) supprimé(s)" % r.deleted_count)
        if cmd.op == "createIndex":
            nom = coll.create_index(list(a[0].items()))
            return Resultat(message="Index créé : %s" % nom)
        raise ErreurOutil("%s() n'est pas pris en charge par l'outil." % cmd.op)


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
            noeuds.append(Noeud(nom, "index", (nom,), "%s · %s doc · %s" % (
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
        return ("# %s · lecture seule\nGET _cluster/health\n\nGET _cat/indices?v&s=index\n" % self.version)

    def executer(self, texte, limite):
        methode, chemin, corps, ndjson = analyser_requete_es(texte)
        types, tables = [type_requete_es(methode, chemin)], tables_es(chemin)

        def verifier():
            if not es_est_lecture(methode, chemin):
                raise RefusLectureSeule("Lecture seule : %s %s refusé.\nCochez « Autoriser l'écriture » pour cet "
                                        "onglet si vous devez vraiment modifier le cluster." % (methode, chemin))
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
            raise ErreurOutil("Adresse Elasticsearch inconnue pour cette base.")
        u = urllib.parse.urlsplit(self.base.url_es)
        if u.scheme == "http" and not self.reglages.get("_http_ok"):
            raise ErreurOutil("L'adresse est en http : le mot de passe circulerait en clair.")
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
            textes = {401: "Identifiants refusés (401)", 403: "Droits insuffisants (403)", 404: "Introuvable (404)"}
            raise ErreurOutil("%s%s" % (textes.get(status, "Erreur %d" % status), ("\n" + raison) if raison else ""))
        return rep


def connecteur_pour(base, utilisateur, mdp, reglages, net):
    classes = {"postgres": ConnecteurPostgres, "oracle": ConnecteurOracle, "mssql": ConnecteurMssql,
               "mongo": ConnecteurMongo, "elastic": ConnecteurElastic}
    cls = classes.get(base.moteur)
    if cls is None:
        raise ErreurOutil("Moteur non pris en charge : %s" % base.libelle_moteur)
    if not base.hotes and not base.url_es:
        raise ErreurOutil("Adresse de la base inconnue (configuration illisible dans Vault).")
    return cls(base, utilisateur, mdp, reglages, net)


# ======================================================================
# Qt (après la vérification de PySide6)
# ======================================================================

if __name__ == "__main__":
    _code_cli = ligne_de_commande_sans_qt()
    if _code_cli is not None:
        sys.exit(_code_cli)
    if not verifier_pyside():
        sys.exit(1)

from PySide6.QtCore import (QAbstractTableModel, QModelIndex, QObject, QPointF, QRectF, QRunnable, Qt,
                            QThreadPool, QTimer, QUrl, Signal, Slot)
from PySide6.QtGui import (QAction, QBrush, QColor, QDesktopServices, QFont, QFontDatabase, QFontMetrics, QIcon,
                           QImageReader, QKeySequence,
                           QPainter, QPainterPath, QPalette, QPen, QPixmap, QPolygonF, QShortcut,
                           QSyntaxHighlighter, QTextCharFormat, QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QFileDialog,
                               QFormLayout, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel,
                               QLineEdit, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy,
                               QSpinBox, QSplitter, QTabWidget, QTableView, QToolButton, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)


# ----------------------------------------------------------------------
# Thème clair Windows 11
# ----------------------------------------------------------------------

C = {
    "fond": "#f3f3f3", "surface": "#ffffff", "surface2": "#f9f9f9", "bord": "#e5e5e5", "bordfort": "#d1d1d1",
    "texte": "#1b1b1b", "texte2": "#5d5d5d", "texte3": "#8a8a8a", "accent": "#0067c0", "accentsurvol": "#1975c5",
    "accentpresse": "#3183ca", "accentclair": "#e8f1fb", "selection": "#dbe9f7", "survol": "#ececec",
    "ok": "#0f7b0f", "err": "#c42b1c", "ambre": "#9d5d00", "gris": "#6e6e6e",
    "errfond": "#fdf0ef", "errbord": "#f1bbb5", "okfond": "#eef7ee", "okbord": "#b7dcb7",
    "jaunefond": "#fff8e6", "null": "#a0a0a0",
}

COULEURS_MOTEURS = {"postgres": "#336791", "mongo": "#2f8a4a", "elastic": "#00838f", "oracle": "#c74634",
                    "mssql": "#6a3fa0", "inconnu": "#8a8a8a"}

STYLESHEET = """
QMainWindow, QDialog { background: @fond; }
QWidget { color: @texte; font-size: 13px; }
QLabel#titre { font-size: 20px; font-weight: 600; }
QLabel#titreFiche { font-size: 18px; font-weight: 600; }
QLabel#sousTitre { color: @texte2; }
QLabel#section { font-size: 14px; font-weight: 600; margin-top: 6px; }
QLabel#discret { color: @texte3; font-size: 12px; }
QLabel#badgeDemo { background: @ambre; color: white; border-radius: 4px; padding: 2px 8px; font-weight: 600; }
QLabel#badgeLecture { background: @okfond; border: 1px solid @okbord; color: @ok; border-radius: 4px;
              padding: 2px 8px; font-weight: 600; }
QLabel#badgeEcriture { background: @err; color: white; border-radius: 4px; padding: 2px 8px; font-weight: 600; }
QLabel#bandeauEcriture { background: @errfond; border: 1px solid @errbord; border-radius: 6px; padding: 6px 10px;
              color: @err; font-weight: 600; }
QLabel#erreur { color: @err; }
QLabel#boiteErreur { background: @errfond; border: 1px solid @errbord; border-radius: 6px; padding: 8px; color: @err; }
QLabel#bandeau { background: @jaunefond; border: 1px solid #f0d8a0; border-radius: 6px; padding: 8px; }
QLabel#valeur { background: @surface; border: 1px solid @bord; border-radius: 4px; padding: 4px 6px; }
QFrame#carte { background: @surface; border: 1px solid @bord; border-radius: 8px; }
QFrame#entete { background: @surface; border-bottom: 1px solid @bord; }
QPushButton { background: @surface; border: 1px solid @bordfort; border-bottom-color: #c4c4c4;
              border-radius: 4px; padding: 5px 12px; min-height: 18px; }
QPushButton:hover { background: @surface2; }
QPushButton:pressed { background: @survol; color: @texte2; }
QPushButton:disabled { color: @texte3; background: @surface2; border-color: @bord; }
QPushButton[accent="true"] { background: @accent; color: white; border: 1px solid #005ba1; }
QPushButton[accent="true"]:hover { background: @accentsurvol; }
QPushButton[accent="true"]:pressed { background: @accentpresse; }
QPushButton[accent="true"]:disabled { background: #a9c6e3; border-color: #a9c6e3; color: white; }
QPushButton[plat="true"] { background: transparent; border: none; color: @accent; padding: 4px 6px; }
QPushButton[plat="true"]:hover { background: @survol; }
QPushButton[danger="true"] { color: @err; border-color: @errbord; }
QCheckBox#ecriture:checked { color: @err; font-weight: 600; }
QLineEdit, QComboBox, QPlainTextEdit, QSpinBox { background: @surface; border: 1px solid @bordfort;
              border-bottom: 1px solid #8a8a8a; border-radius: 4px; padding: 4px 6px;
              selection-background-color: @accent; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-bottom: 2px solid @accent; }
QPlainTextEdit#editeur { border-radius: 6px; border: 1px solid @bord; padding: 4px; }
QTreeWidget, QTableView { background: @surface; border: 1px solid @bord; border-radius: 6px;
              alternate-background-color: #fafafa; outline: none; gridline-color: @bord;
              selection-background-color: @selection; selection-color: @texte; }
QTreeWidget::item { padding: 3px 2px; }
QTreeWidget::item:hover { background: @survol; }
QTreeWidget::item:selected { background: @selection; color: @texte; }
QHeaderView::section { background: @surface; border: none; border-bottom: 1px solid @bord;
              border-right: 1px solid @bord; padding: 5px 6px; font-weight: 600; color: @texte2; }
QTabWidget::pane { border: 1px solid @bord; border-radius: 6px; background: @surface; top: -1px; }
QTabBar::tab { background: transparent; padding: 6px 14px; border: none; color: @texte2; }
QTabBar::tab:selected { color: @texte; border-bottom: 2px solid @accent; font-weight: 600; }
QTabBar::tab:hover { color: @texte; }
QStatusBar { background: @fond; color: @texte2; border-top: 1px solid @bord; }
QMenuBar { background: @fond; }
QMenu { background: @surface; border: 1px solid @bord; padding: 4px; }
QMenu::item { padding: 5px 24px 5px 12px; border-radius: 4px; }
QMenu::item:selected { background: @survol; color: @texte; }
QSplitter::handle { background: @fond; }
QToolTip { background: @surface; color: @texte; border: 1px solid @bord; padding: 4px; }
QScrollArea { border: none; background: transparent; }
"""


def _feuille_de_style():
    return re.sub(r"@([a-z0-9]+)", lambda m: C.get(m.group(1), m.group(0)), STYLESHEET)


def apply_theme(app):
    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(C["fond"]))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(C["texte"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(C["surface"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor("#fafafa"))
    pal.setColor(QPalette.ColorRole.Text, QColor(C["texte"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(C["surface"]))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(C["texte"]))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(C["accent"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(C["surface"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(C["texte"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(C["texte3"]))
    pal.setColor(QPalette.ColorRole.Link, QColor(C["accent"]))
    app.setPalette(pal)
    police = app.font()
    if sys.platform == "darwin":
        police.setPointSize(13)
    app.setFont(police)
    app.setStyleSheet(_feuille_de_style())


def police_mono(taille=None):
    f = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    f.setPointSize(taille or (12 if sys.platform == "darwin" else 10))
    return f


def bouton(texte, accent=False, plat=False, infobulle="", danger=False):
    b = QPushButton(texte)
    if accent:
        b.setProperty("accent", True)
    if plat:
        b.setProperty("plat", True)
    if danger:
        b.setProperty("danger", True)
    if infobulle:
        b.setToolTip(infobulle)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    return b


def etiquette(texte="", nom="", selectionnable=False):
    l = QLabel(texte)
    if nom:
        l.setObjectName(nom)
    l.setTextFormat(Qt.TextFormat.PlainText)
    if selectionnable:
        l.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return l


def _boite(icone_boite, parent, titre, texte, boutons=QMessageBox.StandardButton.Ok,
           defaut=QMessageBox.StandardButton.NoButton):
    """Même usage que QMessageBox.warning / question…, mais toujours en texte brut : un nom de base, de compte ou
    d'hôte venu de Vault ou d'un serveur ne peut pas être pris pour du HTML."""
    b = QMessageBox(icone_boite, titre, str(texte), boutons, parent)
    b.setTextFormat(Qt.TextFormat.PlainText)
    if defaut != QMessageBox.StandardButton.NoButton:
        b.setDefaultButton(defaut)
    b.exec()
    clic = b.clickedButton()
    return b.standardButton(clic) if clic is not None else QMessageBox.StandardButton.NoButton


def boite_avertir(parent, titre, texte, boutons=QMessageBox.StandardButton.Ok,
                  defaut=QMessageBox.StandardButton.NoButton):
    return _boite(QMessageBox.Icon.Warning, parent, titre, texte, boutons, defaut)


def boite_info(parent, titre, texte, boutons=QMessageBox.StandardButton.Ok,
               defaut=QMessageBox.StandardButton.NoButton):
    return _boite(QMessageBox.Icon.Information, parent, titre, texte, boutons, defaut)


def boite_question(parent, titre, texte,
                   boutons=QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                   defaut=QMessageBox.StandardButton.NoButton):
    return _boite(QMessageBox.Icon.Question, parent, titre, texte, boutons, defaut)


def copier_texte(texte, secret=False):
    """Copie dans le presse-papiers ; un secret est effacé au bout de 30 s s'il n'a pas changé."""
    pp = QApplication.clipboard()
    pp.setText(texte)
    if secret:
        QTimer.singleShot(30000, lambda: pp.clear() if pp.text() == texte else None)


# ----------------------------------------------------------------------
# Icônes des outils : une seule source, le dossier « icones » du dépôt (les mêmes images que
# les raccourcis). Le programme ne dessine aucune icône d'application.
# ----------------------------------------------------------------------

ICONES_OUTILS = {
    "explorateur": "icone-winexplorer.png",
    "annoteur": "icone-annoteur.png",
    "barre": "icone-winbarre.png",
    "blocnotes": "icone-blocnotespro.png",
    "terminal": "icone-terminal.png",
    "paas": "icone-paasexplorer.png",
    "dbaas": "icone-dbaasexplorer.png",
}
_ICONES_CHARGEES = {}


def fichier_icone(outil):
    """Image d'un outil : dans le dossier « icones » rangé à côté du script, sinon à côté du script ;
    "" si elle n'y est pas."""
    nom = ICONES_OUTILS.get(outil, "")
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "icones", nom), os.path.join(here, nom)):
        if nom and os.path.isfile(path):
            return path
    return ""


def icone_outil(outil):
    """Icône d'un outil, à toutes les tailles. Sans le fichier : icône vide (le système met la sienne)."""
    icon = _ICONES_CHARGEES.get(outil)
    if icon is None:
        icon = QIcon()
        path = fichier_icone(outil)
        if path:
            reader = QImageReader(path, b"png")
            reader.setAutoDetectImageFormat(False)
            image = reader.read()
            if not image.isNull():
                for px in (16, 24, 32, 48, 64, 128, 256, 512):
                    icon.addPixmap(QPixmap.fromImage(image.scaled(
                        px, px, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)))
        _ICONES_CHARGEES[outil] = icon
    return icon


def icone_ou_rien(outil):
    """Pour un menu : l'icône de l'outil, ou None si son fichier manque."""
    icon = icone_outil(outil)
    return None if icon.isNull() else icon


def logo_outil(taille):
    """Logo de l'outil (son image du dossier « icones ») ; rien du tout si l'image manque."""
    logo = QLabel()
    icon = icone_ou_rien("dbaas")
    if icon is None:
        logo.hide()
    else:
        logo.setPixmap(icon.pixmap(taille, taille))
    return logo


# ----------------------------------------------------------------------
# Icônes dessinées en QPainter des boutons et des objets (aucune image, aucun logo, jamais l'icône de
# l'application)
# ----------------------------------------------------------------------

_CACHE_ICONES = {}


def _cylindre(p, s, x, y, w, h):
    e = h * 0.22
    chemin = QPainterPath()
    chemin.moveTo(s * x, s * (y + e / 2))
    chemin.lineTo(s * x, s * (y + h - e / 2))
    chemin.arcTo(QRectF(s * x, s * (y + h - e), s * w, s * e), 180, 180)
    chemin.lineTo(s * (x + w), s * (y + e / 2))
    p.drawPath(chemin)
    p.drawEllipse(QRectF(s * x, s * y, s * w, s * e))


def icone(nom, couleur=None, taille=20):
    cle = (nom, couleur, taille)
    if cle in _CACHE_ICONES:
        return _CACHE_ICONES[cle]
    ratio = 2
    pm = QPixmap(taille * ratio, taille * ratio)
    pm.setDevicePixelRatio(ratio)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    col = QColor(couleur or C["texte2"])
    s = float(taille)
    stylo = QPen(col, 1.5)
    stylo.setCapStyle(Qt.PenCapStyle.RoundCap)
    stylo.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(stylo)
    if nom == "base":
        _cylindre(p, s, 0.2, 0.12, 0.6, 0.76)
    elif nom == "ns":
        chemin = QPainterPath()
        chemin.moveTo(s * 0.1, s * 0.25)
        chemin.lineTo(s * 0.4, s * 0.25)
        chemin.lineTo(s * 0.5, s * 0.35)
        chemin.lineTo(s * 0.9, s * 0.35)
        chemin.lineTo(s * 0.9, s * 0.8)
        chemin.lineTo(s * 0.1, s * 0.8)
        chemin.closeSubpath()
        p.drawPath(chemin)
    elif nom == "compte":
        p.drawEllipse(QPointF(s * 0.5, s * 0.34), s * 0.16, s * 0.16)
        chemin = QPainterPath()
        chemin.moveTo(s * 0.18, s * 0.88)
        chemin.cubicTo(s * 0.2, s * 0.56, s * 0.8, s * 0.56, s * 0.82, s * 0.88)
        p.drawPath(chemin)
    elif nom == "cle":
        p.drawEllipse(QPointF(s * 0.32, s * 0.5), s * 0.16, s * 0.16)
        p.drawLine(QPointF(s * 0.48, s * 0.5), QPointF(s * 0.9, s * 0.5))
        p.drawLine(QPointF(s * 0.78, s * 0.5), QPointF(s * 0.78, s * 0.66))
        p.drawLine(QPointF(s * 0.66, s * 0.5), QPointF(s * 0.66, s * 0.62))
    elif nom == "sablier":
        p.drawLine(QPointF(s * 0.25, s * 0.15), QPointF(s * 0.75, s * 0.15))
        p.drawLine(QPointF(s * 0.25, s * 0.85), QPointF(s * 0.75, s * 0.85))
        p.drawLine(QPointF(s * 0.3, s * 0.15), QPointF(s * 0.7, s * 0.85))
        p.drawLine(QPointF(s * 0.7, s * 0.15), QPointF(s * 0.3, s * 0.85))
    elif nom == "interdit":
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.34, s * 0.34)
        p.drawLine(QPointF(s * 0.26, s * 0.74), QPointF(s * 0.74, s * 0.26))
    elif nom in ("table", "vue"):
        p.drawRoundedRect(QRectF(s * 0.14, s * 0.2, s * 0.72, s * 0.6), 2, 2)
        p.drawLine(QPointF(s * 0.14, s * 0.4), QPointF(s * 0.86, s * 0.4))
        p.drawLine(QPointF(s * 0.14, s * 0.6), QPointF(s * 0.86, s * 0.6))
        p.drawLine(QPointF(s * 0.4, s * 0.2), QPointF(s * 0.4, s * 0.8))
        if nom == "vue":
            p.setBrush(col)
            p.drawEllipse(QPointF(s * 0.78, s * 0.76), s * 0.1, s * 0.1)
    elif nom == "schema":
        p.drawRoundedRect(QRectF(s * 0.12, s * 0.18, s * 0.34, s * 0.26), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.54, s * 0.56, s * 0.34, s * 0.26), 2, 2)
        p.drawLine(QPointF(s * 0.29, s * 0.44), QPointF(s * 0.29, s * 0.69))
        p.drawLine(QPointF(s * 0.29, s * 0.69), QPointF(s * 0.54, s * 0.69))
    elif nom == "colonne":
        p.drawRoundedRect(QRectF(s * 0.36, s * 0.14, s * 0.28, s * 0.72), 2, 2)
        p.drawLine(QPointF(s * 0.36, s * 0.38), QPointF(s * 0.64, s * 0.38))
    elif nom == "collection":
        for k in range(3):
            p.drawRoundedRect(QRectF(s * (0.16 + k * 0.08), s * (0.18 + k * 0.16), s * 0.56, s * 0.36), 2, 2)
    elif nom in ("index", "alias"):
        p.drawEllipse(QPointF(s * 0.42, s * 0.42), s * 0.24, s * 0.24)
        p.drawLine(QPointF(s * 0.6, s * 0.6), QPointF(s * 0.86, s * 0.86))
    elif nom == "champ":
        p.setBrush(col)
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.12, s * 0.12)
    elif nom == "bases":
        _cylindre(p, s, 0.1, 0.18, 0.42, 0.6)
        _cylindre(p, s, 0.48, 0.28, 0.42, 0.6)
    elif nom == "executer":
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(col)
        p.drawPolygon(QPolygonF([QPointF(s * 0.28, s * 0.16), QPointF(s * 0.84, s * 0.5), QPointF(s * 0.28, s * 0.84)]))
    elif nom == "stop":
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(col)
        p.drawRoundedRect(QRectF(s * 0.24, s * 0.24, s * 0.52, s * 0.52), 2, 2)
    elif nom == "actualiser":
        p.drawArc(QRectF(s * 0.2, s * 0.2, s * 0.6, s * 0.6), 40 * 16, 290 * 16)
        p.setBrush(col)
        p.drawPolygon(QPolygonF([QPointF(s * 0.83, s * 0.12), QPointF(s * 0.85, s * 0.42), QPointF(s * 0.57, s * 0.33)]))
    elif nom == "copier":
        p.drawRoundedRect(QRectF(s * 0.32, s * 0.12, s * 0.5, s * 0.56), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.32, s * 0.5, s * 0.56), 2, 2)
    elif nom == "deconnexion":
        p.drawLine(QPointF(s * 0.5, s * 0.12), QPointF(s * 0.5, s * 0.48))
        p.drawArc(QRectF(s * 0.18, s * 0.2, s * 0.64, s * 0.64), 120 * 16, 300 * 16)
    elif nom == "parametres":
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.14, s * 0.14)
        for k in range(8):
            a = k * math.pi / 4
            p.drawLine(QPointF(s * (0.5 + 0.24 * math.cos(a)), s * (0.5 + 0.24 * math.sin(a))),
                       QPointF(s * (0.5 + 0.36 * math.cos(a)), s * (0.5 + 0.36 * math.sin(a))))
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.26, s * 0.26)
    elif nom in ("cadenas", "cadenas_ouvert"):
        p.drawRoundedRect(QRectF(s * 0.22, s * 0.45, s * 0.56, s * 0.42), 2, 2)
        if nom == "cadenas":
            p.drawArc(QRectF(s * 0.32, s * 0.14, s * 0.36, s * 0.5), 0, 180 * 16)
            p.drawLine(QPointF(s * 0.32, s * 0.39), QPointF(s * 0.32, s * 0.45))
            p.drawLine(QPointF(s * 0.68, s * 0.39), QPointF(s * 0.68, s * 0.45))
        else:
            p.drawArc(QRectF(s * 0.5, s * 0.1, s * 0.36, s * 0.5), 0, 180 * 16)
            p.drawLine(QPointF(s * 0.5, s * 0.35), QPointF(s * 0.5, s * 0.45))
    elif nom == "oeil":
        chemin = QPainterPath()
        chemin.moveTo(s * 0.08, s * 0.5)
        chemin.quadTo(s * 0.5, s * 0.05, s * 0.92, s * 0.5)
        chemin.quadTo(s * 0.5, s * 0.95, s * 0.08, s * 0.5)
        p.drawPath(chemin)
        p.setBrush(col)
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.11, s * 0.11)
    elif nom == "info":
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.36, s * 0.36)
        p.drawLine(QPointF(s * 0.5, s * 0.45), QPointF(s * 0.5, s * 0.7))
        p.setBrush(col)
        p.drawEllipse(QPointF(s * 0.5, s * 0.32), s * 0.03, s * 0.03)
    p.end()
    ic = QIcon(pm)
    _CACHE_ICONES[cle] = ic
    return ic


def icone_moteur(moteur, taille=20):
    """Petite pastille colorée avec le sigle du moteur (dessinée, pas un logo)."""
    cle = ("moteur", moteur, taille)
    if cle in _CACHE_ICONES:
        return _CACHE_ICONES[cle]
    ratio = 2
    pm = QPixmap(taille * ratio, taille * ratio)
    pm.setDevicePixelRatio(ratio)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(COULEURS_MOTEURS.get(moteur, COULEURS_MOTEURS["inconnu"])))
    p.drawRoundedRect(QRectF(1, 1, taille - 2, taille - 2), taille * 0.24, taille * 0.24)
    f = QFont()
    f.setBold(True)
    f.setPixelSize(max(7, int(taille * 0.42)))
    p.setFont(f)
    p.setPen(QColor("white"))
    p.drawText(QRectF(0, 0, taille, taille), int(Qt.AlignmentFlag.AlignCenter), SIGLES.get(moteur, "?"))
    p.end()
    ic = QIcon(pm)
    _CACHE_ICONES[cle] = ic
    return ic


# ----------------------------------------------------------------------
# Tâches de fond (le réseau ne bloque jamais l'interface)
# ----------------------------------------------------------------------

class _Relais(QObject):
    fini = Signal(object, object)

    def __init__(self, ok, erreur):
        QObject.__init__(self)
        self._ok = ok
        self._erreur = erreur
        self.fini.connect(self._terminer)

    @Slot(object, object)
    def _terminer(self, resultat, err):
        _RELAIS_ACTIFS.discard(self)
        try:
            if err is None:
                self._ok(resultat)
            elif self._erreur is not None:
                self._erreur(err)
        except RuntimeError as e:
            if "deleted" not in str(e):
                raise
        self.deleteLater()


class _Tache(QRunnable):
    def __init__(self, fonction, relais):
        QRunnable.__init__(self)
        self.fonction = fonction
        self.relais = relais
        self.setAutoDelete(True)

    def run(self):
        try:
            res, err = self.fonction(), None
        except Exception as e:
            if not isinstance(e, (HttpError, ErreurOutil)):
                traceback.print_exc()
            res, err = None, e
        try:
            self.relais.fini.emit(res, err)
        except RuntimeError:
            pass


_RELAIS_ACTIFS = set()


def lancer(fonction, ok, erreur=None):
    """Exécute fonction() dans un fil de fond ; ok(résultat) ou erreur(exception) dans le fil principal."""
    relais = _Relais(ok, erreur)
    _RELAIS_ACTIFS.add(relais)
    QThreadPool.globalInstance().start(_Tache(fonction, relais))


# ----------------------------------------------------------------------
# Coloration : JSON, SQL, commandes mongosh, requêtes Elasticsearch
# ----------------------------------------------------------------------

def _format(couleur, gras=False, italique=False):
    f = QTextCharFormat()
    f.setForeground(QColor(couleur))
    if gras:
        f.setFontWeight(QFont.Weight.DemiBold)
    if italique:
        f.setFontItalic(True)
    return f


class SurligneurJson(QSyntaxHighlighter):
    def __init__(self, document):
        QSyntaxHighlighter.__init__(self, document)
        self.regles = [
            (re.compile(r"-?\b\d+(\.\d+)?([eE][+-]?\d+)?\b"), _format("#9d5d00")),
            (re.compile(r"\b(true|false|null)\b"), _format("#8a2da5")),
            (re.compile(r'"(?:[^"\\]|\\.)*"'), _format("#107c10")),
            (re.compile(r'"(?:[^"\\]|\\.)*"(?=\s*:)'), _format("#0050a0", True)),
        ]

    def highlightBlock(self, texte):
        for regex, f in self.regles:
            for m in regex.finditer(texte):
                self.setFormat(m.start(), m.end() - m.start(), f)


MOTS_SQL = ("select from where and or not in is null like ilike between join inner left right full outer cross on "
            "group by order having limit offset fetch first next rows only top distinct as case when then else end "
            "union all intersect except exists insert into values update set delete merge create alter drop table "
            "view index schema database grant revoke truncate with recursive asc desc count sum avg min max "
            "begin commit rollback declare exec execute call returning over partition window nulls true false "
            "show explain analyze describe use go cast coalesce nvl dual sysdate current_date current_timestamp")


class SurligneurRequete(QSyntaxHighlighter):
    def __init__(self, document, langage):
        QSyntaxHighlighter.__init__(self, document)
        self.langage = langage
        self.f_cle = _format("#0050a0", True)
        self.f_chaine = _format("#107c10")
        self.f_nombre = _format("#9d5d00")
        self.f_comm = _format("#8a8a8a", italique=True)
        self.f_methode = _format("#8a2da5", True)
        self.mots = re.compile(r"\b(%s)\b" % "|".join(MOTS_SQL.split()), re.I)

    def highlightBlock(self, texte):
        if self.langage == "sql":
            for m in self.mots.finditer(texte):
                self.setFormat(m.start(), m.end() - m.start(), self.f_cle)
        elif self.langage == "mongo":
            for m in re.finditer(r"\b(db|show|use)\b|\.(\w+)\s*(?=\()", texte):
                self.setFormat(m.start(), m.end() - m.start(), self.f_methode)
            for m in re.finditer(r"\$\w+", texte):
                self.setFormat(m.start(), m.end() - m.start(), self.f_cle)
        else:
            m = _RE_LIGNE_ES.match(texte)
            if m:
                self.setFormat(m.start(1), len(m.group(1)), self.f_methode)
                self.setFormat(m.start(2), len(m.group(2)), self.f_cle)
            for m in re.finditer(r'"(?:[^"\\]|\\.)*"(?=\s*:)', texte):
                self.setFormat(m.start(), m.end() - m.start(), self.f_cle)
        for m in re.finditer(r"-?\b\d+(\.\d+)?\b", texte):
            self.setFormat(m.start(), m.end() - m.start(), self.f_nombre)
        for m in re.finditer(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"(?!\s*:)", texte):
            if self.langage == "sql" and m.group(0).startswith('"'):
                continue
            self.setFormat(m.start(), m.end() - m.start(), self.f_chaine)
        motif = r"--.*$" if self.langage == "sql" else (r"//.*$" if self.langage == "mongo" else r"^\s*#.*$")
        for m in re.finditer(motif, texte):
            self.setFormat(m.start(), m.end() - m.start(), self.f_comm)


def zone_texte(texte, json_ok=True, retour=True):
    z = QPlainTextEdit()
    z.setReadOnly(True)
    z.setFont(police_mono())
    z.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth if retour else QPlainTextEdit.LineWrapMode.NoWrap)
    z.setPlainText(texte)
    if json_ok:
        z._surligneur = SurligneurJson(z.document())
    return z


class EditeurRequete(QPlainTextEdit):
    def __init__(self, langage):
        QPlainTextEdit.__init__(self)
        self.setObjectName("editeur")
        self.setFont(police_mono())
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setTabStopDistance(QFontMetrics(self.font()).horizontalAdvance(" ") * 4)
        self._surligneur = SurligneurRequete(self.document(), langage)
        self.setPlaceholderText({"sql": "SELECT …   (Ctrl+Entrée exécute la sélection ou le bloc sous le curseur)",
                                 "mongo": "db.getCollection(\"nom\").find({})   (Ctrl+Entrée)",
                                 "es": "GET index/_search\n{ \"query\": { \"match_all\": {} } }   (Ctrl+Entrée)"
                                 }.get(langage, ""))

    def keyPressEvent(self, ev):
        if ev.key() == Qt.Key.Key_Tab and not ev.modifiers():
            self.insertPlainText("    ")
            return
        if ev.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not ev.modifiers():
            bloc = self.textCursor().block().text()
            retrait = re.match(r"^\s*", bloc).group(0)
            QPlainTextEdit.keyPressEvent(self, ev)
            if retrait:
                self.insertPlainText(retrait)
            return
        QPlainTextEdit.keyPressEvent(self, ev)


# ----------------------------------------------------------------------
# Grille de résultats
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


class ModeleResultat(QAbstractTableModel):
    def __init__(self, resultat):
        QAbstractTableModel.__init__(self)
        self.colonnes = resultat.colonnes
        self.lignes = list(resultat.lignes)

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.lignes)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.colonnes)

    def valeur(self, index):
        ligne = self.lignes[index.row()]
        return ligne[index.column()] if index.column() < len(ligne) else None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        v = self.valeur(index)
        if role == Qt.ItemDataRole.DisplayRole:
            t = texte_cellule(v)
            t = t.replace("\n", " ↵ ")
            return t if len(t) <= 300 else t[:300] + "…"
        if role == Qt.ItemDataRole.ToolTipRole:
            t = texte_cellule(v)
            return t[:3000] if len(t) > 40 else None
        if role == Qt.ItemDataRole.ForegroundRole and v is None:
            return QBrush(QColor(C["null"]))
        if role == Qt.ItemDataRole.FontRole and v is None:
            f = QFont()
            f.setItalic(True)
            return f
        if (role == Qt.ItemDataRole.TextAlignmentRole and isinstance(v, (int, float, decimal.Decimal))
                and not isinstance(v, bool)):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return self.colonnes[section] if section < len(self.colonnes) else ""
        return str(section + 1)

    def sort(self, colonne, ordre=Qt.SortOrder.AscendingOrder):
        def cle(l):
            v = l[colonne] if colonne < len(l) else None
            if v is None:
                return (0, 0)
            if isinstance(v, bool):
                return (1, int(v))
            if isinstance(v, (int, float, decimal.Decimal)):
                return (1, float(v))
            return (2, str(v).lower())
        self.layoutAboutToBeChanged.emit()
        try:
            self.lignes.sort(key=cle, reverse=(ordre == Qt.SortOrder.DescendingOrder))
        except TypeError:
            pass
        self.layoutChanged.emit()


class DialogueValeur(QDialog):
    def __init__(self, titre, valeur, parent=None):
        QDialog.__init__(self, parent)
        self.setWindowTitle(titre)
        self.resize(720, 480)
        lay = QVBoxLayout(self)
        texte = texte_cellule(valeur)
        est_json = False
        if isinstance(valeur, str) and valeur[:1] in "{[":
            try:
                texte = json.dumps(json.loads(valeur), indent=2, ensure_ascii=False)
                est_json = True
            except ValueError:
                pass
        lay.addWidget(zone_texte(texte, est_json))
        bas = QHBoxLayout()
        bas.addWidget(etiquette("%d caractères" % len(texte), "discret"))
        bas.addStretch(1)
        b = bouton("Copier")
        b.clicked.connect(lambda: copier_texte(texte))
        bas.addWidget(b)
        f = bouton("Fermer", accent=True)
        f.clicked.connect(self.accept)
        bas.addWidget(f)
        lay.addLayout(bas)


class GrilleResultat(QTableView):
    def __init__(self, resultat, config):
        QTableView.__init__(self)
        self.config = config
        self.modele = ModeleResultat(resultat)
        self.setModel(self.modele)
        self.setAlternatingRowColors(True)
        self.setSortingEnabled(True)
        self.horizontalHeader().setSortIndicatorShown(True)
        self.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.verticalHeader().setDefaultSectionSize(24)
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setWordWrap(False)
        fm = QFontMetrics(self.font())
        for c, nom in enumerate(self.modele.colonnes):
            largeur = fm.horizontalAdvance(nom) + 34
            for l in self.modele.lignes[:60]:
                if c < len(l):
                    largeur = max(largeur, fm.horizontalAdvance(texte_cellule(l[c])[:60]) + 18)
            self.setColumnWidth(c, min(largeur, 360))
        self.doubleClicked.connect(self._voir)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        QShortcut(QKeySequence.StandardKey.Copy, self, activated=lambda: self.copier(False))

    def _voir(self, index):
        if index.isValid():
            DialogueValeur(self.modele.colonnes[index.column()], self.modele.valeur(index), self).exec()

    def _selection(self):
        index = self.selectionModel().selectedIndexes()
        if not index:
            return [], []
        lignes = sorted({i.row() for i in index})
        cols = sorted({i.column() for i in index})
        return lignes, cols

    def copier(self, entetes):
        lignes, cols = self._selection()
        if not lignes:
            return
        sortie = []
        if entetes:
            sortie.append("\t".join(self.modele.colonnes[c] for c in cols))
        choisis = {(i.row(), i.column()) for i in self.selectionModel().selectedIndexes()}
        for l in lignes:
            sortie.append("\t".join(texte_cellule(self.modele.lignes[l][c]).replace("\t", " ").replace("\n", " ")
                                    if (l, c) in choisis else "" for c in cols))
        copier_texte("\n".join(sortie))

    def exporter_csv(self):
        nom, _f = QFileDialog.getSaveFileName(self, "Exporter en CSV", os.path.join(os.path.expanduser("~"),
                                              "resultat.csv"), "CSV (*.csv);;Tous les fichiers (*)")
        if not nom:
            return
        if os.path.exists(nom) and not fichier_ordinaire(nom):
            boite_avertir(self, APP_NAME, "%s n'est pas un fichier ordinaire : rien n'a été exporté."
                                % chemin_court(nom))
            return
        sep = self.config.get("separateur") or ";"
        sep = "\t" if sep == "tab" else sep
        try:
            with open(nom, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f, delimiter=sep)
                w.writerow(self.modele.colonnes)
                for l in self.modele.lignes:
                    w.writerow(["" if v is None else texte_cellule(v) for v in l])
        except Exception as e:
            boite_avertir(self, APP_NAME, "Export impossible : %s" % e)
            return
        boite_info(self, APP_NAME, "%d ligne(s) exportée(s) dans %s" % (len(self.modele.lignes),
                                                                                 chemin_court(nom)))

    def _menu(self, pos):
        m = QMenu(self)
        index = self.indexAt(pos)
        a = m.addAction("Copier")
        a.triggered.connect(lambda: self.copier(False))
        a = m.addAction("Copier avec les en-têtes")
        a.triggered.connect(lambda: self.copier(True))
        if index.isValid():
            a = m.addAction("Voir la valeur…")
            a.triggered.connect(lambda: self._voir(index))
        m.addSeparator()
        a = m.addAction("Exporter en CSV…")
        a.triggered.connect(self.exporter_csv)
        m.exec(self.viewport().mapToGlobal(pos))


class VueResultats(QWidget):
    def __init__(self, config):
        QWidget.__init__(self)
        self.config = config
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)
        self.onglets = QTabWidget()
        self.onglets.setDocumentMode(True)
        lay.addWidget(self.onglets, 1)
        bas = QHBoxLayout()
        self.etat = etiquette("", "discret")
        bas.addWidget(self.etat, 1)
        self.btn_csv = bouton("Exporter en CSV…", plat=True)
        self.btn_csv.clicked.connect(self._exporter)
        self.btn_csv.setEnabled(False)
        bas.addWidget(self.btn_csv)
        lay.addLayout(bas)
        self.messages = QPlainTextEdit()
        self.messages.setReadOnly(True)
        self.messages.setFont(police_mono())
        self.messages.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.erreur = QLabel()
        self.erreur.setObjectName("boiteErreur")
        self.erreur.setTextFormat(Qt.TextFormat.PlainText)
        self.erreur.setWordWrap(True)
        self.erreur.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.erreur.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.grilles = []
        self._reconstruire([])

    def _journal(self, texte):
        self.messages.appendPlainText("[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), texte))

    def _reconstruire(self, widgets):
        while self.onglets.count():
            w = self.onglets.widget(0)
            self.onglets.removeTab(0)
            if w is not self.messages and w is not self.erreur:
                w.hide()
                w.deleteLater()
        for w, titre in widgets:
            self.onglets.addTab(w, titre)
        self.onglets.addTab(self.messages, "Messages")

    def occupe(self, texte):
        self.etat.setText(texte)

    def afficher(self, resultats, duree):
        self.grilles = []
        widgets = []
        json_texte = ""
        nb_grilles = sum(1 for r in resultats if r.colonnes)
        for k, r in enumerate(resultats):
            if r.colonnes:
                g = GrilleResultat(r, self.config)
                self.grilles.append(g)
                widgets.append((g, "Résultat" if nb_grilles == 1 else "Résultat %d" % len(self.grilles)))
            if r.json_texte:
                json_texte = r.json_texte
            self._journal(("%s · %.2f s" % (r.message, r.duree)) if r.message else "OK · %.2f s" % r.duree)
        if json_texte:
            widgets.append((zone_texte(json_texte if len(json_texte) < 3000000 else json_texte[:3000000] + "\n…",
                                       True, False), "JSON"))
        self._reconstruire(widgets)
        self.onglets.setCurrentIndex(0)
        dernier = [r for r in resultats if r.colonnes]
        if dernier:
            r = dernier[-1]
            self.etat.setText("%d ligne(s)%s · %.2f s%s" % (len(r.lignes), " — limite atteinte, d'autres lignes "
                                                            "existent" if r.tronque else "", duree,
                                                            (" · " + r.message) if r.message and "ligne" not in r.message
                                                            else ""))
        else:
            self.etat.setText(" · ".join(r.message for r in resultats if r.message) + " · %.2f s" % duree)
        self.btn_csv.setEnabled(bool(self.grilles))

    def afficher_erreur(self, message):
        self._journal("ERREUR : " + message)
        self.grilles = []
        self.erreur.setText(message)
        self._reconstruire([(self.erreur, "Erreur")])
        self.onglets.setCurrentIndex(0)
        self.etat.setText("Erreur")
        self.btn_csv.setEnabled(False)

    def _exporter(self):
        k = self.onglets.currentIndex()
        w = self.onglets.widget(k)
        if isinstance(w, GrilleResultat):
            w.exporter_csv()
        elif self.grilles:
            self.grilles[-1].exporter_csv()


# ======================================================================
# Onglet de connexion : explorateur d'objets, éditeur, résultats
# ======================================================================

ROLE_NOEUD = Qt.ItemDataRole.UserRole + 1
ROLE_CHARGE = Qt.ItemDataRole.UserRole + 2
ICONES_NOEUDS = {"schema": "schema", "table": "table", "vue": "vue", "colonne": "colonne", "bases": "bases",
                 "base": "base", "collection": "collection", "champ": "champ", "index": "index", "alias": "alias"}
MAX_HISTORIQUE = 40


class OngletConnexion(QWidget):
    titreChange = Signal()

    def __init__(self, fen, base, compte, connecteur, bail="", duree=0):
        QWidget.__init__(self)
        self.fen = fen
        self.config = fen.config
        self.base = base
        self.compte = compte
        self.conn = connecteur
        self.bail = bail
        self.bail_ns = compte.ns
        self.ouvert_le = time.time()
        self.duree = duree
        self.occupe = False
        self.historique = []
        langage = connecteur.langage
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 4)
        lay.setSpacing(6)

        barre = QHBoxLayout()
        barre.setSpacing(6)
        self.btn_exec = bouton("Exécuter", accent=True, infobulle="Sélection, ou bloc sous le curseur (Ctrl+Entrée)")
        self.btn_exec.setIcon(icone("executer", "white", 14))
        self.btn_exec.clicked.connect(lambda: self.executer(False))
        barre.addWidget(self.btn_exec)
        self.btn_tout = bouton("Tout exécuter", infobulle="Tout le contenu de l'éditeur (Ctrl+Maj+Entrée)")
        self.btn_tout.clicked.connect(lambda: self.executer(True))
        barre.addWidget(self.btn_tout)
        self.btn_stop = bouton("Arrêter", infobulle="Interrompre la requête en cours")
        self.btn_stop.setIcon(icone("stop", C["err"], 14))
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.interrompre)
        barre.addWidget(self.btn_stop)
        self.btn_hist = bouton("Historique")
        self.btn_hist.clicked.connect(self._menu_historique)
        barre.addWidget(self.btn_hist)
        barre.addSpacing(12)
        self.badge = etiquette("LECTURE SEULE", "badgeLecture")
        barre.addWidget(self.badge)
        self.chk_ecriture = QCheckBox("Autoriser l'écriture")
        self.chk_ecriture.setObjectName("ecriture")
        self.chk_ecriture.setToolTip("Lecture seule par défaut. Cocher demande une confirmation et ne vaut que pour "
                                     "cet onglet.")
        self.chk_ecriture.clicked.connect(self._basculer_ecriture)
        barre.addWidget(self.chk_ecriture)
        self.btn_valider = bouton("Valider (COMMIT)")
        self.btn_valider.clicked.connect(self.valider)
        self.btn_annuler = bouton("Annuler (ROLLBACK)", danger=True)
        self.btn_annuler.clicked.connect(self.annuler_transaction)
        barre.addWidget(self.btn_valider)
        barre.addWidget(self.btn_annuler)
        self.info = etiquette("", "discret")
        self.info.setMinimumWidth(40)
        self.info.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.info.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        barre.addWidget(self.info, 1)
        lay.addLayout(barre)

        self.bandeau = etiquette("", "bandeauEcriture")
        self.bandeau.setWordWrap(True)
        self.bandeau.hide()
        lay.addWidget(self.bandeau)

        sep = QSplitter(Qt.Orientation.Horizontal)
        gauche = QWidget()
        gl = QVBoxLayout(gauche)
        gl.setContentsMargins(0, 0, 0, 0)
        gl.setSpacing(4)
        haut_g = QHBoxLayout()
        haut_g.addWidget(etiquette("Objets", "section"))
        haut_g.addStretch(1)
        ract = QToolButton()
        ract.setIcon(icone("actualiser", C["texte2"], 16))
        ract.setToolTip("Recharger les objets")
        ract.setAutoRaise(True)
        ract.clicked.connect(self.charger_racines)
        haut_g.addWidget(ract)
        gl.addLayout(haut_g)
        self.objets = QTreeWidget()
        self.objets.setHeaderLabels(["Nom", "Détail"])
        self.objets.setColumnWidth(0, 210)
        self.objets.setUniformRowHeights(True)
        self.objets.itemExpanded.connect(self._deplier)
        self.objets.itemDoubleClicked.connect(self._double_clic)
        self.objets.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.objets.customContextMenuRequested.connect(self._menu_objets)
        gl.addWidget(self.objets, 1)
        sep.addWidget(gauche)

        droite = QSplitter(Qt.Orientation.Vertical)
        self.editeur = EditeurRequete(langage)
        self.editeur.setPlainText(connecteur.exemple())
        droite.addWidget(self.editeur)
        self.resultats = VueResultats(self.config)
        droite.addWidget(self.resultats)
        droite.setSizes([260, 420])
        sep.addWidget(droite)
        sep.setSizes([300, 1000])
        sep.setStretchFactor(1, 1)
        lay.addWidget(sep, 1)

        self._maj_etat()
        self.charger_racines()
        QTimer.singleShot(0, lambda: self.editeur.setFocus())

    # --- titre et état ---
    def titre(self):
        return "%s · %s" % (self.base.nom + (" / " + self.conn.base_courante if self.conn.base_courante
                                              and self.conn.base_courante != self.base.base
                                              and self.conn.langage == "sql" else ""), self.conn.utilisateur)

    def _maj_etat(self):
        e = self.conn.ecriture
        self.badge.setText("ÉCRITURE AUTORISÉE" if e else "LECTURE SEULE")
        self.badge.setObjectName("badgeEcriture" if e else "badgeLecture")
        self.badge.setStyleSheet("")
        self.badge.style().unpolish(self.badge)
        self.badge.style().polish(self.badge)
        transac = e and self.conn.langage == "sql"
        self.btn_valider.setVisible(transac)
        self.btn_annuler.setVisible(transac)
        self.btn_valider.setEnabled(transac and self.conn.en_transaction and not self.occupe)
        self.btn_annuler.setEnabled(transac and self.conn.en_transaction and not self.occupe)
        if e:
            texte = ("Écriture autorisée sur %s avec le compte %s : les requêtes modifient réellement la base "
                     "(journal d'audit : %s)." % (self.base.nom, self.conn.utilisateur, FICHIER_JOURNAL))
            if transac:
                texte += (" Transaction manuelle : rien n'est enregistré avant « Valider (COMMIT) »%s. Une exécution "
                          "en erreur est annulée en entier, la transaction continue."
                          % (" — modifications en attente" if self.conn.en_transaction else ""))
            self.bandeau.setText(texte)
        self.bandeau.setVisible(e)
        restant = ""
        if self.bail and self.duree:
            reste = self.duree - (time.time() - self.ouvert_le)
            restant = " · compte temporaire, %s" % ("expiré" if reste <= 0 else "encore " + duree_lisible(reste))
        courant = (" · base : %s" % self.conn.base_courante) if self.conn.base_courante else ""
        if self.conn.dialecte == "oracle" and getattr(self.conn, "schema", ""):
            courant += " · schéma : %s" % self.conn.schema
        self.info.setText("%s%s%s" % (self.conn.version, courant, restant))
        self.btn_exec.setEnabled(not self.occupe)
        self.btn_tout.setEnabled(not self.occupe)
        self.btn_stop.setEnabled(self.occupe)
        self.chk_ecriture.setEnabled(not self.occupe)

    # --- explorateur d'objets ---
    def _item(self, noeud):
        it = QTreeWidgetItem([noeud.nom, noeud.info])
        it.setData(0, ROLE_NOEUD, noeud)
        it.setIcon(0, icone(ICONES_NOEUDS.get(noeud.genre, "champ"), COULEURS_MOTEURS.get(self.base.moteur)
                            if noeud.genre in ("schema", "base", "bases") else C["texte2"], 16))
        if noeud.info:
            it.setToolTip(1, noeud.info)
        if not noeud.feuille:
            it.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        if noeud.info in ("base courante", "schéma courant"):
            f = it.font(0)
            f.setBold(True)
            it.setFont(0, f)
        return it

    def charger_racines(self):
        self.objets.clear()
        attente = QTreeWidgetItem(["Chargement…", ""])
        self.objets.addTopLevelItem(attente)

        def ok(noeuds):
            self.objets.clear()
            for n in noeuds:
                self.objets.addTopLevelItem(self._item(n))
            if len(noeuds) <= 3:
                for k in range(self.objets.topLevelItemCount()):
                    it = self.objets.topLevelItem(k)
                    if it.data(0, ROLE_NOEUD).genre in ("schema", "base"):
                        it.setExpanded(True)
                        break

        def ko(e):
            self.objets.clear()
            it = QTreeWidgetItem(["Erreur", ""])
            it.setToolTip(0, message_erreur(e))
            it.setForeground(0, QBrush(QColor(C["err"])))
            self.objets.addTopLevelItem(it)
            self.resultats.afficher_erreur(message_erreur(e))
        lancer(self.conn.racines, ok, ko)

    def _deplier(self, it):
        noeud = it.data(0, ROLE_NOEUD)
        if noeud is None or it.data(0, ROLE_CHARGE):
            return
        it.setData(0, ROLE_CHARGE, True)
        attente = QTreeWidgetItem(["Chargement…", ""])
        it.addChild(attente)

        def ok(enfants):
            try:
                it.takeChildren()
            except RuntimeError:
                return
            for n in enfants:
                it.addChild(self._item(n))
            if not enfants:
                vide = QTreeWidgetItem(["(vide)", ""])
                vide.setForeground(0, QBrush(QColor(C["texte3"])))
                it.addChild(vide)

        def ko(e):
            try:
                it.takeChildren()
                err = QTreeWidgetItem(["Erreur", message_erreur(e).split("\n")[0]])
                err.setForeground(0, QBrush(QColor(C["err"])))
                err.setToolTip(1, message_erreur(e))
                it.addChild(err)
                it.setData(0, ROLE_CHARGE, False)
            except RuntimeError:
                pass
        lancer(lambda: self.conn.enfants(noeud), ok, ko)

    def _double_clic(self, it, _col):
        noeud = it.data(0, ROLE_NOEUD)
        if noeud is None:
            return
        if noeud.genre in ("table", "vue", "collection", "index", "alias"):
            self.lancer_modele(noeud, "select")
        elif noeud.genre == "base" and self.conn.langage == "sql":
            if noeud.nom != self.conn.base_courante:
                self.fen.ouvrir_autre_base(self, noeud.nom)
        elif noeud.genre in ("colonne", "champ"):
            self.editeur.insertPlainText(noeud.nom)
            self.editeur.setFocus()

    def lancer_modele(self, noeud, genre):
        texte = self.conn.requete_pour(noeud, genre)
        if not texte:
            return
        self._ajouter_et_executer(texte)
        self._maj_etat()

    def _ajouter_et_executer(self, texte):
        actuel = self.editeur.toPlainText().rstrip()
        debut = len(actuel) + (2 if actuel else 0)
        self.editeur.setPlainText(actuel + ("\n\n" if actuel else "") + texte + "\n")
        cur = self.editeur.textCursor()
        cur.setPosition(debut)
        cur.setPosition(debut + len(texte), QTextCursor.MoveMode.KeepAnchor)
        self.editeur.setTextCursor(cur)
        self.editeur.ensureCursorVisible()
        self.executer(False)

    def _menu_objets(self, pos):
        it = self.objets.itemAt(pos)
        noeud = it.data(0, ROLE_NOEUD) if it else None
        if noeud is None:
            return
        m = QMenu(self)
        if noeud.genre in ("table", "vue", "collection", "index", "alias"):
            a = m.addAction("Afficher les premières lignes")
            a.triggered.connect(lambda: self.lancer_modele(noeud, "select"))
            a = m.addAction("Compter")
            a.triggered.connect(lambda: self.lancer_modele(noeud, "count"))
            m.addSeparator()
        if noeud.genre == "base" and self.conn.langage == "sql" and noeud.nom != self.conn.base_courante:
            a = m.addAction("Ouvrir cette base dans un nouvel onglet")
            a.triggered.connect(lambda: self.fen.ouvrir_autre_base(self, noeud.nom))
        a = m.addAction("Insérer le nom dans l'éditeur")
        a.triggered.connect(lambda: (self.editeur.insertPlainText(noeud.nom), self.editeur.setFocus()))
        a = m.addAction("Copier le nom")
        a.triggered.connect(lambda: copier_texte(noeud.nom))
        if len(noeud.chemin) >= 2 and self.conn.langage == "sql":
            complet = ".".join(self.conn.guillemets(x) for x in noeud.chemin[:2])
            a = m.addAction("Copier le nom complet (%s)" % complet)
            a.triggered.connect(lambda: copier_texte(complet))
        m.exec(self.objets.viewport().mapToGlobal(pos))

    # --- exécution ---
    def _texte_a_executer(self, tout):
        cur = self.editeur.textCursor()
        if cur.hasSelection() and not tout:
            return cur.selectedText().replace("\u2029", "\n")
        texte = self.editeur.toPlainText()
        if tout:
            return texte
        if self.conn.langage == "es":
            return bloc_es_sous_curseur(texte, cur.position())
        return bloc_sous_curseur(texte, cur.position())

    def executer(self, tout=False):
        if self.occupe:
            return
        texte = self._texte_a_executer(tout).strip()
        if not texte:
            return
        if self.conn.langage != "sql" and tout and texte.count("\n\n") > 0:
            texte = bloc_es_sous_curseur(texte, 0) if self.conn.langage == "es" else bloc_sous_curseur(texte, 0)
        question = self.conn.avertissement(texte)
        if question and boite_question(self, APP_NAME, question,
                                       QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                       QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        self.occupe = True
        self._maj_etat()
        self.resultats.occupe("Exécution…")
        t0 = time.time()
        limite = int(self.config.get("limiteLignes") or 1000)
        if texte not in self.historique[-1:]:
            self.historique.append(texte)
            del self.historique[:-MAX_HISTORIQUE]

        def ok(resultats):
            self.occupe = False
            self.resultats.afficher(resultats, time.time() - t0)
            self._maj_etat()
            self.titreChange.emit()

        def ko(e):
            self.occupe = False
            self.resultats.afficher_erreur(message_erreur(e))
            self._maj_etat()
        lancer(lambda: self.conn.executer(texte, limite), ok, ko)

    def interrompre(self):
        def ko(e):
            self.resultats.occupe(message_erreur(e))
        lancer(self.conn.interrompre, lambda _r: self.resultats.occupe("Interruption demandée…"), ko)

    def _menu_historique(self):
        m = QMenu(self)
        if not self.historique:
            a = m.addAction("(vide)")
            a.setEnabled(False)
        for texte in reversed(self.historique):
            court = " ".join(texte.split())
            a = m.addAction(court[:90] + ("…" if len(court) > 90 else ""))
            a.triggered.connect(lambda _c=False, t=texte: self._ajouter_texte(t))
        m.exec(self.btn_hist.mapToGlobal(self.btn_hist.rect().bottomLeft()))

    def _ajouter_texte(self, texte):
        actuel = self.editeur.toPlainText().rstrip()
        self.editeur.setPlainText(actuel + ("\n\n" if actuel else "") + texte + "\n")
        self.editeur.moveCursor(QTextCursor.MoveOperation.End)
        self.editeur.setFocus()

    # --- écriture et transactions ---
    def _basculer_ecriture(self, coche):
        if coche:
            rep = boite_avertir(
                self, APP_NAME,
                "Autoriser l'écriture sur %s (%s) avec le compte %s ?\n\n"
                "Les requêtes pourront modifier ou supprimer des données réelles.%s\n\n"
                "L'autorisation ne vaut que pour cet onglet. Elle est inscrite au journal d'audit "
                "(%s, à côté du script) avec votre identité Vault, le namespace et le compte de la base, "
                "comme le type de chaque requête."
                % (self.base.nom, self.base.libelle_moteur, self.conn.utilisateur,
                   "\nSQL : transaction manuelle, rien n'est enregistré avant « Valider (COMMIT) ». Une exécution "
                   "en erreur est annulée en entier et la transaction continue : pas besoin de décocher."
                   if self.conn.langage == "sql" else
                   "\nMongoDB et Elasticsearch n'ont pas de transaction : chaque modification est immédiate.",
                   FICHIER_JOURNAL),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
            if rep != QMessageBox.StandardButton.Yes:
                self.chk_ecriture.setChecked(False)
                return
        elif self.conn.en_transaction:
            choix = self._demander_fin_transaction("revenir en lecture seule")
            if choix is None:
                self.chk_ecriture.setChecked(True)
                return
        self.occupe = True
        self._maj_etat()

        def ok(_r):
            self.occupe = False
            self.chk_ecriture.setChecked(self.conn.ecriture)
            self._maj_etat()

        def ko(e):
            self.occupe = False
            self.chk_ecriture.setChecked(self.conn.ecriture)
            self._maj_etat()
            boite_avertir(self, APP_NAME, message_erreur(e))
        vault = self.fen.vault_de(self.base)
        lancer(lambda: self.conn.changer_ecriture(coche, vault), ok, ko)

    def _demander_fin_transaction(self, action):
        """True = validée, False = annulée, None = l'utilisateur renonce."""
        b = QMessageBox(self)
        b.setIcon(QMessageBox.Icon.Warning)
        b.setWindowTitle(APP_NAME)
        b.setTextFormat(Qt.TextFormat.PlainText)
        b.setText("Une transaction est en cours sur %s.\nQue faire avant de %s ?" % (self.base.nom, action))
        valider = b.addButton("Valider (COMMIT)", QMessageBox.ButtonRole.AcceptRole)
        annuler = b.addButton("Annuler (ROLLBACK)", QMessageBox.ButtonRole.DestructiveRole)
        b.addButton("Ne rien faire", QMessageBox.ButtonRole.RejectRole)
        b.exec()
        try:
            if b.clickedButton() is valider:
                self.conn.valider()
                return True
            if b.clickedButton() is annuler:
                self.conn.annuler_transaction()
                return False
        except Exception as e:
            boite_avertir(self, APP_NAME, message_erreur(e))
            return None
        return None

    def valider(self):
        def ok(_r):
            self.resultats._journal("COMMIT effectué")
            self.resultats.occupe("Modifications enregistrées (COMMIT).")
            self._maj_etat()
        lancer(self.conn.valider, ok, lambda e: boite_avertir(self, APP_NAME, message_erreur(e)))

    def annuler_transaction(self):
        def ok(_r):
            self.resultats._journal("ROLLBACK effectué")
            self.resultats.occupe("Modifications annulées (ROLLBACK).")
            self._maj_etat()
        lancer(self.conn.annuler_transaction, ok, lambda e: boite_avertir(self, APP_NAME, message_erreur(e)))

    def peut_fermer(self):
        if self.conn.en_transaction:
            return self._demander_fin_transaction("fermer l'onglet") is not None
        return True

    def fermer(self, vault, revoquer, synchrone=False):
        """Ferme la connexion ; révoque le compte temporaire éventuel (bail Vault)."""
        conn, bail, ns = self.conn, self.bail, self.bail_ns

        def travail():
            ecriture, en_cours = conn.ecriture, conn.en_transaction
            conn.fermer()
            conn._mdp = ""                              # mot de passe oublié dès la fermeture
            if ecriture and en_cours:
                conn.journal("fermeture", sans_echec=True, transaction_annulee=True)
            else:
                conn.journal("fermeture", sans_echec=True)
            if bail and revoquer:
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
            lancer(travail, lambda _r: None, lambda _e: None)


# ======================================================================
# Inventaire (arbre) et fiche d'une base
# ======================================================================

ROLE_OBJET = Qt.ItemDataRole.UserRole + 3
ROLE_VAULT = Qt.ItemDataRole.UserRole + 4


class PanneauInventaire(QWidget):
    selection = Signal(object)
    connexionDemandee = Signal(object, object)
    autreCompteDemande = Signal(object)
    ouvertureVaultDemandee = Signal(object, object)
    retraitVault = Signal(str)

    def __init__(self, config):
        QWidget.__init__(self)
        self.config = config
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        haut = QHBoxLayout()
        self.filtre = QLineEdit()
        self.filtre.setPlaceholderText("Rechercher : nom, hôte, compte, namespace… (Ctrl+F)")
        self.filtre.setClearButtonEnabled(True)
        self.filtre.textChanged.connect(self.appliquer_filtre)
        haut.addWidget(self.filtre, 1)
        self.moteur = QComboBox()
        self.moteur.addItem("Tous les moteurs", "")
        for m in MOTEURS:
            self.moteur.addItem(icone_moteur(m, 16), NOMS_MOTEURS[m], m)
        self.moteur.addItem(icone_moteur("inconnu", 16), "Autres", "inconnu")
        self.moteur.currentIndexChanged.connect(lambda _i: self.appliquer_filtre())
        haut.addWidget(self.moteur)
        lay.addLayout(haut)
        self.avancement = etiquette("", "discret")
        lay.addWidget(self.avancement)
        self.arbre = QTreeWidget()
        self.arbre.setHeaderLabels(["Nom", "Moteur", "Hôte"])
        self.arbre.setColumnWidth(0, 260)
        self.arbre.setColumnWidth(1, 110)
        self.arbre.setUniformRowHeights(True)
        self.arbre.currentItemChanged.connect(self._courant)
        self.arbre.itemDoubleClicked.connect(self._double_clic)
        self.arbre.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.arbre.customContextMenuRequested.connect(self._menu)
        lay.addWidget(self.arbre, 1)
        self.items_vault = {}
        self.items_ns = {}
        self.resultats = {}

    def vider(self):
        self.arbre.clear()
        self.items_ns = {}
        self.items_vault = {}
        self.resultats = {}

    def _item_vault(self, vid):
        """Nœud de tête d'un autre Vault que celui de la connexion (vid = son adresse)."""
        if vid in self.items_vault:
            return self.items_vault[vid]
        it = QTreeWidgetItem(["Vault %s" % urllib.parse.urlsplit(vid).netloc, "autre Vault", ""])
        it.setIcon(0, icone("cle", C["accent"], 16))
        it.setData(0, ROLE_OBJET, ("vault", vid))
        it.setData(0, ROLE_VAULT, vid)
        it.setToolTip(0, "%s\nJeton en mémoire seulement" % vid)
        f = it.font(0)
        f.setBold(True)
        it.setFont(0, f)
        self.arbre.addTopLevelItem(it)
        it.setExpanded(True)
        self.items_vault[vid] = it
        return it

    def _item_ns(self, ns, vid=""):
        if (vid, ns) in self.items_ns:
            return self.items_ns[(vid, ns)]
        parent_ns = "/".join(ns.split("/")[:-1]) if "/" in ns else None
        it = QTreeWidgetItem([ns.split("/")[-1] if ns else "(racine)", "", ""])
        it.setIcon(0, icone("ns", C["ambre"], 16))
        it.setData(0, ROLE_OBJET, ("ns", ns))
        it.setData(0, ROLE_VAULT, vid)
        it.setToolTip(0, "Namespace %s%s" % (nom_ns(ns), ("\nVault %s" % vid) if vid else ""))
        f = it.font(0)
        f.setBold(True)
        it.setFont(0, f)
        parent = self.items_ns.get((vid, parent_ns)) if parent_ns is not None else None
        if parent is None and vid:
            parent = self._item_vault(vid)
        if parent is not None:
            parent.addChild(it)
        else:
            self.arbre.addTopLevelItem(it)
        self.items_ns[(vid, ns)] = it
        return it

    def preparer(self, namespaces, vid=""):
        for ns in namespaces:
            it = self._item_ns(ns, vid)
            it.setText(1, "analyse…")
            it.setIcon(1, icone("sablier", C["texte3"], 14))
        for it in self.items_ns.values():
            it.setExpanded(True)

    def retirer_vault(self, vid):
        it = self.items_vault.pop(vid, None)
        if it is not None:
            self.arbre.takeTopLevelItem(self.arbre.indexOfTopLevelItem(it))
        for cle in [k for k in self.items_ns if k[0] == vid]:
            del self.items_ns[cle]
        for cle in [k for k in self.resultats if k[0] == vid]:
            del self.resultats[cle]

    def remplir(self, res):
        self.resultats[(res.vid, res.ns)] = res
        it = self._item_ns(res.ns, res.vid)
        for k in reversed(range(it.childCount())):
            enfant = it.child(k)
            if (enfant.data(0, ROLE_OBJET) or ("",))[0] != "ns":
                it.removeChild(enfant)
        it.setIcon(1, QIcon())
        if res.refuse:
            it.setText(1, "accès refusé")
            it.setIcon(1, icone("interdit", C["err"], 14))
            it.setForeground(1, QBrush(QColor(C["err"])))
        else:
            it.setText(1, "%d base(s)" % len(res.bases) if res.bases else "aucune base")
            it.setForeground(1, QBrush(QColor(C["texte3"])))
        if res.notes:
            it.setToolTip(1, "\n".join(res.notes))
        for b in sorted(res.bases, key=lambda x: (x.moteur == "inconnu", x.nom.lower())):
            ib = QTreeWidgetItem([b.nom, b.libelle_moteur, b.hote_principal()])
            ib.setIcon(0, icone_moteur(b.moteur, 16))
            ib.setData(0, ROLE_OBJET, ("base", b))
            ib.setToolTip(0, "%s\n%s" % (b.chemin_vault(), chaine_connexion(b)))
            if b.moteur == "inconnu":
                ib.setForeground(0, QBrush(QColor(C["texte3"])))
            for c in b.comptes:
                ic = QTreeWidgetItem([c.libelle() or c.nom, LIBELLES_ORIGINE.get(c.origine, c.origine).split(" (")[0], ""])
                ic.setIcon(0, icone("cle" if c.connectable() else "compte",
                                    C["accent"] if c.connectable() else C["texte3"], 15))
                ic.setData(0, ROLE_OBJET, ("compte", c))
                ic.setToolTip(0, "%s\n%s%s" % (LIBELLES_ORIGINE.get(c.origine, c.origine), c.chemin or c.nom,
                                               ("\n" + c.details) if c.details else ""))
                if not c.connectable():
                    ic.setForeground(0, QBrush(QColor(C["texte3"])))
                ib.addChild(ic)
            it.addChild(ib)
        it.setExpanded(True)
        self.appliquer_filtre()

    def toutes_les_bases(self):
        bases = []
        for r in self.resultats.values():
            bases.extend(r.bases)
        return bases

    def appliquer_filtre(self):
        texte = self.filtre.text().strip().lower()
        moteur = self.moteur.currentData()
        mots = texte.split()

        def visite(it):
            genre, obj = it.data(0, ROLE_OBJET) or ("", None)
            visible_enfant = False
            for k in range(it.childCount()):
                if visite(it.child(k)):
                    visible_enfant = True
            if genre == "base":
                ok = (not moteur or obj.moteur == moteur) and all(m in obj.texte_recherche() for m in mots)
                if ok and mots:
                    for k in range(it.childCount()):
                        it.child(k).setHidden(False)
                visible = ok or (visible_enfant and (not moteur or obj.moteur == moteur))
            elif genre == "compte":
                b = obj.base
                cible = ("%s %s %s" % (obj.libelle(), obj.nom, b.texte_recherche() if b else "")).lower()
                visible = (not moteur or (b and b.moteur == moteur)) and all(m in cible for m in mots)
            elif genre == "ns":
                propre = bool(mots) and not moteur and all(m in (obj or "(racine)").lower() for m in mots)
                visible = visible_enfant or propre or (not mots and not moteur)
            elif genre == "vault":
                visible = visible_enfant or (not mots and not moteur)
            else:
                visible = True
            it.setHidden(not visible)
            if mots and visible and genre in ("ns", "vault"):
                it.setExpanded(True)
            return visible
        for k in range(self.arbre.topLevelItemCount()):
            visite(self.arbre.topLevelItem(k))

    def _courant(self, it, _avant):
        objet = it.data(0, ROLE_OBJET) if it else None
        if objet and objet[0] in ("ns", "vault"):
            objet = ("ns", objet[1] if objet[0] == "ns" else None, it.data(0, ROLE_VAULT) or "")
        self.selection.emit(objet)

    def _double_clic(self, it, _col):
        genre, obj = it.data(0, ROLE_OBJET) or ("", None)
        if genre == "compte":
            self.connexionDemandee.emit(obj.base, obj)
        elif genre == "base":
            meilleurs = [c for c in obj.comptes if c.connectable()]
            if len(meilleurs) == 1:
                self.connexionDemandee.emit(obj, meilleurs[0])

    def _menu(self, pos):
        it = self.arbre.itemAt(pos)
        if not it:
            return
        genre, obj = it.data(0, ROLE_OBJET) or ("", None)
        m = QMenu(self)
        if genre == "base":
            sous = m.addMenu("Se connecter avec")
            for c in obj.comptes:
                a = sous.addAction(icone("cle" if c.connectable() else "compte", C["accent"], 14),
                                   "%s  (%s)" % (c.libelle() or c.nom, LIBELLES_ORIGINE.get(c.origine, c.origine)))
                a.setEnabled(c.connectable())
                a.triggered.connect(lambda _c=False, c=c: self.connexionDemandee.emit(obj, c))
            if not obj.comptes:
                a = sous.addAction("(aucun compte visible)")
                a.setEnabled(False)
            a = m.addAction("Se connecter avec un autre compte…")
            a.setEnabled(obj.moteur != "inconnu")
            a.triggered.connect(lambda: self.autreCompteDemande.emit(obj))
            a = m.addAction("Copier la chaîne de connexion (sans mot de passe)")
            a.triggered.connect(lambda: copier_texte(chaine_connexion(obj, mdp="")))
            a = m.addAction("Copier le chemin Vault")
            a.triggered.connect(lambda: copier_texte(obj.chemin_vault()))
            a = m.addAction("Ouvrir dans Vault")
            a.setEnabled(obj.source in ("database", "kv"))
            a.triggered.connect(lambda: self.ouvertureVaultDemandee.emit(obj, None))
        elif genre == "compte":
            a = m.addAction("Se connecter")
            a.setEnabled(obj.connectable())
            a.triggered.connect(lambda: self.connexionDemandee.emit(obj.base, obj))
            if obj.utilisateur:
                a = m.addAction("Copier l'utilisateur")
                a.triggered.connect(lambda: copier_texte(obj.utilisateur))
            if obj.chemin:
                a = m.addAction("Copier le chemin Vault")
                a.triggered.connect(lambda: copier_texte(obj.chemin))
            if obj.base is not None and obj.base.source in ("database", "kv"):
                a = m.addAction("Ouvrir dans Vault")
                a.triggered.connect(lambda: self.ouvertureVaultDemandee.emit(obj.base, obj))
        elif genre == "ns":
            a = m.addAction("Copier le nom du namespace")
            a.triggered.connect(lambda: copier_texte(obj or ""))
        elif genre == "vault":
            a = m.addAction("Copier l'adresse")
            a.triggered.connect(lambda: copier_texte(obj))
            a = m.addAction("Retirer ce Vault de l'inventaire")
            a.triggered.connect(lambda: self.retraitVault.emit(obj))
        m.exec(self.arbre.viewport().mapToGlobal(pos))


class FicheBase(QScrollArea):
    """Panneau de droite (premier onglet) : vue d'ensemble, ou fiche de la base sélectionnée."""
    connexionDemandee = Signal(object, object)
    autreCompteDemande = Signal(object)

    def __init__(self, fen):
        QScrollArea.__init__(self)
        self.fen = fen
        self.setWidgetResizable(True)
        self.base = None
        self.compte = None
        self.vue_ensemble()

    def _nouveau_contenu(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(8)
        ancien = self.takeWidget()
        if ancien is not None:
            ancien.hide()
            ancien.deleteLater()
        self.setWidget(w)
        return lay

    def vue_ensemble(self, ns=None, vid=""):
        self.base = None
        lay = self._nouveau_contenu()
        panneau = self.fen.inventaire
        resultats = panneau.resultats if panneau else {}
        autre = (" · Vault %s" % urllib.parse.urlsplit(vid).netloc) if vid else ""
        if ns is not None:
            lay.addWidget(etiquette("Namespace %s%s" % (nom_ns(ns), autre), "titreFiche"))
            choisis = [r for (v, k), r in resultats.items() if v == vid and (k == ns or k.startswith(ns + "/"))]
            if ns == "":
                choisis = [resultats[(vid, ns)]] if (vid, ns) in resultats else []
        elif vid:
            lay.addWidget(etiquette("Vault %s" % urllib.parse.urlsplit(vid).netloc, "titreFiche"))
            choisis = [r for (v, _k), r in resultats.items() if v == vid]
        else:
            lay.addWidget(etiquette("Inventaire de Vault", "titreFiche"))
            choisis = list(resultats.values())
        bases = [b for r in choisis for b in r.bases]
        comptes = sum(len(b.comptes) for b in bases)
        lay.addWidget(etiquette("%d base(s), %d compte(s) visible(s), %d namespace(s) analysé(s)."
                                % (len(bases), comptes, len(choisis)), "sousTitre"))
        grille = QGridLayout()
        grille.setHorizontalSpacing(18)
        k = 0
        for m in MOTEURS + ("inconnu",):
            n = sum(1 for b in bases if b.moteur == m)
            if not n:
                continue
            ic = QLabel()
            ic.setPixmap(icone_moteur(m, 28).pixmap(28, 28))
            grille.addWidget(ic, k // 3, (k % 3) * 2)
            grille.addWidget(etiquette("%s : %d" % (NOMS_MOTEURS.get(m, m) if m != "inconnu" else "Autres", n)),
                             k // 3, (k % 3) * 2 + 1)
            k += 1
        if k:
            cadre = QFrame()
            cadre.setObjectName("carte")
            cadre.setLayout(grille)
            grille.setContentsMargins(14, 12, 14, 12)
            lay.addWidget(cadre)
        notes = [(r.ns, n) for r in choisis for n in r.notes]
        if notes:
            lay.addWidget(etiquette("Remarques de l'analyse", "section"))
            for ns_n, n in notes[:60]:
                l = etiquette("• %s : %s" % (nom_ns(ns_n), n), "discret")
                l.setWordWrap(True)
                lay.addWidget(l)
        aide = etiquette("Sélectionnez une base dans l'arbre pour voir sa chaîne de connexion et ses comptes. "
                         "Double-cliquez sur un compte pour vous connecter. Les mots de passe sont lus dans Vault "
                         "au moment de la connexion et restent en mémoire.", "discret")
        aide.setWordWrap(True)
        lay.addSpacing(8)
        lay.addWidget(aide)
        lay.addStretch(1)

    def _ligne_tls(self, base):
        """Autorités utilisées pour vérifier le certificat de la base + choix d'un certificat."""
        config = self.fen.config
        cle = base.cle_certificat()
        manuel = (config.get("certificatsBases") or {}).get(cle) or ""
        morceaux = []
        if base.moteur == "postgres":
            demande = sslmode_demande(base.options)
            utilise = demande
            if config.get("verifierTlsBases") and demande in ("require", "verify-ca"):
                utilise = "verify-full"
            morceaux.append("sslmode %s" % (demande if demande == utilise else "%s (Vault) → %s" % (demande, utilise)))
            if utilise not in ("verify-full", "verify-ca"):
                morceaux.append("certificat non vérifié par libpq dans ce mode")
        elif base.moteur == "oracle":
            morceaux.append("TCPS (TLS)" if oracle_tcps(base) else "TCP sans TLS (protocole demandé par Vault)")
        elif base.moteur == "mssql":
            morceaux.append(("chiffrement exigé (encrypt)" if mssql_chiffre(base.options)
                             else "chiffrement par défaut de pymssql")
                            + " · pymssql ne vérifie pas le certificat du serveur")
        sources = ["trousseau du Mac"]
        chemin_commun, origine = certificat_bases_utilise(config.data)
        if chemin_commun and fichier_ordinaire(chemin_commun):
            sources.append("certificat des bases (Paramètres)" if origine == "parametres"
                           else "%s (à côté du script)" % FICHIER_CERTIFICAT_COMMUN)
        elif chemin_commun:
            sources.append("certificat des bases INTROUVABLE (%s)" % chemin_court(chemin_commun))
        if config.get("caFile"):
            sources.append("certificat d'entreprise")
        if base.ca_pem:
            sources.append(base.ca_source)
        if manuel:
            sources.append("fichier %s" % os.path.basename(manuel))
        if base.moteur != "mssql" and not (base.moteur == "oracle" and not oracle_tcps(base)):
            morceaux.append("autorités : " + " + ".join(sources))
        nom = (config.get("nomsTlsBases") or {}).get(cle) or ""
        if nom:
            morceaux.append("nom vérifié : %s" % nom)
        h = QHBoxLayout()
        v = etiquette(" · ".join(morceaux), "valeur", selectionnable=True)
        v.setWordWrap(True)
        if manuel:
            v.setToolTip(chemin_court(manuel))
        h.addWidget(v, 1)
        b = bouton("Certificat de la base…", plat=True,
                   infobulle="Certificat d'autorité (public) fourni par le service DBaaS pour %s.\n"
                             "Retenu pour cette adresse ; seul le chemin du fichier est enregistré." % (cle or base.nom))
        b.clicked.connect(lambda: self._choisir_certificat(base))
        b.setEnabled(bool(cle))
        h.addWidget(b)
        if manuel:
            r = bouton("Retirer", plat=True, infobulle="Ne plus utiliser %s pour cette base" % chemin_court(manuel))
            r.clicked.connect(lambda: self._retirer_certificat(base))
            h.addWidget(r)
        return h

    def _choisir_certificat(self, base):
        chemin, _f = QFileDialog.getOpenFileName(self, "Certificat d'autorité de %s" % base.nom,
                                                 os.path.expanduser("~"),
                                                 "Certificats (*.pem *.crt *.cer *.der *.txt *.b64);;Tous (*)")
        if not chemin:
            return
        try:
            pems = lire_certificats_fichier(chemin)
        except ValueError as e:
            boite_avertir(self, APP_NAME, str(e))
            return
        config = self.fen.config
        certs = dict(config.get("certificatsBases") or {})
        certs[base.cle_certificat()] = chemin
        config.set("certificatsBases", certs)
        config.enregistrer()
        n = pems.count("BEGIN CERTIFICATE")
        self.fen.statusBar().showMessage("%d certificat(s) retenu(s) pour %s. Relancez la connexion."
                                         % (n, base.cle_certificat()), 8000)
        self.afficher(base, self.compte)

    def _retirer_certificat(self, base):
        config = self.fen.config
        certs = dict(config.get("certificatsBases") or {})
        certs.pop(base.cle_certificat(), None)
        config.set("certificatsBases", certs)
        noms = dict(config.get("nomsTlsBases") or {})
        noms.pop(base.cle_certificat(), None)
        config.set("nomsTlsBases", noms)
        config.enregistrer()
        self.afficher(base, self.compte)

    def afficher(self, base, compte=None):
        self.base = base
        comptes_ok = [c for c in base.comptes if c.connectable()]
        self.compte = compte or (comptes_ok[0] if comptes_ok else (base.comptes[0] if base.comptes else None))
        lay = self._nouveau_contenu()
        haut = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(icone_moteur(base.moteur, 40).pixmap(40, 40))
        haut.addWidget(ic)
        tl = QVBoxLayout()
        tl.addWidget(etiquette(base.nom, "titreFiche"))
        tl.addWidget(etiquette("%s · namespace %s · %s" % (base.libelle_moteur, nom_ns(base.ns),
                                                          "moteur database de Vault" if base.source == "database"
                                                          else "secret KV"), "sousTitre"))
        haut.addLayout(tl, 1)
        lay.addLayout(haut)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setVerticalSpacing(6)

        def ligne(texte, copiable=None, secret=False):
            h = QHBoxLayout()
            v = etiquette(texte, "valeur", selectionnable=True)
            v.setWordWrap(True)
            h.addWidget(v, 1)
            if copiable is not None:
                b = QToolButton()
                b.setIcon(icone("copier", C["texte2"], 14))
                b.setToolTip("Copier")
                b.setAutoRaise(True)
                b.clicked.connect(lambda: copier_texte(copiable() if callable(copiable) else copiable, secret))
                h.addWidget(b)
            return h
        if base.vault is not None and base.vault is not self.fen.vault:
            form.addRow("Vault", ligne(base.vault.base, base.vault.base))
        form.addRow("Chemin Vault", ligne(base.chemin_vault(), base.chemin_vault()))
        if base.hotes:
            form.addRow("Hôte(s)", ligne(base.hotes_texte()))
        if base.base or base.sid:
            libelle = {"oracle": "Service" if base.base else "SID", "elastic": "Index"}.get(base.moteur, "Base")
            form.addRow(libelle, ligne(base.base or base.sid))
        if base.options:
            form.addRow("Options", ligne(", ".join("%s=%s" % kv for kv in sorted(base.options.items()))))
        util = self.compte.utilisateur if self.compte else ""
        self.lbl_chaine = etiquette(chaine_connexion(base, util), "valeur", True)
        self.lbl_chaine.setWordWrap(True)
        h = QHBoxLayout()
        h.addWidget(self.lbl_chaine, 1)
        b = QToolButton()
        b.setIcon(icone("copier", C["texte2"], 14))
        b.setToolTip("Copier sans mot de passe")
        b.setAutoRaise(True)
        b.clicked.connect(lambda: copier_texte(chaine_connexion(base, self.compte.utilisateur if self.compte else "",
                                                                mdp="")))
        h.addWidget(b)
        form.addRow("Chaîne de connexion", h)
        jdbc = chaine_connexion(base, jdbc=True)
        if jdbc:
            form.addRow("JDBC", ligne(jdbc, jdbc))
        for k, v in base.details.items():
            if v:
                form.addRow(k, ligne(str(v)))
        if base.moteur in ("postgres", "mongo", "oracle", "elastic"):
            form.addRow("TLS", self._ligne_tls(base))
        lay.addLayout(form)
        for n in base.notes:
            l = etiquette(n, "bandeau")
            l.setWordWrap(True)
            lay.addWidget(l)

        lay.addWidget(etiquette("Comptes visibles (%d)" % len(base.comptes), "section"))
        self.table = QTreeWidget()
        self.table.setRootIsDecorated(False)
        self.table.setHeaderLabels(["Compte", "Utilisateur", "Type", "Détails", "Mot de passe"])
        for i, w in enumerate((170, 170, 220, 170)):
            self.table.setColumnWidth(i, w)
        self.table.setMinimumHeight(140)
        for c in base.comptes:
            it = QTreeWidgetItem([c.nom, c.utilisateur or "(généré à la connexion)",
                                  LIBELLES_ORIGINE.get(c.origine, c.origine), c.details or "", self._texte_mdp(c)])
            it.setIcon(0, icone("cle" if c.connectable() else "compte", C["accent"] if c.connectable() else C["texte3"], 15))
            it.setData(0, ROLE_OBJET, c)
            if not c.connectable():
                for col in range(5):
                    it.setForeground(col, QBrush(QColor(C["texte3"])))
            self.table.addTopLevelItem(it)
            if c is self.compte:
                self.table.setCurrentItem(it)
        self.table.currentItemChanged.connect(self._compte_change)
        self.table.itemDoubleClicked.connect(lambda it, _c: self._connecter())
        lay.addWidget(self.table)
        boutons = QHBoxLayout()
        self.btn_cnx = bouton("Se connecter", accent=True)
        self.btn_cnx.clicked.connect(self._connecter)
        boutons.addWidget(self.btn_cnx)
        self.btn_autre = bouton("Autre compte…", infobulle="Se connecter avec un utilisateur et un mot de passe tapés "
                                                         "à la main (rien n'est enregistré)")
        self.btn_autre.clicked.connect(lambda: self.autreCompteDemande.emit(self.base))
        self.btn_autre.setEnabled(base.moteur != "inconnu")
        boutons.addWidget(self.btn_autre)
        self.btn_vault = bouton("Ouvrir dans Vault")
        self.btn_vault.setIcon(icone("cle", C["texte2"], 16))
        self.btn_vault.clicked.connect(lambda: self.fen.ouvrir_dans_vault(self.base, self.compte))
        boutons.addWidget(self.btn_vault)
        boutons.addStretch(1)
        lay.addLayout(boutons)
        self.erreur = etiquette("", "erreur")
        self.erreur.setWordWrap(True)
        lay.addWidget(self.erreur)
        aide = etiquette("Rôle statique : mot de passe lu dans Vault (static-creds). Rôle dynamique : Vault crée un "
                         "compte temporaire à chaque connexion, révoqué à la fermeture de l'onglet. Compte racine : "
                         "utilisé par Vault lui-même, son mot de passe n'est pas lisible.", "discret")
        aide.setWordWrap(True)
        lay.addWidget(aide)
        lay.addStretch(1)
        self._maj_boutons()

    def _texte_mdp(self, c):
        if c.origine == "admin":
            return "non lisible"
        if c.origine == "dynamique":
            return "généré à la connexion"
        if c.a_mdp():
            return MASQUE
        return "absent"

    def _compte_change(self, it, _avant):
        self.compte = it.data(0, ROLE_OBJET) if it else None
        if self.base is not None:
            self.lbl_chaine.setText(chaine_connexion(self.base, self.compte.utilisateur if self.compte else ""))
        self._maj_boutons()

    def _maj_boutons(self):
        c = self.compte
        ok = bool(c and c.connectable() and self.base.moteur != "inconnu")
        self.btn_cnx.setEnabled(ok)
        self.btn_vault.setEnabled(self.base.source in ("database", "kv"))
        cible = {"statique": "identifiants du rôle statique (mot de passe lisible dans Vault)",
                 "dynamique": "page du rôle dynamique (« Generate credentials » crée un compte temporaire)"}
        self.btn_vault.setToolTip("Ouvre dans le navigateur la page de Vault : %s." % (
            cible.get(c.origine, "") if c is not None and self.base.source == "database" and c.origine in cible
            else ("configuration de la connexion" if self.base.source == "database" else "secret KV")))

    def selectionner_compte(self, compte):
        for k in range(self.table.topLevelItemCount()):
            it = self.table.topLevelItem(k)
            if it.data(0, ROLE_OBJET) is compte:
                self.table.setCurrentItem(it)

    def _connecter(self):
        if self.base is not None and self.compte is not None and self.compte.connectable():
            self.connexionDemandee.emit(self.base, self.compte)



# ======================================================================
# Fenêtres : connexion à Vault, paramètres
# ======================================================================

class DialogueConnexion(QDialog):
    """Adresse de Vault + jeton. Le jeton n'est jamais enregistré ; l'adresse l'est après une
    connexion réussie (plusieurs adresses retenues)."""

    def __init__(self, config, net, parent=None, message="", ns_actuel=""):
        QDialog.__init__(self, parent)
        self.config = config
        self.net = net
        self.vault = None
        self._occupe = False
        self.setWindowTitle("%s - connexion à Vault" % APP_NAME)
        self.setWindowIcon(icone_outil("dbaas"))
        self.setMinimumWidth(600)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 18)
        lay.setSpacing(10)
        haut = QHBoxLayout()
        haut.addWidget(logo_outil(40))
        textes = QVBoxLayout()
        textes.addWidget(etiquette(APP_NAME, "titre"))
        textes.addWidget(etiquette("Bases de données rangées dans HashiCorp Vault - version %s" % VERSION, "sousTitre"))
        haut.addLayout(textes, 1)
        lay.addLayout(haut)
        if message:
            b = etiquette(message, "bandeau")
            b.setWordWrap(True)
            lay.addWidget(b)
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setVerticalSpacing(10)
        ligne_url = QHBoxLayout()
        self.url = QComboBox()
        self.url.setEditable(True)
        self.url.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        for v in config.adresses():
            self.url.addItem(v["url"], v["url"])
            self.url.setItemData(self.url.count() - 1, "Dernière connexion : %s" % (v.get("derniere") or "?"),
                                 Qt.ItemDataRole.ToolTipRole)
        self.url.lineEdit().setPlaceholderText("https://vault.exemple.fr:8200")
        ligne_url.addWidget(self.url, 1)
        self.btn_oublier = bouton("Oublier", plat=True, infobulle="Retirer cette adresse de la liste")
        self.btn_oublier.clicked.connect(self._oublier)
        ligne_url.addWidget(self.btn_oublier)
        form.addRow("Adresse de Vault", ligne_url)
        self.ns = QLineEdit(ns_actuel)
        self.ns.setPlaceholderText("obligatoire : chemin complet, par exemple equipe-a/projet")
        form.addRow("Namespace", self.ns)
        ligne_jeton = QHBoxLayout()
        self.jeton = QLineEdit()
        self.jeton.setEchoMode(QLineEdit.EchoMode.Password)
        self.jeton.setPlaceholderText("hvs.…")
        ligne_jeton.addWidget(self.jeton, 1)
        self.voir = bouton("Afficher")
        self.voir.clicked.connect(self._basculer_jeton)
        ligne_jeton.addWidget(self.voir)
        form.addRow("Jeton", ligne_jeton)
        lay.addLayout(form)
        aide = etiquette("Le jeton se copie depuis l'interface de Vault (menu du compte › « Copy token ») ou avec "
                         "« vault print token ». Il reste en mémoire et n'est jamais enregistré. Les adresses qui "
                         "ont fonctionné au moins une fois sont retenues dans la liste.", "discret")
        aide.setWordWrap(True)
        lay.addWidget(aide)

        self.btn_avance = bouton("Avancé ▸", plat=True)
        self.btn_avance.clicked.connect(self._basculer_avance)
        lay.addWidget(self.btn_avance, 0, Qt.AlignmentFlag.AlignLeft)
        self.avance = QFrame()
        self.avance.setObjectName("carte")
        fa = QFormLayout(self.avance)
        fa.setContentsMargins(12, 10, 12, 10)
        ligne_ca = QHBoxLayout()
        self.ca = QLineEdit(chemin_court(config.get("caFile") or ""))
        self.ca.setPlaceholderText("facultatif : certificat de l'autorité d'entreprise (.pem)")
        ligne_ca.addWidget(self.ca, 1)
        parcourir = bouton("Parcourir…")
        parcourir.clicked.connect(self._choisir_ca)
        ligne_ca.addWidget(parcourir)
        fa.addRow("Certificat", ligne_ca)
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItem("Automatique (réglages du système)", "auto")
        self.proxy_mode.addItem("Aucun", "aucun")
        self.proxy_mode.addItem("Adresse ci-dessous", "manuel")
        i = self.proxy_mode.findData(config.get("proxyMode"))
        self.proxy_mode.setCurrentIndex(max(0, i))
        fa.addRow("Proxy", self.proxy_mode)
        self.proxy = QLineEdit(config.get("proxy") or "")
        self.proxy.setPlaceholderText("http://proxy.exemple.fr:8080")
        fa.addRow("Adresse du proxy", self.proxy)
        auto = _PROXY_AUTO["url"]
        fa.addRow("", etiquette("Proxy détecté : %s" % (re.sub(r"//[^@/]*@", "//", auto) if auto else "aucun"),
                                "discret"))
        self.avance.hide()
        lay.addWidget(self.avance)

        self.erreur = etiquette("", "erreur")
        self.erreur.setWordWrap(True)
        lay.addWidget(self.erreur)
        bas = QHBoxLayout()
        bas.addStretch(1)
        quitter = bouton("Quitter")
        quitter.clicked.connect(self.reject)
        bas.addWidget(quitter)
        self.btn_ok = bouton("Se connecter", accent=True)
        self.btn_ok.setDefault(True)
        self.btn_ok.clicked.connect(self._connecter)
        bas.addWidget(self.btn_ok)
        lay.addLayout(bas)
        if self.url.count():
            self.url.setCurrentIndex(0)
            (self.jeton if ns_actuel else self.ns).setFocus()
        else:
            self.url.setFocus()
        self.btn_oublier.setVisible(self.url.count() > 0)

    def _oublier(self):
        url = normaliser_url_vault(self.url.currentText())
        if not self.config.adresse(url):
            return
        rep = boite_question(self, APP_NAME, "Retirer %s de la liste des adresses retenues ?" % url,
                                   QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                   QMessageBox.StandardButton.No)
        if rep != QMessageBox.StandardButton.Yes:
            return
        self.config.oublier_adresse(url)
        self.config.enregistrer()
        i = self.url.findData(url)
        if i >= 0:
            self.url.removeItem(i)
        self.url.setEditText("")
        self.ns.setText("")
        self.btn_oublier.setVisible(self.url.count() > 0)

    def _basculer_jeton(self):
        cache = self.jeton.echoMode() == QLineEdit.EchoMode.Password
        self.jeton.setEchoMode(QLineEdit.EchoMode.Normal if cache else QLineEdit.EchoMode.Password)
        self.voir.setText("Masquer" if cache else "Afficher")

    def _basculer_avance(self):
        visible = not self.avance.isVisible()
        self.avance.setVisible(visible)
        self.btn_avance.setText("Avancé ▾" if visible else "Avancé ▸")
        self.adjustSize()

    def _choisir_ca(self):
        chemin, _f = QFileDialog.getOpenFileName(self, "Certificat d'entreprise", os.path.expanduser("~"),
                                                 "Certificats (*.pem *.crt *.cer);;Tous les fichiers (*)")
        if chemin:
            self.ca.setText(chemin_court(chemin))


    def _connecter(self):
        if self._occupe:
            return
        url = normaliser_url_vault(self.url.currentText())
        ns = norm_ns(self.ns.text())
        jeton = self.jeton.text().strip()
        if not url:
            self.erreur.setText("Indiquez l'adresse de Vault.")
            return
        if not ns:
            self.erreur.setText("Indiquez le namespace à analyser (obligatoire) : l'outil ne liste jamais "
                                "les namespaces de Vault.")
            self.ns.setFocus()
            return
        if not jeton:
            self.erreur.setText("Indiquez un jeton.")
            return
        if url.startswith("http://"):
            rep = boite_question(self, APP_NAME, "L'adresse est en http : le jeton et les mots de passe lus "
                                                       "circuleront en clair sur le réseau. Continuer ?",
                                       QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                       QMessageBox.StandardButton.No)
            if rep != QMessageBox.StandardButton.Yes:
                return
        ca = self.ca.text().strip()
        if ca and not fichier_ordinaire(ca):
            self.erreur.setText("Certificat d'entreprise introuvable, ou pas un fichier ordinaire : %s" % ca)
            self.avance.show()
            return
        self.config.set("caFile", os.path.expanduser(ca) if ca else "")
        self.config.set("proxyMode", self.proxy_mode.currentData())
        self.config.set("proxy", self.proxy.text().strip())
        vault = VaultApi(url, jeton, ns, self.net)
        self._occupe = True
        self.btn_ok.setEnabled(False)
        self.erreur.setStyleSheet("color:%s" % C["texte2"])
        self.erreur.setText("Connexion à %s…" % vault.hote)

        def ok(info):
            self._occupe = False
            vault.info_jeton = info
            self.vault = vault
            self.config.retenir_adresse(url)
            self.config.enregistrer()
            self.accept()

        def ko(e):
            self._occupe = False
            self.btn_ok.setEnabled(True)
            self.erreur.setStyleSheet("")
            msg = message_erreur(e)
            if isinstance(e, HttpError) and e.status == 403:
                msg = ("Jeton refusé par Vault (403) : jeton invalide ou expiré, ou namespace de départ incorrect.\n"
                       + (e.detail or ""))
            self.erreur.setText(msg.strip())
        lancer(vault.jeton, ok, ko)


class DialogueNamespace(QDialog):
    """Namespace à ajouter à l'inventaire : du Vault de la connexion, ou d'un autre Vault (avec son jeton,
    en mémoire seulement). L'adresse d'un autre Vault est retenue après une connexion réussie."""
    ACTUEL = "__actuel__"

    def __init__(self, fen):
        QDialog.__init__(self, fen)
        self.fen = fen
        self.vault_choisi = None
        self.nom = ""
        self._occupe = False
        self.setWindowTitle("%s - ajouter un namespace" % APP_NAME)
        self.setMinimumWidth(620)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 16)
        lay.setSpacing(10)
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        form.setVerticalSpacing(10)
        self.url = QComboBox()
        self.url.setEditable(True)
        self.url.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.url.addItem("Vault de la connexion : %s" % fen.vault.hote, self.ACTUEL)
        vus = {getattr(fen.vault, "base", "")}
        for url in fen.autres_vaults:
            self.url.addItem("%s (jeton déjà saisi)" % url, url)
            vus.add(url)
        for v in fen.config.adresses():
            if v["url"] not in vus:
                self.url.addItem(v["url"], v["url"])
                vus.add(v["url"])
        self.url.lineEdit().setPlaceholderText("https://autre-vault.exemple.fr:8200")
        self.url.currentIndexChanged.connect(lambda _i: self._maj())
        self.url.editTextChanged.connect(lambda _t: self._maj())
        form.addRow("Vault", self.url)
        self.ns = QLineEdit()
        self.ns.setPlaceholderText("obligatoire : chemin complet, ex. equipe-a/projet")
        form.addRow("Namespace", self.ns)
        self.lbl_jeton = etiquette("Jeton")
        self.bloc_jeton = QWidget()
        lj = QHBoxLayout(self.bloc_jeton)
        lj.setContentsMargins(0, 0, 0, 0)
        self.jeton = QLineEdit()
        self.jeton.setEchoMode(QLineEdit.EchoMode.Password)
        self.jeton.setPlaceholderText("jeton de cet autre Vault (en mémoire seulement)")
        lj.addWidget(self.jeton, 1)
        form.addRow(self.lbl_jeton, self.bloc_jeton)
        lay.addLayout(form)
        aide = etiquette("Un autre Vault garde son propre jeton, en mémoire seulement ; ses namespaces apparaissent "
                         "sous son nom dans l'inventaire et ses comptes sont lus dans ce Vault-là.", "discret")
        aide.setWordWrap(True)
        lay.addWidget(aide)
        self.erreur = etiquette("", "erreur")
        self.erreur.setWordWrap(True)
        self.erreur.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.erreur)
        bas = QHBoxLayout()
        bas.addStretch(1)
        annuler = bouton("Annuler")
        annuler.clicked.connect(self.reject)
        bas.addWidget(annuler)
        self.btn_ok = bouton("Ajouter", accent=True)
        self.btn_ok.setDefault(True)
        self.btn_ok.clicked.connect(self._valider)
        bas.addWidget(self.btn_ok)
        lay.addLayout(bas)
        self._maj()
        self.ns.setFocus()

    def _adresse(self):
        """ACTUEL, adresse d'un Vault déjà ouvert, ou adresse normalisée d'un nouveau Vault."""
        i = self.url.currentIndex()
        if i >= 0 and self.url.currentText() == self.url.itemText(i):
            data = self.url.itemData(i)
        else:
            data = normaliser_url_vault(self.url.currentText())
        if data and data == getattr(self.fen.vault, "base", None):
            return self.ACTUEL
        return data or ""

    def _maj(self):
        a = self._adresse()
        nouveau = bool(a) and a != self.ACTUEL and a not in self.fen.autres_vaults
        self.lbl_jeton.setVisible(nouveau)
        self.bloc_jeton.setVisible(nouveau)

    def _valider(self):
        if self._occupe:
            return
        a = self._adresse()
        self.nom = norm_ns(self.ns.text())
        if not a:
            self.erreur.setText("Indiquez l'adresse du Vault.")
            return
        if not self.nom:
            self.erreur.setText("Indiquez le namespace à ajouter (chemin complet).")
            return
        if a == self.ACTUEL:
            self.vault_choisi = None
            self.accept()
            return
        if a in self.fen.autres_vaults:
            self.vault_choisi = self.fen.autres_vaults[a]["vault"]
            self.accept()
            return
        jeton = self.jeton.text().strip()
        if not jeton:
            self.erreur.setText("Indiquez le jeton de ce Vault.")
            return
        if a.startswith("http://"):
            rep = boite_question(self, APP_NAME, "L'adresse est en http : le jeton et les mots de passe lus "
                                                       "circuleront en clair sur le réseau. Continuer ?",
                                       QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                       QMessageBox.StandardButton.No)
            if rep != QMessageBox.StandardButton.Yes:
                return
        vault = VaultApi(a, jeton, self.nom, self.fen.net)
        self._occupe = True
        self.btn_ok.setEnabled(False)
        self.erreur.setStyleSheet("color:%s" % C["texte2"])
        self.erreur.setText("Connexion à %s…" % vault.hote)

        def ok(info):
            self._occupe = False
            vault.info_jeton = info
            self.vault_choisi = vault
            self.fen.config.retenir_adresse(a, en_tete=False)
            self.fen.config.enregistrer()
            self.accept()

        def ko(e):
            self._occupe = False
            self.btn_ok.setEnabled(True)
            self.erreur.setStyleSheet("")
            msg = message_erreur(e)
            if isinstance(e, HttpError) and e.status == 403:
                msg = ("Jeton refusé par ce Vault (403) : jeton invalide ou expiré, ou namespace incorrect.\n"
                       + (e.detail or ""))
            self.erreur.setText(msg.strip())
        lancer(vault.jeton, ok, ko)


_RE_HOTE_SAISI = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.\-]+)$")
_RE_NOM_SAISI = re.compile(r"^[A-Za-z0-9_.$#\-]+$")


def champ_mot_de_passe():
    c = QLineEdit()
    c.setEchoMode(QLineEdit.EchoMode.Password)
    c.setPlaceholderText("tapé ici, gardé en mémoire le temps de la connexion seulement")
    return c


class DialogueIdentifiants(QDialog):
    """Utilisateur et mot de passe tapés à la main pour une base de l'inventaire. Rien n'est enregistré."""

    def __init__(self, fen, base):
        QDialog.__init__(self, fen)
        self.base = base
        self.setWindowTitle("%s - autre compte" % APP_NAME)
        self.setMinimumWidth(480)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 14)
        t = etiquette("Se connecter à %s (%s, %s) avec un compte qui n'est pas dans Vault. Rien n'est enregistré : "
                      "le mot de passe reste en mémoire le temps de la connexion, puis il est oublié."
                      % (base.nom, base.libelle_moteur, base.hote_principal() or base.url_es or "?"), "discret")
        t.setWordWrap(True)
        lay.addWidget(t)
        f = QFormLayout()
        self.util = QLineEdit()
        self.util.setPlaceholderText("utilisateur de la base")
        f.addRow("Utilisateur", self.util)
        self.mdp = champ_mot_de_passe()
        f.addRow("Mot de passe", self.mdp)
        self.schema = QLineEdit()
        self.schema.setPlaceholderText("facultatif : schéma courant après la connexion (sinon celui du compte)")
        if base.moteur == "oracle":
            f.addRow("Schéma", self.schema)
        lay.addLayout(f)
        self.erreur = etiquette("", "erreur")
        self.erreur.setWordWrap(True)
        lay.addWidget(self.erreur)
        bas = QHBoxLayout()
        bas.addStretch(1)
        b = bouton("Annuler")
        b.clicked.connect(self.reject)
        bas.addWidget(b)
        b = bouton("Se connecter", accent=True)
        b.clicked.connect(self._valider)
        bas.addWidget(b)
        lay.addLayout(bas)
        self.util.setFocus()

    def _valider(self):
        if not self.util.text().strip():
            self.erreur.setText("Indiquez l'utilisateur.")
            return
        if self.schema_choisi():
            try:
                nom_schema_oracle(self.schema_choisi())
            except ErreurOutil as e:
                self.erreur.setText(str(e))
                return
        self.accept()

    def schema_choisi(self):
        return self.schema.text().strip() if self.base.moteur == "oracle" else ""

    def identifiants(self):
        u, m = self.util.text().strip(), self.mdp.text()
        self.mdp.clear()
        return u, m


class DialogueConnexionManuelle(QDialog):
    """Connexion à une base qui n'est pas dans l'inventaire. Champs selon le moteur ; rien n'est enregistré
    (ni réglage, ni historique, ni inventaire) : la connexion dure le temps de l'onglet. precedent : champs
    d'une tentative ratée (en mémoire) pour corriger une valeur sans tout retaper."""

    def __init__(self, fen, precedent=None):
        QDialog.__init__(self, fen)
        self.base = None
        self.setWindowTitle("%s - connexion manuelle" % APP_NAME)
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 14)
        t = etiquette("Base qui n'est pas dans l'inventaire de Vault. Connexion éphémère : rien n'est enregistré "
                      "(ni l'adresse, ni le compte, ni le mot de passe) ; le journal d'audit inscrit la connexion et "
                      "les requêtes, comme pour les autres bases.", "discret")
        t.setWordWrap(True)
        lay.addWidget(t)
        f = self.form = QFormLayout()
        self.moteur = QComboBox()
        for m in MOTEURS:
            self.moteur.addItem(icone_moteur(m, 16), NOMS_MOTEURS[m], m)
        self.moteur.currentIndexChanged.connect(self._moteur_change)
        f.addRow("Moteur", self.moteur)
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://hote:9200")
        f.addRow("Adresse", self.url)
        self.hote = QLineEdit()
        self.hote.setPlaceholderText("nom du serveur ou adresse IP")
        f.addRow("Hôte", self.hote)
        self.hotes = QLineEdit()
        self.hotes.setPlaceholderText("hote1:27017,hote2:27017")
        f.addRow("Hôtes", self.hotes)
        self.port = QLineEdit()
        f.addRow("Port", self.port)
        self.instance = QLineEdit()
        self.instance.setPlaceholderText("facultatif : instance nommée (sans port, trouvée par SQL Browser)")
        f.addRow("Instance", self.instance)
        ligne_svc = QHBoxLayout()
        self.genre_svc = QComboBox()
        self.genre_svc.addItem("Service", "service")
        self.genre_svc.addItem("SID", "sid")
        ligne_svc.addWidget(self.genre_svc)
        self.service = QLineEdit()
        self.service.setPlaceholderText("nom du service Oracle (ou SID)")
        ligne_svc.addWidget(self.service, 1)
        self.w_service = QWidget()
        self.w_service.setLayout(ligne_svc)
        ligne_svc.setContentsMargins(0, 0, 0, 0)
        f.addRow("Service / SID", self.w_service)
        self.schema = QLineEdit()
        self.schema.setPlaceholderText("facultatif : schéma courant après la connexion (sinon celui du compte)")
        f.addRow("Schéma", self.schema)
        self.protocole = QComboBox()
        self.protocole.addItem("TCPS (TLS)", "tcps")
        self.protocole.addItem("TCP (sans TLS)", "tcp")
        f.addRow("Protocole", self.protocole)
        self.nom_base = QLineEdit()
        f.addRow("Base", self.nom_base)
        self.source_auth = QLineEdit()
        self.source_auth.setPlaceholderText("admin")
        f.addRow("Base d'authentification", self.source_auth)
        self.replica = QLineEdit()
        self.replica.setPlaceholderText("facultatif : nom du replica set")
        f.addRow("Replica set", self.replica)
        self.sslmode = QComboBox()
        for v in ("verify-full", "require", "prefer", "disable"):
            self.sslmode.addItem(v, v)
        self.sslmode.setCurrentIndex(1)
        f.addRow("sslmode", self.sslmode)
        self.tls = QCheckBox("Exiger TLS / le chiffrement")
        self.tls.setChecked(True)
        f.addRow("", self.tls)
        self.util = QLineEdit()
        f.addRow("Utilisateur", self.util)
        self.mdp = champ_mot_de_passe()
        f.addRow("Mot de passe", self.mdp)
        ligne_ca = QHBoxLayout()
        ligne_ca.setContentsMargins(0, 0, 0, 0)
        self.ca = QLineEdit()
        self.ca.setPlaceholderText("facultatif : autorité de cette base (en plus du certificat des bases)")
        ligne_ca.addWidget(self.ca, 1)
        b = bouton("Parcourir…")
        b.clicked.connect(self._choisir_ca)
        ligne_ca.addWidget(b)
        self.w_ca = QWidget()
        self.w_ca.setLayout(ligne_ca)
        f.addRow("Certificat", self.w_ca)
        lay.addLayout(f)
        self.erreur = etiquette("", "erreur")
        self.erreur.setWordWrap(True)
        lay.addWidget(self.erreur)
        bas = QHBoxLayout()
        bas.addStretch(1)
        b = bouton("Annuler")
        b.clicked.connect(self.reject)
        bas.addWidget(b)
        b = bouton("Se connecter", accent=True)
        b.clicked.connect(self._valider)
        bas.addWidget(b)
        lay.addLayout(bas)
        self._moteur_change()
        if precedent:
            self.remplir(precedent)
            self.erreur.setText("La connexion précédente n'a pas abouti : corrigez puis relancez.")

    _TEXTES = ("url", "hote", "hotes", "port", "instance", "service", "schema", "nom_base", "source_auth", "replica",
               "util", "mdp", "ca")
    _LISTES = ("moteur", "genre_svc", "protocole", "sslmode")

    def valeurs(self):
        v = {k: getattr(self, k).text() for k in self._TEXTES}
        v.update({k: getattr(self, k).currentData() for k in self._LISTES})
        v["tls"] = self.tls.isChecked()
        return v

    def remplir(self, v):
        for k in self._LISTES:
            w = getattr(self, k)
            if v.get(k) is not None and w.findData(v[k]) >= 0:
                w.setCurrentIndex(w.findData(v[k]))
        for k in self._TEXTES:
            getattr(self, k).setText(str(v.get(k) or ""))
        self.tls.setChecked(bool(v.get("tls", True)))
        self._moteur_change()

    def _moteur_change(self):
        m = self.moteur.currentData()
        visibles = {
            "postgres": (self.hote, self.port, self.nom_base, self.sslmode, self.w_ca),
            "oracle": (self.hote, self.port, self.w_service, self.schema, self.protocole, self.w_ca),
            "mssql": (self.hote, self.port, self.instance, self.nom_base, self.tls),
            "mongo": (self.hotes, self.source_auth, self.replica, self.tls, self.w_ca),
            "elastic": (self.url, self.w_ca),
        }[m]
        for w in (self.url, self.hote, self.hotes, self.port, self.instance, self.w_service, self.schema, self.protocole,
                  self.nom_base, self.source_auth, self.replica, self.sslmode, self.tls, self.w_ca):
            self.form.setRowVisible(w, w in visibles)
        self.port.setPlaceholderText(str(PORTS_DEFAUT.get(m, "")) if m != "oracle" else "1521 (TCP) ou 2484 (TCPS)")
        self.nom_base.setPlaceholderText("facultatif" if m == "mssql" else "postgres")
        self.tls.setText("Exiger le chiffrement (pymssql ne vérifie pas le certificat)" if m == "mssql" else "TLS")
        self.erreur.setText("")
        self.adjustSize()

    def _choisir_ca(self):
        chemin, _f = QFileDialog.getOpenFileName(self, "Certificat d'autorité de la base", os.path.expanduser("~"),
                                                 "Certificats (*.pem *.crt *.cer *.der *.txt *.b64);;Tous (*)")
        if chemin:
            self.ca.setText(chemin_court(chemin))

    def _port(self, defaut):
        t = self.port.text().strip()
        if not t:
            return defaut
        if not t.isdigit() or not 0 < int(t) < 65536:
            raise ValueError("Port invalide : %s" % t)
        return int(t)

    def _valider(self):
        try:
            self.base = self._construire()
        except ValueError as e:
            self.erreur.setText(str(e))
            return
        if not self.util.text().strip():
            self.erreur.setText("Indiquez l'utilisateur.")
            return
        self.accept()

    def _construire(self):
        m = self.moteur.currentData()
        b = Base("", "manuel", "", "", "", m)
        if m == "elastic":
            u = urllib.parse.urlsplit(self.url.text().strip())
            if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password \
                    or not _RE_HOTE_SAISI.match(u.hostname):
                raise ValueError("Adresse attendue : https://hote:9200 (sans compte dans l'adresse).")
            b.url_es = "%s://%s%s" % (u.scheme, u.netloc, u.path.rstrip("/"))
            b.hotes = [(u.hostname, u.port or 9200)]
        elif m == "mongo":
            morceaux = [x.strip() for x in self.hotes.text().split(",") if x.strip()]
            if not morceaux or not all(re.match(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.\-]+)(:\d{1,5})?$", x)
                                       for x in morceaux):
                raise ValueError("Hôtes attendus : hote1:27017,hote2:27017 (rien d'autre).")
            b.hotes = _hotes(",".join(morceaux), 27017)
            b.base = self.source_auth.text().strip() or "admin"
            b.options["authsource"] = b.base
            if self.replica.text().strip():
                if not _RE_NOM_SAISI.match(self.replica.text().strip()):
                    raise ValueError("Nom de replica set invalide.")
                b.options["replicaset"] = self.replica.text().strip()
            if self.tls.isChecked():
                b.options["tls"] = "true"
        else:
            h = self.hote.text().strip()
            if not h or not _RE_HOTE_SAISI.match(h):
                raise ValueError("Hôte invalide : un nom de serveur ou une adresse IP, sans espace ni port.")
            if m == "postgres":
                b.hotes = [(h, self._port(5432))]
                b.base = self.nom_base.text().strip() or "postgres"
                b.options["sslmode"] = self.sslmode.currentData()
            elif m == "oracle":
                tcps = self.protocole.currentData() == "tcps"
                b.hotes = [(h, self._port(2484 if tcps else 1521))]
                valeur = self.service.text().strip()
                if not valeur or not _RE_VALEUR_TNS.match(valeur):
                    raise ValueError("Indiquez le nom de service ou le SID Oracle (lettres, chiffres, . _ $ # -).")
                if self.genre_svc.currentData() == "sid":
                    b.sid = valeur
                else:
                    b.base = valeur
                if self.schema.text().strip():
                    try:
                        nom_schema_oracle(self.schema.text())
                    except ErreurOutil as e:
                        raise ValueError(str(e))
                if tcps:
                    b.options["protocol"] = "tcps"
            elif m == "mssql":
                inst = self.instance.text().strip()
                if inst and not _RE_NOM_SAISI.match(inst):
                    raise ValueError("Nom d'instance invalide.")
                b.hotes = [(h, self._port(0 if inst else 1433))]
                if inst:
                    b.options["instance"] = inst
                b.base = self.nom_base.text().strip()
                if self.tls.isChecked():
                    b.options["encrypt"] = "true"
        ca = self.ca.text().strip()
        if ca and m != "mssql":
            b.ca_pem = lire_certificats_fichier(ca)             # ValueError : message dans la fenêtre
            b.ca_source = "fichier choisi pour cette connexion"
        b.nom = "%s (manuelle)" % (b.hote_principal() or b.url_es)
        b.vault = None
        return b

    def identifiants(self):
        u, m = self.util.text().strip(), self.mdp.text()
        self.mdp.clear()
        return u, m

    def schema_choisi(self):
        return self.schema.text().strip() if self.moteur.currentData() == "oracle" else ""


class DialogueParametres(QDialog):
    def __init__(self, config, parent=None):
        QDialog.__init__(self, parent)
        self.config = config
        self.setWindowTitle("%s - paramètres" % APP_NAME)
        self.setMinimumWidth(620)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 14)
        lay.addWidget(etiquette("Analyse de Vault", "section"))
        f1 = QFormLayout()
        self.kv = QCheckBox("Lire les secrets KV pour y trouver des bases (sinon : moteurs « database » seulement)")
        self.kv.setChecked(bool(config.get("lireKv")))
        f1.addRow("", self.kv)
        self.max_kv = QSpinBox()
        self.max_kv.setRange(10, 20000)
        self.max_kv.setValue(int(config.get("maxSecretsKv") or 300))
        self.max_kv.setSuffix(" secrets par namespace")
        f1.addRow("Au plus", self.max_kv)
        self.filtre_kv = QLineEdit(config.get("filtreKv") or "")
        self.filtre_kv.setPlaceholderText("facultatif : expression régulière sur le chemin, ex. (db|base|sql|mongo|elastic)")
        f1.addRow("Ne lire que", self.filtre_kv)
        lay.addLayout(f1)
        lay.addWidget(etiquette("Bases de données", "section"))
        f2 = QFormLayout()
        self.limite = QSpinBox()
        self.limite.setRange(10, 200000)
        self.limite.setValue(int(config.get("limiteLignes") or 1000))
        self.limite.setSuffix(" lignes / documents")
        f2.addRow("Résultats affichés", self.limite)
        ligne_ca = QHBoxLayout()
        self.ca_bases = QLineEdit(chemin_court(config.get("certificatBases") or ""))
        self.ca_bases.setPlaceholderText("certificat d'autorité commun à toutes les bases (PEM, IBM Cloud Databases)")
        self.ca_bases.setClearButtonEnabled(True)
        ligne_ca.addWidget(self.ca_bases, 1)
        b_ca = bouton("Parcourir…")
        b_ca.clicked.connect(self._choisir_ca_bases)
        ligne_ca.addWidget(b_ca)
        f2.addRow("Certificat des bases", ligne_ca)
        defaut = chemin_certificat_commun()
        self.ca_info = etiquette("Sert à vérifier le certificat de toutes les bases, en plus du trousseau du Mac. "
                                 "Un certificat propre à une base se choisit toujours dans sa fiche."
                                 + (" Champ vide : %s, à côté du script, est utilisé." % FICHIER_CERTIFICAT_COMMUN
                                    if os.path.lexists(defaut) else ""), "discret")
        self.ca_info.setWordWrap(True)
        f2.addRow("", self.ca_info)
        self.tls = QCheckBox("Vérifier le certificat des bases (PostgreSQL « require » devient « verify-full »)")
        self.tls.setChecked(bool(config.get("verifierTlsBases")))
        f2.addRow("", self.tls)
        self.revoquer = QCheckBox("Révoquer les comptes temporaires (rôles dynamiques) à la fermeture de l'onglet")
        self.revoquer.setChecked(bool(config.get("revoquerBaux")))
        f2.addRow("", self.revoquer)
        self.sys = QCheckBox("Masquer les index système d'Elasticsearch (« .kibana », « .security »…)")
        self.sys.setChecked(bool(config.get("masquerIndexSysteme")))
        f2.addRow("", self.sys)
        self.sep = QComboBox()
        for lib, val in (("Point-virgule ( ; )", ";"), ("Virgule ( , )", ","), ("Tabulation", "tab")):
            self.sep.addItem(lib, val)
        self.sep.setCurrentIndex(max(0, self.sep.findData(config.get("separateur") or ";")))
        f2.addRow("Séparateur CSV", self.sep)
        lay.addLayout(f2)
        lay.addWidget(etiquette("Pilotes", "section"))
        t = QTreeWidget()
        t.setRootIsDecorated(False)
        t.setHeaderLabels(["Moteur", "Pilote", "Version", "État"])
        t.setColumnWidth(0, 120)
        t.setColumnWidth(1, 160)
        t.setColumnWidth(2, 90)
        manquants = False
        for m in MOTEURS:
            info = PILOTES.get(m) or {"nom": PAQUETS_PIP.get(m, "?"), "version": "", "erreur": "non chargé"}
            present = bool(info.get("module"))
            manquants = manquants or not present
            it = QTreeWidgetItem([NOMS_MOTEURS[m], info.get("nom", ""), info.get("version", ""),
                                  "présent" if present else "absent"])
            it.setIcon(0, icone_moteur(m, 16))
            it.setForeground(3, QBrush(QColor(C["ok"] if present else C["err"])))
            if not present:
                it.setToolTip(3, info.get("erreur", ""))
            t.addTopLevelItem(it)
        t.setMaximumHeight(150)
        lay.addWidget(t)
        h = QHBoxLayout()
        cmd = etiquette(COMMANDE_PIP, "valeur", selectionnable=True)
        cmd.setFont(police_mono())
        h.addWidget(cmd, 1)
        b = bouton("Copier")
        b.clicked.connect(lambda: copier_texte(COMMANDE_PIP))
        h.addWidget(b)
        lay.addLayout(h)
        if manquants:
            lay.addWidget(etiquette("Installez les pilotes manquants avec cette commande (sans droits administrateur), "
                                    "puis relancez l'outil.", "discret"))
        bas = QHBoxLayout()
        bas.addStretch(1)
        annuler = bouton("Annuler")
        annuler.clicked.connect(self.reject)
        bas.addWidget(annuler)
        ok = bouton("Enregistrer", accent=True)
        ok.clicked.connect(self._enregistrer)
        bas.addWidget(ok)
        lay.addSpacing(8)
        lay.addLayout(bas)

    def _choisir_ca_bases(self):
        depart = os.path.dirname(os.path.expanduser(self.ca_bases.text().strip())) or os.path.expanduser("~")
        chemin, _f = QFileDialog.getOpenFileName(self, "Certificat d'autorité des bases", depart,
                                                 "Certificats (*.pem *.crt *.cer *.der *.txt *.b64);;Tous (*)")
        if chemin:
            self.ca_bases.setText(chemin_court(chemin))

    def _enregistrer(self):
        ca = os.path.expanduser(self.ca_bases.text().strip())
        if ca:
            try:
                n = lire_certificats_fichier(ca).count("BEGIN CERTIFICATE")
            except ValueError as e:
                boite_avertir(self, APP_NAME, "Certificat des bases : %s" % e)
                return
            if not n:
                boite_avertir(self, APP_NAME, "Certificat des bases : aucun certificat dans %s." % chemin_court(ca))
                return
        self.config.set("certificatBases", ca)
        filtre = self.filtre_kv.text().strip()
        if filtre:
            try:
                re.compile(filtre)
            except re.error as e:
                boite_avertir(self, APP_NAME, "Expression régulière invalide : %s" % e)
                return
        self.config.set("lireKv", self.kv.isChecked())
        self.config.set("maxSecretsKv", self.max_kv.value())
        self.config.set("filtreKv", filtre)
        self.config.set("limiteLignes", self.limite.value())
        self.config.set("verifierTlsBases", self.tls.isChecked())
        self.config.set("revoquerBaux", self.revoquer.isChecked())
        self.config.set("masquerIndexSysteme", self.sys.isChecked())
        self.config.set("separateur", self.sep.currentData())
        self.config.enregistrer()
        self.accept()


# ======================================================================
# Fenêtre principale
# ======================================================================

ANALYSES_PARALLELES = 3


class FenetrePrincipale(QMainWindow):
    def __init__(self, config, net, vault):
        QMainWindow.__init__(self)
        self.config = config
        self.net = net
        self.vault = vault
        self.autres_vaults = {}         # adresse -> VaultApi (jeton en mémoire) des namespaces d'autres Vault
        self.ns_ajoutes = []            # namespaces ajoutés à la main, pour cette session seulement
        self.manuelle_ratee = None      # champs de la dernière connexion manuelle ratée (mémoire seulement)
        self.deconnexion_demandee = False
        self._generation = 0
        self._file = []
        self._en_cours = 0
        self._total = 0
        self._faits = 0
        self.inventaire = None
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icone_outil("dbaas"))
        self.resize(1480, 920)
        geo = config.get("geometrie")
        if geo:
            try:
                self.restoreGeometry(base64.b64decode(geo))
            except Exception:
                pass

        central = QWidget()
        cl = QVBoxLayout(central)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        entete = QFrame()
        entete.setObjectName("entete")
        el = QHBoxLayout(entete)
        el.setContentsMargins(14, 8, 14, 8)
        el.setSpacing(8)
        el.addWidget(logo_outil(28))
        tl = QVBoxLayout()
        tl.setSpacing(0)
        tl.addWidget(etiquette(APP_NAME, "section"))
        self.lbl_vault = etiquette("", "discret")
        tl.addWidget(self.lbl_vault)
        el.addLayout(tl)
        el.addStretch(1)
        b = bouton("Connexion manuelle…", infobulle="Base qui n'est pas dans l'inventaire : adresse et compte tapés "
                                                   "à la main, rien n'est enregistré (Ctrl+Maj+N)")
        b.clicked.connect(self.connexion_manuelle)
        el.addWidget(b)
        b = bouton("Analyser", infobulle="Relire Vault (F5)")
        b.setIcon(icone("actualiser", C["texte2"], 16))
        b.clicked.connect(self.analyser)
        el.addWidget(b)
        b = bouton("Paramètres")
        b.setIcon(icone("parametres", C["texte2"], 16))
        b.clicked.connect(self.parametres)
        el.addWidget(b)
        b = bouton("Déconnexion")
        b.setIcon(icone("deconnexion", C["texte2"], 16))
        b.clicked.connect(self.deconnecter)
        el.addWidget(b)
        cl.addWidget(entete)

        sep = QSplitter(Qt.Orientation.Horizontal)
        gauche = QWidget()
        gl = QVBoxLayout(gauche)
        gl.setContentsMargins(10, 10, 4, 8)
        self.inventaire = PanneauInventaire(config)
        self.inventaire.selection.connect(self._selection)
        self.inventaire.connexionDemandee.connect(self.connecter)
        self.inventaire.autreCompteDemande.connect(self.connecter_autre_compte)
        self.inventaire.ouvertureVaultDemandee.connect(self.ouvrir_dans_vault)
        self.inventaire.retraitVault.connect(self.retirer_vault)
        gl.addWidget(self.inventaire, 1)
        bas_g = QHBoxLayout()
        b = bouton("Ajouter un namespace…", plat=True,
                   infobulle="Autre namespace de ce Vault, ou d'un autre Vault (chemin complet à saisir)")
        b.clicked.connect(self.ajouter_namespace)
        bas_g.addWidget(b)
        bas_g.addStretch(1)
        gl.addLayout(bas_g)
        sep.addWidget(gauche)
        droite = QWidget()
        dl = QVBoxLayout(droite)
        dl.setContentsMargins(4, 10, 10, 8)
        self.onglets = QTabWidget()
        self.onglets.setTabsClosable(True)
        self.onglets.setMovable(True)
        self.onglets.tabCloseRequested.connect(self.fermer_onglet)
        self.fiche = FicheBase(self)
        self.fiche.connexionDemandee.connect(self.connecter)
        self.fiche.autreCompteDemande.connect(self.connecter_autre_compte)
        self.onglets.addTab(self.fiche, icone("info", C["texte2"], 14), "Fiche")
        self.onglets.tabBar().setTabButton(0, self.onglets.tabBar().ButtonPosition.RightSide, None)
        self.onglets.tabBar().setTabButton(0, self.onglets.tabBar().ButtonPosition.LeftSide, None)
        dl.addWidget(self.onglets, 1)
        sep.addWidget(droite)
        sep.setSizes([470, 1010])
        sep.setStretchFactor(1, 1)
        cl.addWidget(sep, 1)
        self.setCentralWidget(central)
        self._menus()
        self.statusBar().addPermanentWidget(etiquette("%s %s · %s" % (APP_NAME, VERSION, VERSION_DATE), "discret"))
        self._maj_entete()
        QTimer.singleShot(50, self.analyser)

    # --- menus et raccourcis ---
    def _action(self, menu, texte, raccourci, fn):
        a = QAction(texte, self)
        if raccourci:
            a.setShortcut(QKeySequence(raccourci))
        a.setMenuRole(QAction.MenuRole.NoRole)
        a.triggered.connect(fn)
        menu.addAction(a)
        return a

    def _menus(self):
        mb = self.menuBar()
        m = mb.addMenu("Fichier")
        self._action(m, "Connexion manuelle à une base…", "Ctrl+Shift+N", self.connexion_manuelle)
        self._action(m, "Changer de jeton…", "", self.changer_jeton)
        self._action(m, "Paramètres…", "Ctrl+,", self.parametres)
        self._action(m, "Déconnexion", "", self.deconnecter)
        m.addSeparator()
        self._action(m, "Quitter", "Ctrl+Q", self.close)
        m = mb.addMenu("Inventaire")
        self._action(m, "Analyser Vault", "F5", self.analyser)
        self._action(m, "Rechercher", "Ctrl+F", self._chercher)
        self._action(m, "Ajouter un namespace…", "", self.ajouter_namespace)
        m = mb.addMenu("Requête")
        self._action(m, "Exécuter la sélection ou le bloc", "Ctrl+Return", lambda: self._sur_onglet("executer", False))
        self._action(m, "Tout exécuter", "Ctrl+Shift+Return", lambda: self._sur_onglet("executer", True))
        self._action(m, "Arrêter", "", lambda: self._sur_onglet("interrompre"))
        m.addSeparator()
        self._action(m, "Fermer l'onglet", "Ctrl+W", lambda: self.fermer_onglet(self.onglets.currentIndex()))
        m = mb.addMenu("Aide")
        self._action(m, "Pilotes et paramètres…", "", self.parametres)
        self._action(m, "Syntaxe des requêtes", "", self._aide_syntaxe)
        self._action(m, "À propos de %s" % APP_NAME, "", self._a_propos)

    def _sur_onglet(self, methode, *args):
        w = self.onglets.currentWidget()
        if isinstance(w, OngletConnexion):
            getattr(w, methode)(*args)

    def _chercher(self):
        self.inventaire.filtre.setFocus()
        self.inventaire.filtre.selectAll()

    def _maj_entete(self):
        info = getattr(self.vault, "info_jeton", None) or {}
        ttl = info.get("ttl")
        jeton = ""
        if ttl:
            jeton = " · jeton valide encore %s" % duree_lisible(ttl)
        ns = (" · namespace de départ %s" % self.vault.ns_depart) if self.vault.ns_depart else ""
        autres = (" · + %d autre(s) Vault" % len(self.autres_vaults)) if self.autres_vaults else ""
        self.lbl_vault.setText("Vault %s%s%s%s" % (self.vault.hote, ns, jeton, autres))

    # --- analyse de Vault ---
    def reglages_analyse(self):
        return {"lireKv": self.config.get("lireKv"), "maxSecretsKv": self.config.get("maxSecretsKv"),
                "filtreKv": self.config.get("filtreKv")}

    def analyser(self):
        self._generation += 1
        gen = self._generation
        self._file = []
        self._en_cours = 0
        self.inventaire.vider()
        self.fiche.vue_ensemble()
        vault = self.vault
        # seulement les namespaces saisis : jamais de liste des namespaces de Vault
        namespaces = [vault.ns_depart] + [n for n in self.ns_ajoutes if n != vault.ns_depart]
        self._notes_ns = []
        self.inventaire.preparer(namespaces)
        self._file = [(vault, "", n) for n in namespaces]
        for url, autre in self.autres_vaults.items():
            self.inventaire.preparer(autre["namespaces"], url)
            self._file += [(autre["vault"], url, n) for n in autre["namespaces"]]
        self._total = len(self._file)
        self._faits = 0
        self.inventaire.avancement.setText("Analyse : 0/%d namespace(s)…" % self._total)
        self._suivants(gen)

    def _suivants(self, gen):
        reglages = self.reglages_analyse()
        while self._file and self._en_cours < ANALYSES_PARALLELES:
            vault, vid, ns = self._file.pop(0)
            self._en_cours += 1

            def analyse(vault=vault, vid=vid, ns=ns):
                r = analyser_namespace(vault, ns, reglages)
                r.vault, r.vid = vault, vid
                for b in r.bases:
                    b.vault = vault
                return r

            def ok(res, gen=gen):
                if gen != self._generation:
                    return
                self._en_cours -= 1
                self._faits += 1
                self.inventaire.remplir(res)
                self._avancement()
                self._suivants(gen)

            def ko(e, ns=ns, gen=gen, vault=vault, vid=vid):
                if gen != self._generation:
                    return
                self._en_cours -= 1
                self._faits += 1
                res = ResultatNs(ns)
                res.vault, res.vid = vault, vid
                res.refuse = isinstance(e, HttpError) and e.status == 403
                res.notes.append(message_erreur(e).split("\n")[0])
                self.inventaire.remplir(res)
                self._avancement()
                self._suivants(gen)
            lancer(analyse, ok, ko)

    def _avancement(self):
        bases = self.inventaire.toutes_les_bases()
        comptes = sum(len(b.comptes) for b in bases)
        if self._faits < self._total:
            self.inventaire.avancement.setText("Analyse : %d/%d namespaces · %d base(s) trouvée(s)…"
                                               % (self._faits, self._total, len(bases)))
        else:
            notes = getattr(self, "_notes_ns", [])
            self.inventaire.avancement.setText("%d base(s), %d compte(s) dans %d namespace(s)%s"
                                               % (len(bases), comptes, self._total,
                                                  (" · " + notes[0]) if notes else ""))
            self.statusBar().showMessage("Analyse de Vault terminée", 5000)
        if self.fiche.base is None:
            self.fiche.vue_ensemble()

    def ajouter_namespace(self):
        d = DialogueNamespace(self)
        if d.exec() != QDialog.DialogCode.Accepted:
            return
        vault, nom = d.vault_choisi or self.vault, d.nom
        principal = vault is self.vault
        url = getattr(vault, "base", "")
        vid = "" if principal else url
        if not principal:
            autre = self.autres_vaults.setdefault(url, {"vault": vault, "namespaces": []})
            autre["vault"] = vault
            self._maj_entete()
        elif nom not in self.ns_ajoutes:
            self.ns_ajoutes.append(nom)
        gen = self._generation

        def ajouter(namespaces):
            if gen != self._generation:
                return
            nouveaux = [n for n in namespaces if (vid, n) not in self.inventaire.resultats
                        and (vault, vid, n) not in self._file]
            if not principal:
                autre = self.autres_vaults.get(url)
                if autre is None:
                    return
                autre["namespaces"] += [n for n in nouveaux if n not in autre["namespaces"]]
            if not nouveaux:
                self.statusBar().showMessage("Namespace déjà dans l'inventaire.", 4000)
                return
            self.inventaire.preparer(nouveaux, vid)
            self._file += [(vault, vid, n) for n in nouveaux]
            self._total += len(nouveaux)
            self._suivants(gen)
        ajouter([nom])

    def retirer_vault(self, url):
        if any((o.base.vault is not None and getattr(o.base.vault, "base", "") == url) for o in self.onglets_connexion()):
            boite_info(self, APP_NAME, "Fermez d'abord les onglets ouverts sur les bases de ce Vault.")
            return
        self.autres_vaults.pop(url, None)
        self._file = [t for t in self._file if t[1] != url]
        self.inventaire.retirer_vault(url)
        self.fiche.vue_ensemble()
        self._maj_entete()

    def vault_de(self, base):
        return base.vault if base is not None and base.vault is not None else self.vault

    # --- fiche ---
    def _selection(self, objet):
        if not objet:
            return
        genre, obj = objet[0], objet[1]
        if genre == "base":
            if self.fiche.base is not obj:
                self.fiche.afficher(obj)
        elif genre == "compte":
            if self.fiche.base is not obj.base:
                self.fiche.afficher(obj.base, obj)
            else:
                self.fiche.selectionner_compte(obj)
        elif genre == "ns":
            self.fiche.vue_ensemble(obj, objet[2] if len(objet) > 2 else "")
        self.onglets.setCurrentIndex(0)

    # --- connexions ---
    def fabrique(self, base=None):
        return connecteur_pour

    def connecter(self, base, compte, base_courante=None, origine=None, identifiants=None, schema="", si_echec=None,
                  si_succes=None):
        """identifiants : (utilisateur, mot de passe) tapés à la main (compte saisi, connexion manuelle) ;
        gardés en mémoire le temps de la connexion seulement, jamais enregistrés."""
        if base.moteur == "inconnu":
            boite_info(self, APP_NAME, "%s : moteur non pris en charge par l'outil." % base.libelle_moteur)
            return
        if not self.vault_de(base).demo and pilote(base.moteur) is None:
            boite_avertir(self, APP_NAME, message_pilote_absent(base.moteur))
            return
        if not compte.connectable():
            boite_info(self, APP_NAME, "Le mot de passe de %s n'est pas lisible : choisissez un autre "
                                                    "compte." % compte.libelle())
            return
        reglages = dict(self.config.data)
        if base.moteur == "elastic" and base.url_es.startswith("http://"):
            rep = boite_question(self, APP_NAME, "%s est en http : le mot de passe circulera en clair. "
                                                       "Continuer ?" % base.url_es,
                                       QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                       QMessageBox.StandardButton.No)
            if rep != QMessageBox.StandardButton.Yes:
                if si_echec:
                    si_echec()
                return
            reglages["_http_ok"] = True
        if identifiants is None and origine is not None:
            identifiants = (origine.conn.utilisateur, origine.conn._mdp)
        elif identifiants is None and compte.origine == "dynamique":
            rep = boite_question(
                self, APP_NAME, "Vault va créer un compte temporaire sur %s (rôle %s%s).\n%s\n\nContinuer ?"
                % (base.nom, compte.nom, ", " + compte.details if compte.details else "",
                   "Il sera révoqué à la fermeture de l'onglet." if self.config.get("revoquerBaux")
                   else "Il expirera à la fin de sa durée de vie."),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.Yes)
            if rep != QMessageBox.StandardButton.Yes:
                return
        fabrique = self.fabrique(base)
        vault = self.vault_de(base)
        self.statusBar().showMessage("Connexion à %s avec %s…" % (base.nom, compte.libelle() or compte.nom))
        QApplication.setOverrideCursor(Qt.CursorShape.BusyCursor)

        def travail():
            identite = identite_vault(vault)            # avant de lire le compte : sans identité, rien
            if identifiants is not None:
                util, mdp, bail, duree = identifiants[0], identifiants[1], "", 0
            else:
                util, mdp, bail, duree = obtenir_identifiants(vault, compte)
            c = fabrique(base, util, mdp, reglages, self.net)
            c.audit = {"namespace": compte.ns or base.ns, "vault": getattr(vault, "hote", ""),
                       "compte": "" if compte.origine in ("saisi", "manuelle") else compte.nom,
                       "origine": compte.origine}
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

        def ok(r):
            QApplication.restoreOverrideCursor()
            c, bail, duree = r
            onglet = OngletConnexion(self, base, compte, c, bail, duree)
            onglet.titreChange.connect(lambda o=onglet: self._maj_titre(o))
            k = self.onglets.addTab(onglet, icone_moteur(base.moteur, 14), onglet.titre())
            self.onglets.setTabToolTip(k, "%s\n%s" % (chaine_connexion(base, c.utilisateur), c.version))
            self.onglets.setCurrentIndex(k)
            self.statusBar().showMessage("Connecté à %s (%s)" % (base.nom, c.version), 6000)
            if si_succes:
                si_succes()

        def ko(e):
            QApplication.restoreOverrideCursor()
            self.statusBar().clearMessage()
            if isinstance(e, RefusReseau):
                rep = boite_question(
                    self, APP_NAME, "Le serveur renvoie vers d'autres hôtes que %s (cluster, Oracle RAC…) :\n%s\n\n"
                    "Les autoriser pour cette session ?" % (
                        "celui saisi" if base.source == "manuel" else "ceux de l'inventaire",
                        "\n".join("  %s:%s" % r for r in e.refus)),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
                if rep == QMessageBox.StandardButton.Yes:
                    def autoriser():
                        for h, p in e.refus:
                            resoudre_autorise(h, p)
                    lancer(autoriser, lambda _r: self.connecter(base, compte, base_courante, origine, identifiants,
                                                                schema, si_echec, si_succes),
                           lambda e2: (boite_avertir(self, APP_NAME, message_erreur(e2)), si_echec and si_echec()))
                elif si_echec:
                    si_echec()
                return
            if isinstance(e, HttpError) and e.status == 403:
                boite_avertir(self, APP_NAME, "Vault refuse de donner les identifiants de %s :\n%s"
                                    % (compte.libelle() or compte.nom, message_erreur(e)))
                if si_echec:
                    si_echec()
                return
            texte = message_erreur(e)
            aide = aide_tls(base, texte, self.config.data)
            message = "Connexion impossible à %s avec %s :\n\n%s%s%s" % (
                base.nom, compte.libelle() or compte.nom, texte, aide, aide_connexion(base, texte))
            boite_avertir(self, APP_NAME, message)
            if si_echec:
                si_echec()
        lancer(travail, ok, ko)

    def ouvrir_dans_vault(self, base, compte=None):
        """Ouvre dans le navigateur la page de Vault de la base (ou du compte choisi). La version de Vault,
        lue une fois, choisit le format de l'adresse ; le navigateur demande sa propre connexion à Vault."""
        if base is None:
            return
        vault = self.vault_de(base)
        racine = getattr(vault, "base", "")

        def ouvrir(version):
            url = url_vault_ui(racine, base, compte, version)
            if not url:
                boite_info(self, APP_NAME, "Pas de page Vault pour %s." % base.nom)
                return
            if not QDesktopServices.openUrl(QUrl.fromEncoded(url.encode("ascii"))):
                boite_avertir(self, APP_NAME, "Le navigateur ne s'est pas ouvert. Adresse :\n%s" % url)
                return
            self.statusBar().showMessage("Ouvert dans le navigateur : %s" % url, 8000)
        lancer(lambda: version_vault(vault), ouvrir, lambda _e: ouvrir(None))

    def connecter_autre_compte(self, base):
        """Base de l'inventaire, compte tapé à la main (mémoire seulement)."""
        if base is None:
            return
        d = DialogueIdentifiants(self, base)
        if d.exec() != QDialog.DialogCode.Accepted:
            return
        util, mdp = d.identifiants()
        compte = Compte(util, util, "saisi", base.ns, details="saisi à la main")
        self.connecter(base, compte, identifiants=(util, mdp), schema=d.schema_choisi())

    def connexion_manuelle(self, precedent=None):
        """Base qui n'est pas dans l'inventaire : adresse et compte tapés à la main. Rien n'est enregistré sur le
        disque ; la base n'est pas ajoutée à l'inventaire. Le journal d'audit inscrit la connexion.
        Échec : la fenêtre se rouvre avec les mêmes champs (mot de passe compris) pour corriger une valeur ;
        fermée sans réessayer, elle garde les champs pour la session, sans le mot de passe."""
        d = DialogueConnexionManuelle(self, precedent if precedent is not None else self.manuelle_ratee)
        if d.exec() != QDialog.DialogCode.Accepted:
            if self.manuelle_ratee:
                self.manuelle_ratee = dict(d.valeurs(), mdp="")
            return
        valeurs = d.valeurs()
        base, util, mdp = d.base, *d.identifiants()

        def echec():
            self.manuelle_ratee = dict(valeurs, mdp="")
            QTimer.singleShot(0, lambda: self.connexion_manuelle(valeurs))

        def succes():
            self.manuelle_ratee = None
        self.connecter(base, Compte(util, util, "manuelle", "", details="connexion manuelle"), identifiants=(util, mdp),
                       schema=d.schema_choisi(), si_echec=echec, si_succes=succes)

    def ouvrir_autre_base(self, onglet, nom_base):
        self.connecter(onglet.base, onglet.compte, base_courante=nom_base, origine=onglet)

    def _maj_titre(self, onglet):
        k = self.onglets.indexOf(onglet)
        if k >= 0:
            self.onglets.setTabText(k, onglet.titre())

    def fermer_onglet(self, k):
        w = self.onglets.widget(k)
        if not isinstance(w, OngletConnexion):
            return
        if not w.peut_fermer():
            return
        self.onglets.removeTab(k)
        w.fermer(self.vault_de(w.base), bool(self.config.get("revoquerBaux")))
        w.hide()
        w.deleteLater()

    def onglets_connexion(self):
        return [self.onglets.widget(k) for k in range(self.onglets.count())
                if isinstance(self.onglets.widget(k), OngletConnexion)]

    # --- divers ---
    def parametres(self):
        avant = (self.config.get("lireKv"), self.config.get("maxSecretsKv"), self.config.get("filtreKv"))
        if DialogueParametres(self.config, self).exec() == QDialog.DialogCode.Accepted:
            apres = (self.config.get("lireKv"), self.config.get("maxSecretsKv"), self.config.get("filtreKv"))
            if avant != apres:
                rep = boite_question(self, APP_NAME, "Relancer l'analyse de Vault avec ces réglages ?",
                                           QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
                if rep == QMessageBox.StandardButton.Yes:
                    self.analyser()

    def changer_jeton(self, message=""):
        d = DialogueConnexion(self.config, self.net, self, message or "Saisissez un nouveau jeton.",
                              ns_actuel=self.vault.ns_depart)
        if d.exec() == QDialog.DialogCode.Accepted and d.vault is not None:
            self.vault = d.vault
            self._maj_entete()
            self.analyser()

    def _aide_syntaxe(self):
        texte = ("SQL (PostgreSQL, Oracle, SQL Server)\n"
                 "  Ctrl+Entrée exécute la sélection, sinon le bloc sous le curseur (lignes séparées par une ligne\n"
                 "  vide) ; Ctrl+Maj+Entrée exécute tout l'éditeur (instructions séparées par « ; », « GO »).\n"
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
                 "  Lecture seule : GET, et POST vers _search, _count, _msearch, _sql, _mget…")
        d = QDialog(self)
        d.setWindowTitle("%s - syntaxe des requêtes" % APP_NAME)
        d.resize(860, 520)
        l = QVBoxLayout(d)
        l.addWidget(zone_texte(texte, False, False))
        b = bouton("Fermer", accent=True)
        b.clicked.connect(d.accept)
        l.addWidget(b, 0, Qt.AlignmentFlag.AlignRight)
        d.exec()

    def _a_propos(self):
        pilotes = "\n".join("%s : %s %s" % (NOMS_MOTEURS[m], (PILOTES.get(m) or {}).get("nom", "?"),
                                            (PILOTES.get(m) or {}).get("version", "") if (PILOTES.get(m) or {}).get("module")
                                            else "(absent)") for m in MOTEURS)
        boite_info(self, APP_NAME, "%s\n\nPilotes :\n%s\n\nInventaire des bases rangées dans Vault, "
                                          "connexion et requêtes.\nJeton et mots de passe en mémoire seulement ; "
                                          "lecture seule par défaut."
                          % (version_details(), pilotes))

    def deconnecter(self):
        self.deconnexion_demandee = True
        self.close()

    def closeEvent(self, ev):
        for o in self.onglets_connexion():
            if not o.peut_fermer():
                self.deconnexion_demandee = False
                ev.ignore()
                return
        revoquer = bool(self.config.get("revoquerBaux"))
        for o in self.onglets_connexion():
            o.fermer(self.vault_de(o.base), revoquer, synchrone=True)
        try:
            self.config.set("geometrie", base64.b64encode(bytes(self.saveGeometry())).decode("ascii"))
            self.config.enregistrer()
        except Exception:
            pass
        QMainWindow.closeEvent(self, ev)


def main():
    # Avant le verrou : certificats du trousseau Mac, proxy du système, pilotes des bases.
    exporter_certificats_mac()
    detecter_proxy()
    charger_pilotes()
    installer_verrou()

    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(ORG_NAME)
    apply_theme(app)
    app.setWindowIcon(icone_outil("dbaas"))
    config = Config()
    net = Network(config)
    while True:
        vault = None
        if vault is None:
            d = DialogueConnexion(config, net)
            if d.exec() != QDialog.DialogCode.Accepted or d.vault is None:
                return 0
            vault = d.vault
        fen = FenetrePrincipale(config, net, vault)
        fen.show()
        app.exec()
        if not fen.deconnexion_demandee:
            return 0
        fen.deleteLater()


if __name__ == "__main__":
    sys.exit(main())
