#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PaaS Explorer — explorateur des clusters IBM Cloud Kubernetes Service et Red Hat OpenShift,
façon Explorateur de fichiers Windows 11, pour le Mac du travail.

* Même environnement que les autres outils : PySide6-Essentials + bibliothèque standard.
* Reprend les fonctions de consultation du PaaSExplorer d'origine (comptes, clusters, namespaces, pods, logs,
  YAML, charts Helm, topologie, vue d'ensemble, mode démo), avec favoris et recherche de namespaces.
* Verrou anti-exfiltration (« audit hook » Python, impossible à retirer une fois posé) :
  - le programme ne lance aucun autre programme ;
  - il ne se connecte qu'aux adresses d'IBM Cloud (*.cloud.ibm.com), aux points d'accès que tu
    déclares, et aux domaines que tu ajoutes toi-même dans les paramètres ;
  - certificats toujours vérifiés (ceux du Mac, plus le certificat de l'entreprise si besoin) ;
  - codes à usage unique, jetons et clés restent en mémoire : rien n'est jamais enregistré.
* Connexion comme « oc login -u passcode » : adresse du serveur + namespace(s) + code à usage unique pris sur
  https://iam.cloud.ibm.com/identity/passcode (pas besoin de clé API, ni du droit de lister les clusters).
* Lecture seule, toujours : rien ne se modifie depuis l'outil (il n'envoie que des requêtes GET au cluster).
  Pour modifier (mettre à l'échelle, redémarrer, supprimer, éditer, terminal dans un pod), le bouton
  « Console » ouvre la bonne page de la console web OpenShift, ou du portail IBM Cloud.
* Sobre avec les clusters : au plus 10 requêtes par seconde (pointes à 20) et 4 en même temps par cluster,
  listes gardées 30 s et partagées entre les vues, rien en tâche de fond, pause quand le cluster demande
  de ralentir. Les valeurs des secrets ne sont jamais téléchargées pour les lister, ni affichées.
* Panneau « Santé » : les problèmes constatés dans un namespace, avec leur preuve et le lien vers la console.
* Dossiers d'application dans les favoris (AUID, environnement dev / hors-prod / prod), page du dossier
  avec l'état, les certificats des routes (alerte 60 jours avant l'expiration) et les versions déployées ;
  « Qui contacter ? » sur la vue d'ensemble.
* « Configuration » d'un déploiement (clic droit) : chaque variable et son origine (écrite en dur, ConfigMap,
  Secret : nom et clé seulement), fichiers montés, chemins Vault ; éléments manquants signalés.
  « Où est-ce utilisé ? » sur un ConfigMap, un Secret ou un volume.
* « Comparer deux environnements » (deux namespaces d'un dossier, ou clic droit › Comparer avec) : seulement
  les écarts de configuration ; écarts attendus (nom de l'environnement dans une valeur) masqués au choix.
* « Changements » : chronologie du namespace, photo enregistrée sur le Mac et comparaison avec maintenant.
* « Revue avant mise en prod » : règles déterministes, désactivables une par une.
* Logs de tous les pods d'un deployment mélangés (5 au plus) ; « Copier la commande oc » de chaque vue.
* GreenOps (par namespace) : quota commandé (Terraform), besoin calculé, réservé, consommé ; ce qui peut être
  rendu sans risque et texte prêt pour la demande Terraform.
* Une clé privée écrite dans une route est masquée (YAML affiché, photos enregistrées).
* Liens d'un dossier (GitLab CI, ArgoCD, Vault, Dynatrace, Jira, Espace DevOps…) avec une icône par type,
  reconnu d'après l'adresse ; ouverts dans le navigateur, sans aucune requête de l'outil vers ces services.

Lancement :  ~/mac/explorer/venv/bin/python ~/mac/explorer/paasexplorer.py
"""

import base64
import datetime
import datetime as _dt
import gzip
import hashlib
import io
import json
import math
import os
import queue
import random
import re
import shutil
import socket
import ssl
import sys
import threading
import time
import zipfile
from collections import deque
from contextlib import contextmanager
from html import escape as html_escape
from urllib.parse import parse_qs, urlencode, urlsplit

APP_NAME = "PaaS Explorer"
ORG_NAME = "explorateur-maison"
VERSION = "2.24"          # à augmenter à chaque modification (1.0.0 = version d'origine en Tkinter)
VERSION_DATE = "21/12/2026"
IS_MAC = sys.platform == "darwin"
IS_WIN = sys.platform.startswith("win")
KEY_ALT = "⌥" if IS_MAC else "Alt+"           # touches dans les textes : ⌥↑ sur Mac, Alt+↑ sur Windows
KEY_CMD = "⌘" if IS_MAC else "Ctrl+"
HERE = os.path.dirname(os.path.abspath(__file__))


def version_details():
    """Version du script, de Python et de PySide6 (pour comparer avec un collègue)."""
    try:
        import PySide6
        qt = PySide6.__version__
    except ImportError:
        qt = "absent"
    return f"{APP_NAME} {VERSION} du {VERSION_DATE} — Python {sys.version.split()[0]}, PySide6 {qt}"




# ======================================================================================
# Verrou anti-exfiltration (version PaaS : aucun programme lancé, réseau limité à IBM Cloud)
# ======================================================================================

_BLOCKED_MODULES = frozenset({
    "ftplib", "smtplib", "imaplib", "poplib", "nntplib", "telnetlib", "xmlrpc", "socketserver", "asyncio",
    "webbrowser", "requests", "httpx", "aiohttp", "paramiko", "multiprocessing", "mailbox", "urllib3",
    "http.server", "http.cookiejar", "urllib.request", "urllib.robotparser", "wsgiref", "smtpd", "ctypes",
})
_QT_NET = frozenset({
    "QtNetwork", "QtNetworkAuth", "QtWebEngineCore", "QtWebEngineWidgets", "QtWebEngineQuick",
    "QtWebSockets", "QtWebChannel", "QtWebView", "QtHttpServer", "QtRemoteObjects",
    "QtBluetooth", "QtNfc", "QtMqtt", "QtCoap", "QtSerialBus", "QtPdf", "QtPdfWidgets",
})
_EVENTS_FORBIDDEN = frozenset({
    "os.system", "os.spawn", "os.startfile", "os.posix_spawn", "os.posix_spawnp", "os.exec", "os.fork",
    "os.forkpty", "pty.spawn", "subprocess.Popen", "webbrowser.open", "urllib.Request", "socket.bind",
    "socket.sendto", "socket.sendmsg", "socket.gethostbyname", "socket.gethostbyname_ex",
    "socket.gethostbyaddr", "socket.getnameinfo", "socket.sethostname", "ctypes.dlopen", "ctypes.dlsym",
    "ctypes.cdata",
})
_LIBS_FORBIDDEN = ("QtNetwork", "Qt6Network", "QtWebEngine", "Qt6WebEngine", "QtWebSockets", "Qt6WebSockets",
                   "QtHttpServer", "qpdf", "QtPdf", "Qt6Pdf")
_VERROU = {"actif": False}
_RESEAU = {"hotes": set(), "ips": set()}  # (hôte, port) autorisés, puis (ip, port) résolues pour eux


def module_interdit(name):
    if not isinstance(name, str):
        return False
    parts = name.split(".")
    if parts[0] in _BLOCKED_MODULES or ".".join(parts[:2]) in _BLOCKED_MODULES:
        return True
    return parts[0] == "PySide6" and len(parts) > 1 and parts[1] in _QT_NET


def _norm_host(host):
    if isinstance(host, bytes):
        host = host.decode("idna", "replace")
    return str(host or "").strip().lower().rstrip(".").strip("[]")


def autoriser_hote(host, port):
    """Ouvre une adresse précise (hôte, port). Appelé uniquement par NET, après contrôle du domaine."""
    _RESEAU["hotes"].add((_norm_host(host), int(port)))


def hotes_autorises():
    return sorted(f"{h}:{p}" for h, p in _RESEAU["hotes"])


def installer_verrou():
    """Pose le verrou. Python ne permet pas de le retirer ensuite."""
    if _VERROU["actif"]:
        return
    already = sorted(m for m in list(sys.modules) if module_interdit(m))
    if already:
        raise SystemExit("[verrou] modules interdits déjà chargés : " + ", ".join(already))

    def hook(event, args):
        if event == "import":
            if module_interdit(args[0]):
                raise ImportError(f"[verrou] module interdit : {args[0]}")
        elif event in _EVENTS_FORBIDDEN:
            if event == "ctypes.dlopen" and args and args[0] is None:
                return
            raise PermissionError(f"[verrou] interdit : {event}")
        elif event == "socket.getaddrinfo":
            try:
                port = int(args[1])
            except (TypeError, ValueError):
                port = -1
            if (_norm_host(args[0]), port) not in _RESEAU["hotes"]:
                raise PermissionError(f"[verrou] adresse non autorisée : {args[0]}:{args[1]}")
        elif event == "socket.connect":
            addr = args[1]
            if not (isinstance(addr, tuple) and len(addr) >= 2 and (str(addr[0]), int(addr[1])) in _RESEAU["ips"]):
                raise PermissionError(f"[verrou] connexion refusée : {addr!r}"[:200])

    sys.addaudithook(hook)
    _VERROU["actif"] = True


def resoudre_autorise(host, port):
    """Résout une adresse autorisée et retient ses IP : seules celles-ci pourront être contactées."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for info in infos:
        _RESEAU["ips"].add((str(info[4][0]), int(port)))
    return infos


def bibliotheques_chargees():
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as fh:
                return sorted({line.split()[-1] for line in fh if "/" in line})
        except OSError:
            return []
    return []


def controle_reseau():
    """Auto-contrôle : rien d'interdit ne doit être chargé."""
    problems = [m for m in list(sys.modules) if module_interdit(m)]
    problems += [lib for lib in bibliotheques_chargees() if any(x in lib for x in _LIBS_FORBIDDEN)]
    return problems


def proxy_windows():
    """Proxy saisi dans Windows (Paramètres › Réseau et Internet › Proxy) : (adresse, exceptions). Le script de
    configuration automatique (PAC) n'est pas lu, comme sur Mac : saisir alors le proxy dans les Paramètres."""
    if not IS_WIN:
        return "", []
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            def value(name):
                try:
                    return winreg.QueryValueEx(key, name)[0]
                except OSError:
                    return ""
            server = str(value("ProxyServer") or "") if value("ProxyEnable") else ""
            override = str(value("ProxyOverride") or "")
    except (ImportError, OSError):
        return "", []
    url = ""
    if server:
        parts = dict(p.split("=", 1) for p in server.split(";") if "=" in p)
        url = (parts.get("https") or parts.get("http") or "") if parts else server.split(";")[0]
        url = url.strip()
        if url and "://" not in url:
            url = "http://" + url
    bypass = [b.strip() for b in override.split(";") if b.strip() and b.strip().lower() != "<local>"]
    return url, bypass


def certificats_du_mac():
    """Certificats racine du Mac (Apple + ceux installés par l'entreprise dans le trousseau Système).
    Lus UNE fois au démarrage, avant la pose du verrou (après, plus aucun programme ne peut être lancé)."""
    if not IS_MAC:
        return ""
    import subprocess
    keychains = [k for k in ("/System/Library/Keychains/SystemRootCertificates.keychain",
                             "/Library/Keychains/System.keychain") if os.path.exists(k)]
    try:
        out = subprocess.run(["/usr/bin/security", "find-certificate", "-a", "-p"] + keychains,
                             capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout if out.returncode == 0 else ""


# ======================================================================================
# Stockage (dossier privé du compte, copies de sécurité avant chaque écriture)
# ======================================================================================

def data_dir(*parts):
    if IS_MAC:
        base = os.path.expanduser("~/Library/Application Support/" + APP_NAME)
    elif IS_WIN:                                  # %APPDATA%\PaaS Explorer (propre au compte Windows)
        base = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME)
    else:
        base = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "paas-explorer")
    path = os.path.join(base, *parts)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


IAM_DEFAULT = "https://iam.cloud.ibm.com"
CS_DEFAULT = "https://containers.cloud.ibm.com"
IAM_PRIVATE = "https://private.iam.cloud.ibm.com"          # réseau privé IBM
CS_PRIVATE = "https://private.containers.cloud.ibm.com"
ACCOUNTS_DEFAULT = "https://accounts.cloud.ibm.com"   # liste des comptes (« Select an account »)
# Types proposés par « Nouvelle connexion » (2.24 : OpenShift seul). « iks » (cluster Kubernetes) et « ibm »
# (compte IBM Cloud entier) sont masqués, pas retirés : les connexions de ces types déjà enregistrées marchent
# toujours, et les remettre ici réaffiche le choix du type, « Ajouter un compte IBM Cloud… » et les textes d'accueil.
KINDS_SHOWN = ("cluster",)
DEFAULT_DOMAINS = ("cloud.ibm.com",)
DEFAULT_SETTINGS = {
    "showSystemNamespaces": False, "detailsPane": True, "logTail": 500, "navWidth": 290,
    "windowGeometry": "", "useMacCerts": True, "caFile": "", "proxy": "auto", "extraDomains": [],
    "language": "en",                 # langue de l'interface : « en » (par défaut) ou « fr »
}


class Config:
    def __init__(self, folder=None):
        self.dir = folder or data_dir()
        self.path = os.path.join(self.dir, "config.json")
        self.data = {"version": 1, "settings": dict(DEFAULT_SETTINGS), "accounts": [], "clusterPrefs": {},
                     "favorites": [], "folders": [], "nsCache": {}, "reviewRules": {}}
        self.imported = False
        if os.path.isfile(self.path):
            self.load()
        elif folder is None:
            self.imported = self.import_original()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
        except (OSError, ValueError):
            try:
                shutil.copy2(self.path, self.path + ".illisible")
            except OSError:
                pass
            return
        for key, value in loaded.items():
            if key == "settings" and isinstance(value, dict):
                self.data["settings"].update({k: v for k, v in value.items() if k in DEFAULT_SETTINGS})
            elif key in self.data:
                self.data[key] = value
        self.data["accounts"] = [clean_account(a) for a in self.data.get("accounts", []) if isinstance(a, dict)]

    def import_original(self):
        """Premier lancement : reprend la liste des comptes du PaaSExplorer d'origine (jamais les clés)."""
        old = (os.path.expanduser("~/Library/Application Support/PaaSExplorer/config.json") if IS_MAC else
               os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"),
                            "paasexplorer", "config.json"))
        try:
            with open(old, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
        except (OSError, ValueError):
            return False
        accs = [clean_account(a) for a in loaded.get("accounts", []) if isinstance(a, dict) and a.get("name")]
        if not accs:
            return False
        self.data["accounts"] = accs
        st = loaded.get("settings") or {}
        for key in ("showSystemNamespaces", "detailsPane", "logTail", "navWidth"):
            if key in st:
                self.data["settings"][key] = st[key]
        self.save()
        return True

    def save(self):
        if os.path.isfile(self.path):          # copie de sécurité avant d'écraser
            folder = data_dir("copies") if self.dir == data_dir() else os.path.join(self.dir, "copies")
            os.makedirs(folder, mode=0o700, exist_ok=True)
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            try:
                shutil.copy2(self.path, os.path.join(folder, f"config-{stamp}.json"))
                for old in sorted(f for f in os.listdir(folder) if f.startswith("config-"))[:-10]:
                    os.remove(os.path.join(folder, old))
            except OSError:
                pass
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    @property
    def settings(self):
        return self.data["settings"]

    @property
    def accounts(self):
        return self.data["accounts"]

    def cluster_pref(self, cid):
        return self.data["clusterPrefs"].setdefault(cid, {})


NS_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


def clean_account(a):
    """Ce qu'on garde d'une connexion sur disque : jamais de code, de clé ni de jeton, jamais d'option qui coupe
    les certificats. Deux sortes : « cluster » (serveur + namespaces) et « ibm » (compte IBM Cloud)."""
    name = str(a.get("name", "")).strip()
    iam = str(a.get("iamUrl") or IAM_DEFAULT).strip().rstrip("/")
    if a.get("kind") == "cluster" or a.get("server"):
        nss = a.get("namespaces") or []
        if isinstance(nss, str):
            nss = re.split(r"[\s,;]+", nss)
        nss = [n.strip().lower() for n in nss if n and NS_RE.match(n.strip().lower())]
        console = str(a.get("console") or "").strip().rstrip("/")
        out = {"name": name, "kind": "cluster", "server": str(a.get("server", "")).strip().rstrip("/"),
               "namespaces": list(dict.fromkeys(nss)), "iamUrl": iam}
        if console.startswith("https://"):
            out["console"] = console
        return out
    out = {"name": name, "kind": "ibm", "iamUrl": iam,
           "csUrl": str(a.get("csUrl") or CS_DEFAULT).strip().rstrip("/")}
    acct = str(a.get("account") or "").strip().lower()
    if re.match(r"^[0-9a-f]{32}$", acct):          # compte choisi (« Select an account ») : pas un secret
        out["account"] = acct
        out["accountName"] = re.sub(r"[\x00-\x1f\x7f]", "", str(a.get("accountName") or ""))[:120]
    cls = a.get("clusters") or []
    if isinstance(cls, str):
        cls = re.split(r"[\s,;]+", cls)
    cls = [c.strip() for c in cls if c and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$", c.strip())]
    if cls:                                         # « Cluster Kubernetes (IKS) » : seuls ces clusters, par leur nom
        out["clusters"] = list(dict.fromkeys(cls))[:20]
        nss = a.get("namespaces") or []
        if isinstance(nss, str):
            nss = re.split(r"[\s,;]+", nss)
        out["namespaces"] = list(dict.fromkeys(n.strip().lower() for n in nss
                                               if n and NS_RE.match(n.strip().lower())))
    return out


SESSION_SECRETS = {}     # nom du compte -> clé API : en mémoire seulement, jamais sur disque


# ======================================================================================
# Réseau : destinations contrôlées, certificats toujours vérifiés, sans urllib.request
# ======================================================================================

class NetError(Exception):
    pass


class CloudError(Exception):
    def __init__(self, message, status=None, body=""):
        super().__init__(message)
        self.status = status
        self.body = body


class KubeError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _host_matches(host, domain):
    host, domain = _norm_host(host), _norm_host(domain).lstrip("*.").lstrip(".")
    return bool(domain) and (host == domain or host.endswith("." + domain))


class Network:
    """Toutes les connexions du programme passent par ici."""

    def __init__(self):
        self.declared = set()          # hôtes déclarés à la main (points d'accès d'un compte)
        self.extra = []                # domaines ajoutés dans les paramètres
        self.mac_pem = ""
        self.use_mac = True
        self.ca_file = ""
        self.proxy = "auto"
        self._ctx = {}
        self._lock = threading.Lock()

    def configure(self, settings, mac_pem=None):
        if mac_pem is not None:
            self.mac_pem = mac_pem
        self.use_mac = bool(settings.get("useMacCerts", True))
        self.ca_file = (settings.get("caFile") or "").strip()
        self.proxy = (settings.get("proxy") or "auto").strip() or "auto"
        self.extra = [d.strip().lower().lstrip("*.").lstrip(".") for d in settings.get("extraDomains") or []
                      if d and d.strip()]
        with self._lock:
            self._ctx.clear()

    def domains(self):
        return list(DEFAULT_DOMAINS) + [d for d in self.extra if d not in DEFAULT_DOMAINS]

    def declare(self, url):
        u = urlsplit(url or "")
        if u.scheme == "https" and u.hostname:
            self.declared.add(_norm_host(u.hostname))

    def permitted(self, host):
        host = _norm_host(host)
        return host in self.declared or any(_host_matches(host, d) for d in self.domains())

    def refusal(self, host):
        return (f"{host} n'est pas une destination autorisée. Seules les adresses d'IBM Cloud "
                f"({', '.join('*.' + d for d in self.domains())}) et les points d'accès de tes comptes sont "
                "permis : ajoute le domaine dans Paramètres › Réseau si c'est voulu.")

    # ---- certificats
    def context(self, extra_ca=None):
        key = hashlib.sha256((extra_ca or "").encode()).hexdigest()
        with self._lock:
            ctx = self._ctx.get(key)
        if ctx is not None:
            return ctx
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.use_mac and self.mac_pem:
            for pem in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", self.mac_pem, re.S):
                try:                       # un par un : un certificat illisible n'empêche pas les autres
                    ctx.load_verify_locations(cadata=pem)
                except (ssl.SSLError, ValueError):
                    pass
        if self.ca_file:
            try:
                ctx.load_verify_locations(cafile=os.path.expanduser(self.ca_file))
            except (OSError, ssl.SSLError) as exc:
                raise NetError(f"certificat de l'entreprise illisible ({self.ca_file}) : {exc}") from None
        if extra_ca:
            try:
                ctx.load_verify_locations(cadata=extra_ca)
            except (ssl.SSLError, ValueError):
                pass
        with self._lock:
            self._ctx[key] = ctx
        return ctx

    # ---- proxy (variables d'environnement, réglage du Mac, ou adresse donnée dans les paramètres)
    def _proxy_url(self, host):
        mode = self.proxy
        if mode == "none":
            return None
        bypass = []
        if mode == "auto":
            url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
            bypass = [b.strip() for b in (os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "").split(",")]
            if not url and IS_MAC:
                try:
                    import _scproxy
                    url = _scproxy._get_proxies().get("https", "")
                    bypass += list((_scproxy._get_proxy_settings() or {}).get("exceptions", []))
                except Exception:  # noqa: BLE001
                    url = ""
            elif not url and IS_WIN:
                url, more = proxy_windows()
                bypass += more
        else:
            url = mode
        if not url:
            return None
        h = _norm_host(host)
        for b in bypass:
            b = _norm_host(b)
            if b == "*" or (b and (h == b.lstrip("*.").lstrip(".") or h.endswith("." + b.lstrip("*.").lstrip(".")))):
                return None
        return url if "://" in url else "http://" + url

    # ---- connexions
    def _connect(self, host, port, timeout):
        autoriser_hote(host, port)
        infos = resoudre_autorise(host, port)
        last = None
        for family, kind, proto, _canon, addr in infos:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(timeout)
            try:
                sock.connect(addr)
                return sock
            except OSError as exc:
                last = exc
                sock.close()
        raise last or OSError(f"aucune adresse pour {host}")

    def tcp(self, host, port, timeout=30):
        if not self.permitted(host):
            raise NetError(self.refusal(host))
        proxy = self._proxy_url(host)
        try:
            if not proxy:
                return self._connect(host, port, timeout)
            p = urlsplit(proxy)
            if not p.hostname:
                raise NetError(f"adresse de proxy illisible : {proxy}")
            sock = self._connect(p.hostname, p.port or 8080, timeout)
            req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            if p.username:
                from urllib.parse import unquote
                cred = base64.b64encode(f"{unquote(p.username)}:{unquote(p.password or '')}".encode()).decode()
                req += f"Proxy-Authorization: Basic {cred}\r\n"
            sock.sendall((req + "\r\n").encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                head += chunk
                if len(head) > 65536:
                    break
            status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            if " 200" not in status:
                sock.close()
                raise NetError(f"le proxy {p.hostname} refuse la connexion à {host} : {status or 'pas de réponse'}")
            return sock
        except PermissionError as exc:
            raise NetError(str(exc)) from None
        except socket.timeout:
            raise NetError(f"{host} ne répond pas (délai dépassé)") from None
        except OSError as exc:
            hint = "" if proxy else (" — si ton réseau passe par un proxy, indique-le dans Paramètres › Réseau")
            raise NetError(f"connexion impossible à {host} : {exc}{hint}") from None

    def tls(self, host, port, ctx, timeout=30):
        sock = self.tcp(host, port, timeout)
        try:
            return ctx.wrap_socket(sock, server_hostname=host)
        except ssl.SSLCertVerificationError as exc:
            sock.close()
            raise NetError(f"certificat de {host} refusé ({exc.verify_message}). Si un proxy d'entreprise "
                           "intercepte les connexions, indique son certificat racine (.pem) dans "
                           "Paramètres › Réseau.") from None
        except (ssl.SSLError, OSError) as exc:
            sock.close()
            raise NetError(f"échec TLS avec {host} : {exc}") from None

    def request(self, method, url, headers=None, body=None, ctx=None, timeout=30, stream=False):
        """(statut, en-têtes en minuscules, corps) ; avec stream=True : (statut, en-têtes, connexion, réponse)."""
        import http.client
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname:
            raise NetError(f"adresse refusée (https obligatoire) : {url}")
        host, port = u.hostname, u.port or 443
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        net = self
        context = ctx or self.context()

        class _Https(http.client.HTTPSConnection):
            def connect(self):
                self.sock = net.tls(host, port, context, self.timeout)

        if isinstance(body, dict):
            body = urlencode(body).encode()
        elif isinstance(body, str):
            body = body.encode("utf-8")
        conn = _Https(host, port, context=context, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if stream:
                return resp.status, hdrs, conn, resp
            data = resp.read()
            conn.close()
            return resp.status, hdrs, data
        except NetError:
            conn.close()
            raise
        except socket.timeout:
            conn.close()
            raise NetError(f"{host} ne répond pas (délai dépassé)") from None
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise NetError(f"erreur réseau avec {host} : {exc}") from None


NET = Network()


def _short(body):
    txt = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    try:
        js = json.loads(txt)
        for k in ("errorMessage", "description", "message", "error_description", "error"):
            if isinstance(js, dict) and js.get(k):
                return str(js[k])[:300]
    except ValueError:
        pass
    return txt[:300]


def jwt_exp(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return float(json.loads(base64.urlsafe_b64decode(payload)).get("exp", 0))
    except Exception:  # noqa: BLE001
        return 0.0


# ======================================================================================
# IBM Cloud (IAM + API Containers)
# ======================================================================================

IAM_CLI_BASIC = base64.b64encode(b"bx:bx").decode()      # client de la CLI IBM Cloud (ibmcloud login --sso)
IAM_KUBE_BASIC = base64.b64encode(b"kube:kube").decode()
PASSCODE_GRANT = "urn:ibm:params:oauth:grant-type:passcode"
APIKEY_GRANT = "urn:ibm:params:oauth:grant-type:apikey"


def passcode_url(iam_url=None):
    """Page IBM où l'on obtient un code à usage unique (la même que « ibmcloud login --sso »)."""
    return f"{(iam_url or IAM_DEFAULT).rstrip('/')}/identity/passcode"


def is_api_key(code):
    """Une clé API IBM fait 44 caractères ; un code à usage unique, une dizaine."""
    return len((code or "").strip()) >= 30 and not code.strip().startswith("sha256~")


def _http(method, url, headers, data=None, timeout=30, ctx=None, ok_redirect=False):
    try:
        status, hdrs, body = NET.request(method, url, headers, data, ctx=ctx, timeout=timeout)
    except NetError as exc:
        raise CloudError(str(exc)) from None
    if status >= 400 or (status >= 300 and not ok_redirect):
        raise CloudError(f"HTTP {status} sur {urlsplit(url).hostname} : {_short(body)}", status,
                         body.decode("utf-8", "replace"))
    return status, hdrs, body


def iam_token(iam_url, form, basic=None):
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if basic:
        headers["Authorization"] = "Basic " + basic
    try:
        _, _, body = _http("POST", f"{iam_url.rstrip('/')}/identity/token", headers, form)
    except CloudError as exc:
        if form.get("grant_type") == PASSCODE_GRANT and exc.status in (400, 401):
            raise CloudError("Code à usage unique refusé par IBM Cloud : il est faux, déjà utilisé ou expiré. "
                             "Prends-en un nouveau.", exc.status) from None
        raise
    try:
        return json.loads(body)
    except ValueError:
        raise CloudError(f"réponse IAM illisible : {_short(body)}") from None


def openshift_login(server, ca_pem, user, password):
    """Comme « oc login -u <user> -p <password> --server=<server> » (user = passcode ou apikey) :
    renvoie (jeton OAuth OpenShift, expiration)."""
    ctx = NET.context(ca_pem)
    _, _, body = _http("GET", f"{server.rstrip('/')}/.well-known/oauth-authorization-server",
                       {"Accept": "application/json"}, ctx=ctx)
    try:
        auth_ep = json.loads(body)["authorization_endpoint"]
    except (ValueError, KeyError, TypeError):
        raise CloudError("Serveur de connexion OpenShift introuvable sur ce cluster.") from None
    u = urlsplit(auth_ep)
    if u.scheme != "https" or not NET.permitted(u.hostname or ""):
        raise CloudError(NET.refusal(u.hostname or auth_ep))
    url = auth_ep + "?" + urlencode({"client_id": "openshift-challenging-client", "response_type": "token"})
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    try:
        status, headers, _ = _http("GET", url, {"Authorization": "Basic " + basic, "X-CSRF-Token": "a"},
                                   ctx=ctx, ok_redirect=True)
    except CloudError as exc:
        if exc.status == 401:
            what = "Code à usage unique refusé" if user == "passcode" else "Clé API refusée"
            raise CloudError(f"{what} par OpenShift : faux, déjà utilisé ou expiré. Prends-en un nouveau.",
                             401) from None
        raise
    frag = parse_qs(urlsplit(headers.get("location", "")).fragment)
    if "access_token" not in frag:
        raise CloudError(f"Connexion OpenShift refusée (HTTP {status}). Vérifie tes droits sur le cluster.")
    try:
        life = int(frag.get("expires_in", ["86400"])[0])
    except ValueError:
        life = 86400
    return frag["access_token"][0], time.time() + life


def openshift_token_from(server, ca_pem, code):
    """Code à usage unique, jeton OpenShift collé (sha256~…) ou clé API → (jeton, expiration)."""
    code = (code or "").strip()
    if code.startswith("sha256~"):
        return code, time.time() + 86400
    return openshift_login(server, ca_pem, "apikey" if is_api_key(code) else "passcode", code)


def _check_server(server):
    u = urlsplit(server or "")
    if u.scheme != "https" or not u.hostname:
        raise CloudError(f"Adresse de serveur invalide (https obligatoire) : {server}")
    if not NET.permitted(u.hostname):
        raise CloudError(NET.refusal(u.hostname))


class AccountChoice(CloudError):
    """Le code donne accès à plusieurs comptes IBM Cloud : il faut en choisir un (comme « Select an account » de
    « ibmcloud login --sso »). La session est gardée : le choix ne demande pas de nouveau code."""

    def __init__(self, accounts):
        super().__init__("Plusieurs comptes IBM Cloud : choisis celui à utiliser.", 409)
        self.accounts = accounts            # [(identifiant, nom)]


ACCOUNT_RE = re.compile(r"^[0-9a-f]{32}$")                       # identifiant d'un compte IBM Cloud
CLUSTER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")    # nom ou identifiant d'un cluster


def _kubeconfig_parts(body):
    """Réponse de applyRBACAndGetKubeconfig (JSON, ou YAML pour les anciennes versions) → serveur, certificat,
    jeton OIDC et jeton de renouvellement du client « kube ». Rien n'est écrit sur le disque."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    out = {"server": "", "ca": None, "id_token": "", "refresh_token": ""}
    try:
        js = json.loads(text)
    except ValueError:
        js = None
    if isinstance(js, dict):
        try:
            cl = (js.get("clusters") or [{}])[0].get("cluster") or {}
            out["server"] = str(cl.get("server") or "")
            if cl.get("certificate-authority-data"):
                out["ca"] = base64.b64decode(cl["certificate-authority-data"]).decode()
            user = (js.get("users") or [{}])[0].get("user") or {}
            cfg = (user.get("auth-provider") or {}).get("config") or {}
            out["id_token"] = str(cfg.get("id-token") or user.get("token") or "")
            out["refresh_token"] = str(cfg.get("refresh-token") or "")
        except (AttributeError, IndexError, TypeError, ValueError):
            pass
        return out
    out["ca"] = _ca_from_kubeconfig(text)
    for key, field in (("server", "server"), ("id_token", "id-token"), ("refresh_token", "refresh-token")):
        m = re.search(rf'^\s*{field}:\s*"?([^"\s]+)', text, re.M)
        if m:
            out[key] = m.group(1)
    return out


class IbmAccount:
    """Un compte IBM Cloud, ouvert par code à usage unique (comme « ibmcloud login --sso ») ou par clé API.
    account : compte choisi (« Select an account ») ; only : seuls ces clusters (nom ou identifiant), lus un par un
    (getCluster) sans lister le compte, comme « ibmcloud ks cluster config --cluster <nom> »."""
    demo = False
    kind = "ibm"

    def __init__(self, name, apikey=None, passcode=None, iam_url=IAM_DEFAULT, cs_url=CS_DEFAULT, account=None,
                 only=None):
        self.name = name
        self.apikey = apikey or None
        self._passcode = passcode or None
        self._refresh = None
        self.iam_url = (iam_url or IAM_DEFAULT).rstrip("/")
        self.cs_url = (cs_url or CS_DEFAULT).rstrip("/")
        self.account = account if account and ACCOUNT_RE.match(account) else None
        self.account_name = ""
        self.only = [c for c in (only or []) if CLUSTER_RE.match(c)]
        self._choices = None                # comptes proposés, en attente d'un choix
        NET.declare(self.iam_url)
        NET.declare(self.cs_url)
        self._access = (None, 0.0)
        self._id_token = (None, 0.0)
        self._kube = {}                     # cluster -> (jeton OIDC, expiration, jeton de renouvellement « kube »)
        self._oc_tokens = {}
        self._ca_cache = {}
        self._lock = threading.Lock()
        self._auth_lock = threading.Lock()

    # ---- IAM
    def access_token(self, force=False):
        with self._auth_lock:                   # un seul échange à la fois : les autres attendent son jeton
            return self._access_token(force)

    def _iam(self, form, basic=IAM_CLI_BASIC):
        if self.account:
            form = dict(form, bss_account=self.account)
        return iam_token(self.iam_url, form, basic=basic)

    def _access_token(self, force):
        with self._lock:
            tok, exp = self._access
            if tok and not force and time.time() < exp - 120:
                return tok
            code, self._passcode = self._passcode, None        # un code ne sert qu'une fois
            refresh = self._refresh
            pending = self._choices
        if pending and not self.account:
            raise AccountChoice(pending)
        if self.apikey:
            js = iam_token(self.iam_url, {"grant_type": APIKEY_GRANT, "apikey": self.apikey})
        elif refresh:
            try:
                js = self._iam({"grant_type": "refresh_token", "refresh_token": refresh})
            except CloudError:
                raise CloudError("Session IBM Cloud expirée : clic droit sur le compte › Se reconnecter, "
                                 "avec un nouveau code.", 401) from None
        elif code:
            js = self._iam({"grant_type": PASSCODE_GRANT, "passcode": code})
            if not self.account:
                js = self._pick_account(js)
        else:
            raise CloudError("Session IBM Cloud fermée : un nouveau code à usage unique est nécessaire.", 401)
        tok = js["access_token"]
        with self._lock:
            self._access = (tok, float(js.get("expiration") or time.time() + 3000))
            self._refresh = js.get("refresh_token") or self._refresh
        return tok

    def accounts(self, token):
        """Comptes IBM Cloud accessibles (comme « Select an account ») : [(identifiant, nom)], 5 pages au plus."""
        out, url = [], f"{ACCOUNTS_DEFAULT.rstrip('/')}/coe/v2/accounts"
        NET.declare(url)
        for _page in range(5):
            _, _, body = _http("GET", url, {"Authorization": "Bearer " + token, "Accept": "application/json"})
            try:
                js = json.loads(body or b"{}")
            except ValueError:
                break
            for r in js.get("resources") or []:
                guid = str(((r.get("metadata") or {}).get("guid")) or "")
                if ACCOUNT_RE.match(guid):
                    out.append((guid, str(((r.get("entity") or {}).get("name")) or guid)[:120]))
            nxt = js.get("next_url")
            if not nxt:
                break
            u = urlsplit(nxt if "://" in nxt else ACCOUNTS_DEFAULT.rstrip("/") + nxt)
            if u.scheme != "https" or u.hostname != urlsplit(ACCOUNTS_DEFAULT).hostname:
                break
            url = u.geturl()
        return out

    def _pick_account(self, js):
        """Après le code : un seul compte → il est pris ; plusieurs → AccountChoice (la session est gardée)."""
        try:
            found = self.accounts(js["access_token"])
        except CloudError:
            return js                       # liste des comptes refusée : on garde la session telle quelle
        if len(found) == 1:
            self.account, self.account_name = found[0]
            return self._iam({"grant_type": "refresh_token", "refresh_token": js["refresh_token"]}) \
                if js.get("refresh_token") else js
        if len(found) > 1:
            with self._lock:
                self._refresh = js.get("refresh_token") or self._refresh
                self._choices = found
            raise AccountChoice(found)
        return js

    def choose_account(self, guid, name=""):
        """Compte choisi : la prochaine demande de jeton se fait pour lui (session gardée, pas de nouveau code)."""
        if not ACCOUNT_RE.match(guid or ""):
            raise CloudError("Identifiant de compte IBM Cloud invalide.")
        with self._lock:
            self.account, self.account_name = guid, name
            self._choices = None
            self._access = (None, 0.0)
            self._kube.clear()

    def kube_id_token(self, cluster=None, force=False):
        """Jeton OIDC accepté par l'API Kubernetes d'un cluster IKS. Avec une clé API : échange direct. Avec un code :
        comme « ibmcloud ks cluster config », par applyRBACAndGetKubeconfig puis renouvellement par le client
        « kube » (une requête par heure environ, jamais en rafale)."""
        if self.apikey:
            with self._lock:
                tok, exp = self._id_token
                if tok and not force and time.time() < exp - 120:
                    return tok
            js = iam_token(self.iam_url, {"grant_type": APIKEY_GRANT, "apikey": self.apikey,
                                          "response_type": "cloud_iam id_token"}, basic=IAM_KUBE_BASIC)
            tok = js.get("id_token") or js["access_token"]
            with self._lock:
                self._id_token = (tok, jwt_exp(tok) or time.time() + 3000)
            return tok
        cid = (cluster or {}).get("id") or ""
        with self._lock:
            tok, exp, kref = self._kube.get(cid, ("", 0.0, ""))
        if tok and not force and time.time() < exp - 120:
            return tok
        if kref:
            try:
                js = iam_token(self.iam_url, {"grant_type": "refresh_token", "refresh_token": kref},
                               basic=IAM_KUBE_BASIC)
                tok = js.get("id_token") or ""
                if tok:
                    with self._lock:
                        self._kube[cid] = (tok, jwt_exp(tok) or time.time() + 1200,
                                           js.get("refresh_token") or kref)
                    return tok
            except CloudError:
                pass                        # renouvellement refusé : on redemande la configuration du cluster
        parts = self.iks_kubeconfig(cid)
        if not parts["id_token"]:
            raise CloudError("IBM Cloud n'a pas fourni de jeton pour ce cluster Kubernetes. Vérifie tes droits "
                             "sur le cluster (rôle IAM « Lecteur » au moins).", 403)
        return parts["id_token"]

    # ---- clusters
    def _cs_get(self, path, params=None, raw=False):
        url = f"{self.cs_url}{path}" + ("?" + urlencode(params) if params else "")
        headers = {"Authorization": "Bearer " + self.access_token(), "Accept": "application/json"}
        _, _, body = _http("GET", url, headers, timeout=60)
        if raw:
            return body
        try:
            return json.loads(body or b"null")
        except ValueError:
            raise CloudError(f"réponse illisible de l'API Containers : {_short(body)}") from None

    def iks_kubeconfig(self, cluster_id):
        """Comme « ibmcloud ks cluster config --cluster <nom> » : synchronise les droits (RBAC) et renvoie serveur,
        certificat et jeton OIDC. Une requête par connexion (et par renouvellement refusé)."""
        token = self.access_token()
        with self._lock:
            refresh = self._refresh or ""
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json",
                   "Content-Type": "application/json"}
        if refresh:
            headers["X-Auth-Refresh-Token"] = refresh
        url = f"{self.cs_url}/global/v2/applyRBACAndGetKubeconfig"
        try:
            _, _, body = _http("POST", url, headers, json.dumps({"cluster": cluster_id}), timeout=60)
        except CloudError as exc:
            if exc.status not in (404, 405):
                raise
            _, _, body = _http("GET", url + "?" + urlencode({"cluster": cluster_id}),
                               {"Authorization": "Bearer " + token, "Accept": "application/json"}, timeout=60)
        parts = _kubeconfig_parts(body)
        with self._lock:
            if parts["ca"]:
                self._ca_cache[cluster_id] = parts["ca"]
            if parts["id_token"]:
                self._kube[cluster_id] = (parts["id_token"], jwt_exp(parts["id_token"]) or time.time() + 1200,
                                          parts["refresh_token"])
        return parts

    @staticmethod
    def _entry(c):
        ctype = (c.get("type") or "").lower()
        if ctype not in ("kubernetes", "openshift"):
            ctype = "openshift" if "openshift" in (c.get("masterKubeVersion") or "").lower() else "kubernetes"
        se = c.get("serviceEndpoints") or {}
        return {
            "id": c.get("id"), "name": c.get("name"), "type": ctype,
            "region": c.get("region", ""), "state": c.get("state", ""),
            "version": c.get("masterKubeVersion", ""), "provider": c.get("provider", ""),
            "resourceGroup": c.get("resourceGroupName", ""), "workers": c.get("workerCount", ""),
            "public": se.get("publicServiceEndpointURL") or c.get("masterURL") or "",
            "private": se.get("privateServiceEndpointURL") or "",
            "ingress": (c.get("ingress") or {}).get("hostname", ""),
        }

    def list_clusters(self):
        if self.only:                       # clusters nommés : lus un par un, sans le droit de lister le compte
            out = []
            for name in self.only:
                try:
                    out.append(self._entry(self._cs_get("/global/v2/getCluster", {"cluster": name}) or {}))
                except CloudError as exc:
                    if exc.status == 404:
                        raise CloudError(f"Cluster « {name} » introuvable dans ce compte IBM Cloud"
                                         + (f" ({self.account_name})" if self.account_name else "")
                                         + " : vérifie son nom et le compte choisi.", 404) from None
                    if exc.status == 403:
                        raise CloudError(f"IBM Cloud refuse l'accès au cluster « {name} » (HTTP 403 : droits "
                                         "insuffisants sur ce cluster, ou mauvais compte).", 403) from None
                    raise
            return sorted(out, key=lambda x: (x["type"], x["name"] or ""))
        try:
            data = self._cs_get("/global/v2/getClusters") or []
        except CloudError as exc:
            if exc.status == 403:
                raise CloudError("IBM Cloud refuse de lister les clusters de ce compte (HTTP 403 : droits "
                                 "insuffisants). " + (
                                     "Ajoute le cluster à la main avec le bouton « Connexion » (type « Cluster "
                                     "OpenShift » ou « Cluster Kubernetes (IKS) »)." if "iks" in KINDS_SHOWN else
                                     "Ajoute le cluster à la main avec le bouton « Connexion » (type « Cluster "
                                     "OpenShift »)."), 403) from None
            raise
        return sorted((self._entry(c) for c in data), key=lambda x: (x["type"], x["name"] or ""))

    def cluster_ca(self, cluster_id):
        """Autorité de certification du cluster (et synchronisation du RBAC IAM, comme « ibmcloud ks cluster config »)."""
        if cluster_id in self._ca_cache:
            return self._ca_cache[cluster_id]
        ca = None
        try:
            ca = self.iks_kubeconfig(cluster_id)["ca"]
        except (CloudError, ValueError):
            pass
        if not ca:
            try:
                body = self._cs_get(f"/global/v1/clusters/{cluster_id}/config", raw=True)
                with zipfile.ZipFile(io.BytesIO(body)) as z:
                    for n in z.namelist():
                        if n.endswith(".pem") and "key" not in n.lower():
                            ca = z.read(n).decode()
                            break
            except (CloudError, zipfile.BadZipFile, ValueError, KeyError):
                pass
        self._ca_cache[cluster_id] = ca
        return ca

    @staticmethod
    def server_of(cluster, private=False):
        return (cluster["private"] if private and cluster.get("private") else cluster["public"]) or cluster["private"]

    def needs_code(self, cluster, private=False):
        """OpenShift ouvert par code : chaque connexion au cluster demande un nouveau code (comme oc login)."""
        if cluster["type"] != "openshift" or self.apikey:
            return False
        cached = self._oc_tokens.get(self.server_of(cluster, private))
        return not cached or time.time() > cached[1] - 60

    def invalidate(self, cluster):
        for srv in (cluster.get("public"), cluster.get("private")):
            self._oc_tokens.pop(srv, None)

    # ---- client Kubernetes
    def connect(self, cluster, private=False, code=None):
        server = self.server_of(cluster, private)
        if not server:
            raise CloudError("Ce cluster n'expose aucun point d'accès (public ou privé).")
        _check_server(server)
        ca = self.cluster_ca(cluster["id"])
        if cluster["type"] == "openshift" and code:
            self._oc_tokens[server] = openshift_token_from(server, ca, code)

        def token(force=False):
            return self.cluster_token(cluster, server, ca, force)
        token(False)   # authentification immédiate : remonte l'erreur au plus tôt
        kube = KubeClient(server, token, ca, cluster["type"])
        kube.whoami()
        return kube

    # ---- jeton pour le cluster
    def cluster_token(self, cluster, server, ca_pem=None, force=False):
        if cluster["type"] != "openshift":
            return self.kube_id_token(cluster, force)
        cached = self._oc_tokens.get(server)
        if cached and not (force and self.apikey) and time.time() < cached[1] - 60:
            return cached[0]
        if not self.apikey:
            raise CloudError("Session OpenShift expirée : reconnecte-toi avec un nouveau code à usage unique.", 401)
        tok, exp = openshift_login(server, ca_pem, "apikey", self.apikey)
        self._oc_tokens[server] = (tok, exp)
        return tok


class DirectAccount:
    """Connexion directe à un cluster OpenShift : adresse du serveur + namespaces, ouverte par code à usage
    unique (comme « oc login -u passcode -p <code> --server=<serveur> »). Aucun appel à l'API IBM Cloud."""
    demo = False
    kind = "cluster"
    CID = "cluster"

    def __init__(self, meta):
        self.update(meta)
        self._token = (None, 0.0)

    def update(self, meta):
        self.name = meta["name"]
        self.server = meta["server"].rstrip("/")
        self.namespaces = list(meta.get("namespaces") or [])
        self.iam_url = meta.get("iamUrl") or IAM_DEFAULT
        NET.declare(self.server)
        NET.declare(self.iam_url)

    def cluster(self):
        host = urlsplit(self.server).hostname or self.server
        return {"id": self.CID, "name": self.name, "type": "openshift", "region": "", "state": "",
                "version": "", "provider": "", "resourceGroup": "", "workers": "", "public": self.server,
                "private": "", "ingress": "", "host": host}

    def list_clusters(self):
        return [self.cluster()]

    def needs_code(self, cluster=None, private=False):
        tok, exp = self._token
        return not tok or time.time() > exp - 60

    def invalidate(self, cluster=None):
        self._token = (None, 0.0)

    def connect(self, cluster=None, private=False, code=None):
        _check_server(self.server)
        if code:
            self._token = openshift_token_from(self.server, None, code)
        elif self.needs_code():
            raise CloudError("Un code à usage unique est nécessaire pour se connecter.", 401)
        kube = KubeClient(self.server, lambda force=False: self._token[0], None, "openshift")
        try:
            kube.whoami()
        except KubeError as exc:
            if exc.status == 401:
                self.invalidate()
                raise CloudError("Le cluster refuse ce jeton (HTTP 401) : prends un nouveau code.", 401) from None
            raise
        return kube


PORTAL = "https://cloud.ibm.com"
# Ressources que la console OpenShift connaît sous leur nom court dans ses adresses
CONSOLE_PLURALS = {"pods", "services", "configmaps", "secrets", "persistentvolumeclaims", "serviceaccounts",
                   "events", "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs",
                   "routes", "deploymentconfigs", "buildconfigs", "builds", "imagestreams", "ingresses",
                   "horizontalpodautoscalers", "networkpolicies", "roles", "rolebindings", "nodes",
                   "persistentvolumes", "storageclasses", "namespaces", "projects", "resourcequotas",
                   "endpoints", "limitranges"}


def console_ref(res):
    """Nom de la ressource dans les adresses de la console : « deployments » ou « groupe~version~Kind »."""
    if res.get("name") in CONSOLE_PLURALS:
        return res["name"]
    return f"{res.get('group') or 'core'}~{res.get('version', 'v1')}~{res.get('kind', '')}"


def console_link(base, view="cluster", ns=None, res=None, name=None, page=""):
    """Adresse d'une page de la console web OpenShift (là où se font les modifications)."""
    base = (base or "").rstrip("/")
    if not base:
        return ""
    if view == "topology" and ns:
        return f"{base}/topology/ns/{ns}"
    if view == "helm" and ns:
        return f"{base}/helm-releases/ns/{ns}" + (f"/release/{name}" if name else "")
    if res is not None:
        ref = console_ref(res)
        url = f"{base}/k8s/ns/{ns}/{ref}" if ns and res.get("namespaced", True) else f"{base}/k8s/cluster/{ref}"
        return url + (f"/{name}" if name else "") + (f"/{page}" if name and page else "")
    if ns:
        return f"{base}/k8s/cluster/projects/{ns}"
    return base


def portal_link(cluster=None):
    """Page du cluster dans le portail IBM Cloud (ou la liste des clusters si on ne connaît pas son identifiant)."""
    cid = (cluster or {}).get("id")
    kind = "openshift" if (cluster or {}).get("type", "openshift") == "openshift" else "kubernetes"
    if cid and cid != "cluster" and re.match(r"^[A-Za-z0-9-]+$", cid):
        return f"{PORTAL}/kubernetes/clusters/{cid}/overview?platformType={kind}"
    return f"{PORTAL}/kubernetes/clusters?platformType={kind}"


def _ca_from_kubeconfig(text):
    m = re.search(r'certificate-authority-data:\s*"?([A-Za-z0-9+/=]+)', text)
    if m:
        try:
            return base64.b64decode(m.group(1)).decode()
        except Exception:  # noqa: BLE001
            return None
    return None


# ======================================================================================
# Client Kubernetes
# ======================================================================================

# ---------------------------------------------------------------- sobriété envers les clusters
RATE_PER_S = 10          # requêtes par seconde en moyenne, par cluster
RATE_BURST = 20          # pointe autorisée
MAX_PARALLEL = 4         # requêtes en même temps, par cluster (les logs suivis en direct à part)
MAX_STREAMS = 6          # logs suivis en direct en même temps, par cluster
CACHE_TTL = 30           # secondes pendant lesquelles une liste lue sert à toutes les vues
MAX_TRIES = 3            # essais quand le cluster demande de ralentir (429) ou est indisponible (502/503/504)
META_ACCEPT = "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io,application/json"
TABLE_ACCEPT = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"
DISCO_ACCEPT = ("application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,"
                "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json")


class Throttle:
    """Limiteur d'un cluster : RATE_PER_S requêtes par seconde en moyenne (pointes à RATE_BURST),
    MAX_PARALLEL à la fois, et pause générale quand le cluster demande de ralentir. Compte les requêtes envoyées."""

    def __init__(self, rate=RATE_PER_S, burst=RATE_BURST, parallel=MAX_PARALLEL, streams=MAX_STREAMS):
        self.rate, self.burst = float(rate), float(burst)
        self.tokens = float(burst)
        self.stamp = time.monotonic()
        self.pause_until = 0.0
        self.cond = threading.Condition()
        self.slots = threading.BoundedSemaphore(parallel)
        self.streams = threading.BoundedSemaphore(streams)
        self.sent = deque(maxlen=4000)

    def _take(self):
        with self.cond:
            while True:
                now = time.monotonic()
                self.tokens = min(self.burst, self.tokens + (now - self.stamp) * self.rate)
                self.stamp = now
                wait = self.pause_until - now
                if wait <= 0:
                    if self.tokens >= 1:
                        self.tokens -= 1
                        self.sent.append(time.time())
                        return
                    wait = (1 - self.tokens) / self.rate
                self.cond.wait(min(wait, 1.0))

    @contextmanager
    def slot(self):
        """Une requête ordinaire : une place parmi MAX_PARALLEL, et un jeton de débit."""
        self.slots.acquire()
        try:
            self._take()
            yield
        finally:
            self.slots.release()

    def stream_slot(self, timeout=0):
        """Un flux de logs suivi en direct : compte dans le débit, mais pas dans les MAX_PARALLEL places."""
        if not self.streams.acquire(timeout=timeout):
            raise KubeError(f"Déjà {MAX_STREAMS} logs suivis en direct sur ce cluster : arrête-en un d'abord.")
        self._take()

    def stream_done(self):
        self.streams.release()

    def pause(self, seconds):
        with self.cond:
            self.pause_until = max(self.pause_until, time.monotonic() + seconds)
            self.cond.notify_all()

    def recent(self, window=60):
        cut = time.time() - window
        return sum(1 for s in list(self.sent) if s >= cut)


_THROTTLES = {}
_THROTTLES_LOCK = threading.Lock()


def throttle_for(server):
    """Un seul limiteur par serveur, même si plusieurs connexions y mènent."""
    with _THROTTLES_LOCK:
        return _THROTTLES.setdefault(server.rstrip("/").lower(), Throttle())


def _retry_delay(headers, fallback):
    try:
        return max(0.5, min(float((headers or {}).get("retry-after", "")), 30.0))
    except ValueError:
        return fallback


def _age_to_ts(text):
    """« 3d4h », « 12m », « 2y » (colonne Âge d'un tableau Kubernetes) -> date de création approximative."""
    secs = 0
    for n, unit in re.findall(r"(\d+)([ydhms])", str(text or "")):
        secs += int(n) * {"y": 31536000, "d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    if not secs:
        return None
    return (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(seconds=secs)).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask_secret(obj):
    """Copie d'un Secret sans ses valeurs (ni la copie qu'en garde l'annotation « last-applied »)."""
    out = json.loads(json.dumps(obj))
    for key in ("data", "stringData"):
        vals = out.get(key)
        if isinstance(vals, dict):
            for k, v in vals.items():
                try:
                    n = len(base64.b64decode(v)) if key == "data" else len(str(v).encode())
                except (ValueError, TypeError):
                    n = len(str(v))
                vals[k] = f"<masqué : {n} octets>"
    ann = (out.get("metadata") or {}).get("annotations") or {}
    for k in list(ann):
        if k.endswith("last-applied-configuration"):
            ann[k] = "<masqué>"
    return out


class KubeClient:
    demo = False

    def __init__(self, server, token_fn, ca_pem=None, flavor="kubernetes"):
        self.server = server.rstrip("/")
        self.token_fn = token_fn          # token_fn(force: bool) -> str
        self.ca_pem = ca_pem
        self.flavor = flavor
        self.user = ""
        self.console = ""                 # adresse de la console web (trouvée à la connexion)
        self._discovery = None
        self._lock = threading.Lock()
        self.throttle = throttle_for(self.server)
        self._cache = {}                  # clé -> (instant, valeur) ; listes partagées entre les vues
        self._key_locks = {}

    def _token(self, force):
        try:
            return self.token_fn(force)
        except CloudError as exc:
            raise KubeError(str(exc), exc.status) from None

    def whoami(self):
        """Nom de l'utilisateur connecté (OpenShift) ; vérifie au passage que le jeton est accepté."""
        try:
            self.user = self.request("GET", "/apis/user.openshift.io/v1/users/~", timeout=15).get(
                "metadata", {}).get("name", "")
        except KubeError as exc:
            if exc.status in (401,):
                raise
            self.version()
        return self.user

    def namespaces(self, declared=()):
        """Namespaces visibles : la liste complète si on a le droit, sinon les projets OpenShift accessibles
        (comme « oc projects »), plus ceux indiqués à la main. Renvoie (noms, origine)."""
        names, how = [], "déclarés"
        try:
            names = [n["metadata"]["name"] for n in self.list(CATALOG_BY_KEY["namespaces"])]
            how = "tous"
        except KubeError as exc:
            if exc.status == 401:
                raise
            try:
                js = self.request("GET", "/apis/project.openshift.io/v1/projects", timeout=30)
                names = [p["metadata"]["name"] for p in js.get("items", [])]
                how = "projets"
            except KubeError as exc2:
                if exc2.status == 401:
                    raise
        return sorted(set(names) | {d for d in declared if d}), how

    @property
    def ctx(self):
        return NET.context(self.ca_pem)

    def _url(self, path, params=None):
        url = self.server + path
        if params:
            url += "?" + urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
        return url

    def _headers(self, force=False, accept=None):
        return {"Authorization": "Bearer " + self._token(force), "Accept": accept or "application/json, */*"}

    def _raw(self, method, path, params=None, body=None, ctype="application/json", timeout=30, accept=None):
        if method != "GET" or body is not None:          # outil en lecture seule : aucune requête qui modifie
            raise KubeError("Lecture seule : les modifications se font dans la console OpenShift.", 405)
        url = self._url(path, params)
        force, fails = False, 0
        while True:
            try:
                with self.throttle.slot():               # débit et nombre de requêtes simultanées limités
                    status, headers, raw = NET.request("GET", url, self._headers(force, accept), None,
                                                       ctx=self.ctx, timeout=timeout)
            except NetError as exc:
                raise KubeError(f"Cluster injoignable : {exc}") from None
            if status == 401 and not force:
                force = True
                continue
            if status in (429, 502, 503, 504):
                fails += 1
                if fails < MAX_TRIES:                    # le cluster demande de ralentir : tout le monde attend
                    self.throttle.pause(_retry_delay(headers, 2.0 ** fails))
                    continue
            break
        if status >= 400:
            txt = raw.decode("utf-8", "replace")
            try:
                msg = json.loads(txt).get("message") or txt
            except (ValueError, AttributeError):
                msg = txt
            if status == 401:
                msg = "session expirée ou jeton refusé : reconnecte-toi avec un nouveau code"
            elif status == 429:
                msg = (f"le cluster demande de ralentir (trop de requêtes) ; abandon après {MAX_TRIES} essais. "
                       "Réessaie dans une minute.")
            raise KubeError(f"HTTP {status} : {msg[:400]}", status)
        return raw

    def request(self, method, path, params=None, body=None, ctype="application/json", timeout=30, accept=None):
        raw = self._raw(method, path, params, body, ctype, timeout, accept)
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            raise KubeError(f"réponse illisible : {raw[:200]!r}") from None

    # ---- cache partagé : une liste lue sert à toutes les vues pendant CACHE_TTL secondes
    def _cached(self, key, fetch):
        with self._lock:
            klock = self._key_locks.setdefault(key, threading.Lock())
        with klock:                                     # deux demandes identiques : une seule requête
            with self._lock:
                hit = self._cache.get(key)
            if hit is not None and time.monotonic() - hit[0] < CACHE_TTL:
                if isinstance(hit[1], KubeError):           # refus (403) ou type absent (404) : pas redemandé
                    raise hit[1]
                return json.loads(hit[1])
            try:
                val = fetch()
            except KubeError as exc:
                if exc.status in (403, 404):
                    with self._lock:
                        self._cache[key] = (time.monotonic(), exc, time.time())
                raise
            with self._lock:
                self._cache[key] = (time.monotonic(), json.dumps(val), time.time())
            return val

    def fetched_at(self, res, ns=None):
        """Heure (horloge du Mac) à laquelle la liste gardée a été lue sur le cluster, ou None."""
        with self._lock:
            hit = self._cache.get(("list", self.path(res, ns), None))
        return hit[2] if hit is not None and time.monotonic() - hit[0] < CACHE_TTL else None

    def forget(self, ns=None):
        """« Actualiser » : oublie les listes gardées (d'un namespace, ou toutes)."""
        with self._lock:
            if ns is None:
                self._cache.clear()
            else:
                for k in [k for k in self._cache if f"/namespaces/{ns}/" in k[1]]:
                    del self._cache[k]

    def cached_len(self, res, ns=None):
        """Nombre d'objets d'une liste déjà lue (sans requête), ou None."""
        key = ("list", self.path(res, ns), None)
        with self._lock:
            hit = self._cache.get(key)
        if hit is None or time.monotonic() - hit[0] >= CACHE_TTL or isinstance(hit[1], KubeError):
            return None
        return len(json.loads(hit[1]))

    def requests_last_minute(self):
        return self.throttle.recent(60)

    def project_info(self, ns):
        """Étiquettes et annotations du projet (ou du namespace) : pour « Qui contacter ? ». Une requête, gardée."""
        path = (f"/apis/project.openshift.io/v1/projects/{ns}" if self.flavor == "openshift"
                else f"/api/v1/namespaces/{ns}")
        return self._cached(("project", path, None), lambda: self.request("GET", path, timeout=15)).get("metadata", {})

    def text(self, path, params=None, timeout=60):
        return self._raw("GET", path, params, timeout=timeout).decode("utf-8", "replace")

    # ---- découverte
    def discovery(self):
        """Types d'objets du cluster. Découverte groupée (2 requêtes) si le cluster la connaît (Kubernetes ≥ 1.26,
        OpenShift ≥ 4.13) ; sinon une requête par groupe d'API, passée au limiteur. Gardée pour la session."""
        with self._lock:
            if self._discovery is not None:
                return self._discovery
        core = self.request("GET", "/api", accept=DISCO_ACCEPT)
        groups = self.request("GET", "/apis", accept=DISCO_ACCEPT)
        if core.get("kind") == "APIGroupDiscoveryList" and groups.get("kind") == "APIGroupDiscoveryList":
            out = _aggregated_resources(core) + _aggregated_resources(groups)
        else:
            out = _resources("", "v1", self.request("GET", "/api/v1"))
            for g in groups.get("groups", []):
                pv = (g.get("preferredVersion") or {}).get("groupVersion")
                if not pv:
                    continue
                try:
                    out += _resources(g["name"], pv.split("/")[-1], self.request("GET", f"/apis/{pv}", timeout=15))
                except KubeError:
                    continue
        with self._lock:
            self._discovery = out
        return out

    def has(self, group, plural):
        try:
            return any(r["group"] == group and r["name"] == plural for r in self.discovery())
        except KubeError:
            return False

    # ---- lecture / écriture
    @staticmethod
    def path(res, ns=None, name=None, sub=None):
        base = "/api/v1" if not res["group"] else f"/apis/{res['group']}/{res['version']}"
        if res.get("namespaced", True) and ns:
            base += f"/namespaces/{ns}"
        base += f"/{res['name']}"
        if name:
            base += f"/{name}"
        if sub:
            base += f"/{sub}"
        return base

    def list(self, res, ns=None, selector=None):
        path = self.path(res, ns)
        if res.get("name") == "secrets" and not res.get("group") and not selector:
            return self._cached(("list", path, None), lambda: self._secrets_without_values(path))

        def fetch():
            js = self.request("GET", path, {"labelSelector": selector, "limit": 2000}, timeout=60)
            items = js.get("items", [])
            kind = js.get("kind", "")
            kind = kind[:-4] if kind.endswith("List") else kind
            for it in items:
                it.setdefault("kind", kind or res.get("kind", ""))
                it.setdefault("apiVersion", (res["group"] + "/" if res["group"] else "") + res["version"])
            return items
        return self._cached(("list", path, selector), fetch)

    def list_meta(self, res, ns=None, selector=None):
        """Liste en métadonnées seules (nom, étiquettes, dates) : rien du contenu des objets ne voyage."""
        path = self.path(res, ns)

        def fetch():
            js = self.request("GET", path, {"labelSelector": selector, "limit": 2000}, timeout=60, accept=META_ACCEPT)
            return [{"metadata": dict({k: v for k, v in (i.get("metadata") or {}).items()
                                       if k not in ("annotations", "managedFields")})} for i in js.get("items", [])]
        return self._cached(("meta", path, selector), fetch)

    def _secrets_without_values(self, path):
        """Liste des secrets sous forme de tableau (nom, type, nombre de clés, âge), sans aucun objet joint :
        le cluster n'envoie ni les valeurs, ni les annotations (dont « last-applied », qui peut les recopier)."""
        js = self.request("GET", path, {"limit": 2000, "includeObject": "None"}, timeout=60, accept=TABLE_ACCEPT)
        if js.get("kind") != "Table":                  # serveur qui ignore la demande : valeurs effacées aussitôt
            return [dict(mask_secret(i), kind="Secret", apiVersion="v1") for i in js.get("items", [])]
        ns = path.split("/namespaces/")[1].split("/")[0] if "/namespaces/" in path else ""
        cols = [str(c.get("name", "")).lower() for c in js.get("columnDefinitions", [])]
        out = []
        for row in js.get("rows", []):
            cells = row.get("cells", [])

            def cell(name, cells=cells):
                i = cols.index(name) if name in cols else -1
                return cells[i] if 0 <= i < len(cells) else None
            meta = {"name": cell("name"), "namespace": ns, "creationTimestamp": _age_to_ts(cell("age"))}
            obj_meta = (row.get("object") or {}).get("metadata")
            if obj_meta:                               # objet joint malgré tout : on ne garde que l'essentiel
                meta = {k: obj_meta[k] for k in ("name", "namespace", "uid", "creationTimestamp", "labels")
                        if k in obj_meta}
            try:
                nkeys = int(cell("data") or 0)
            except (TypeError, ValueError):
                nkeys = 0
            out.append({"kind": "Secret", "apiVersion": "v1", "metadata": meta, "type": cell("type") or "",
                        "_keys": nkeys})
        return out

    def count(self, res, ns=None):
        """Nombre d'objets d'un type, sans les télécharger : liste déjà lue, sinon une requête « limit=1 »
        (le cluster donne le nombre restant). Renvoie un entier, ou « 500+ » quand il ne le donne pas."""
        n = self.cached_len(res, ns)
        if n is not None:
            return n
        path = self.path(res, ns)

        def fetch():
            js = self.request("GET", path, {"limit": 1}, timeout=20, accept=META_ACCEPT)
            meta = js.get("metadata") or {}
            items = js.get("items") or []
            if meta.get("remainingItemCount") is not None:
                return len(items) + int(meta["remainingItemCount"])
            if not meta.get("continue"):
                return len(items)
            js = self.request("GET", path, {"limit": 500}, timeout=30, accept=META_ACCEPT)
            n = len(js.get("items") or [])
            return f"{n}+" if (js.get("metadata") or {}).get("continue") else n
        return self._cached(("count", path, None), fetch)

    def get(self, res, ns, name):
        obj = self.request("GET", self.path(res, ns, name))
        if obj.get("kind") == "Secret" or (res.get("name") == "secrets" and not res.get("group")):
            obj = mask_secret(obj)                     # valeurs des secrets jamais affichées
        return obj

    # ---- logs
    def logs(self, ns, pod, container=None, tail=500, timestamps=False, previous=False):
        return self.text(f"/api/v1/namespaces/{ns}/pods/{pod}/log",
                         {"container": container, "tailLines": tail or None,
                          "timestamps": "true" if timestamps else None, "previous": "true" if previous else None})

    def logs_follow(self, ns, pod, container, tail, timestamps, stop, on_line, since_time=None):
        """Logs suivis en direct. since_time (RFC 3339) : seulement les lignes écrites depuis cet instant."""
        params = {"container": container, "follow": "true", "tailLines": None if since_time else (tail or None),
                  "sinceTime": since_time, "timestamps": "true" if timestamps else None}
        url = self._url(f"/api/v1/namespaces/{ns}/pods/{pod}/log", params)
        self.throttle.stream_slot()
        try:
            self._follow(url, stop, on_line)
        finally:
            self.throttle.stream_done()

    def _follow(self, url, stop, on_line):
        try:
            status, _, conn, resp = NET.request("GET", url, self._headers(), ctx=self.ctx, timeout=3600, stream=True)
        except NetError as exc:
            raise KubeError(f"Cluster injoignable : {exc}") from None
        if status >= 400:
            msg = resp.read(2000).decode("utf-8", "replace")
            conn.close()
            raise KubeError(f"HTTP {status} : {_short(msg)}", status)

        def watcher():                 # « Arrêter » ferme la connexion, ce qui débloque la lecture
            stop.wait()
            try:
                conn.sock.shutdown(socket.SHUT_RDWR)
            except Exception:  # noqa: BLE001
                pass
        threading.Thread(target=watcher, daemon=True).start()
        try:
            while not stop.is_set():
                raw = resp.readline()
                if not raw:
                    break
                on_line(raw.decode("utf-8", "replace"))
        except (OSError, ValueError):
            pass
        finally:
            conn.close()

    # ---- métriques
    def pod_metrics(self, ns):
        path = f"/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods"
        try:
            js = self._cached(("metrics", path, None), lambda: self.request("GET", path, timeout=15))
        except KubeError:
            return None
        out = {}
        for it in js.get("items", []):
            cpu = mem = 0.0
            for c in it.get("containers", []):
                cpu += cpu_millis(c.get("usage", {}).get("cpu", "0"))
                mem += mem_bytes(c.get("usage", {}).get("memory", "0"))
            out[it["metadata"]["name"]] = (cpu, mem)
        return out

    def version(self):
        try:
            return self.request("GET", "/version", timeout=10).get("gitVersion", "")
        except KubeError:
            return ""

    def find_console(self, fallback=""):
        """Adresse de la console web OpenShift, comme « oc whoami --show-console » (ConfigMap console-public,
        lisible par tout utilisateur connecté). À défaut : <serveur>/console, qui redirige vers la console."""
        try:
            js = self.request("GET", "/api/v1/namespaces/openshift-config-managed/configmaps/console-public",
                              timeout=15)
            url = ((js.get("data") or {}).get("consoleURL") or "").rstrip("/")
            if url.startswith("https://"):
                return url
        except KubeError:
            pass
        return fallback or (self.server + "/console" if self.flavor == "openshift" else "")


# ======================================================================================
# Ressources, catalogue, Helm, YAML, topologie (logique reprise telle quelle de l'original)
# ======================================================================================

def _aggregated_resources(js):
    """Découverte groupée (APIGroupDiscoveryList) : la version préférée de chaque groupe vient en premier."""
    out = []
    for g in js.get("items", []):
        group = (g.get("metadata") or {}).get("name", "") or ""
        versions = g.get("versions") or []
        if not versions:
            continue
        v = versions[0]
        for r in v.get("resources", []):
            kind = (r.get("responseKind") or {}).get("kind", "")
            out.append({"group": group, "version": v.get("version", ""), "name": r.get("resource", ""),
                        "kind": kind, "namespaced": r.get("scope") == "Namespaced", "verbs": r.get("verbs", []),
                        "short": r.get("shortNames", [])})
    return out


def _resources(group, version, js):
    out = []
    for r in js.get('resources', []):
        if '/' in r['name']:
            continue
        out.append({'group': group, 'version': version, 'name': r['name'], 'kind': r.get('kind', ''),
                    'namespaced': r.get('namespaced', False), 'verbs': r.get('verbs', []),
                    'short': r.get('shortNames', [])})
    return out


# ============================================================ quantités
_SUFFIX = {'Ki': 2 ** 10, 'Mi': 2 ** 20, 'Gi': 2 ** 30, 'Ti': 2 ** 40, 'K': 1e3, 'k': 1e3, 'M': 1e6, 'G': 1e9,
           'T': 1e12, 'E': 1e18, 'Ei': 2 ** 60, 'P': 1e15, 'Pi': 2 ** 50}


def cpu_millis(q) -> float:
    q = str(q or '0')
    try:
        if q.endswith('n'):
            return float(q[:-1]) / 1e6
        if q.endswith('u'):
            return float(q[:-1]) / 1e3
        if q.endswith('m'):
            return float(q[:-1])
        return float(q) * 1000
    except ValueError:
        return 0.0


def mem_bytes(q) -> float:
    q = str(q or '0')
    m = re.match(r'^([0-9.eE+-]+)([A-Za-z]*)$', q)
    if not m:
        return 0.0
    try:
        return float(m.group(1)) * _SUFFIX.get(m.group(2), 1)
    except ValueError:
        return 0.0


def human_bytes(n):
    for unit in ('o', 'Kio', 'Mio', 'Gio', 'Tio'):
        if abs(n) < 1024 or unit == 'Tio':
            return f'{n:.0f} {unit}' if unit == 'o' else f'{n:.1f} {unit}'
        n /= 1024


def parse_time(ts):
    if not ts:
        return None
    try:
        return _dt.datetime.strptime(ts[:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def age(ts) -> str:
    t = parse_time(ts) if isinstance(ts, str) else ts
    if not t:
        return ''
    s = int((_dt.datetime.now(_dt.timezone.utc) - t).total_seconds())
    if s < 120:
        return f'{max(s, 0)}s'
    if s < 7200:
        return f'{s // 60}m'
    if s < 172800:
        return f'{s // 3600}h'
    return f'{s // 86400}j'


def age_seconds(ts):
    t = parse_time(ts)
    return (_dt.datetime.now(_dt.timezone.utc) - t).total_seconds() if t else 0


def fmt_time(ts):
    t = parse_time(ts)
    return t.astimezone().strftime('%d/%m/%Y %H:%M:%S') if t else ''


# ============================================================ catalogue
def _m(o):
    return o.get('metadata', {})


def _labels_str(d):
    return ', '.join(f'{k}={v}' for k, v in (d or {}).items())


def pod_status(p):
    """(texte, niveau) — niveau : ok | warn | err | off."""
    st = p.get('status', {})
    if _m(p).get('deletionTimestamp'):
        return 'Terminating', 'warn'
    reason = st.get('reason')
    phase = st.get('phase', 'Unknown')
    for cs in st.get('initContainerStatuses', []) or []:
        w = (cs.get('state') or {}).get('waiting')
        if w and w.get('reason'):
            return f"Init:{w['reason']}", 'err' if 'Err' in w['reason'] or 'Back' in w['reason'] else 'warn'
    for cs in st.get('containerStatuses', []) or []:
        state = cs.get('state') or {}
        if state.get('waiting', {}).get('reason'):
            r = state['waiting']['reason']
            return r, 'err' if r in ('CrashLoopBackOff', 'ErrImagePull', 'ImagePullBackOff', 'CreateContainerConfigError',
                                     'InvalidImageName', 'RunContainerError') else 'warn'
        if state.get('terminated', {}).get('reason') and phase != 'Succeeded':
            return state['terminated']['reason'], 'err'
    if reason:
        return reason, 'warn'
    level = {'Running': 'ok', 'Succeeded': 'off', 'Pending': 'warn', 'Failed': 'err'}.get(phase, 'warn')
    if phase == 'Running':
        css = st.get('containerStatuses', []) or []
        if css and not all(c.get('ready') for c in css):
            return 'Running (non prêt)', 'warn'
    return phase, level


def pod_ready(p):
    css = p.get('status', {}).get('containerStatuses', []) or []
    total = len(p.get('spec', {}).get('containers', [])) or len(css)
    return f'{sum(1 for c in css if c.get("ready"))}/{total}'


def pod_restarts(p):
    return sum(c.get('restartCount', 0) for c in p.get('status', {}).get('containerStatuses', []) or [])


def _workload_level(ready, want):
    if want == 0:
        return 'off'
    return 'ok' if ready >= want else ('err' if ready == 0 else 'warn')


def _deploy_cols(o):
    s, sp = o.get('status', {}), o.get('spec', {})
    want, ready = sp.get('replicas', 0), s.get('readyReplicas', 0)
    imgs = ', '.join(c.get('image', '').split('/')[-1] for c in sp.get('template', {}).get('spec', {}).get('containers', []))
    return [f'{ready}/{want}', s.get('updatedReplicas', 0), s.get('availableReplicas', 0), imgs], _workload_level(ready, want)


def _sts_cols(o):
    s, sp = o.get('status', {}), o.get('spec', {})
    want, ready = sp.get('replicas', 0), s.get('readyReplicas', 0)
    return [f'{ready}/{want}', sp.get('serviceName', '')], _workload_level(ready, want)


def _ds_cols(o):
    s = o.get('status', {})
    want, ready = s.get('desiredNumberScheduled', 0), s.get('numberReady', 0)
    return [want, s.get('currentNumberScheduled', 0), ready, s.get('numberAvailable', 0)], _workload_level(ready, want)


def _rs_cols(o):
    s, sp = o.get('status', {}), o.get('spec', {})
    want, ready = sp.get('replicas', 0), s.get('readyReplicas', 0)
    owner = ', '.join(r.get('name', '') for r in _m(o).get('ownerReferences', []))
    return [want, s.get('replicas', 0), ready, owner], _workload_level(ready, want)


def _pod_cols(o):
    txt, lvl = pod_status(o)
    return [pod_ready(o), txt, pod_restarts(o), o.get('spec', {}).get('nodeName', ''),
            o.get('status', {}).get('podIP', '')], lvl


def _svc_cols(o):
    sp = o.get('spec', {})
    ports = ', '.join(f"{p.get('port')}{'→' + str(p.get('targetPort')) if p.get('targetPort') not in (None, p.get('port')) else ''}"
                      f"/{p.get('protocol', 'TCP')}" for p in sp.get('ports', []) or [])
    ext = ', '.join(i.get('ip') or i.get('hostname', '') for i in
                    (o.get('status', {}).get('loadBalancer', {}).get('ingress') or []))
    return [sp.get('type', ''), sp.get('clusterIP', ''), ext, ports], 'ok'


def _ing_cols(o):
    rules = o.get('spec', {}).get('rules', []) or []
    hosts = ', '.join(r.get('host', '*') for r in rules)
    addr = ', '.join(i.get('ip') or i.get('hostname', '') for i in
                     (o.get('status', {}).get('loadBalancer', {}).get('ingress') or []))
    return [o.get('spec', {}).get('ingressClassName', ''), hosts, addr], 'ok'


def _route_cols(o):
    sp = o.get('spec', {})
    tls = (sp.get('tls') or {}).get('termination', '')
    return [sp.get('host', ''), sp.get('path', ''), (sp.get('to') or {}).get('name', ''), tls or '—'], 'ok'


def _cm_cols(o):
    return [len(o.get('data', {}) or {}) + len(o.get('binaryData', {}) or {})], 'ok'


def _secret_cols(o):
    return [o.get('type', ''), o.get('_keys', len(o.get('data', {}) or {}))], 'ok'


def _pvc_cols(o):
    s, sp = o.get('status', {}), o.get('spec', {})
    phase = s.get('phase', '')
    return [phase, sp.get('volumeName', ''), (s.get('capacity') or {}).get('storage', ''),
            ', '.join(sp.get('accessModes', []) or []), sp.get('storageClassName', '')], \
        'ok' if phase == 'Bound' else 'warn'


def _job_cols(o):
    s, sp = o.get('status', {}), o.get('spec', {})
    comp = f"{s.get('succeeded', 0)}/{sp.get('completions', 1)}"
    lvl = 'err' if s.get('failed') else ('off' if s.get('succeeded') else 'warn')
    dur = ''
    if s.get('startTime') and s.get('completionTime'):
        dur = f"{int((parse_time(s['completionTime']) - parse_time(s['startTime'])).total_seconds())}s"
    return [comp, dur], lvl


def _cron_cols(o):
    sp, s = o.get('spec', {}), o.get('status', {})
    return [sp.get('schedule', ''), 'Oui' if sp.get('suspend') else 'Non', len(s.get('active', []) or []),
            age(s.get('lastScheduleTime')) if s.get('lastScheduleTime') else ''], 'off' if sp.get('suspend') else 'ok'


def _hpa_cols(o):
    sp, s = o.get('spec', {}), o.get('status', {})
    ref = (sp.get('scaleTargetRef') or {})
    return [f"{ref.get('kind', '')}/{ref.get('name', '')}", sp.get('minReplicas', 1), sp.get('maxReplicas', ''),
            s.get('currentReplicas', '')], 'ok'


def _event_cols(o):
    inv = o.get('involvedObject', {}) or o.get('regarding', {})
    t = o.get('type', 'Normal')
    return [t, o.get('reason', ''), f"{inv.get('kind', '')}/{inv.get('name', '')}",
            (o.get('message') or o.get('note') or '').replace('\n', ' '), o.get('count', 1)], \
        'warn' if t == 'Warning' else 'ok'


def _node_cols(o):
    s = o.get('status', {})
    ready = next((c for c in s.get('conditions', []) if c.get('type') == 'Ready'), {})
    ok = ready.get('status') == 'True'
    roles = ', '.join(k.split('/')[-1] for k in _m(o).get('labels', {}) if k.startswith('node-role.kubernetes.io/')) or 'worker'
    cap = s.get('capacity', {})
    zone = _m(o).get('labels', {}).get('topology.kubernetes.io/zone', '')
    return ['Ready' if ok else 'NotReady', roles, s.get('nodeInfo', {}).get('kubeletVersion', ''),
            f"{cpu_millis(cap.get('cpu', '0')) / 1000:.0f}", human_bytes(mem_bytes(cap.get('memory', '0'))), zone], \
        'ok' if ok else 'err'


def _ns_cols(o):
    ph = o.get('status', {}).get('phase', '')
    return [ph, _labels_str(_m(o).get('labels'))[:80]], 'ok' if ph == 'Active' else 'warn'


def _pv_cols(o):
    sp, s = o.get('spec', {}), o.get('status', {})
    claim = sp.get('claimRef') or {}
    return [(sp.get('capacity') or {}).get('storage', ''), s.get('phase', ''),
            f"{claim.get('namespace', '')}/{claim.get('name', '')}" if claim else '', sp.get('storageClassName', '')], 'ok'


def _sc_cols(o):
    return [o.get('provisioner', ''), o.get('reclaimPolicy', ''),
            'Oui' if _m(o).get('annotations', {}).get('storageclass.kubernetes.io/is-default-class') == 'true' else ''], 'ok'


def _dc_cols(o):
    s, sp = o.get('status', {}), o.get('spec', {})
    want, ready = sp.get('replicas', 0), s.get('readyReplicas', 0)
    return [f'{ready}/{want}', s.get('latestVersion', '')], _workload_level(ready, want)


def _role_cols(o):
    return [len(o.get('rules', []) or [])], 'ok'


def _rb_cols(o):
    ref = o.get('roleRef', {})
    subj = ', '.join(f"{s.get('kind', '')[:2]}:{s.get('name', '')}" for s in o.get('subjects', []) or [])
    return [f"{ref.get('kind', '')}/{ref.get('name', '')}", subj[:120]], 'ok'


def _np_cols(o):
    sp = o.get('spec', {})
    sel = _labels_str((sp.get('podSelector') or {}).get('matchLabels')) or '(tous les pods)'
    return [sel, ', '.join(sp.get('policyTypes', []) or [])], 'ok'


def _sa_cols(o):
    return [len(o.get('secrets', []) or [])], 'ok'


def R(key, label, group, version, plural, kind, cols=None, headers=None, namespaced=True, icon='doc'):
    return {'key': key, 'label': label, 'group': group, 'version': version, 'name': plural, 'kind': kind,
            'namespaced': namespaced, 'cols': cols, 'headers': headers or [], 'icon': icon}


def _quota_cols(o):
    st = o.get('status') or {}
    hard, used = st.get('hard') or {}, st.get('used') or {}
    parts = [f"{QUOTA_LABEL.get(r, r)} {_fmt_qty(r, _qty(r, used.get(r, '0')))}/{_fmt_qty(r, _qty(r, v))}"
             for r, v in sorted(hard.items())]
    full = any(_qty(r, used.get(r, '0')) >= _qty(r, v) > 0 for r, v in hard.items())
    return [' · '.join(parts)[:200]], 'err' if full else 'ok'


def _endpoints_cols(o):
    subsets = o.get('subsets') or []
    ready = sum(len(s.get('addresses') or []) for s in subsets)
    notready = sum(len(s.get('notReadyAddresses') or []) for s in subsets)
    return [ready, notready], 'ok' if ready else 'warn'


CATALOG = [
    R('pods', 'Pods', '', 'v1', 'pods', 'Pod', _pod_cols, ['Prêt', 'Statut', 'Redémarrages', 'Nœud', 'IP'], icon='pod'),
    R('deployments', 'Deployments', 'apps', 'v1', 'deployments', 'Deployment', _deploy_cols,
      ['Prêt', 'À jour', 'Disponibles', 'Images'], icon='deploy'),
    R('deploymentconfigs', 'DeploymentConfigs', 'apps.openshift.io', 'v1', 'deploymentconfigs', 'DeploymentConfig',
      _dc_cols, ['Prêt', 'Version'], icon='deploy'),
    R('statefulsets', 'StatefulSets', 'apps', 'v1', 'statefulsets', 'StatefulSet', _sts_cols, ['Prêt', 'Service'],
      icon='deploy'),
    R('daemonsets', 'DaemonSets', 'apps', 'v1', 'daemonsets', 'DaemonSet', _ds_cols,
      ['Désirés', 'Actuels', 'Prêts', 'Disponibles'], icon='deploy'),
    R('replicasets', 'ReplicaSets', 'apps', 'v1', 'replicasets', 'ReplicaSet', _rs_cols,
      ['Désirés', 'Actuels', 'Prêts', 'Propriétaire'], icon='deploy'),
    R('jobs', 'Jobs', 'batch', 'v1', 'jobs', 'Job', _job_cols, ['Complétions', 'Durée'], icon='job'),
    R('cronjobs', 'CronJobs', 'batch', 'v1', 'cronjobs', 'CronJob', _cron_cols,
      ['Planification', 'Suspendu', 'Actifs', 'Dernière exécution'], icon='job'),
    R('services', 'Services', '', 'v1', 'services', 'Service', _svc_cols,
      ['Type', 'Cluster IP', 'IP externe', 'Ports'], icon='net'),
    R('ingresses', 'Ingress', 'networking.k8s.io', 'v1', 'ingresses', 'Ingress', _ing_cols,
      ['Classe', 'Hôtes', 'Adresse'], icon='net'),
    R('routes', 'Routes', 'route.openshift.io', 'v1', 'routes', 'Route', _route_cols,
      ['Hôte', 'Chemin', 'Service', 'TLS'], icon='net'),
    R('networkpolicies', 'NetworkPolicies', 'networking.k8s.io', 'v1', 'networkpolicies', 'NetworkPolicy', _np_cols,
      ['Pods ciblés', 'Types'], icon='net'),
    R('configmaps', 'ConfigMaps', '', 'v1', 'configmaps', 'ConfigMap', _cm_cols, ['Clés'], icon='config'),
    R('secrets', 'Secrets', '', 'v1', 'secrets', 'Secret', _secret_cols, ['Type', 'Clés'], icon='secret'),
    R('hpa', 'HorizontalPodAutoscalers', 'autoscaling', 'v2', 'horizontalpodautoscalers', 'HorizontalPodAutoscaler',
      _hpa_cols, ['Cible', 'Min', 'Max', 'Réplicas'], icon='config'),
    R('resourcequotas', 'ResourceQuotas', '', 'v1', 'resourcequotas', 'ResourceQuota', _quota_cols,
      ['Utilisé / commandé'], icon='config'),
    R('endpoints', 'Endpoints', '', 'v1', 'endpoints', 'Endpoints', _endpoints_cols, ['Prêts', 'Non prêts'],
      icon='net'),
    R('pvc', 'PersistentVolumeClaims', '', 'v1', 'persistentvolumeclaims', 'PersistentVolumeClaim', _pvc_cols,
      ['Statut', 'Volume', 'Capacité', 'Accès', 'Classe'], icon='disk'),
    R('serviceaccounts', 'ServiceAccounts', '', 'v1', 'serviceaccounts', 'ServiceAccount', _sa_cols, ['Secrets'],
      icon='user'),
    R('roles', 'Roles', 'rbac.authorization.k8s.io', 'v1', 'roles', 'Role', _role_cols, ['Règles'], icon='user'),
    R('rolebindings', 'RoleBindings', 'rbac.authorization.k8s.io', 'v1', 'rolebindings', 'RoleBinding', _rb_cols,
      ['Rôle', 'Sujets'], icon='user'),
    R('events', 'Événements', '', 'v1', 'events', 'Event', _event_cols, ['Type', 'Raison', 'Objet', 'Message', 'Nb'],
      icon='event'),
    # ressources du cluster
    R('nodes', 'Nœuds', '', 'v1', 'nodes', 'Node', _node_cols, ['Statut', 'Rôles', 'Version', 'CPU', 'Mémoire', 'Zone'],
      namespaced=False, icon='node'),
    R('namespaces', 'Namespaces', '', 'v1', 'namespaces', 'Namespace', _ns_cols, ['Statut', 'Labels'],
      namespaced=False, icon='folder'),
    R('persistentvolumes', 'PersistentVolumes', '', 'v1', 'persistentvolumes', 'PersistentVolume', _pv_cols,
      ['Capacité', 'Statut', 'Réclamé par', 'Classe'], namespaced=False, icon='disk'),
    R('storageclasses', 'StorageClasses', 'storage.k8s.io', 'v1', 'storageclasses', 'StorageClass', _sc_cols,
      ['Provisionneur', 'Récupération', 'Défaut'], namespaced=False, icon='disk'),
]
CATALOG_BY_KEY = {r['key']: r for r in CATALOG}

NAV_GROUPS = [
    ('Charges de travail', 'workload', ['pods', 'deployments', 'deploymentconfigs', 'statefulsets', 'daemonsets',
                                        'replicasets', 'jobs', 'cronjobs']),
    ('Réseau', 'net', ['services', 'routes', 'ingresses', 'networkpolicies']),
    ('Configuration', 'config', ['configmaps', 'secrets', 'hpa', 'resourcequotas']),
    ('Stockage', 'disk', ['pvc']),
    ('Accès', 'user', ['serviceaccounts', 'roles', 'rolebindings']),
]
OPENSHIFT_ONLY = {'routes', 'deploymentconfigs'}
CLUSTER_KEYS = ['nodes', 'namespaces', 'persistentvolumes', 'storageclasses']


def generic_resource(d):
    """Ressource issue de la découverte (CRD, etc.) -> entrée de catalogue générique."""
    return R(f"{d['group']}/{d['name']}", d['kind'], d['group'], d['version'], d['name'], d['kind'],
             namespaced=d['namespaced'])


def row_for(res, obj):
    """(colonnes, niveau) pour une ligne de liste — Nom et Âge ajoutés par la vue."""
    if res.get('cols'):
        try:
            cols, lvl = res['cols'](obj)
            return [str(c) for c in cols], lvl
        except Exception:
            pass
    return [], 'ok'


# ================================================================== commande oc équivalente
_PLAIN_GROUPS = {"", "apps", "batch", "autoscaling", "networking.k8s.io", "route.openshift.io", "apps.openshift.io",
                 "build.openshift.io", "image.openshift.io", "policy", "rbac.authorization.k8s.io", "storage.k8s.io",
                 "project.openshift.io", "user.openshift.io"}


def oc_resource(res):
    """Nom d'un type pour « oc get » : pluriel, suivi du groupe quand il n'est pas standard (CRD)."""
    return res["name"] if res.get("group", "") in _PLAIN_GROUPS else f"{res['name']}.{res['group']}"


def oc_command(view, ns=None, res=None, names=(), openshift=True, logs=None):
    """Commande en ligne équivalente à ce qui est affiché (à coller dans un terminal déjà connecté).
    logs = (pod, conteneur, précédent, suivi) pour un onglet de logs."""
    oc = "oc" if openshift else "kubectl"
    n = f" -n {ns}" if ns else ""
    if logs:
        pod, container, previous, follow = logs
        return (f"{oc} logs {pod}" + (f" -c {container}" if container else "") + n +
                (" --previous" if previous else "") + (" -f" if follow else ""))
    if view == "list" and res:
        r = oc_resource(res)
        if names:
            return f"{oc} get {r} {' '.join(names)}{n} -o yaml"
        if res.get("key") == "events":
            return f"{oc} get events{n} --sort-by=.lastTimestamp"
        return f"{oc} get {r}{n}" + (" -o wide" if res.get("key") in ("pods", "nodes") else "")
    if view == "topology":
        return f"{oc} get deploy,sts,ds,svc" + (",route" if openshift else "") + n
    if view == "helm":
        return f"helm list{n}"
    if view == "changes":
        return f"{oc} get rs{n} --sort-by=.metadata.creationTimestamp -o wide"
    if view == "review":
        return f"{oc} get deploy,sts{n} -o yaml"
    if view == "greenops":
        return f"{oc} describe quota{n}"
    if view == "all":
        return f"{oc} api-resources --namespaced=true --verbs=list"
    if view in ("overview",) and ns:
        return f"{oc} get all{n}"
    if view == "cluster":
        return f"{oc} projects" if openshift else f"{oc} get namespaces"
    return ""


# ================================================================== dossiers d'application
ENVS = ["dev", "hors-prod", "prod"]
ENV_ORDER = {"dev": 0, "hors-prod": 1, "prod": 2, "": 3}


def image_version(image):
    """« icr.io/banque/api:2.1 » -> « 2.1 » ; sans étiquette -> « latest » ; par empreinte -> « sha256:1234567… »."""
    image = image or ""
    if "@" in image:
        return image.split("@", 1)[1][:15] + "…"
    last = image.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else "latest"


def quick_state(pods, deployments):
    """État rapide d'un namespace (pour « Vérifier le dossier ») : niveau, résumé, versions déployées."""
    bad = 0
    for p in pods:
        st = p.get("status") or {}
        if st.get("phase") == "Succeeded":
            continue
        css = st.get("containerStatuses") or []
        waiting = any(((c.get("state") or {}).get("waiting") or {}).get("reason") in
                      (_IMAGE_REASONS | _START_REASONS | {"CrashLoopBackOff"}) for c in css)
        if waiting or st.get("phase") in ("Failed", "Pending", "Unknown"):
            bad += 1
    notready = []
    for d in deployments:
        want = (d.get("spec") or {}).get("replicas", 1) or 0
        ready = (d.get("status") or {}).get("readyReplicas", 0) or 0
        if want and ready < want:
            notready.append(f"{d['metadata']['name']} {ready}/{want}")
    parts = []
    if bad:
        parts.append(f"{bad} pod{'s' if bad > 1 else ''} en échec")
    if notready:
        parts.append("pas prêts : " + ", ".join(notready[:3]) + ("…" if len(notready) > 3 else ""))
    level = "err" if bad or any(x.split()[-1].startswith("0/") for x in notready) else ("warn" if notready else "ok")
    versions = " · ".join(f"{d['metadata']['name']} {image_version(((d.get('spec') or {}).get('template') or {}).get('spec', {}).get('containers', [{}])[0].get('image', ''))}"
                          for d in sorted(deployments, key=lambda d: d["metadata"]["name"]))
    return level, " · ".join(parts) or "OK", versions


_CONTACT_WORDS = ("owner", "team", "equipe", "équipe", "contact", "responsable", "support", "email", "mail",
                  "app-code", "appcode", "code-ap", "codeap", "ap-code", "auid", "application", "requester")
_CONTACT_SKIP = ("kubernetes.io/metadata.name", "pod-security", "openshift.io/sa.scc", "olm.", "openshift.io/node-selector")


def contacts_from(meta):
    """« Qui contacter ? » : demandeur, nom, description, et étiquettes ou annotations qui parlent d'équipe,
    de responsable, de contact ou d'AUID (ancien « code AP »)."""
    meta = meta or {}
    ann, labels = meta.get("annotations") or {}, meta.get("labels") or {}
    out = []
    for key, label in (("openshift.io/requester", "Demandé par"), ("openshift.io/display-name", "Nom"),
                       ("openshift.io/description", "Description")):
        if ann.get(key):
            out.append((label, _clip(ann[key], 160)))
    for src in (labels, ann):
        for k, v in sorted(src.items()):
            low = k.lower()
            if k.startswith("openshift.io/") and k in ("openshift.io/requester", "openshift.io/display-name",
                                                       "openshift.io/description"):
                continue
            if any(s in low for s in _CONTACT_SKIP) or not any(w in low for w in _CONTACT_WORDS) or not v:
                continue
            out.append((k.split("/")[-1], _clip(v, 120)))
    return out[:8]


# ================================================================== liens d'un dossier
# (type, libellé, icône, mots reconnus dans l'adresse) — dans l'ordre de reconnaissance : le plus précis d'abord
LINK_TYPES = [
    ("gitlabci", "Pipelines (GitLab CI)", "lk_gitlabci", ("/-/pipelines", "/-/jobs", "/-/pipeline_schedules",
                                                          "/-/ci/", ".gitlab-ci.yml")),
    ("ci", "Chaîne de livraison", "lk_ci", ("/pipelines", "jenkins", "radeon", "tekton")),
    ("argocd", "Déploiement (ArgoCD)", "lk_argo", ("argocd", "argo-cd", "/argo", "flux")),
    ("vault", "Secrets (Vault)", "lk_vault", ("hvault", "vault", "cyberark")),
    ("dynatrace", "Dynatrace", "lk_dyna", ("dynatrace",)),
    ("jira", "Jira", "lk_jira", ("jira", "atlassian.net/browse")),
    ("servicenow", "Tickets (ServiceNow)", "lk_ticket", ("servicenow", "service-now")),
    ("supervision", "Supervision", "lk_mon", ("grafana", "prometheus", "instana", "datadog")),
    ("logs", "Logs", "lk_logs", ("kibana", "elastic", "splunk", "opensearch")),
    ("doc", "Documentation", "lk_doc", ("confluence", "wiki", "sharepoint")),
    ("infra", "Infrastructure (Terraform)", "lk_infra", ("terraform", "atlantis")),
    ("quality", "Qualité", "lk_quality", ("sonar", "checkmarx")),
    ("code", "Code source", "lk_code", ("gitlab", "github", "bitbucket")),
    ("devops", "Espace DevOps", "lk_devops", ("devops",)),
    ("other", "Autre", "lk_link", ()),
]
LINK_TYPE = {k: (label, icon) for k, label, icon, _w in LINK_TYPES}
_LINK_SECRET = re.compile(r"(token|password|passwd|pwd|secret|apikey|api_key|access_key|private_token|"
                          r"client_secret|sig|signature)=", re.I)


def detect_link_type(url):
    """Type d'un lien d'après son adresse ; « other » si rien n'est reconnu."""
    low = (url or "").lower()
    for key, _label, _icon, words in LINK_TYPES:
        if any(w in low for w in words):
            return key
    return "other"


def pipelines_url(url):
    """Adresse d'un projet GitLab -> page de ses pipelines (…/-/pipelines). Laisse telle quelle une adresse qui
    pointe déjà dans le projet (…/-/…) ou qui n'est pas en https."""
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or "/-/" in parts.path or parts.path.strip("/").count("/") < 1:
        return url
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}/-/pipelines" + \
        (f"?{parts.query}" if parts.query else "")


def link_type(link):
    """Type retenu pour un lien : celui choisi à la main, sinon celui reconnu d'après l'adresse."""
    t = link.get("type") or ""
    return t if t in LINK_TYPE else detect_link_type(link.get("url", ""))


def check_link(url):
    """Message d'erreur si l'adresse n'est pas acceptable, sinon « »."""
    url = (url or "").strip()
    if not url.lower().startswith("https://") or len(url) < 12:
        return "L'adresse doit commencer par https://"
    if any(c.isspace() for c in url):
        return "L'adresse ne doit pas contenir d'espace."
    if "@" in url.split("/")[2]:
        return "Pas d'identifiant dans l'adresse (https://utilisateur@…) : la connexion se fait dans le navigateur."
    if _LINK_SECRET.search(url):
        return ("L'adresse contient un jeton, un mot de passe ou une signature : enlève-le, la connexion se fait "
                "dans le navigateur.")
    return ""


# ================================================================== revue avant mise en prod
REVIEW_RULES = [("replicas", "Un seul réplica"), ("readiness", "Pas de sonde de disponibilité"),
                ("liveness", "Pas de sonde de vie"), ("latest", "Image en :latest ou sans version"),
                ("limits", "Pas de limite mémoire ou de réservation"), ("service", "Service sans pod prêt")]
REVIEW_LABEL = dict(REVIEW_RULES)
REVIEW_KINDS = [("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"),
                ("deploymentconfigs", "DeploymentConfig")]


def review_findings(data, env=""):
    """Contrôles déterministes avant mise en prod, sur la définition des objets (aucune requête en plus).
    Chaque constat : règle, niveau (err | warn | info), objet (type du catalogue + nom), détail.
    « Un seul réplica » ne s'applique pas quand le namespace est indiqué en dev ou hors-prod."""
    out = []

    def add(rule, level, res, kind, name, detail):
        out.append({"rule": rule, "level": level, "res": res, "kind": kind, "name": name, "detail": detail})
    hpa_min = {}
    for h in data.get("hpa", []):
        ref = (h.get("spec") or {}).get("scaleTargetRef") or {}
        hpa_min[(ref.get("kind"), ref.get("name"))] = (h.get("spec") or {}).get("minReplicas", 1)
    for res, kind in REVIEW_KINDS:
        for o in data.get(res, []):
            name = o.get("metadata", {}).get("name", "")
            sp = o.get("spec") or {}
            tpl = (sp.get("template") or {}).get("spec") or {}
            if res != "daemonsets" and env not in ("dev", "hors-prod"):
                n = sp.get("replicas", 1)
                if n == 1 and hpa_min.get((kind, name), 1) <= 1:
                    add("replicas", "warn", res, kind, name,
                        "1 seul pod : un redémarrage de nœud ou une mise à jour coupe l'application" +
                        (" (namespace indiqué en prod)" if env == "prod" else " (environnement non indiqué : "
                         "considéré comme de la prod)"))
            for c in tpl.get("containers", []) or []:
                cn = c.get("name", "")
                if not c.get("readinessProbe"):
                    add("readiness", "warn", res, kind, name,
                        f"Conteneur {cn} : le trafic arrive sur le pod avant qu'il soit prêt")
                if not c.get("livenessProbe"):
                    add("liveness", "info", res, kind, name,
                        f"Conteneur {cn} : un conteneur bloqué n'est pas redémarré automatiquement")
                img = c.get("image", "")
                if image_version(img) == "latest":
                    add("latest", "warn", res, kind, name,
                        f"Conteneur {cn} : {img} — on ne sait pas exactement quelle version tourne")
                r = c.get("resources") or {}
                missing = [x for x, ok in (("limite mémoire", (r.get("limits") or {}).get("memory")),
                                           ("réservation CPU", (r.get("requests") or {}).get("cpu")),
                                           ("réservation mémoire", (r.get("requests") or {}).get("memory"))) if not ok]
                if missing:
                    add("limits", "warn" if "limite mémoire" in missing else "info", res, kind, name,
                        f"Conteneur {cn} : sans " + ", ".join(missing))
    if data.get("endpoints") is not None:
        eps = {e.get("metadata", {}).get("name"): e for e in data["endpoints"]}
        for s in data.get("services", []):
            sp = s.get("spec") or {}
            name = s.get("metadata", {}).get("name", "")
            if not sp.get("selector") or sp.get("type") == "ExternalName":
                continue
            ready = sum(len(ss.get("addresses") or []) for ss in (eps.get(name) or {}).get("subsets") or [])
            if not ready:
                add("service", "err", "services", "Service", name, "Aucun pod prêt derrière ce service")
    order = {r: i for i, (r, _) in enumerate(REVIEW_RULES)}
    out.sort(key=lambda f: ({"err": 0, "warn": 1, "info": 2}[f["level"]], order[f["rule"]], f["name"]))
    return out


# ================================================================== qu'est-ce qui a changé ?
SYSTEM_CONFIGMAPS = {"kube-root-ca.crt", "openshift-service-ca.crt", "config-service-cabundle", "config-trusted-cabundle"}


def _ts_epoch(ts):
    d = parse_time(ts)
    return d.timestamp() if d else None


def change_timeline(data, since=None):
    """Chronologie d'un namespace, la plus récente en premier : nouvelles versions (ReplicaSets), révisions Helm
    (métadonnées seules), configmaps créés ou modifiés, pods recréés, redémarrages, mises à l'échelle, alertes.
    Rien que des listes déjà lues. Chaque entrée : instant, quoi, type, nom, type du catalogue, détail."""
    out = []

    def add(ts, what, kind, name, res, detail):
        e = _ts_epoch(ts) if isinstance(ts, str) else ts
        if e is None or (since and e < since):
            return
        out.append({"t": e, "what": what, "kind": kind, "name": name, "res": res, "detail": detail})
    # nouvelles versions : un ReplicaSet par révision d'un deployment
    by_dep = {}
    for rs in data.get("replicasets", []):
        md = rs.get("metadata", {})
        owner = next((o.get("name") for o in md.get("ownerReferences", []) or [] if o.get("kind") == "Deployment"), None)
        try:
            rev = int((md.get("annotations") or {}).get("deployment.kubernetes.io/revision", "0"))
        except ValueError:
            rev = 0
        by_dep.setdefault(owner or md.get("name", ""), []).append((rev, rs))
    for dep, lst in by_dep.items():
        lst.sort(key=lambda x: (x[0], x[1].get("metadata", {}).get("creationTimestamp", "")))
        prev = None
        for rev, rs in lst:
            cs = (((rs.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers", []) or []
            imgs = {c.get("name"): c.get("image", "") for c in cs}
            when = rs.get("metadata", {}).get("creationTimestamp")
            rv = f"révision {rev} · " if rev else ""
            if prev is None:
                add(when, "Création", "Deployment", dep, "deployments",
                    rv + " · ".join(f"{n} {image_version(i)}" for n, i in imgs.items()))
            else:
                diff = [f"{n} : {image_version(prev.get(n, ''))} → {image_version(i)}" for n, i in imgs.items()
                        if prev.get(n) != i]
                add(when, "Nouvelle version" if diff else "Mise à jour du modèle", "Deployment", dep, "deployments",
                    rv + (" · ".join(diff) if diff else "même image, réglages modifiés"))
            prev = imgs
    # Helm (métadonnées seules : nom, révision, état)
    for s in data.get("helm_meta", []):
        md = s.get("metadata", {})
        lb = md.get("labels") or {}
        add(md.get("creationTimestamp"), "Helm", "Release", lb.get("name", md.get("name", "")), "secrets",
            f"révision {lb.get('version', '?')} · {lb.get('status', '?')}")
    # configmaps : création, puis dernière modification connue
    for cm in data.get("configmaps", []):
        md = cm.get("metadata", {})
        if md.get("name") in SYSTEM_CONFIGMAPS:
            continue
        created = _ts_epoch(md.get("creationTimestamp")) or 0
        add(md.get("creationTimestamp"), "Création", "ConfigMap", md.get("name", ""), "configmaps", "")
        times = [_ts_epoch(f.get("time")) for f in md.get("managedFields", []) or [] if f.get("time")]
        last = max([x for x in times if x] or [0])
        if last > created + 60:
            add(last, "Modification", "ConfigMap", md.get("name", ""), "configmaps", "contenu ou réglages modifiés")
    # pods recréés (regroupés par propriétaire, à la minute) et redémarrages de conteneurs
    groups = {}
    for p in data.get("pods", []):
        md = p.get("metadata", {})
        owner = next((f"{o.get('kind')} {o.get('name')}" for o in md.get("ownerReferences", []) or []), "")
        e = _ts_epoch(md.get("creationTimestamp"))
        if e:
            groups.setdefault((owner, int(e // 120)), []).append((e, md.get("name", "")))
        for cs in (p.get("status") or {}).get("containerStatuses", []) or []:
            term = (cs.get("lastState") or {}).get("terminated") or {}
            if term.get("finishedAt"):
                add(term["finishedAt"], "Redémarrage", "Pod", md.get("name", ""), "pods",
                    f"conteneur {cs.get('name')} : {term.get('reason', '?')} (code {term.get('exitCode', '?')}) · "
                    f"{cs.get('restartCount', 0)} redémarrage(s) en tout")
    for (owner, _b), lst in groups.items():
        lst.sort()
        names = [n for _, n in lst]
        add(lst[0][0], "Pods créés", "Pod", names[0] if len(names) == 1 else (owner or names[0]), "pods",
            (f"{len(names)} pods " if len(names) > 1 else "") + (f"de {owner}" if owner else "") +
            (f" · {', '.join(names[:3])}{'…' if len(names) > 3 else ''}" if len(names) > 1 else ""))
    # événements utiles qui restent quelques heures
    for e in data.get("events", []):
        obj = e.get("involvedObject") or {}
        when = e.get("lastTimestamp") or e.get("eventTime") or e.get("metadata", {}).get("creationTimestamp")
        res = {"Pod": "pods", "ReplicaSet": "replicasets", "Deployment": "deployments",
               "StatefulSet": "statefulsets"}.get(obj.get("kind"), "events")
        if e.get("reason") == "ScalingReplicaSet":
            add(when, "Mise à l'échelle", obj.get("kind", ""), obj.get("name", ""), res, _clip(e.get("message"), 160))
        elif e.get("type") == "Warning":
            add(when, "Alerte", obj.get("kind", ""), obj.get("name", ""), res,
                f"{e.get('reason', '')} : {_clip(e.get('message'), 160)}")
    out.sort(key=lambda x: -x["t"])
    return out


# ---- photos d'un namespace
SNAPSHOT_KEYS = ["deployments", "statefulsets", "daemonsets", "deploymentconfigs", "cronjobs", "services", "routes",
                 "ingresses", "configmaps", "secrets", "hpa", "pvc", "resourcequotas"]
_SNAP_DROP_META = {"uid", "resourceVersion", "generation", "creationTimestamp", "selfLink", "managedFields",
                   "ownerReferences", "namespace"}
_SNAP_DROP_ANN = ("kubectl.kubernetes.io/last-applied-configuration", "deployment.kubernetes.io/revision",
                  "openshift.io/generated-by")


def mask_route_key(o):
    """Route dont la clé privée TLS (écrite dans la route elle-même) est masquée."""
    tls = (o.get("spec") or {}).get("tls") or {}
    if o.get("kind") != "Route" or not tls.get("key"):
        return o
    o = json.loads(json.dumps(o))
    o["spec"]["tls"]["key"] = f"<clé privée masquée : {len(str(tls['key']))} caractères>"
    return o


def snapshot_object(o):
    """Objet ramené à ce qui compte pour comparer : sans état, sans champs techniques, sans valeur de secret, sans
    clé privée de route."""
    o = mask_route_key(o)
    md = {k: v for k, v in (o.get("metadata") or {}).items() if k not in _SNAP_DROP_META}
    if md.get("annotations"):
        md["annotations"] = {k: v for k, v in md["annotations"].items() if k not in _SNAP_DROP_ANN}
        if not md["annotations"]:
            md.pop("annotations")
    out = {"metadata": md}
    if o.get("kind") == "Secret":
        out["type"] = o.get("type", "")
        out["clés"] = o.get("_keys", len(o.get("data") or {}))
        return out
    for k in ("spec", "data", "binaryData"):
        if k in o:
            out[k] = o[k]
    if "binaryData" in out:
        out["binaryData"] = {k: f"<{len(v)} caractères>" for k, v in out["binaryData"].items()}
    return out


def _flat(v, prefix="", out=None):
    out = {} if out is None else out
    if isinstance(v, dict):
        for k, x in v.items():
            _flat(x, f"{prefix}.{k}" if prefix else str(k), out)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _flat(x, f"{prefix}[{i}]", out)
    else:
        out[prefix] = v
    return out


def compare_snapshots(old, new):
    """Différences entre deux photos ({type: {nom: objet}}) : ajoutés, supprimés, modifiés (champ par champ)."""
    out = []
    for key in sorted(set(old) | set(new)):
        a, b = old.get(key) or {}, new.get(key) or {}
        label = (CATALOG_BY_KEY.get(key) or {}).get("kind", key)
        for name in sorted(set(a) | set(b)):
            if name not in a:
                out.append(("ajouté", label, name, []))
            elif name not in b:
                out.append(("supprimé", label, name, []))
            elif a[name] != b[name]:
                fa, fb = _flat(a[name]), _flat(b[name])
                lines = [f"{p} : {_clip(json.dumps(fa.get(p, '—'), ensure_ascii=False), 70)} → "
                         f"{_clip(json.dumps(fb.get(p, '—'), ensure_ascii=False), 70)}"
                         for p in sorted(set(fa) | set(fb)) if fa.get(p, "∅") != fb.get(p, "∅")]
                out.append(("modifié", label, name, lines[:25] + ([f"… et {len(lines) - 25} autres"] if len(lines) > 25
                                                                   else [])))
    return out


def compare_report(diff, ns, taken, cluster):
    lines = [f"Comparaison du namespace {ns} ({cluster}) : photo du {taken} → maintenant", ""]
    if not diff:
        lines.append("Aucune différence.")
    for change, kind, name, details in diff:
        sign = {"ajouté": "+", "supprimé": "-", "modifié": "~"}[change]
        lines.append(f"{sign} {kind} {name} ({change})")
        lines += [f"    {d}" for d in details]
    lines += ["", "Les valeurs des secrets ne sont jamais enregistrées : seuls leur type et leur nombre de clés "
              "sont comparés."]
    return "\n".join(lines)


# ================================================================== Santé d'un namespace
SEV_LABEL = {"critical": "Critique", "warning": "Alerte", "info": "Risque"}
SEV_ORDER = {"critical": 0, "warning": 1, "info": 2}
_CPU_RES = {"cpu", "requests.cpu", "limits.cpu"}
_IMAGE_REASONS = {"ImagePullBackOff", "ErrImagePull", "InvalidImageName"}
_START_REASONS = {"CreateContainerConfigError", "CreateContainerError", "RunContainerError"}


def _clip(text, n):
    """Texte d'un message sur une ligne, coupé proprement à n caractères."""
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


def _der_item(der, i):
    """Un élément ASN.1 DER : (étiquette, début du contenu, fin)."""
    tag, ln = der[i], der[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(der[i:i + n], "big")
        i += n
    return tag, i, i + ln


def cert_not_after(pem):
    """Date d'expiration (horodatage) du premier certificat d'un texte PEM, ou None. Lecture DER minimale."""
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem or "", re.S)
    if not m:
        return None
    try:
        der = base64.b64decode("".join(m.group(1).split()))
        _, s, _ = _der_item(der, 0)                    # Certificate
        _, i, _ = _der_item(der, s)                    # tbsCertificate
        tag, _, end = _der_item(der, i)
        if tag == 0xA0:                                # version (facultative)
            _, _, i = _der_item(der, i)
        for _ in range(3):                             # numéro de série, algorithme, émetteur
            _, _, i = _der_item(der, i)
        _, vs, _ = _der_item(der, i)                   # validité
        _, _, nb_end = _der_item(der, vs)              # notBefore
        tag, a, b = _der_item(der, nb_end)             # notAfter
        txt = der[a:b].decode("ascii")
        fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
        return _dt.datetime.strptime(txt, fmt).replace(tzinfo=_dt.timezone.utc).timestamp()
    except (ValueError, IndexError, UnicodeDecodeError, TypeError):
        return None


def _qty(resource, value):
    if resource in _CPU_RES:
        return cpu_millis(value)
    if resource in ("memory", "requests.memory", "limits.memory") or "storage" in resource:
        return mem_bytes(value)
    try:
        return float(str(value))
    except ValueError:
        return mem_bytes(value)


def _fmt_qty(resource, v):
    if resource in _CPU_RES:
        return f"{v / 1000:g} cœur" + ("s" if v >= 2000 else "") if v >= 1000 else f"{v:.0f} m"
    if resource in ("memory", "requests.memory", "limits.memory") or "storage" in resource:
        return human_bytes(v)
    return f"{v:.0f}"


QUOTA_LABEL = {"pods": "pods", "requests.cpu": "CPU réservé", "cpu": "CPU réservé", "limits.cpu": "limite CPU",
               "requests.memory": "mémoire réservée", "memory": "mémoire réservée", "limits.memory": "limite mémoire",
               "requests.storage": "stockage", "persistentvolumeclaims": "volumes"}


def _pod_need(template_spec, resource):
    """Ce qu'un pod de ce modèle compte dans une ligne de quota."""
    if resource == "pods":
        return 1.0
    kind = "limits" if resource.startswith("limits.") else "requests"
    what = resource.split(".")[-1]
    total = 0.0
    for c in template_spec.get("containers", []) or []:
        r = c.get("resources") or {}
        v = (r.get(kind) or {}).get(what)
        if v is None and kind == "requests":
            v = (r.get("limits") or {}).get(what)     # sans « requests », Kubernetes prend la limite
        if v is not None:
            total += cpu_millis(v) if what == "cpu" else mem_bytes(v)
    return total


def _surge(dep):
    sp = dep.get("spec") or {}
    strat = sp.get("strategy") or {}
    if strat.get("type") == "Recreate":
        return 0
    replicas = sp.get("replicas", 1) or 0
    if not replicas:
        return 0
    s = (strat.get("rollingUpdate") or {}).get("maxSurge", "25%")
    if isinstance(s, str) and s.endswith("%"):
        try:
            return math.ceil(replicas * float(s[:-1]) / 100)
        except ValueError:
            return 1
    try:
        return int(s)
    except (TypeError, ValueError):
        return 1


def _since(ts):
    a = age(ts)
    return f"il y a {a}" if a else ""


def health_findings(data, now=None):
    """Problèmes constatés dans un namespace, triés par gravité. Chaque constat : niveau (critical | warning |
    info), titre, preuves, objet concerné (type du catalogue + nom) pour le lien vers la console, et, pour un
    plantage, de quoi ouvrir les logs du conteneur qui a planté. Pure lecture des listes déjà téléchargées."""
    now = now or time.time()
    out = []

    def add(level, title, details, res, name, **extra):
        out.append(dict(level=level, title=title, details=[d for d in details if d], res=res, name=name, **extra))

    metrics = data.get("metrics") or {}
    # ---------------------------------------------------------------- pods
    for p in data.get("pods", []):
        md, st, sp = p.get("metadata", {}), p.get("status", {}), p.get("spec", {})
        name = md.get("name", "")
        if st.get("phase") == "Succeeded":
            continue
        limits = {c.get("name"): ((c.get("resources") or {}).get("limits") or {}).get("memory")
                  for c in sp.get("containers", []) or []}
        images = {c.get("name"): c.get("image", "") for c in sp.get("containers", []) or []}
        flagged = False
        for cs in (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or []):
            cname = cs.get("name", "")
            state, last = cs.get("state") or {}, cs.get("lastState") or {}
            waiting = state.get("waiting") or {}
            term = state.get("terminated") or last.get("terminated") or {}
            restarts = cs.get("restartCount", 0)
            reason = waiting.get("reason", "")
            mem_used = (metrics.get(name) or (None, None))[1]
            lim = limits.get(cname)
            mem_line = (f"Limite mémoire : {human_bytes(mem_bytes(lim))}" if lim else "Aucune limite mémoire") + \
                (f" · consommation actuelle : {human_bytes(mem_used)}" if mem_used else "")
            if reason in _IMAGE_REASONS:
                add("critical", f"Pod {name} : image introuvable",
                    [f"Image : {cs.get('image') or images.get(cname, '')}", _clip(waiting.get("message", ""), 200)],
                    "pods", name)
                flagged = True
            elif reason in _START_REASONS:
                add("critical", f"Pod {name} : le conteneur {cname} ne démarre pas",
                    [reason, _clip(waiting.get("message", ""), 220)], "pods", name)
                flagged = True
            elif term.get("reason") == "OOMKilled":
                recent = (now - (parse_time(term.get("finishedAt")) or _dt.datetime.fromtimestamp(0, _dt.timezone.utc))
                          .timestamp()) < 3600
                add("critical" if recent or reason == "CrashLoopBackOff" else "warning",
                    f"Pod {name} : tué faute de mémoire", [
                        f"Conteneur {cname} arrêté par manque de mémoire (OOMKilled) {_since(term.get('finishedAt'))}"
                        f" · {restarts} redémarrage{'s' if restarts > 1 else ''}", mem_line],
                    "pods", name, logs=(p, cname))
                flagged = True
            elif reason == "CrashLoopBackOff":
                add("critical", f"Pod {name} : plante en boucle", [
                    f"Conteneur {cname} : {restarts} redémarrages",
                    (f"Dernier arrêt : {term.get('reason', '?')} (code {term.get('exitCode', '?')}) "
                     f"{_since(term.get('finishedAt'))}") if term else ""],
                    "pods", name, logs=(p, cname))
                flagged = True
            elif last.get("terminated") and restarts and \
                    (now - ((parse_time(last["terminated"].get("finishedAt")) or
                             _dt.datetime.fromtimestamp(0, _dt.timezone.utc)).timestamp())) < 3600:
                lt = last["terminated"]
                add("warning", f"Pod {name} : a redémarré récemment", [
                    f"Conteneur {cname} : {lt.get('reason', '?')} (code {lt.get('exitCode', '?')}) "
                    f"{_since(lt.get('finishedAt'))} · {restarts} redémarrage{'s' if restarts > 1 else ''}"],
                    "pods", name, logs=(p, cname))
                flagged = True
        if flagged:
            continue
        if st.get("phase") == "Pending":
            cond = next((c for c in st.get("conditions", []) or []
                         if c.get("type") == "PodScheduled" and c.get("status") == "False"), None)
            waited = age_seconds(md.get("creationTimestamp"))
            if cond:
                add("critical" if waited > 900 else "warning", f"Pod {name} : en attente de place",
                    [f"En attente depuis {age(md.get('creationTimestamp'))}",
                     _clip(cond.get("message") or cond.get("reason", ""), 220)], "pods", name)
            elif waited > 600:
                add("warning", f"Pod {name} : bloqué au démarrage",
                    [f"En attente depuis {age(md.get('creationTimestamp'))}"], "pods", name)
        elif st.get("phase") == "Failed" and not any(o.get("kind") == "Job" for o in md.get("ownerReferences", []) or []):
            add("warning", f"Pod {name} : en échec" + (" (expulsé du nœud)" if st.get("reason") == "Evicted" else ""),
                [_clip(st.get("message") or st.get("reason", ""), 220)], "pods", name)
        if mem_bytes_total(sp) and metrics.get(name):
            lim, used = mem_bytes_total(sp), metrics[name][1]
            if used >= 0.9 * lim:
                add("info", f"Pod {name} : mémoire à {used / lim:.0%} de sa limite",
                    [f"{human_bytes(used)} utilisés sur {human_bytes(lim)}. Au-delà de la limite, le pod est tué "
                     "(OOMKilled)."], "pods", name)
    # ---------------------------------------------------------------- deployments, statefulsets
    for kind, res in (("Deployment", "deployments"), ("StatefulSet", "statefulsets")):
        for d in data.get(res, []):
            name = d.get("metadata", {}).get("name", "")
            want = (d.get("spec") or {}).get("replicas", 1)
            st = d.get("status") or {}
            ready = st.get("readyReplicas", 0) or 0
            stuck = next((c for c in st.get("conditions", []) or [] if c.get("type") == "Progressing"
                          and c.get("status") == "False" and c.get("reason") == "ProgressDeadlineExceeded"), None)
            if stuck:
                add("critical", f"{kind} {name} : déploiement bloqué",
                    [f"{ready}/{want} pods prêts · délai de déploiement dépassé", _clip(stuck.get("message", ""), 200)],
                    res, name)
            elif want and ready == 0:
                add("critical", f"{kind} {name} : aucun pod prêt", [f"0/{want} pods prêts"], res, name)
            elif want and ready < want:
                add("warning", f"{kind} {name} : {ready}/{want} pods prêts", [], res, name)
    # ---------------------------------------------------------------- quotas (commandés par Terraform)
    for q in data.get("quotas", []):
        qname = q.get("metadata", {}).get("name", "")
        hard = (q.get("status") or {}).get("hard") or (q.get("spec") or {}).get("hard") or {}
        used = (q.get("status") or {}).get("used") or {}
        for r, hv in hard.items():
            h, u = _qty(r, hv), _qty(r, used.get(r, "0"))
            if h <= 0:
                continue
            if u >= h:
                add("critical", f"Quota plein : {QUOTA_LABEL.get(r, r)}",
                    [f"{_fmt_qty(r, u)} utilisés sur {_fmt_qty(r, h)} commandés (quota « {qname} »). "
                     "Plus aucun pod ne peut être créé ou mis à jour."], "resourcequotas", qname)
            elif u >= 0.9 * h:
                add("warning", f"Quota presque plein : {QUOTA_LABEL.get(r, r)}",
                    [f"{_fmt_qty(r, u)} utilisés sur {_fmt_qty(r, h)} commandés (quota « {qname} »)"],
                    "resourcequotas", qname)
        blocked = 0
        for d in data.get("deployments", []):
            n = _surge(d)
            if not n or blocked >= 3:
                continue
            tpl = ((d.get("spec") or {}).get("template") or {}).get("spec") or {}
            for r, hv in hard.items():
                if r not in QUOTA_LABEL or r in ("requests.storage", "persistentvolumeclaims"):
                    continue
                need = n * _pod_need(tpl, r)
                free = _qty(r, hv) - _qty(r, used.get(r, "0"))
                if need > 0 and need > free:
                    dname = d.get("metadata", {}).get("name", "")
                    add("warning", f"La prochaine mise à jour de {dname} sera bloquée par le quota", [
                        f"Pendant la mise à jour, il faut {n} pod{'s' if n > 1 else ''} de plus, soit "
                        f"{_fmt_qty(r, need)} de {QUOTA_LABEL[r]} ; il reste {_fmt_qty(r, max(free, 0))} sur "
                        f"{_fmt_qty(r, _qty(r, hv))} commandés (quota « {qname} »)."], "resourcequotas", qname)
                    blocked += 1
                    break
    # ---------------------------------------------------------------- routes : certificats
    for rt in data.get("routes", []):
        tls = (rt.get("spec") or {}).get("tls") or {}
        exp = cert_not_after(tls.get("certificate", ""))
        if exp is None:
            continue
        days = (exp - now) / 86400
        name = rt.get("metadata", {}).get("name", "")
        when = _dt.datetime.fromtimestamp(exp).strftime("%d/%m/%Y")
        if days < 0:
            add("critical", f"Route {name} : certificat expiré", [f"Expiré le {when} · {rt['spec'].get('host', '')}"],
                "routes", name)
        elif days < 30:
            add("warning", f"Route {name} : certificat qui expire dans {int(days)} jour{'s' if int(days) > 1 else ''}",
                [f"Expiration le {when} · {rt['spec'].get('host', '')}"], "routes", name)
    # ---------------------------------------------------------------- services sans pod prêt
    eps = {e.get("metadata", {}).get("name"): e for e in data.get("endpoints", []) or []}
    if data.get("endpoints") is not None:
        routed = {(r.get("spec") or {}).get("to", {}).get("name"): (r.get("spec") or {}).get("host", "")
                  for r in data.get("routes", [])}
        for s in data.get("services", []):
            sp = s.get("spec") or {}
            name = s.get("metadata", {}).get("name", "")
            if not sp.get("selector") or sp.get("type") == "ExternalName":
                continue
            subsets = (eps.get(name) or {}).get("subsets") or []
            ready = sum(len(ss.get("addresses") or []) for ss in subsets)
            if ready:
                continue
            notready = sum(len(ss.get("notReadyAddresses") or []) for ss in subsets)
            host = routed.get(name)
            add("critical" if host else "warning", f"Service {name} : aucun pod prêt derrière", [
                (f"{notready} pod{'s' if notready > 1 else ''} non prêt{'s' if notready > 1 else ''}" if notready
                 else "Aucun pod ne correspond au sélecteur " +
                 ", ".join(f"{k}={v}" for k, v in sp["selector"].items())),
                f"La route {host} ne répond plus" if host else ""], "services", name)
    # ---------------------------------------------------------------- jobs en échec (dernières 24 h)
    failed_jobs = 0
    for j in data.get("jobs", []):
        c = next((c for c in (j.get("status") or {}).get("conditions", []) or []
                  if c.get("type") == "Failed" and c.get("status") == "True"), None)
        if c and age_seconds(c.get("lastTransitionTime")) < 86400 and failed_jobs < 5:
            name = j.get("metadata", {}).get("name", "")
            add("warning", f"Job {name} : en échec", [f"{c.get('reason', '')} {_since(c.get('lastTransitionTime'))}",
                                                       _clip(c.get("message", ""), 200)], "jobs", name)
            failed_jobs += 1
    # ---------------------------------------------------------------- événements récents (dernière heure)
    seen = set()
    for e in sorted(data.get("events", []), key=lambda e: e.get("lastTimestamp") or e.get("eventTime") or "",
                    reverse=True):
        if e.get("type") != "Warning":
            continue
        when = e.get("lastTimestamp") or e.get("eventTime") or e.get("metadata", {}).get("creationTimestamp")
        if age_seconds(when) > 3600:
            continue
        reason, obj = e.get("reason", ""), e.get("involvedObject") or {}
        key = (reason, obj.get("kind"), obj.get("name"))
        if key in seen:
            continue
        msg = e.get("message", "")
        res = {"Pod": "pods", "ReplicaSet": "replicasets", "Deployment": "deployments", "StatefulSet": "statefulsets",
               "PersistentVolumeClaim": "pvc"}.get(obj.get("kind"), "events")
        if reason == "FailedCreate" and "quota" in msg:
            add("critical", f"{obj.get('kind')} {obj.get('name')} : pods non créés (quota dépassé)",
                [_clip(msg, 240)], res, obj.get("name", ""))
        elif reason in ("FailedMount", "FailedAttachVolume"):
            add("critical", f"{obj.get('kind')} {obj.get('name')} : volume non monté", [_clip(msg, 240)],
                res, obj.get("name", ""))
        elif reason == "Unhealthy":
            add("warning", f"{obj.get('kind')} {obj.get('name')} : sonde en échec",
                [f"{e.get('count', 1)} fois, dernière {_since(when)}", _clip(msg, 220)], res, obj.get("name", ""))
        else:
            continue
        seen.add(key)
    out.sort(key=lambda f: SEV_ORDER[f["level"]])
    return out


# ================================================================== GreenOps
GREEN_MARGIN = 0.20                                   # marge ajoutée au besoin calculé
_GREEN_STEP = {"cpu": 500.0, "mem": float(1 << 30)}   # arrondi des valeurs proposées : 0,5 cœur, 1 Gio
_GREEN_MIN_GAIN = {"cpu": 500.0, "mem": float(1 << 30)}


def _dim(resource):
    if resource in _CPU_RES:
        return "cpu"
    if resource in ("memory", "requests.memory", "limits.memory") or "storage" in resource:
        return "mem"
    return "count"


def _k8s_qty(resource, v):
    """Valeur à écrire dans Terraform : « 4 » ou « 1500m » pour le CPU, « 9Gi » pour la mémoire, entier sinon."""
    d = _dim(resource)
    if d == "cpu":
        return f"{v / 1000:g}" if v % 1000 == 0 else f"{v:.0f}m"
    if d == "mem":
        return f"{v / (1 << 30):g}Gi"
    return f"{v:.0f}"


def greenops_report(data, margin=GREEN_MARGIN):
    """GreenOps d'un namespace. Pour chaque ligne du quota (commandé par Terraform) : besoin calculé à partir de la
    définition des applis (pods au maximum de l'autoscaling, place pour la mise à jour du plus gros, cronjobs,
    volumes, + marge), réservé (exact, donné par le quota), consommé (photo du moment, métriques). En déduit ce qui
    peut être rendu sans risque, ou ce qui manque. Rien que des listes déjà lues."""
    notes = []
    hpa_max = {}
    if data.get("hpa") is None:
        notes.append("Autoscaling non lisible avec tes droits : le maximum de pods retenu est le nombre de réplicas "
                     "actuel.")
    for h in data.get("hpa") or []:
        ref = (h.get("spec") or {}).get("scaleTargetRef") or {}
        hpa_max[(ref.get("kind"), ref.get("name"))] = (h.get("spec") or {}).get("maxReplicas", 1)
    workloads = []
    for res, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet"),
                      ("deploymentconfigs", "DeploymentConfig")):
        for o in data.get(res) or []:
            sp = o.get("spec") or {}
            name = o.get("metadata", {}).get("name", "")
            tpl = (sp.get("template") or {}).get("spec") or {}
            hmax = hpa_max.get((kind, name))
            pods = hmax if hmax is not None else (sp.get("replicas", 1) or 0)
            if not pods:
                continue
            surge = _surge(o) if kind == "Deployment" else (1 if kind == "DeploymentConfig" else 0)
            workloads.append({"kind": kind, "name": name, "pods": pods, "surge": surge, "tpl": tpl, "times": 1,
                              "source": "autoscaling (max)" if hmax is not None else "réplicas"})
    for cj in data.get("cronjobs") or []:
        js = ((cj.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}
        workloads.append({"kind": "CronJob", "name": cj.get("metadata", {}).get("name", ""),
                          "pods": js.get("parallelism", 1) or 1, "surge": 0, "times": 1,
                          "tpl": (js.get("template") or {}).get("spec") or {}, "source": "pendant l'exécution"})
    for p in data.get("pods") or []:
        md = p.get("metadata", {})
        if not md.get("ownerReferences") and (p.get("status") or {}).get("phase") not in ("Succeeded", "Failed"):
            workloads.append({"kind": "Pod", "name": md.get("name", ""), "pods": 1, "surge": 0, "times": 1,
                              "tpl": p.get("spec") or {}, "source": "pod seul"})
    if data.get("daemonsets"):
        notes.append(f"{len(data['daemonsets'])} daemonset(s) non compté(s) : leur nombre de pods dépend des nœuds.")
    pvcs = data.get("pvc") or []
    quotas = data.get("quotas")
    if quotas is None:
        notes.append("Quota non lisible avec tes droits : impossible de comparer avec ce qui est commandé.")
        quotas = []
    hard, used, qname = {}, {}, {}
    for q in quotas:
        st = q.get("status") or {}
        for r, v in (st.get("hard") or (q.get("spec") or {}).get("hard") or {}).items():
            if r.startswith("count/"):
                continue
            hv = _qty(r, v)
            if r not in hard or hv < hard[r]:        # plusieurs quotas : le plus strict s'applique
                hard[r], qname[r] = hv, q.get("metadata", {}).get("name", "")
                used[r] = _qty(r, (st.get("used") or {}).get(r, "0"))
    resources = list(hard) or ["requests.cpu", "requests.memory", "pods"]
    metrics = data.get("metrics")
    if metrics is None:
        notes.append("Consommation non disponible (métriques non lisibles).")
    rows = []
    for r in resources:
        d = _dim(r)
        if r in ("requests.storage",) or r.endswith(".storage") and "ephemeral" not in r:
            need = sum(mem_bytes(((pv.get("spec") or {}).get("resources") or {}).get("requests", {}).get("storage", "0"))
                       for pv in pvcs)
            detail = f"{len(pvcs)} volume(s) demandé(s)"
        elif r == "persistentvolumeclaims":
            need, detail = float(len(pvcs)), f"{len(pvcs)} volume(s)"
        elif r in QUOTA_LABEL or r in ("cpu", "memory"):
            base = sum(w["pods"] * _pod_need(w["tpl"], r) for w in workloads)
            bump = max([w["surge"] * _pod_need(w["tpl"], r) for w in workloads] or [0])
            need, detail = base + bump, "pods au maximum + mise à jour du plus gros"
            if r in used and used[r] + bump > need:   # jamais sous ce qui est déjà réservé (+ une mise à jour)
                need, detail = used[r] + bump, "réservé aujourd'hui + mise à jour du plus gros"
        else:
            continue
        need_m = need * (1 + margin)
        h = hard.get(r)
        u = used.get(r, sum(_pod_need(p.get("spec") or {}, r) for p in data.get("pods") or []
                            if (p.get("status") or {}).get("phase") == "Running") if r != "pods" else None)
        usage = None
        if metrics is not None and d in ("cpu", "mem") and r.split(".")[0] in ("requests", "cpu", "memory"):
            usage = sum(m[0 if d == "cpu" else 1] for m in metrics.values())
        step = _GREEN_STEP.get(d, 1.0)
        proposed = max(step, math.ceil(need_m / step) * step) if need_m else step
        row = {"res": r, "label": QUOTA_LABEL.get(r, r), "quota": qname.get(r, ""), "hard": h, "need": need_m,
               "need_raw": need, "used": u, "usage": usage, "proposed": None, "gain": 0.0, "level": "ok",
               "verdict": "", "detail": detail, "dim": d}
        if h is None:
            row["verdict"] = "pas de quota sur cette ressource"
            row["level"] = "off"
        elif need_m > h:
            row.update(proposed=proposed, level="err", verdict=f"trop bas : il manque {_fmt_qty(r, need_m - h)}")
        elif d != "count" and h - proposed >= max(0.1 * h, _GREEN_MIN_GAIN.get(d, 1)):
            row.update(proposed=proposed, gain=h - proposed, level="ok",
                       verdict=f"rendable sans risque : {_fmt_qty(r, h - proposed)}")
        else:
            row["verdict"] = "bien dimensionné"
        if usage is not None and u and usage < 0.3 * u:
            row["piste"] = (f"les pods réservent {u / max(usage, 1):.0f} fois ce qu'ils consomment en ce moment "
                            "(photo du moment, à confirmer sur plusieurs semaines)")
        rows.append(row)
    wl = [{"kind": w["kind"], "name": w["name"], "pods": w["pods"], "surge": w["surge"], "source": w["source"],
           "cpu": _pod_need(w["tpl"], "requests.cpu"), "mem": _pod_need(w["tpl"], "requests.memory")}
          for w in workloads]
    return {"rows": rows, "workloads": wl, "notes": notes, "has_quota": bool(hard), "margin": margin}


def greenops_terraform(report, ns, cluster):
    """Texte prêt pour la demande de modification du quota (Terraform)."""
    changes = [r for r in report["rows"] if r.get("proposed") is not None and r.get("hard") is not None]
    lines = [f"Demande de modification du quota du namespace {ns} (cluster {cluster}) — relevé le "
             f"{time.strftime('%d/%m/%Y à %H:%M')}", ""]
    if not changes:
        lines.append("Aucune modification proposée : le quota correspond au besoin calculé.")
    for quota in sorted({r["quota"] for r in changes}):
        lines.append(f"Quota « {quota} » :")
        for r in (x for x in changes if x["quota"] == quota):
            sens = "baisse" if r["proposed"] < r["hard"] else "hausse"
            lines.append(f"  {r['res']} : {_k8s_qty(r['res'], r['hard'])} → {_k8s_qty(r['res'], r['proposed'])}"
                         f"   ({sens} ; besoin calculé {_fmt_qty(r['res'], r['need_raw'])} + marge "
                         f"{report['margin']:.0%})")
    if report["workloads"]:
        lines += ["", "Détail du calcul (pods au maximum, réservation par pod) :"]
        for w in report["workloads"]:
            lines.append(f"  - {w['kind']} {w['name']} : {w['pods']} pod(s) ({w['source']})"
                         + (f" + {w['surge']} pendant la mise à jour" if w["surge"] else "")
                         + f" × {_fmt_qty('requests.cpu', w['cpu'])}, {_fmt_qty('requests.memory', w['mem'])}")
    for n in report["notes"]:
        lines.append(f"  Note : {n}")
    lines += ["", f"Relevé par {APP_NAME} {VERSION} (lecture seule)."]
    return "\n".join(lines)


def mem_bytes_total(pod_spec):
    """Somme des limites mémoire des conteneurs, si tous en ont une (sinon 0)."""
    total = 0.0
    for c in pod_spec.get("containers", []) or []:
        lim = ((c.get("resources") or {}).get("limits") or {}).get("memory")
        if not lim:
            return 0.0
        total += mem_bytes(lim)
    return total


def health_report(findings, ns, cluster, link=None, contacts=None):
    """Texte propre à coller dans un ticket."""
    n = {k: sum(1 for f in findings if f["level"] == k) for k in SEV_LABEL}
    lines = [f"Santé du namespace {ns} — cluster {cluster} — relevé le {time.strftime('%d/%m/%Y à %H:%M')}",
             f"{n['critical']} critique(s), {n['warning']} alerte(s), {n['info']} risque(s)"]
    if contacts:
        lines.append("Qui contacter : " + " · ".join(f"{k} : {v}" for k, v in contacts))
    lines.append("")
    if not findings:
        lines.append("Rien à signaler.")
    for f in findings:
        lines.append(f"[{SEV_LABEL[f['level']].upper()}] {f['title']}")
        lines += [f"  - {d}" for d in f["details"]]
        url = link(f) if link else ""
        if url:
            lines.append(f"  - Console : {url}")
    lines += ["", f"Relevé par {APP_NAME} {VERSION} (lecture seule)."]
    return "\n".join(lines)


# ================================================================== Helm
# ================================================================== Certificats des routes
CERT_SOON_DAYS = 60                                   # « Vérifier le dossier » : prévenir 60 jours avant


def _day(ts):
    return _dt.datetime.fromtimestamp(ts).strftime("%d/%m/%Y")


def route_certificates(routes, now=None):
    """Certificats écrits dans les routes : [(route, hôte, expiration, jours restants)], le plus proche d'abord.
    Une route sans certificat (celui du routeur par défaut) ne compte pas."""
    now = time.time() if now is None else now
    out = []
    for rt in routes or []:
        sp = rt.get("spec") or {}
        exp = cert_not_after((sp.get("tls") or {}).get("certificate", ""))
        if exp is not None:
            out.append(((rt.get("metadata") or {}).get("name", ""), sp.get("host", ""), exp, (exp - now) / 86400))
    return sorted(out, key=lambda c: c[2])


def certs_state(routes, now=None):
    """(niveau, texte, détails) des certificats de routes d'un namespace, pour « Vérifier le dossier »."""
    certs = route_certificates(routes, now)
    details = [f"{n} ({h}) : expire le {_day(exp)}" for n, h, exp, _d in certs]
    if not certs:
        return "ok", "—", details
    bad = []
    for name, _host, exp, days in certs:
        if days < 0:
            bad.append(f"{name} expiré le {_day(exp)}")
        elif days < CERT_SOON_DAYS:
            d = int(days)
            bad.append(f"{name} expire dans {d} jour{'s' if d > 1 else ''} ({_day(exp)})")
    if not bad:
        return "ok", f"OK · {len(certs)} certificat{'s' if len(certs) > 1 else ''}, prochaine expiration le " \
                     f"{_day(certs[0][2])}", details
    level = "err" if any(c[3] < 0 for c in certs) else "warn"
    return level, " · ".join(bad[:3]) + ("…" if len(bad) > 3 else ""), details


# ================================================================== Configuration d'un déploiement
WORKLOAD_KEYS = ["deployments", "statefulsets", "daemonsets", "deploymentconfigs", "cronjobs", "jobs"]
CONFIG_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "DeploymentConfig", "CronJob", "Job", "ReplicaSet", "Pod"}
USAGE_KINDS = {"ConfigMap", "Secret", "PersistentVolumeClaim"}
_FIELD_LABEL = {"metadata.name": "nom du pod", "metadata.namespace": "namespace", "spec.nodeName": "nom du nœud",
                "status.podIP": "adresse IP du pod", "status.hostIP": "adresse IP du nœud",
                "spec.serviceAccountName": "compte de service"}
VAULT_PREFIX = "vault.hashicorp.com/"


def pod_template(obj):
    """(annotations du modèle de pod, spec du pod) de tout objet qui lance des pods."""
    spec = obj.get("spec") or {}
    if obj.get("kind") == "Pod":
        return (obj.get("metadata") or {}).get("annotations") or {}, spec
    if obj.get("kind") == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    tpl = spec.get("template") or {}
    return (tpl.get("metadata") or {}).get("annotations") or {}, tpl.get("spec") or {}


def _index(items):
    """{nom: objet} ; None si la liste n'a pas pu être lue (on ne signale alors aucun manque)."""
    return None if items is None else {(o.get("metadata") or {}).get("name"): o for o in items}


class _Unknown(dict):
    """Liste non lue : tout nom est « peut-être là »."""
    def get(self, key, default=None):
        return {}


def _one_line(value, n=70):
    s = str(value)
    if "\n" in s.strip():
        lines = s.strip().splitlines()
        return _clip(lines[0], n - 14) + f"  (… {len(lines)} lignes)"
    return _clip(s, n)


def container_env(c, configmaps, secrets):
    """Variables d'environnement réelles d'un conteneur, dans l'ordre où Kubernetes les pose : d'abord « envFrom »
    (une source plus bas remplace la même clé plus haut), puis « env » (qui gagne toujours).
    → [{name, value, source, problem, secret, replaced}] ; une variable remplacée garde replaced=True.
    Les valeurs des secrets ne sont jamais lues : seuls le nom du secret et la clé sont connus."""
    cms, secs = _index(configmaps), _index(secrets)
    cm_unknown, sec_unknown = cms is None, secs is None
    cms, secs = cms if cms is not None else _Unknown(), secs if secs is not None else _Unknown()
    out = []

    def put(entry):
        for e in out:
            if e["name"] == entry["name"] and not e["replaced"]:
                e["replaced"] = True
        entry.setdefault("problem", "")
        entry.setdefault("secret", False)
        entry["replaced"] = False
        out.append(entry)

    for src in c.get("envFrom") or []:
        prefix = src.get("prefix", "")
        if src.get("configMapRef"):
            name = src["configMapRef"].get("name", "")
            cm = cms.get(name)
            if cm_unknown:
                put({"name": f"{prefix}*", "value": "(ConfigMap non lu)", "source": f"ConfigMap {name} (tout le ConfigMap)"})
                continue
            if cm is None:
                put({"name": f"{prefix}*", "value": "", "source": f"ConfigMap {name} (tout le ConfigMap)",
                     "problem": "" if src["configMapRef"].get("optional") else f"ConfigMap {name} introuvable"})
                continue
            for k, v in sorted((cm.get("data") or {}).items()):
                put({"name": prefix + k, "value": v, "source": f"ConfigMap {name} (tout le ConfigMap)"})
        elif src.get("secretRef"):
            name = src["secretRef"].get("name", "")
            sec = secs.get(name)
            n = sec.get("_keys", len(sec.get("data") or {})) if sec else 0
            put({"name": f"{prefix}*", "secret": True, "source": f"Secret {name} (toutes ses clés)",
                 "value": "noms et valeurs jamais lus" if sec_unknown else
                 f"{n} clé{'s' if n > 1 else ''}, noms et valeurs jamais lus" if sec else "",
                 "problem": "" if sec or sec_unknown or src["secretRef"].get("optional")
                 else f"Secret {name} introuvable"})
    for e in c.get("env") or []:
        name = e.get("name", "")
        vf = e.get("valueFrom") or {}
        if "value" in e or not vf:
            v = e.get("value", "")
            put({"name": name, "value": v, "source": "écrite dans le déploiement" +
                 (" (Vault : remplacée au démarrage)" if str(v).startswith("vault:") else "")})
        elif vf.get("configMapKeyRef"):
            ref = vf["configMapKeyRef"]
            cm, key = cms.get(ref.get("name", "")), ref.get("key", "")
            data = (cm or {}).get("data") or {}
            problem = ""
            if cm_unknown:
                data = {key: "(ConfigMap non lu)"}
            elif cm is None:
                problem = f"ConfigMap {ref.get('name', '')} introuvable"
            elif key not in data:
                problem = f"clé « {key} » absente du ConfigMap {ref.get('name', '')}"
            if problem and ref.get("optional"):
                problem = ""
                v = "(absente : facultative, la variable n'est pas posée)"
            else:
                v = data.get(key, "")
            put({"name": name, "value": v, "source": f"ConfigMap {ref.get('name', '')} › {key}", "problem": problem})
        elif vf.get("secretKeyRef"):
            ref = vf["secretKeyRef"]
            sec = secs.get(ref.get("name", ""))
            put({"name": name, "value": "•••• (secret, jamais lu)", "secret": True,
                 "source": f"Secret {ref.get('name', '')} › {ref.get('key', '')}",
                 "problem": "" if sec or sec_unknown or ref.get("optional")
                 else f"Secret {ref.get('name', '')} introuvable"})
        elif vf.get("fieldRef"):
            path = vf["fieldRef"].get("fieldPath", "")
            put({"name": name, "value": f"(calculée : {_FIELD_LABEL.get(path, path)})", "source": "Kubernetes"})
        elif vf.get("resourceFieldRef"):
            put({"name": name, "value": f"(calculée : {vf['resourceFieldRef'].get('resource', '')})",
                 "source": "Kubernetes"})
        else:
            put({"name": name, "value": "", "source": "autre"})
    return out


def _volume_text(vol, configmaps, secrets):
    """(description, problème) d'un volume du pod."""
    cms, secs = _index(configmaps), _index(secrets)
    if vol.get("configMap"):
        name = vol["configMap"].get("name", "")
        if cms is None:
            return f"ConfigMap {name}", ""
        cm = cms.get(name)
        if cm is None:
            return f"ConfigMap {name}", "" if vol["configMap"].get("optional") else f"ConfigMap {name} introuvable"
        files = [i.get("path") or i.get("key") for i in vol["configMap"].get("items") or []] or \
            sorted(list((cm.get("data") or {})) + list((cm.get("binaryData") or {})))
        return f"ConfigMap {name} ({', '.join(files[:6])}{'…' if len(files) > 6 else ''})", ""
    if vol.get("secret"):
        name = vol["secret"].get("secretName", "")
        if secs is None:
            return f"Secret {name} (jamais lu)", ""
        sec = secs.get(name)
        if sec is None:
            return f"Secret {name}", "" if vol["secret"].get("optional") else f"Secret {name} introuvable"
        n = sec.get("_keys", len(sec.get("data") or {}))
        return f"Secret {name} ({n} fichier{'s' if n > 1 else ''}, jamais lus)", ""
    if vol.get("persistentVolumeClaim"):
        return f"volume persistant {vol['persistentVolumeClaim'].get('claimName', '')}", ""
    if vol.get("projected"):
        parts = []
        for s in vol["projected"].get("sources") or []:
            if s.get("configMap"):
                parts.append(f"ConfigMap {s['configMap'].get('name', '')}")
            elif s.get("secret"):
                parts.append(f"Secret {s['secret'].get('name', '')}")
            elif s.get("serviceAccountToken"):
                parts.append("jeton du compte de service")
            elif s.get("downwardAPI"):
                parts.append("infos du pod")
        return "regroupe : " + (", ".join(parts) or "—"), ""
    if vol.get("csi"):
        drv = vol["csi"].get("driver", "")
        spc = (vol["csi"].get("volumeAttributes") or {}).get("secretProviderClass")
        if spc:
            return f"secrets externes (pilote {drv}, SecretProviderClass {spc})", ""
        return f"pilote CSI {drv}", ""
    if "emptyDir" in vol:
        return "dossier vide temporaire", ""
    if vol.get("downwardAPI"):
        return "infos du pod (étiquettes, annotations…)", ""
    if vol.get("hostPath"):
        return f"dossier du nœud {vol['hostPath'].get('path', '')}", ""
    if vol.get("nfs"):
        return f"partage NFS {vol['nfs'].get('server', '')}:{vol['nfs'].get('path', '')}", ""
    other = [k for k in vol if k != "name"]
    return (other[0] if other else "volume"), ""


def vault_config(annotations, containers):
    """Ce que Vault injecte : [(libellé, valeur)]. Agent Vault (annotations vault.hashicorp.com/…), valeurs
    « vault:… » remplacées au démarrage (Bank-Vaults). Rien n'est lu dans Vault."""
    out = []
    ann = annotations or {}
    if str(ann.get(VAULT_PREFIX + "agent-inject", "")).lower() == "true":
        out.append(("Injection", "agent Vault" + (" (au démarrage seulement)"
                                                   if str(ann.get(VAULT_PREFIX + "agent-pre-populate-only", "")).lower()
                                                   == "true" else "")))
        if ann.get(VAULT_PREFIX + "role"):
            out.append(("Rôle Vault", ann[VAULT_PREFIX + "role"]))
        base = ann.get(VAULT_PREFIX + "secret-volume-path", "/vault/secrets").rstrip("/")
        for k in sorted(ann):
            if k.startswith(VAULT_PREFIX + "agent-inject-secret-"):
                f = k[len(VAULT_PREFIX + "agent-inject-secret-"):]
                path = ann.get(VAULT_PREFIX + f"secret-volume-path-{f}", base).rstrip("/")
                fname = ann.get(VAULT_PREFIX + f"agent-inject-file-{f}", f)
                tpl = " (avec un modèle)" if ann.get(VAULT_PREFIX + f"agent-inject-template-{f}") else ""
                out.append((f"{path}/{fname}", f"← {ann[k]}{tpl}"))
    for c in containers or []:
        for e in c.get("env") or []:
            if str(e.get("value", "")).startswith("vault:"):
                out.append((f"{c.get('name', '')} : {e.get('name', '')}", f"← {e['value'][6:]}"))
    return out


def config_report(obj, configmaps, secrets):
    """Configuration d'un objet qui lance des pods : comptes, Vault, et par conteneur ses variables (avec leur
    origine) et ses fichiers montés. Aucune requête : les listes de ConfigMaps et de secrets (sans valeurs) suffisent."""
    ann, spec = pod_template(obj)
    vols = {v.get("name"): v for v in spec.get("volumes") or []}
    conts = [("init", c) for c in spec.get("initContainers") or []] + [("", c) for c in spec.get("containers") or []]
    rep = {"kind": obj.get("kind", ""), "name": (obj.get("metadata") or {}).get("name", ""),
           "sa": spec.get("serviceAccountName") or spec.get("serviceAccount") or "default",
           "pull": [s.get("name", "") for s in spec.get("imagePullSecrets") or []],
           "vault": vault_config(ann, [c for _k, c in conts]), "containers": [], "problems": [],
           "unread": [x for x, v in (("ConfigMaps", configmaps), ("secrets", secrets)) if v is None]}
    for kind, c in conts:
        env = container_env(c, configmaps, secrets)
        mounts = []
        for m in c.get("volumeMounts") or []:
            text, problem = _volume_text(vols.get(m.get("name"), {"name": m.get("name")}), configmaps, secrets)
            sub = f" (fichier {m['subPath']})" if m.get("subPath") else ""
            ro = "" if not m.get("readOnly") else " · lecture seule"
            mounts.append({"path": m.get("mountPath", "") + sub, "what": text + ro, "problem": problem})
        rep["containers"].append({"name": c.get("name", ""), "init": bool(kind), "image": c.get("image", ""),
                                  "env": env, "mounts": mounts})
        rep["problems"] += [e["problem"] for e in env if e["problem"]] + [m["problem"] for m in mounts if m["problem"]]
    return rep


def config_text(rep, ns, cluster):
    w = max([len(e["name"]) for c in rep["containers"] for e in c["env"]] + [len(k) for k, _v in rep["vault"]] +
            [len(m["path"]) for c in rep["containers"] for m in c["mounts"]] + [12])
    w = min(w, 38)
    lines = [f"Configuration de {rep['kind']} {rep['name']} — namespace {ns} ({cluster})",
             "Les valeurs des secrets ne sont jamais lues : seuls le nom du secret et la clé sont affichés."]
    if rep.get("unread"):
        lines.append(f"Liste des {' et des '.join(rep['unread'])} refusée par le cluster : leur présence n'est pas "
                     "vérifiée.")
    lines.append("")
    probs = list(dict.fromkeys(rep["problems"]))
    if probs:
        lines.append(f"⚠ {len(probs)} problème{'s' if len(probs) > 1 else ''} (le pod ne démarrera pas tant qu'il "
                     "manque un élément obligatoire) :")
        lines += [f"⚠   {p}" for p in probs]
        lines.append("")
    lines.append(f"Compte de service : {rep['sa']}")
    if rep["pull"]:
        lines.append(f"Secrets de téléchargement d'image : {', '.join(rep['pull'])}")
    if rep["vault"]:
        lines += ["", "Vault"] + [f"  {k:<{w}}  {v}" for k, v in rep["vault"]]
    for c in rep["containers"]:
        lines += ["", f"Conteneur {'d’initialisation ' if c['init'] else ''}« {c['name']} » — {c['image']}"]
        live = [e for e in c["env"] if not e["replaced"]]
        lines.append(f"  Variables ({len(live)})" if c["env"] else "  Variables : aucune")

        def short(src):
            return src.replace(" (tout le ConfigMap)", " (envFrom)").replace(" (toutes ses clés)", " (envFrom)")
        sw = min(max([len(short(e["source"])) for e in c["env"]] + [10]), 56)
        for e in c["env"]:
            mark = "⚠ " if e["problem"] else "  "
            val = e["value"] if e["secret"] or str(e["value"]).startswith("(") else json.dumps(
                _one_line(e["value"]), ensure_ascii=False)
            if e["problem"]:
                val = e["problem"]
            tail = "   (remplacée plus bas)" if e["replaced"] else ""
            lines.append(f"{mark}  {e['name']:<{w}}  {_clip(short(e['source']), sw):<{sw}}  {_clip(val, 70)}{tail}")
        if c["mounts"]:
            lines.append(f"  Fichiers montés ({len(c['mounts'])})")
            for m in c["mounts"]:
                mark = "⚠ " if m["problem"] else "  "
                lines.append(f"{mark}  {m['path']:<{w}}  ← {m['problem'] or m['what']}")
    return "\n".join(lines)


def config_usage(kind, name, workloads):
    """Qui utilise un ConfigMap, un Secret ou un volume persistant : [(type, nom, [comment])]."""
    found = []
    for o in workloads or []:
        md = o.get("metadata") or {}
        if o.get("kind") == "Job" and any(r.get("kind") == "CronJob" for r in md.get("ownerReferences") or []):
            continue                                   # les jobs d'un CronJob : on cite le CronJob
        _ann, spec = pod_template(o)
        how = []
        vols = {}
        for v in spec.get("volumes") or []:
            hit = (kind == "ConfigMap" and (v.get("configMap") or {}).get("name") == name) or \
                  (kind == "Secret" and (v.get("secret") or {}).get("secretName") == name) or \
                  (kind == "PersistentVolumeClaim" and (v.get("persistentVolumeClaim") or {}).get("claimName") == name)
            for s in (v.get("projected") or {}).get("sources") or []:
                hit = hit or (kind == "ConfigMap" and (s.get("configMap") or {}).get("name") == name) or \
                    (kind == "Secret" and (s.get("secret") or {}).get("name") == name)
            if hit:
                vols[v.get("name")] = False
        for c in (spec.get("initContainers") or []) + (spec.get("containers") or []):
            cn = c.get("name", "")
            keys = []
            for e in c.get("env") or []:
                vf = e.get("valueFrom") or {}
                ref = vf.get("configMapKeyRef") if kind == "ConfigMap" else vf.get("secretKeyRef") \
                    if kind == "Secret" else None
                if ref and ref.get("name") == name:
                    keys.append(f"{e.get('name', '')} ← {ref.get('key', '')}")
            if keys:
                how.append(f"conteneur {cn} : variable{'s' if len(keys) > 1 else ''} {', '.join(keys)}")
            for src in c.get("envFrom") or []:
                ref = src.get("configMapRef") if kind == "ConfigMap" else src.get("secretRef") \
                    if kind == "Secret" else None
                if ref and ref.get("name") == name:
                    how.append(f"conteneur {cn} : toutes ses clés en variables"
                               + (f" (préfixe {src['prefix']})" if src.get("prefix") else ""))
            for m in c.get("volumeMounts") or []:
                if m.get("name") in vols:
                    vols[m["name"]] = True
                    how.append(f"conteneur {cn} : monté dans {m.get('mountPath', '')}"
                               + (f" (fichier {m['subPath']})" if m.get("subPath") else ""))
        how += [f"volume « {v} » déclaré mais monté dans aucun conteneur" for v, used in vols.items() if not used]
        if kind == "Secret" and name in [s.get("name") for s in spec.get("imagePullSecrets") or []]:
            how.append("secret de téléchargement d'image")
        if how:
            found.append((o.get("kind", ""), md.get("name", ""), how))
    return sorted(found)


def usage_text(kind, name, found, ns, cluster):
    label = {"ConfigMap": "le ConfigMap", "Secret": "le Secret",
             "PersistentVolumeClaim": "le volume persistant"}.get(kind, kind)
    lines = [f"Où est utilisé {label} « {name} » — namespace {ns} ({cluster})", ""]
    if not found:
        lines.append("Aucun déploiement, statefulset, daemonset, deploymentconfig, cronjob ni job ne l'utilise dans "
                     "ce namespace.")
        lines.append("Il peut encore servir à un opérateur, à un outil extérieur ou à un pod lancé à la main.")
        return "\n".join(lines)
    for kd, nm, how in found:
        lines.append(f"{kd} {nm}")
        lines += [f"    · {h}" for h in how]
    lines += ["", f"{len(found)} objet{'s' if len(found) > 1 else ''} l'utilise{'nt' if len(found) > 1 else ''}."]
    return "\n".join(lines)


# ================================================================== Comparer deux environnements
COMPARE_KEYS = ["deployments", "statefulsets", "daemonsets", "deploymentconfigs", "cronjobs", "configmaps", "secrets",
                "routes", "services", "hpa", "pvc", "resourcequotas"]
ENV_WORDS = {"dev", "devel", "int", "inte", "integ", "rec", "recette", "qua", "qual", "qualif", "uat", "hom", "homol",
             "homologation", "preprod", "pprod", "ppd", "pre", "hprod", "horsprod", "hors-prod", "prod", "prd", "prod1",
             "stg", "staging", "test", "tst", "tests", "sandbox", "sbx", "demo", "perf"}
_SKIP_CM = {"kube-root-ca.crt", "openshift-service-ca.crt", "config-service-cabundle", "config-trusted-cabundle"}
_AUTO_SECRET = re.compile(r"^(builder|deployer|default|pipeline)-(dockercfg|token)-[a-z0-9]{5}$")
_RES_LABEL = (("requests", "cpu", "demande CPU"), ("limits", "cpu", "limite CPU"),
              ("requests", "memory", "demande mémoire"), ("limits", "memory", "limite mémoire"))


def _env_key(name, ns):
    """Nom d'objet sans le namespace ni les mots d'environnement (« api-rec » et « api-prd » → « api »)."""
    s = name.replace(ns, " ") if ns else name
    parts = [p for p in re.split(r"[-_.]", s.lower()) if p.strip() and p.strip() not in ENV_WORDS]
    return "-".join(p.strip() for p in parts)


def expected_text(value, ns):
    """Valeur où le nom du namespace et les mots d'environnement sont remplacés : sert à reconnaître un écart
    attendu (« https://api-rec.exemple » et « https://api-prd.exemple »)."""
    s = str(value)
    if ns:
        s = s.replace(ns, "‹ns›")
    return re.sub(r"(?<![a-z0-9])(" + "|".join(sorted(ENV_WORDS, key=len, reverse=True)) + r")(?![a-z0-9])",
                  "‹env›", s, flags=re.I)


def _qfmt(kind, v):
    if v in (None, ""):
        return "—"
    try:
        return _fmt_qty("cpu" if kind == "cpu" else "memory", _qty("cpu" if kind == "cpu" else "memory", v))
    except (ValueError, TypeError):
        return str(v)


def env_fields(obj, configmaps, secrets, hpas):
    """Ce qui compte pour comparer un objet entre deux environnements : {champ: valeur}."""
    kind, sp = obj.get("kind", ""), obj.get("spec") or {}
    name = (obj.get("metadata") or {}).get("name", "")
    f = {}
    if kind in ("Deployment", "StatefulSet", "DeploymentConfig", "DaemonSet", "CronJob", "Job"):
        hpa = next((h for h in hpas or [] if ((h.get("spec") or {}).get("scaleTargetRef") or {}).get("name") == name
                    and ((h.get("spec") or {}).get("scaleTargetRef") or {}).get("kind") == kind), None)
        if hpa:
            hs = hpa.get("spec") or {}
            f["réplicas (mise à l'échelle auto)"] = f"{hs.get('minReplicas', 1)} à {hs.get('maxReplicas', '?')}"
        elif kind in ("Deployment", "StatefulSet", "DeploymentConfig"):
            f["réplicas"] = sp.get("replicas", 1)
        if kind == "CronJob":
            f["horaire"] = sp.get("schedule", "")
            f["suspendu"] = "oui" if sp.get("suspend") else "non"
        ann, ps = pod_template(obj)
        f["compte de service"] = ps.get("serviceAccountName") or ps.get("serviceAccount") or "default"
        for k, v in vault_config(ann, ps.get("containers") or []):
            f[f"Vault : {k}"] = v
        vols = {v.get("name"): v for v in ps.get("volumes") or []}
        for c in (ps.get("initContainers") or []) + (ps.get("containers") or []):
            cn = c.get("name", "")
            img = c.get("image", "")
            f[f"{cn} : version"] = image_version(img)
            f[f"{cn} : image"] = img.split("@")[0].rsplit(":", 1)[0] if ":" in img.rsplit("/", 1)[-1] else \
                img.split("@")[0]
            res = c.get("resources") or {}
            for part, r, label in _RES_LABEL:
                f[f"{cn} : {label}"] = _qfmt(r, (res.get(part) or {}).get(r))
            for probe, label in (("readinessProbe", "sonde de disponibilité"), ("livenessProbe", "sonde de vie"),
                                 ("startupProbe", "sonde de démarrage")):
                f[f"{cn} : {label}"] = "oui" if c.get(probe) else "non"
            whole = []
            for e in container_env(c, configmaps, secrets):
                if e["replaced"]:
                    continue
                src = e["source"]
                if src.endswith(("(tout le ConfigMap)", "(toutes ses clés)")):
                    whole.append(src.split(" (")[0])   # les valeurs se comparent dans le ConfigMap lui-même
                    continue
                f[f"{cn} : variable {e['name']}"] = src if e["secret"] or src.startswith("ConfigMap ") else e["value"]
            if whole:
                f[f"{cn} : variables de"] = ", ".join(sorted(set(whole)))
            for m in c.get("volumeMounts") or []:
                text, _p = _volume_text(vols.get(m.get("name"), {"name": m.get("name")}), configmaps, secrets)
                f[f"{cn} : fichiers {m.get('mountPath', '')}"] = re.sub(r" \(.*\)$", "", text)
    elif kind == "ConfigMap":
        for k, v in (obj.get("data") or {}).items():
            f[f"clé {k}"] = v
        for k, v in (obj.get("binaryData") or {}).items():
            f[f"clé {k}"] = f"<binaire, {len(v)} caractères>"
    elif kind == "Secret":
        f["type"] = obj.get("type", "")
        f["nombre de clés"] = obj.get("_keys", len(obj.get("data") or {}))
    elif kind == "Route":
        tls = sp.get("tls") or {}
        f["hôte"] = sp.get("host", "")
        f["chemin"] = sp.get("path", "/") or "/"
        f["service cible"] = (sp.get("to") or {}).get("name", "")
        f["TLS"] = tls.get("termination", "aucun")
        f["certificat dans la route"] = "oui" if tls.get("certificate") else "non"
    elif kind == "Service":
        f["type"] = sp.get("type", "ClusterIP")
        f["ports"] = ", ".join(f"{p.get('port')}→{p.get('targetPort', p.get('port'))}" for p in sp.get("ports") or [])
    elif kind == "PersistentVolumeClaim":
        f["taille"] = ((sp.get("resources") or {}).get("requests") or {}).get("storage", "")
        f["classe de stockage"] = sp.get("storageClassName", "")
        f["accès"] = ", ".join(sp.get("accessModes") or [])
    elif kind == "ResourceQuota":
        for k, v in sorted((sp.get("hard") or {}).items()):
            f[f"commandé : {QUOTA_LABEL.get(k, k)}"] = v
    return f


def env_objects(lists):
    """{(type, nom): objet} des objets à comparer d'un namespace (sans les objets créés par la plateforme)."""
    out = {}
    for key in COMPARE_KEYS:
        if key == "hpa":
            continue
        for o in lists.get(key) or []:
            md = o.get("metadata") or {}
            name = md.get("name", "")
            kind = o.get("kind") or (CATALOG_BY_KEY.get(key) or {}).get("kind", key)
            if kind == "ConfigMap" and name in _SKIP_CM:
                continue
            if kind == "Secret" and (name.startswith("sh.helm.release.") or _AUTO_SECRET.match(name)
                                     or o.get("type") == "kubernetes.io/service-account-token"):
                continue
            out[(kind, name)] = o
    return out


def _pair(a_objs, b_objs, ns_a, ns_b):
    """Met en face les objets des deux côtés : même nom, sinon même nom sans les mots d'environnement."""
    pairs, left_a, left_b = [], dict(a_objs), dict(b_objs)
    for k in sorted(set(left_a) & set(left_b)):
        pairs.append((k, k))
        left_a.pop(k)
        left_b.pop(k)
    by_key = {}
    for kind, name in left_b:
        by_key.setdefault((kind, _env_key(name, ns_b)), []).append((kind, name))
    for kind, name in sorted(left_a):
        cands = by_key.get((kind, _env_key(name, ns_a)), [])
        if len(cands) == 1 and cands[0] in left_b:
            pairs.append(((kind, name), cands[0]))
            left_a.pop((kind, name))
            left_b.pop(cands[0])
    return pairs, sorted(left_a), sorted(left_b)


def _line_diff(a, b, limit=4):
    """Lignes qui diffèrent entre deux textes de plusieurs lignes : [(« A » | « B », ligne)]."""
    import difflib
    out = []
    for ln in difflib.unified_diff(str(a).splitlines(), str(b).splitlines(), lineterm="", n=0):
        if ln.startswith(("---", "+++", "@@")):
            continue
        out.append(("A" if ln.startswith("-") else "B", ln[1:]))
    return out[:limit * 2], max(0, len(out) - limit * 2)


def compare_envs(lists_a, lists_b, ns_a, ns_b, hide_expected=True):
    """Écarts de configuration entre deux namespaces. → dict : only_a, only_b, changed [(titre, [(champ, a, b)])],
    same (nombre d'objets identiques), hidden (écarts attendus masqués)."""
    def fields(lists, objs):
        cms, secs, hpas = lists.get("configmaps"), lists.get("secrets"), lists.get("hpa") or []
        return {k: env_fields(o, cms, secs, hpas) for k, o in objs.items()}
    oa, ob = env_objects(lists_a), env_objects(lists_b)
    fa, fb = fields(lists_a, oa), fields(lists_b, ob)
    pairs, only_a, only_b = _pair(oa, ob, ns_a, ns_b)
    changed, same, hidden = [], 0, 0
    for ka, kb in pairs:
        da, db = fa[ka], fb[kb]
        rows = []
        for field in sorted(set(da) | set(db), key=lambda x: (x.split(" : ")[0] if " : " in x else "", x)):
            va, vb = da.get(field, "(absent)"), db.get(field, "(absent)")
            if va == vb:
                continue
            if hide_expected and expected_text(va, ns_a) == expected_text(vb, ns_b):
                hidden += 1
                continue
            rows.append((field, va, vb))
        title = f"{ka[0]} {ka[1]}" + (f"  ↔  {kb[1]}" if ka[1] != kb[1] else "")
        if rows:
            changed.append((title, rows))
        else:
            same += 1
    return {"only_a": only_a, "only_b": only_b, "changed": changed, "same": same, "hidden": hidden}


def compare_envs_text(res, side_a, side_b, hide_expected=True):
    """side_* : (libellé court, namespace, cluster)."""
    la, lb = side_a[0], side_b[0]
    lines = ["Comparaison de deux environnements",
             f"  A : {la} — namespace {side_a[1]} ({side_a[2]})",
             f"  B : {lb} — namespace {side_b[1]} ({side_b[2]})",
             "Seules les différences sont affichées. Les valeurs des secrets ne sont jamais lues : seuls leur "
             "présence, leur type et leur nombre de clés sont comparés."]
    if hide_expected:
        lines.append(f"{res['hidden']} écart{'s' if res['hidden'] > 1 else ''} attendu{'s' if res['hidden'] > 1 else ''}"
                     " masqué" + ("s" if res["hidden"] > 1 else "") + " (nom du namespace ou de l'environnement "
                     "dans la valeur).")
    n = len(res["changed"]) + len(res["only_a"]) + len(res["only_b"])
    lines += ["", f"Résumé : {len(res['changed'])} objet{'s' if len(res['changed']) > 1 else ''} différent"
                  f"{'s' if len(res['changed']) > 1 else ''} · {len(res['only_a'])} seulement dans A · "
                  f"{len(res['only_b'])} seulement dans B · {res['same']} identique{'s' if res['same'] > 1 else ''}"]
    if not n:
        lines += ["", "Aucune différence de configuration."]
        return "\n".join(lines)
    for key, label in (("only_a", f"Seulement dans A ({la})"), ("only_b", f"Seulement dans B ({lb})")):
        if res[key]:
            lines += ["", label] + [f"  {k} {nm}" for k, nm in res[key]]
    wf, wv = 40, 30
    for title, rows in res["changed"]:
        lines += ["", f"{title:<{wf + 2}}{_clip('A · ' + la, wv):<{wv + 2}}{_clip('B · ' + lb, wv)}"]
        for field, va, vb in rows:
            if "\n" in str(va).strip() or "\n" in str(vb).strip():
                diff, more = _line_diff(va, vb)
                lines.append(f"  {_clip(field, wf):<{wf}}lignes différentes :")
                lines += [f"  {'':<{wf}}{side} │ {_clip(t, 90)}" for side, t in diff]
                if more:
                    lines.append(f"  {'':<{wf}}… et {more} autre{'s' if more > 1 else ''}")
                continue
            lines.append(f"  {_clip(field, wf):<{wf}}{_clip(_one_line(va, wv), wv):<{wv + 2}}{_clip(_one_line(vb, 60), 60)}")
    return "\n".join(lines)


def helm_releases(secrets: list) -> list:
    """Décode les releases Helm 3 (secrets type helm.sh/release.v1). Une entrée par release (dernière révision)."""
    revs = []
    for s in secrets:
        if s.get('type') != 'helm.sh/release.v1':
            continue
        raw = (s.get('data') or {}).get('release')
        if not raw:
            continue
        try:
            rel = helm_decode(raw)
        except Exception:
            continue
        revs.append(rel)
    by_name = {}
    for r in revs:
        by_name.setdefault(r.get('name'), []).append(r)
    out = []
    for name, lst in by_name.items():
        lst.sort(key=lambda r: r.get('version', 0))
        latest = lst[-1]
        latest['_history'] = lst
        out.append(latest)
    return sorted(out, key=lambda r: r.get('name', ''))


def helm_decode(secret_b64: str) -> dict:
    data = base64.b64decode(base64.b64decode(secret_b64))
    if data[:3] == b'\x1f\x8b\x08':
        data = gzip.decompress(data)
    return json.loads(data)


def helm_encode(release: dict) -> str:
    """Inverse de helm_decode (utilisé par le mode démo)."""
    inner = base64.b64encode(gzip.compress(json.dumps(release).encode()))
    return base64.b64encode(inner).decode()


def deep_merge(a, b):
    out = dict(a or {})
    for k, v in (b or {}).items():
        out[k] = deep_merge(out.get(k), v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


# ================================================================== YAML
_PLAIN = re.compile(r'^[A-Za-z0-9_./@:+-][A-Za-z0-9_ ./@:+=,()-]*$')
_RESERVED = {'true', 'false', 'yes', 'no', 'on', 'off', 'null', '~', 'y', 'n', ''}


def _scalar(v):
    if v is None:
        return 'null'
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if (_PLAIN.match(s) and s.lower() not in _RESERVED and not re.match(r'^[0-9.+-]+$', s)
            and not s.endswith(':') and ': ' not in s and ' #' not in s):
        return s
    return json.dumps(s, ensure_ascii=False)


def to_yaml(obj, indent=0) -> str:
    pad = '  ' * indent
    lines = []
    if isinstance(obj, dict):
        if not obj:
            return pad + '{}'
        for k, v in obj.items():
            key = _scalar(k)
            if isinstance(v, (dict, list)) and v:
                lines.append(f'{pad}{key}:')
                lines.append(to_yaml(v, indent + (1 if isinstance(v, dict) else 0)))
            elif isinstance(v, str) and '\n' in v:
                lines.append(f'{pad}{key}: |' + ('-' if not v.endswith('\n') else ''))
                lines.extend(f'{pad}  {ln}' for ln in v.rstrip('\n').split('\n'))
            else:
                lines.append(f'{pad}{key}: {_scalar(v) if not isinstance(v, (dict, list)) else ("{}" if isinstance(v, dict) else "[]")}')
    elif isinstance(obj, list):
        if not obj:
            return pad + '[]'
        for v in obj:
            if isinstance(v, dict) and v:
                sub = to_yaml(v, indent + 1).split('\n')
                lines.append(f'{pad}- {sub[0].lstrip()}')
                lines.extend(sub[1:])
            elif isinstance(v, list) and v:
                lines.append(f'{pad}-')
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, str) and '\n' in v:
                lines.append(f'{pad}- |')
                lines.extend(f'{pad}  {ln}' for ln in v.rstrip('\n').split('\n'))
            else:
                lines.append(f'{pad}- {_scalar(v) if not isinstance(v, (dict, list)) else "{}"}')
    else:
        lines.append(pad + _scalar(obj))
    return '\n'.join(lines)


def clean_for_display(obj, keep_managed=False):
    o = json.loads(json.dumps(mask_route_key(obj)))
    md = o.get('metadata', {})
    if not keep_managed:
        md.pop('managedFields', None)
    ann = md.get('annotations') or {}
    ann.pop('kubectl.kubernetes.io/last-applied-configuration', None)
    if md.get('annotations') == {}:
        md.pop('annotations')
    return o


# ============================================================= topologie
def _selects(selector: dict, labels: dict) -> bool:
    return bool(selector) and all((labels or {}).get(k) == v for k, v in selector.items())


def build_topology(objs: dict) -> list:
    """objs : {'pods': [...], 'deployments': [...], ...}. Retourne une forêt de nœuds
    {'kind','name','obj','level','children':[...]} pour l'affichage en arbre."""
    def node(kind, o, children=None, note=''):
        st = ''
        lvl = 'ok'
        if kind == 'Pod':
            st, lvl = pod_status(o)
        return {'kind': kind, 'name': _m(o).get('name', ''), 'obj': o, 'status': st, 'level': lvl,
                'note': note, 'children': children or []}

    pods = objs.get('pods', [])
    rs_by_name = {_m(r)['name']: r for r in objs.get('replicasets', [])}
    used_pods = set()

    def pod_children(p):
        out = []
        spec = p.get('spec', {})
        for v in spec.get('volumes', []) or []:
            if v.get('configMap'):
                out.append({'kind': 'ConfigMap', 'name': v['configMap'].get('name', ''), 'obj': None, 'status': '',
                            'level': 'ok', 'note': 'volume', 'children': []})
            elif v.get('secret'):
                out.append({'kind': 'Secret', 'name': v['secret'].get('secretName', ''), 'obj': None, 'status': '',
                            'level': 'ok', 'note': 'volume', 'children': []})
            elif v.get('persistentVolumeClaim'):
                out.append({'kind': 'PersistentVolumeClaim', 'name': v['persistentVolumeClaim'].get('claimName', ''),
                            'obj': None, 'status': '', 'level': 'ok', 'note': 'volume', 'children': []})
        for c in spec.get('containers', []) or []:
            for ef in c.get('envFrom', []) or []:
                ref = ef.get('configMapRef') or ef.get('secretRef')
                if ref:
                    out.append({'kind': 'ConfigMap' if ef.get('configMapRef') else 'Secret', 'name': ref.get('name', ''),
                                'obj': None, 'status': '', 'level': 'ok', 'note': 'envFrom', 'children': []})
        uniq = {}
        for o in out:
            uniq.setdefault((o['kind'], o['name']), o)
        return list(uniq.values())

    def pods_of(owner_kind, owner_name):
        res = []
        for p in pods:
            for ref in _m(p).get('ownerReferences', []) or []:
                if ref.get('kind') == owner_kind and ref.get('name') == owner_name:
                    used_pods.add(_m(p)['name'])
                    res.append(node('Pod', p, pod_children(p)))
        return res

    workloads = []
    for d in objs.get('deployments', []):
        dn = _m(d)['name']
        children = []
        for rs in rs_by_name.values():
            if any(r.get('kind') == 'Deployment' and r.get('name') == dn for r in _m(rs).get('ownerReferences', []) or []):
                pp = pods_of('ReplicaSet', _m(rs)['name'])
                if pp or rs.get('spec', {}).get('replicas'):
                    children.append(node('ReplicaSet', rs, pp))
        workloads.append(node('Deployment', d, children))
    for kind, key in (('StatefulSet', 'statefulsets'), ('DaemonSet', 'daemonsets'), ('Job', 'jobs'),
                      ('DeploymentConfig', 'deploymentconfigs')):
        for w in objs.get(key, []):
            if kind == 'DeploymentConfig':
                rcs = []
                for p in pods:
                    if _m(p).get('labels', {}).get('deploymentconfig') == _m(w)['name']:
                        used_pods.add(_m(p)['name'])
                        rcs.append(node('Pod', p, pod_children(p)))
                workloads.append(node(kind, w, rcs))
            else:
                workloads.append(node(kind, w, pods_of(kind, _m(w)['name'])))
    orphans = [node('Pod', p, pod_children(p)) for p in pods if _m(p)['name'] not in used_pods]

    exposure = []
    svcs = objs.get('services', [])
    svc_nodes = {}
    for s in svcs:
        sel = s.get('spec', {}).get('selector') or {}
        targets = [node('Pod', p) for p in pods if _selects(sel, _m(p).get('labels'))]
        svc_nodes[_m(s)['name']] = node('Service', s, targets, note=s.get('spec', {}).get('type', ''))
    linked = set()
    for r in objs.get('routes', []):
        to = (r.get('spec', {}).get('to') or {}).get('name')
        ch = [svc_nodes[to]] if to in svc_nodes else []
        linked.add(to)
        exposure.append(node('Route', r, ch, note=r.get('spec', {}).get('host', '')))
    for ing in objs.get('ingresses', []):
        ch = []
        for rule in ing.get('spec', {}).get('rules', []) or []:
            for p in (rule.get('http') or {}).get('paths', []) or []:
                name = ((p.get('backend') or {}).get('service') or {}).get('name') or (p.get('backend') or {}).get('serviceName')
                if name in svc_nodes and svc_nodes[name] not in ch:
                    ch.append(svc_nodes[name])
                    linked.add(name)
        hosts = ', '.join(r.get('host', '*') for r in ing.get('spec', {}).get('rules', []) or [])
        exposure.append(node('Ingress', ing, ch, note=hosts))
    for name, sn in svc_nodes.items():
        if name not in linked:
            exposure.append(sn)

    forest = []
    if exposure:
        forest.append({'kind': 'Groupe', 'name': 'Exposition (Routes / Ingress → Services → Pods)', 'obj': None,
                       'status': '', 'level': 'ok', 'note': '', 'children': exposure})
    if workloads:
        forest.append({'kind': 'Groupe', 'name': 'Charges de travail (→ ReplicaSets → Pods → configuration)',
                       'obj': None, 'status': '', 'level': 'ok', 'note': '', 'children': workloads})
    if orphans:
        forest.append({'kind': 'Groupe', 'name': 'Pods sans propriétaire', 'obj': None, 'status': '', 'level': 'ok',
                       'note': '', 'children': orphans})
    return forest


# ======================================================================================
# Mode démonstration (aucune connexion : clusters, pods, logs et shell simulés)
# ======================================================================================

_NOW = _dt.datetime.now(_dt.timezone.utc)


def _ts(minutes_ago):
    return (_NOW - _dt.timedelta(minutes=minutes_ago)).strftime('%Y-%m-%dT%H:%M:%SZ')


def _h(s, n=5):
    return hashlib.md5(s.encode()).hexdigest()[:n]


def _der(tag, body):
    n = len(body)
    if n < 128:
        head = bytes([n])
    else:
        lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(lb)]) + lb
    return bytes([tag]) + head + body


def demo_cert(days, cn="demo"):
    """Certificat de démonstration : structure X.509 minimale (non signée), qui expire dans « days » jours."""
    def utc(d):
        return _der(0x17, d.strftime("%y%m%d%H%M%SZ").encode())
    alg = _der(0x30, _der(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 11])))
    name = _der(0x30, _der(0x31, _der(0x30, _der(0x06, bytes([0x55, 4, 3])) + _der(0x0C, cn.encode()))))
    tbs = _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + _der(0x02, b"\x01") + alg + name +
               _der(0x30, utc(_NOW - _dt.timedelta(days=90)) + utc(_NOW + _dt.timedelta(days=days))) + name)
    b64 = base64.b64encode(_der(0x30, tbs + alg + _der(0x03, b"\x00"))).decode()
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) +
            "\n-----END CERTIFICATE-----\n")


DEMO_CLUSTERS = [
    {'id': 'c0demo1prod', 'name': 'ocp-prod-paris', 'type': 'openshift', 'region': 'eu-de', 'state': 'normal',
     'version': '4.14.21_openshift', 'provider': 'vpc-gen2', 'resourceGroup': 'production', 'workers': 6,
     'public': 'https://c111-e.eu-de.containers.cloud.ibm.com:31443', 'private': '', 'ingress': 'ocp-prod.demo'},
    {'id': 'c0demo2dev', 'name': 'iks-dev-francfort', 'type': 'kubernetes', 'region': 'eu-de', 'state': 'normal',
     'version': '1.29.4_1532', 'provider': 'vpc-gen2', 'resourceGroup': 'dev', 'workers': 3,
     'public': 'https://c222-e.eu-de.containers.cloud.ibm.com:30211', 'private': '', 'ingress': 'iks-dev.demo'},
    {'id': 'c0demo3rec', 'name': 'ocp-recette', 'type': 'openshift', 'region': 'eu-gb', 'state': 'warning',
     'version': '4.15.8_openshift', 'provider': 'vpc-gen2', 'resourceGroup': 'recette', 'workers': 3,
     'public': 'https://c333-e.eu-gb.containers.cloud.ibm.com:32001', 'private': '', 'ingress': 'ocp-rec.demo'},
]

APPS = {
    'boutique-front': [('front', 2, 'icr.io/boutique/front:1.8.0', 8080), ('cdn-proxy', 1, 'nginx:1.25', 80)],
    'boutique-api': [('api', 3, 'icr.io/boutique/api:3.2.1', 8080), ('panier', 2, 'icr.io/boutique/panier:2.0.4', 8080)],
    'paiement': [('paiement', 2, 'icr.io/finance/paiement:1.0.4', 8443), ('antifraude', 1, 'icr.io/finance/af:0.9.2', 9000)],
    'monitoring': [('grafana', 1, 'grafana/grafana:10.2.3', 3000), ('prometheus-operator', 1, 'quay.io/prometheus-operator:v0.71', 8080),
                   ('alertmanager', 1, 'quay.io/prometheus/alertmanager:v0.26', 9093)],
    'batch-nuit': [('ordonnanceur', 1, 'icr.io/batch/ordo:5.1', 8080)],
}
SYSTEM_NS = {
    'openshift': ['default', 'kube-system', 'kube-public', 'ibm-system', 'openshift-console', 'openshift-ingress',
                  'openshift-monitoring', 'openshift-operators', 'openshift-dns', 'openshift-image-registry'],
    'kubernetes': ['default', 'kube-system', 'kube-public', 'ibm-system', 'ibm-operators', 'calico-system',
                   'tigera-operator'],
}
EXTRA_CRDS = [
    {'group': 'monitoring.coreos.com', 'version': 'v1', 'name': 'servicemonitors', 'kind': 'ServiceMonitor',
     'namespaced': True, 'verbs': ['get', 'list'], 'short': ['smon']},
    {'group': 'monitoring.coreos.com', 'version': 'v1', 'name': 'prometheusrules', 'kind': 'PrometheusRule',
     'namespaced': True, 'verbs': ['get', 'list'], 'short': []},
    {'group': 'cert-manager.io', 'version': 'v1', 'name': 'certificates', 'kind': 'Certificate',
     'namespaced': True, 'verbs': ['get', 'list'], 'short': ['cert']},
]


class DemoAccount:
    demo = True

    def __init__(self):
        self.name = 'Compte de démonstration'
        self._kubes = {}

    def list_clusters(self):
        time.sleep(0.3)
        return [dict(c) for c in DEMO_CLUSTERS]

    def connect(self, cluster, private=False):
        if cluster['id'] not in self._kubes:
            self._kubes[cluster['id']] = DemoKube(cluster)
        return self._kubes[cluster['id']]


class DemoKube:
    demo = True

    def __init__(self, cluster):
        self.cluster = cluster
        self.flavor = cluster['type']
        self.server = cluster['public']
        self.rng = random.Random(cluster['id'])
        self.store = {}          # (plural, ns) -> [objets]
        self._build()

    # ------------------------------------------------------------ données
    def _add(self, plural, ns, obj):
        self.store.setdefault((plural, ns), []).append(obj)

    @staticmethod
    def _meta(name, ns=None, minutes=60 * 24 * 12, labels=None, owner=None, ann=None):
        md = {'name': name, 'uid': _h(f'{ns}/{name}', 8) + '-demo', 'creationTimestamp': _ts(minutes),
              'labels': labels or {}, 'resourceVersion': str(abs(hash(name)) % 900000 + 1000)}
        if ns:
            md['namespace'] = ns
        if owner:
            md['ownerReferences'] = [{'apiVersion': 'apps/v1', 'kind': owner[0], 'name': owner[1], 'controller': True}]
        if ann:
            md['annotations'] = ann
        return md

    def _build(self):
        rng = self.rng
        ocp = self.flavor == 'openshift'
        nodes = []
        for i in range(self.cluster['workers']):
            ip = f'10.{rng.randint(100, 250)}.{rng.randint(0, 64)}.{rng.randint(2, 250)}'
            nodes.append(ip)
            ready = not (self.cluster['state'] == 'warning' and i == 2)
            self._add('nodes', None, {
                'kind': 'Node', 'apiVersion': 'v1',
                'metadata': self._meta(ip, None, 60 * 24 * 40, {
                    'node-role.kubernetes.io/worker': '', 'topology.kubernetes.io/zone': f"{self.cluster['region']}-{i % 3 + 1}",
                    'ibm-cloud.kubernetes.io/worker-pool-name': 'default', 'kubernetes.io/hostname': ip}),
                'status': {'conditions': [{'type': 'Ready', 'status': 'True' if ready else 'Unknown'}],
                           'capacity': {'cpu': '8', 'memory': '32775144Ki', 'pods': '110'},
                           'allocatable': {'cpu': '7910m', 'memory': '29500000Ki'},
                           'nodeInfo': {'kubeletVersion': 'v1.27.13+' + _h(ip, 7) if ocp else 'v1.29.4+IKS',
                                        'osImage': 'Red Hat Enterprise Linux CoreOS' if ocp else 'Ubuntu 20.04.6 LTS',
                                        'containerRuntimeVersion': 'cri-o://1.27.6'},
                           'addresses': [{'type': 'InternalIP', 'address': ip}]}})
        for sc, prov in (('ibmc-vpc-block-10iops-tier', 'vpc.block.csi.ibm.io'), ('ibmc-vpc-block-general-purpose',
                                                                                   'vpc.block.csi.ibm.io'),
                         ('ibmc-vpc-file-dp2', 'vpc.file.csi.ibm.io')):
            self._add('storageclasses', None, {'kind': 'StorageClass', 'apiVersion': 'storage.k8s.io/v1',
                                               'metadata': self._meta(sc, None, 60 * 24 * 40, ann={
                                                   'storageclass.kubernetes.io/is-default-class':
                                                       'true' if 'general' in sc else 'false'}),
                                               'provisioner': prov, 'reclaimPolicy': 'Delete',
                                               'volumeBindingMode': 'WaitForFirstConsumer'})
        all_ns = SYSTEM_NS[self.flavor] + list(APPS)
        for ns in all_ns:
            self._add('namespaces', None, {'kind': 'Namespace', 'apiVersion': 'v1',
                                           'metadata': self._meta(ns, None, 60 * 24 * 30,
                                                                  {'kubernetes.io/metadata.name': ns}),
                                           'status': {'phase': 'Active'}})
            self._add('serviceaccounts', ns, {'kind': 'ServiceAccount', 'apiVersion': 'v1',
                                              'metadata': self._meta('default', ns), 'secrets': []})
            self._add('configmaps', ns, {'kind': 'ConfigMap', 'apiVersion': 'v1',
                                         'metadata': self._meta('kube-root-ca.crt', ns),
                                         'data': {'ca.crt': '-----BEGIN CERTIFICATE-----\nMIIDemo…\n-----END CERTIFICATE-----\n'}})
        for ns, deps in APPS.items():
            self._build_app_ns(ns, deps, nodes, ocp)
        for ns in SYSTEM_NS[self.flavor][1:4]:
            self._build_app_ns(ns, [(f'{ns.split("-")[0]}-agent', 1, 'icr.io/ibm/agent:1.4', 8080)], nodes, ocp,
                               system=True)

    def _build_app_ns(self, ns, deps, nodes, ocp, system=False):
        rng = self.rng
        for name, replicas, image, port in deps:
            labels = {'app': name, 'app.kubernetes.io/name': name, 'app.kubernetes.io/part-of': ns}
            rs_hash = _h(ns + name, 9)
            ready = replicas
            pods_status = []
            for i in range(replicas):
                st = 'Running'
                if ns == 'paiement' and name == 'antifraude':
                    st = 'CrashLoopBackOff'
                if ns == 'batch-nuit' and i == 0 and self.cluster['state'] == 'warning':
                    st = 'Pending'
                if ns == 'boutique-api' and name == 'api' and i == 1:
                    st = 'OOMKilled'
                pods_status.append(st)
            ready = sum(1 for s in pods_status if s in ('Running', 'OOMKilled'))
            rec = self.cluster['id'] == 'c0demo3rec'
            if rec and name == 'api':                  # la recette a déjà la version suivante
                image = image.rsplit(':', 1)[0] + ':3.3.0-rc1'
            env = []
            if name in ('api', 'paiement') and not system:
                env = [{'name': 'DB_USER', 'valueFrom': {'secretKeyRef': {'name': f'{ns}-db-credentials',
                                                                          'key': 'username'}}},
                       {'name': 'DB_PASSWORD', 'valueFrom': {'secretKeyRef': {'name': f'{ns}-db-credentials',
                                                                              'key': 'password'}}},
                       {'name': 'POD_NAME', 'valueFrom': {'fieldRef': {'fieldPath': 'metadata.name'}}},
                       {'name': 'DB_URL', 'value': f'jdbc:postgresql://db-{ns}.{"rec" if rec else "prod"}.demo:5432/app'}]
            if name == 'panier':
                env = [{'name': 'NOUVEAU_PANIER', 'valueFrom': {'configMapKeyRef': {
                    'name': 'panier-config', 'key': 'FEATURE_PANIER_V2', 'optional': True}}}]
            mounts = [{'name': 'config', 'mountPath': '/etc/app', 'readOnly': True}] + \
                ([{'name': 'tls', 'mountPath': '/etc/tls', 'readOnly': True}] if port == 8443 else [])
            tpl_ann = {}
            if name == 'paiement':
                tpl_ann = {'vault.hashicorp.com/agent-inject': 'true', 'vault.hashicorp.com/role': 'paiement',
                           'vault.hashicorp.com/agent-inject-secret-db': 'secret/data/paiement/db',
                           'vault.hashicorp.com/agent-inject-secret-cle-api': 'secret/data/paiement/cle-api',
                           'vault.hashicorp.com/agent-inject-template-cle-api': '{{ with secret "secret/data/paiement/cle-api" }}…'}
            tpl = {'metadata': {'labels': labels, **({'annotations': tpl_ann} if tpl_ann else {})},
                   'spec': {'containers': [{'name': name, 'image': image, 'ports': [{'containerPort': port}],
                                            'resources': {'requests': {'cpu': f'{rng.choice([50, 100, 250, 500])}m',
                                                                       'memory': f'{rng.choice([128, 256, 512, 1024])}Mi'},
                                                          'limits': {'cpu': '1', 'memory': '1Gi'}},
                                            'envFrom': [{'configMapRef': {'name': f'{name}-config'}}],
                                            **({'env': env} if env else {}), 'volumeMounts': mounts},
                                           ] + ([{'name': 'log-shipper', 'image': 'fluent/fluent-bit:2.2', 'resources': {}}]
                                                if name in ('api', 'paiement') else []),
                            'volumes': [{'name': 'config', 'configMap': {'name': f'{name}-config'}}] +
                                       ([{'name': 'tls', 'secret': {'secretName': f'{name}-tls'}}] if port == 8443 else [])}}
            self._add('deployments', ns, {
                'kind': 'Deployment', 'apiVersion': 'apps/v1',
                'metadata': self._meta(name, ns, 60 * 24 * rng.randint(3, 60), labels,
                                       ann={'deployment.kubernetes.io/revision': str(rng.randint(1, 9))}),
                'spec': {'replicas': replicas, 'selector': {'matchLabels': {'app': name}}, 'template': tpl,
                         'strategy': {'type': 'RollingUpdate'}},
                'status': {'replicas': replicas, 'readyReplicas': ready, 'updatedReplicas': replicas,
                           'availableReplicas': ready}})
            rs_name = f'{name}-{rs_hash}'
            self._add('replicasets', ns, {
                'kind': 'ReplicaSet', 'apiVersion': 'apps/v1',
                'metadata': self._meta(rs_name, ns, 60 * 24 * 2, labels, owner=('Deployment', name)),
                'spec': {'replicas': replicas, 'selector': {'matchLabels': {'app': name}}, 'template': tpl},
                'status': {'replicas': replicas, 'readyReplicas': ready}})
            for i, st in enumerate(pods_status):
                pod = f'{rs_name}-{_h(rs_name + str(i))}'
                self._add('pods', ns, self._pod(pod, ns, labels, ('ReplicaSet', rs_name), tpl['spec'], st,
                                                rng.choice(nodes)))
            svc_labels = {'app': name}
            self._add('services', ns, {
                'kind': 'Service', 'apiVersion': 'v1', 'metadata': self._meta(name, ns, labels=labels),
                'spec': {'type': 'ClusterIP', 'clusterIP': f'172.21.{rng.randint(0, 255)}.{rng.randint(1, 254)}',
                         'selector': svc_labels, 'ports': [{'name': 'http', 'port': 80 if port != 8443 else 443,
                                                            'targetPort': port, 'protocol': 'TCP'}]}})
            self._add('configmaps', ns, {'kind': 'ConfigMap', 'apiVersion': 'v1',
                                         'metadata': self._meta(f'{name}-config', ns, labels=labels),
                                         'data': dict({'LOG_LEVEL': 'DEBUG' if rec else 'INFO', 'TZ': 'Europe/Paris',
                                                       'application.yaml': f'server:\n  port: {port}\nfeatures:\n'
                                                                           f'  cache: {"false" if rec else "true"}\n'},
                                                      **({'FEATURE_PANIER_V2': 'true'} if rec and name == 'panier'
                                                         else {}))})
            if port == 8443:
                self._add('secrets', ns, {'kind': 'Secret', 'apiVersion': 'v1', 'type': 'kubernetes.io/tls',
                                          'metadata': self._meta(f'{name}-tls', ns),
                                          'data': {'tls.crt': 'TFMwdExTMUNSVWRKVGk=', 'tls.key': 'KioqKg=='}})
            if not system and name in ('front', 'grafana', 'api'):
                host = f"{name}-{ns}.{self.cluster['ingress']}.eu-de.containers.appdomain.cloud"
                if ocp:
                    self._add('routes', ns, {'kind': 'Route', 'apiVersion': 'route.openshift.io/v1',
                                             'metadata': self._meta(name, ns, labels=labels),
                                             'spec': {'host': host, 'path': '/', 'to': {'kind': 'Service', 'name': name},
                                                      'tls': dict({'termination': 'edge'}, **(
                                                          {'certificate': demo_cert({('front', False): 210,
                                                                                     ('front', True): 21,
                                                                                     ('api', False): 45,
                                                                                     ('api', True): 300}[(name, rec)],
                                                                                    host)}
                                                          if name in ('front', 'api') else {}))}})
                else:
                    self._add('ingresses', ns, {'kind': 'Ingress', 'apiVersion': 'networking.k8s.io/v1',
                                                'metadata': self._meta(name, ns, labels=labels),
                                                'spec': {'ingressClassName': 'public-iks-k8s-nginx', 'rules': [
                                                    {'host': host, 'http': {'paths': [{'path': '/', 'pathType': 'Prefix',
                                                                                       'backend': {'service': {'name': name, 'port': {'number': 80}}}}]}}]},
                                                'status': {'loadBalancer': {'ingress': [{'hostname': 'a1b2c3-eu-de.lb.appdomain.cloud'}]}}})
            if name == 'front':
                self._add('horizontalpodautoscalers', ns, {
                    'kind': 'HorizontalPodAutoscaler', 'apiVersion': 'autoscaling/v2',
                    'metadata': self._meta(name, ns),
                    'spec': {'scaleTargetRef': {'kind': 'Deployment', 'name': name}, 'minReplicas': 2, 'maxReplicas': 8},
                    'status': {'currentReplicas': replicas, 'desiredReplicas': replicas}})
        if system:
            return
        self._add('secrets', ns, {'kind': 'Secret', 'apiVersion': 'v1', 'type': 'Opaque',
                                  'metadata': self._meta(f'{ns}-db-credentials', ns),
                                  'data': {'username': base64.b64encode(b'app').decode(),
                                           'password': base64.b64encode(b'demo-password').decode()}})
        self._add('roles', ns, {'kind': 'Role', 'apiVersion': 'rbac.authorization.k8s.io/v1',
                                'metadata': self._meta('lecture-seule', ns),
                                'rules': [{'apiGroups': [''], 'resources': ['pods', 'pods/log'], 'verbs': ['get', 'list']}]})
        self._add('rolebindings', ns, {'kind': 'RoleBinding', 'apiVersion': 'rbac.authorization.k8s.io/v1',
                                       'metadata': self._meta('equipe-dev-lecture', ns),
                                       'roleRef': {'kind': 'Role', 'name': 'lecture-seule'},
                                       'subjects': [{'kind': 'Group', 'name': f'IAM#equipe-{ns}@demo.fr'}]})
        self._add('networkpolicies', ns, {'kind': 'NetworkPolicy', 'apiVersion': 'networking.k8s.io/v1',
                                          'metadata': self._meta('deny-other-namespaces', ns),
                                          'spec': {'podSelector': {}, 'policyTypes': ['Ingress']}})
        quota_mem = {'paiement': ('6Gi', '5632Mi'), 'boutique-api': ('16Gi', '9Gi')}.get(ns)
        if quota_mem:
            hard = {'requests.cpu': '8', 'requests.memory': quota_mem[0], 'pods': '40'}
            self._add('resourcequotas', ns, {'kind': 'ResourceQuota', 'apiVersion': 'v1',
                                             'metadata': self._meta('quota-terraform', ns),
                                             'spec': {'hard': hard},
                                             'status': {'hard': hard, 'used': {'requests.cpu': '2', 'pods': '9',
                                                                               'requests.memory': quota_mem[1]}}})
        if ns == 'boutique-api':
            labels = {'app': 'redis'}
            for i in range(2):
                self._add('pods', ns, self._pod(f'redis-{i}', ns, labels, ('StatefulSet', 'redis'),
                                                {'containers': [{'name': 'redis', 'image': 'redis:7.2'}],
                                                 'volumes': [{'name': 'data', 'persistentVolumeClaim': {'claimName': f'data-redis-{i}'}}]},
                                                'Running', self.rng.choice(nodes)))
                self._add('persistentvolumeclaims', ns, {
                    'kind': 'PersistentVolumeClaim', 'apiVersion': 'v1', 'metadata': self._meta(f'data-redis-{i}', ns),
                    'spec': {'accessModes': ['ReadWriteOnce'], 'storageClassName': 'ibmc-vpc-block-10iops-tier',
                             'volumeName': f'pvc-{_h(ns + str(i), 12)}', 'resources': {'requests': {'storage': '10Gi'}}},
                    'status': {'phase': 'Bound', 'capacity': {'storage': '10Gi'}}})
                self._add('persistentvolumes', None, {
                    'kind': 'PersistentVolume', 'apiVersion': 'v1', 'metadata': self._meta(f'pvc-{_h(ns + str(i), 12)}'),
                    'spec': {'capacity': {'storage': '10Gi'}, 'storageClassName': 'ibmc-vpc-block-10iops-tier',
                             'claimRef': {'namespace': ns, 'name': f'data-redis-{i}'}}, 'status': {'phase': 'Bound'}})
            self._add('statefulsets', ns, {'kind': 'StatefulSet', 'apiVersion': 'apps/v1',
                                           'metadata': self._meta('redis', ns, labels=labels),
                                           'spec': {'replicas': 2, 'serviceName': 'redis', 'selector': {'matchLabels': labels}},
                                           'status': {'replicas': 2, 'readyReplicas': 2}})
            self._add('services', ns, {'kind': 'Service', 'apiVersion': 'v1', 'metadata': self._meta('redis', ns),
                                       'spec': {'type': 'ClusterIP', 'clusterIP': 'None', 'selector': labels,
                                                'ports': [{'port': 6379, 'protocol': 'TCP'}]}})
        if ns == 'batch-nuit':
            self._add('cronjobs', ns, {'kind': 'CronJob', 'apiVersion': 'batch/v1',
                                       'metadata': self._meta('export-comptable', ns),
                                       'spec': {'schedule': '0 2 * * *', 'suspend': False},
                                       'status': {'lastScheduleTime': _ts(60 * 7)}})
            for d in range(3):
                jn = f'export-comptable-{2890 + d}'
                failed = d == 1
                self._add('jobs', ns, {'kind': 'Job', 'apiVersion': 'batch/v1',
                                       'metadata': self._meta(jn, ns, 60 * (7 + 24 * d), owner=('CronJob', 'export-comptable')),
                                       'spec': {'completions': 1},
                                       'status': {'succeeded': 0 if failed else 1, 'failed': 1 if failed else 0,
                                                  'startTime': _ts(60 * (7 + 24 * d)),
                                                  'completionTime': _ts(60 * (7 + 24 * d) - 4)}})
                self._add('pods', ns, self._pod(f'{jn}-{_h(jn)}', ns, {'job-name': jn}, ('Job', jn),
                                                {'containers': [{'name': 'export', 'image': 'icr.io/batch/export:2.3'}]},
                                                'Error' if failed else 'Completed', self.rng.choice(nodes)))
        self._build_helm(ns)
        self._build_events(ns)
        self.store.setdefault(('servicemonitors', ns), [])
        if ns == 'monitoring':
            for n in ('front', 'api', 'paiement'):
                self._add('servicemonitors', ns, {'kind': 'ServiceMonitor', 'apiVersion': 'monitoring.coreos.com/v1',
                                                  'metadata': self._meta(n, ns), 'spec': {'endpoints': [{'port': 'http'}]}})
        if ns in ('boutique-front', 'paiement'):
            self._add('certificates', ns, {'kind': 'Certificate', 'apiVersion': 'cert-manager.io/v1',
                                           'metadata': self._meta(f'{ns}-cert', ns),
                                           'spec': {'dnsNames': [f'{ns}.demo.fr'], 'issuerRef': {'name': 'letsencrypt'}}})

    def _pod(self, name, ns, labels, owner, spec, state, node):
        rng = self.rng
        minutes = rng.randint(30, 60 * 24 * 9)
        css = []
        for c in spec.get('containers', []):
            cs = {'name': c['name'], 'image': c.get('image', ''), 'restartCount': 0, 'ready': True,
                  'state': {'running': {'startedAt': _ts(minutes)}}}
            if state == 'CrashLoopBackOff' and c is spec['containers'][0]:
                cs.update(ready=False, restartCount=rng.randint(12, 48),
                          state={'waiting': {'reason': 'CrashLoopBackOff',
                                             'message': 'back-off 5m0s restarting failed container'}},
                          lastState={'terminated': {'reason': 'Error', 'exitCode': 1}})
            elif state == 'OOMKilled' and c is spec['containers'][0]:
                cs.update(restartCount=3, state={'running': {'startedAt': _ts(19)}},
                          lastState={'terminated': {'reason': 'OOMKilled', 'exitCode': 137, 'finishedAt': _ts(20)}})
            elif state in ('Completed', 'Error'):
                cs.update(ready=False, state={'terminated': {'reason': state, 'exitCode': 0 if state == 'Completed' else 2}})
            elif state == 'Pending':
                cs = None
            else:
                cs['restartCount'] = rng.choice([0, 0, 0, 1, 2])
            if cs:
                css.append(cs)
        phase = {'Completed': 'Succeeded', 'Error': 'Failed', 'Pending': 'Pending'}.get(state, 'Running')
        status = {'phase': phase, 'podIP': f'172.30.{rng.randint(0, 255)}.{rng.randint(2, 254)}',
                  'hostIP': node, 'startTime': _ts(minutes), 'containerStatuses': css,
                  'conditions': [{'type': 'Ready', 'status': 'True' if state in ('Running', 'OOMKilled')
                                  else 'False'}]}
        if state == 'Pending':
            status['conditions'] = [{'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable',
                                     'message': '0/3 nodes are available: 3 Insufficient memory.'}]
            node = ''
        return {'kind': 'Pod', 'apiVersion': 'v1',
                'metadata': self._meta(name, ns, minutes, labels, owner=owner),
                'spec': dict(spec, nodeName=node, serviceAccountName='default', restartPolicy='Always'),
                'status': status}

    def _build_helm(self, ns):
        charts = {
            'boutique-front': [('front', 'boutique-front', ['2.2.0', '2.3.0', '2.3.1'], '1.8.0', 'deployed')],
            'monitoring': [('prometheus', 'kube-prometheus-stack', ['55.5.0', '56.6.2'], 'v0.71.2', 'deployed'),
                           ('grafana', 'grafana', ['7.3.0'], '10.2.3', 'deployed')],
            'paiement': [('paiement', 'paiement', ['1.0.3', '1.0.4'], '1.0.4', 'failed')],
            'boutique-api': [('api', 'boutique-api', ['3.1.0', '3.2.1'], '3.2.1', 'deployed')],
        }.get(ns, [])
        for rel, chart, versions, app_ver, final in charts:
            for rev, ver in enumerate(versions, 1):
                last = rev == len(versions)
                status = final if last else 'superseded'
                defaults = {'replicaCount': 1, 'image': {'repository': f'icr.io/{ns}/{chart}', 'tag': app_ver,
                                                         'pullPolicy': 'IfNotPresent'},
                            'service': {'type': 'ClusterIP', 'port': 80},
                            'resources': {'requests': {'cpu': '100m', 'memory': '128Mi'}},
                            'ingress': {'enabled': False}, 'nodeSelector': {}, 'tolerations': []}
                config = {'replicaCount': 2 + rev % 2, 'image': {'tag': app_ver},
                          'env': {'SPRING_PROFILES_ACTIVE': ns, 'FEATURE_NEW_CHECKOUT': 'true' if rev > 1 else 'false'},
                          'resources': {'limits': {'cpu': '1', 'memory': '1Gi'}}}
                release = {
                    'name': rel, 'namespace': ns, 'version': rev,
                    'info': {'first_deployed': _ts(60 * 24 * 30), 'last_deployed': _ts(60 * 24 * (len(versions) - rev) + 90),
                             'deleted': '', 'description': 'Upgrade complete' if status != 'failed' else
                             'Upgrade "paiement" failed: timed out waiting for the condition', 'status': status,
                             'notes': f'{chart} installé. Accès : kubectl -n {ns} port-forward svc/{rel} 8080:80'},
                    'chart': {'metadata': {'name': chart, 'version': ver, 'appVersion': app_ver, 'apiVersion': 'v2',
                                           'description': f'Chart Helm pour {chart}', 'type': 'application'},
                              'values': defaults},
                    'config': config,
                    'manifest': f'---\n# Source: {chart}/templates/deployment.yaml\napiVersion: apps/v1\nkind: Deployment\n'
                                f'metadata:\n  name: {rel}\n  labels:\n    helm.sh/chart: {chart}-{ver}\nspec:\n'
                                f'  replicas: {config["replicaCount"]}\n---\n# Source: {chart}/templates/service.yaml\n'
                                f'apiVersion: v1\nkind: Service\nmetadata:\n  name: {rel}\nspec:\n  ports:\n  - port: 80\n',
                }
                self._add('secrets', ns, {'kind': 'Secret', 'apiVersion': 'v1', 'type': 'helm.sh/release.v1',
                                          'metadata': self._meta(f'sh.helm.release.v1.{rel}.v{rev}', ns,
                                                                 labels={'owner': 'helm', 'name': rel, 'status': status,
                                                                         'version': str(rev)}),
                                          'data': {'release': helm_encode(release)}})

    def _build_events(self, ns):
        for p in self.store.get(('pods', ns), []):
            name = p['metadata']['name']
            st = (p['status'].get('containerStatuses') or [{}])
            waiting = st[0].get('state', {}).get('waiting', {}) if st else {}
            evs = [('Normal', 'Scheduled', f'Successfully assigned {ns}/{name}', 1),
                   ('Normal', 'Pulled', 'Container image already present on machine', 1)]
            if waiting.get('reason') == 'CrashLoopBackOff':
                evs.append(('Warning', 'BackOff', 'Back-off restarting failed container', 214))
            if p['status']['phase'] == 'Pending':
                evs = [('Warning', 'FailedScheduling', '0/3 nodes are available: 3 Insufficient memory.', 37)]
            for i, (t, reason, msg, count) in enumerate(evs):
                self._add('events', ns, {'kind': 'Event', 'apiVersion': 'v1',
                                         'metadata': self._meta(f'{name}.{_h(reason + name, 12)}', ns, 5 + i * 3),
                                         'type': t, 'reason': reason, 'message': msg, 'count': count,
                                         'involvedObject': {'kind': 'Pod', 'name': name, 'namespace': ns},
                                         'lastTimestamp': _ts(2 + i)})

    # --------------------------------------------------------- interface
    def _lat(self):
        time.sleep(self.rng.uniform(0.05, 0.25))

    def discovery(self):
        out = [{'group': r['group'], 'version': r['version'], 'name': r['name'], 'kind': r['kind'],
                'namespaced': r['namespaced'], 'verbs': ['get', 'list', 'delete'], 'short': []}
               for r in CATALOG if not (self.flavor != 'openshift' and r['group'].endswith('openshift.io'))]
        return out + EXTRA_CRDS

    def has(self, group, plural):
        return any(r['group'] == group and r['name'] == plural for r in self.discovery())

    def _endpoints(self, ns):
        """Endpoints calculés comme le ferait Kubernetes : pods prêts qui correspondent au sélecteur du service."""
        out = []
        for s in self.store.get(('services', ns), []):
            sel = s['spec'].get('selector') or {}
            ready, notready = [], []
            for p in self.store.get(('pods', ns), []):
                labels = p['metadata'].get('labels', {})
                if not sel or any(labels.get(k) != v for k, v in sel.items()) or p['status']['phase'] != 'Running':
                    continue
                ok = all(c.get('ready') for c in p['status'].get('containerStatuses') or [])
                (ready if ok else notready).append({'ip': p['status'].get('podIP', '')})
            sub = {}
            if ready:
                sub['addresses'] = ready
            if notready:
                sub['notReadyAddresses'] = notready
            out.append({'kind': 'Endpoints', 'apiVersion': 'v1', 'metadata': self._meta(s['metadata']['name'], ns),
                        'subsets': [sub] if sub else []})
        return out

    def list(self, res, ns=None, selector=None):
        self._lat()
        if res['group'].endswith('openshift.io') and self.flavor != 'openshift':
            raise KubeError('HTTP 404 : the server could not find the requested resource', 404)
        if res['name'] == 'endpoints' and ns:
            return self._endpoints(ns)
        if res['namespaced'] and ns is None:
            items = [o for (pl, n), lst in self.store.items() if pl == res['name'] for o in lst]
        else:
            items = list(self.store.get((res['name'], ns if res['namespaced'] else None), []))
        if selector:
            pairs = [s.partition('=') for s in selector.split(',') if s]
            items = [o for o in items if all(o['metadata'].get('labels', {}).get(k) == v for k, _, v in pairs)]
        elif res['name'] == 'secrets' and not res['group']:      # comme sur un vrai cluster : sans les valeurs
            return [{'kind': 'Secret', 'apiVersion': 'v1', 'metadata': dict(o['metadata']), 'type': o.get('type', ''),
                     '_keys': len(o.get('data') or {})} for o in items]
        return [dict(o) for o in items]

    def get(self, res, ns, name):
        self._lat()
        for o in self.store.get((res['name'], ns if res['namespaced'] else None), []):
            if o['metadata']['name'] == name:
                return mask_secret(o) if o.get('kind') == 'Secret' else json.loads(json.dumps(o))
        raise KubeError(f'HTTP 404 : {res["name"]} "{name}" not found', 404)

    # mêmes services que KubeClient (sans réseau, donc sans limiteur ni cache)
    def forget(self, ns=None):
        pass

    def cached_len(self, res, ns=None):
        return None

    def count(self, res, ns=None):
        return len(self.list(res, ns))

    def requests_last_minute(self):
        return None

    def list_meta(self, res, ns=None, selector=None):
        return [{'metadata': {k: v for k, v in o['metadata'].items() if k != 'annotations'}}
                for o in self.list(res, ns, selector)]

    def fetched_at(self, res, ns=None):
        return None

    def project_info(self, ns):
        self._lat()
        team = {'paiement': 'paiement', 'boutique-api': 'boutique', 'boutique-front': 'boutique'}.get(ns, 'plateforme')
        return {'name': ns, 'labels': {'team': team, 'app-code': {'paiement': 'AP20417', 'boutique': 'AP31588'}.get(team, 'AP10002')},
                'annotations': {'openshift.io/requester': f'equipe-{team}@banque.example',
                                'openshift.io/display-name': ns.replace('-', ' ').capitalize()}}

    def version(self):
        return 'v' + self.cluster['version'].split('_')[0]

    def pod_metrics(self, ns):
        out = {}
        for p in self.store.get(('pods', ns), []):
            if p['status']['phase'] != 'Running':
                continue
            seed = int(_h(p['metadata']['name'], 6), 16)
            base_cpu = 20 + seed % 380
            base_mem = (90 + seed % 800) * 2 ** 20
            out[p['metadata']['name']] = (base_cpu * random.uniform(0.85, 1.15), base_mem * random.uniform(0.95, 1.05))
        return out

    # -------------------------------------------------------------- logs
    def log_lines(self, pod, n, start=None):
        rng = random.Random(pod + str(start or ''))
        t = time.time() - n * 7 if start is None else start
        out = []
        crash = 'antifraude' in pod
        for i in range(n):
            ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t + i * 7))
            if crash and i > n - 12:
                lines = ['ERROR o.s.boot.SpringApplication - Application run failed',
                         'java.lang.IllegalStateException: Impossible de joindre le service de scoring (timeout 5000 ms)',
                         '\tat fr.demo.antifraude.ScoringClient.connect(ScoringClient.java:87)',
                         '\tat fr.demo.antifraude.Application.main(Application.java:21)']
                out.append(f'{ts} {lines[i % len(lines)]}')
                continue
            lvl = rng.choices(['INFO', 'INFO', 'INFO', 'DEBUG', 'WARN', 'ERROR'], [50, 20, 10, 10, 6, 2])[0]
            msg = rng.choice([
                'GET /api/v1/produits 200 12ms', 'POST /api/v1/panier 201 48ms', 'GET /health 200 2ms',
                'Connexion pool HikariCP active=4 idle=6', 'Cache hit ratio 0.93', 'Commande #%d validée' % rng.randint(10000, 99999),
                'Requête lente détectée : SELECT * FROM commandes (812 ms)', 'Token JWT expiré pour utilisateur u%d' % rng.randint(1, 999),
                'Planification du job export-comptable', 'Message consommé depuis la file paiements (offset %d)' % rng.randint(1000, 99999)])
            if lvl == 'ERROR':
                msg = 'Échec appel service stock : HTTP 503 (tentative 2/3)'
            out.append(f'{ts} {lvl:5} [{pod.split("-")[0]}] {msg}')
        return out

    @staticmethod
    def _stamp(line, timestamps):
        """Comme Kubernetes avec timestamps=true : l'horodatage RFC 3339 en tête de ligne."""
        if not timestamps or len(line) < 19 or not line[:4].isdigit():
            return line
        return line[:10] + 'T' + line[11:19] + '.000000000Z ' + line

    def logs(self, ns, pod, container=None, tail=500, timestamps=False, previous=False):
        self._lat()
        n = min(tail or 1000, 1000)
        return '\n'.join(self._stamp(ln, timestamps) for ln in self.log_lines(pod, n)) + '\n'

    def logs_follow(self, ns, pod, container, tail, timestamps, stop: threading.Event, on_line, since_time=None):
        for ln in self.log_lines(pod, min(tail or 200, 1000)) if not since_time else []:
            on_line(self._stamp(ln, timestamps) + '\n')
        k = 0
        while not stop.wait(random.uniform(0.4, 1.6)):
            k += 1
            on_line(self._stamp(self.log_lines(pod + str(k), 1, time.time())[0], timestamps) + '\n')

    user = "démo"

    def whoami(self):
        return self.user

    def namespaces(self, declared=()):
        names = [n['metadata']['name'] for n in self.list(CATALOG_BY_KEY['namespaces'])]
        return sorted(set(names) | {d for d in declared if d}), 'tous'

    console = "https://console-openshift-console.demo.example"

    def find_console(self, fallback=""):
        return self.console

# ======================================================================================
# Langue de l'interface : anglais (par défaut) ou français
# ======================================================================================
# Le programme est écrit en français. En anglais, chaque texte AFFICHÉ passe par tr() : les textes eux-mêmes ne
# changent pas dans le code (les comparaisons internes restent en français), seule leur présentation change.
# tr() cherche : la phrase exacte, puis un modèle avec des « {} » (textes construits avec des valeurs), puis
# phrase par phrase, puis les segments « a · b », « Libellé : valeur » et les colonnes séparées par des
# tabulations. Une phrase sans traduction reste en français (et est notée pour les tests : TR_MISSES).

LANG = {"code": "en", "shadow": False}      # shadow : (tests) traduit sans rien changer à l'écran
TR_MISSES = set()
_TR_SENT = re.compile(r"(?<!rév\.)(?<!\bex\.)(?<!réf\.)(?<=[.!?…])\s+(?=[A-ZÀ-ÝÉ«(“])")   # « rév. 3 » : pas une fin de phrase
_TR_LEAD = re.compile(r"^(\s*(?:(?:[•·–\-⚠✓✗→›#]|\d+\.)\s*)*)")
_TR_LABEL = re.compile(r"^([^:«»]{1,48}?) :(?: (.*))?$", re.S)
_TR_FRENCH = re.compile(r"[éèêëàâùûçôîïœ«»]|\b(le|la|les|des|du|une|est|pas|sur|avec|pour|dans|aucun|aucune|"
                        r"ou|et|au|aux|ce|cette|ces|tes|ton|ta|tu|ne|plus|tout|tous|seul|vide|nom|sans|qui|que)\b",
                        re.I)
_TR_PATTERNS = {}          # premier mot du modèle -> [(regex, anglais)]
_TR_READY = {"done": False, "quiet": 0}
_TR_VOCAB = set()          # (tests) mots français du dictionnaire absents des traductions : repèrent les oublis
_TR_WORD = re.compile(r"[A-Za-zÀ-ÿœŒ’']{4,}")


def set_language(code):
    LANG["code"] = "fr" if str(code or "").lower().startswith("fr") else "en"


def language():
    return LANG["code"]


def _tr_build():
    _TR_PATTERNS.clear()
    for fr, en in list(EN.items()):             # « ✓  Texte » : aussi trouvé sans son symbole de tête
        lead = _TR_LEAD.match(fr).group(1)
        if lead and en.startswith(lead.strip()):
            EN.setdefault(fr[len(lead):], en[len(lead.strip()):].lstrip())
    for fr, en in EN.items():
        if "{}" not in fr:
            continue
        parts = fr.split("{}")
        # modèle « faible » (« {} à {} », « {} Gio ») : ses valeurs ne peuvent pas contenir d'espace, sinon il
        # traduirait n'importe quelle phrase mot à mot
        weak = len(re.sub(r"[^A-Za-zÀ-ÿœŒ]", "", "".join(parts))) < 4
        glued = [bool(re.search(r"[A-Za-zÀ-ÿœŒ]$", p)) for p in parts[:-1]]      # « risque{} » : marque du pluriel
        groups = []
        for i in range(len(parts) - 1):
            if glued[i]:
                groups.append("([sx]?)")
            elif weak or (any(glued) and i == 0 and not parts[0]):
                groups.append("(\\S+?)")       # nombre ou nom en tête d'un texte à pluriel : « 3 risques »
            else:
                groups.append("(.*?)")
        rx = re.compile("^" + "".join(re.escape(p) + g for p, g in zip(parts, groups + [""])) + "$", re.S)
        lit = max(parts, key=len)               # vérification rapide avant l'expression régulière
        total = len("".join(parts))
        first = parts[0].split(" ")[0] if " " in parts[0] else ""   # « <b>{} » : le premier mot n'est pas fini
        _TR_PATTERNS.setdefault(first, []).append((rx, en, lit, total))
    for lst in _TR_PATTERNS.values():          # le modèle le plus précis (le plus de texte fixe) d'abord
        lst.sort(key=lambda x: -x[3])
    fr_words = {w.lower() for k in EN for w in _TR_WORD.findall(k)}
    en_words = {w.lower() for v in EN.values() for w in _TR_WORD.findall(v)}
    _TR_VOCAB.clear()
    _TR_VOCAB.update(fr_words - en_words)
    _TR_READY["done"] = True


def _tr_fill(en, groups):
    vals = [_tr_core(g) if g else g for g in groups]
    if re.search(r"\{\d+\}", en):
        return re.sub(r"\{(\d+)\}", lambda m: vals[int(m.group(1))] if int(m.group(1)) < len(vals) else "", en)
    it = iter(vals)
    return re.sub(r"\{\}", lambda _m: next(it, ""), en)


def _tr_pattern(s):
    if not _TR_READY["done"]:
        _tr_build()
    first = s.split(" ")[0]
    for key in ((first, "") if first else ("",)):
        for rx, en, lit, _total in _TR_PATTERNS.get(key, ()):
            if lit and lit not in s:
                continue
            m = rx.match(s)
            if m:
                return _tr_fill(en, m.groups())
    return None


def _tr_core(s, depth=0):
    if not s or depth > 6:
        return s
    hit = EN.get(s)
    if hit is not None:
        return hit
    if not s.strip():
        return s
    lead = _TR_LEAD.match(s).group(1)
    if lead:
        rest = s[len(lead):]
        return lead + _tr_core(rest, depth + 1) if rest else s
    stripped = s.rstrip()
    if stripped != s:
        return _tr_core(stripped, depth + 1) + s[len(stripped):]
    if "\t" in s:
        return "\t".join(_tr_core(x, depth + 1) for x in s.split("\t"))
    if "  " in s:                               # colonnes alignées par des espaces (rapports, barre d'état)
        cols = re.split(r"( {2,})", s)
        return "".join(c if i % 2 else _tr_core(c, depth + 1) for i, c in enumerate(cols))
    parts = _TR_SENT.split(s)
    if len(parts) > 1:                          # plusieurs phrases : chacune à part, avant les modèles
        return " ".join(_tr_core(x, depth + 1) for x in parts)
    if ", " in s and len(s) < 300:              # liste « 5 cœurs de CPU réservé, 4 Gio de mémoire réservée »
        items = s.split(", ")
        _TR_READY["quiet"] += 1                 # simple essai : ses échecs ne sont pas des oublis
        try:
            done = [EN.get(x) or _tr_pattern(x) for x in items]
        finally:
            _TR_READY["quiet"] -= 1
        if all(d is not None or not _TR_FRENCH.search(x) for d, x in zip(done, items)) and any(done):
            return ", ".join(d if d is not None else x for d, x in zip(done, items))
    p = _tr_pattern(s)
    if p is not None:
        return p
    if " · " in s:
        return " · ".join(_tr_core(x, depth + 1) for x in s.split(" · "))
    if " — " in s:
        return " — ".join(_tr_core(x, depth + 1) for x in s.split(" — "))
    if " › " in s:
        return " › ".join(_tr_core(x, depth + 1) for x in s.split(" › "))
    m = _TR_LABEL.match(s)
    if m:
        lab = EN.get(m.group(1))
        if lab is None and EN.get(m.group(1) + " :") is not None:
            lab = EN[m.group(1) + " :"].rstrip(": ")
        if lab is not None:
            return lab + ":" + (" " + _tr_core(m.group(2), depth + 1) if m.group(2) is not None else "")
    if s.endswith("…") and EN.get(s[:-1]) is not None:
        return EN[s[:-1]] + "…"
    if ", " in s and len(s) < 300:              # liste « a, b, c » de libellés connus
        items = s.split(", ")
        if all(EN.get(x) is not None or not _TR_FRENCH.search(x) for x in items) and any(EN.get(x) for x in items):
            return ", ".join(EN.get(x, x) for x in items)
    if len(s) < 600 and not _TR_READY["quiet"] and (_TR_FRENCH.search(s) or any(
            w.lower() in _TR_VOCAB for w in _TR_WORD.findall(s))):
        TR_MISSES.add(s)
    return s


def tr(text):
    """Texte affiché, dans la langue choisie (anglais par défaut). Sans effet en français."""
    if (LANG["code"] != "en" and not LANG["shadow"]) or not isinstance(text, str) or not text:
        return text
    hit = EN.get(text)
    if hit is None:
        hit = "\n".join(_tr_core(line) for line in text.split("\n")) if "\n" in text else _tr_core(text)
    return text if LANG["shadow"] else hit


def tr_report(text):
    """Rapport en texte (santé, comparaison, quota, configuration…) : traduit ligne par ligne ; les lignes de
    données (noms, valeurs, YAML) ne correspondent à aucune phrase et restent telles quelles."""
    return tr(text)


EN = {}

# --------------------------------------------------------------------------- noyau : réseau, IBM Cloud, erreurs
EN.update({
    "{} {} du {} — Python {}, PySide6 {}": "{} {} of {} — Python {}, PySide6 {}",
    "{} {} du {}": "{} {} of {}",
    "{} n'est pas une destination autorisée.": "{} is not an allowed destination.",
    "Seules les adresses d'IBM Cloud ({}) et les points d'accès de tes comptes sont permis : ajoute le domaine dans Paramètres › Réseau si c'est voulu.":
        "Only IBM Cloud addresses ({}) and your accounts' endpoints are allowed: add the domain in Settings › Network if this is intended.",
    "aucune adresse pour {}": "no address for {}",
    "adresse refusée (https obligatoire) : {}": "address refused (https required): {}",
    "le proxy {} refuse la connexion à {} : {}": "the proxy {} refuses the connection to {}: {}",
    "pas de réponse": "no response",
    "{} ne répond pas (délai dépassé)": "{} is not responding (timed out)",
    "— si ton réseau passe par un proxy, indique-le dans Paramètres › Réseau":
        "— if your network uses a proxy, set it in Settings › Network",
    "connexion impossible à {} : {}{}": "cannot connect to {}: {}{}",
    "certificat de {} refusé ({}).": "certificate of {} rejected ({}).",
    "Si un proxy d'entreprise intercepte les connexions, indique son certificat racine (.pem) dans Paramètres › Réseau.":
        "If a corporate proxy intercepts connections, set its root certificate (.pem) in Settings › Network.",
    "échec TLS avec {} : {}": "TLS failure with {}: {}",
    "erreur réseau avec {} : {}": "network error with {}: {}",
    "HTTP {} sur {} : {}": "HTTP {} on {}: {}",
    "réponse IAM illisible : {}": "unreadable IAM response: {}",
    "Code à usage unique refusé par IBM Cloud : il est faux, déjà utilisé ou expiré.":
        "One-time passcode rejected by IBM Cloud: it is wrong, already used or expired.",
    "Prends-en un nouveau.": "Get a new one.",
    "Code à usage unique refusé": "One-time passcode rejected",
    "Clé API refusée": "API key rejected",
    "{} par OpenShift : faux, déjà utilisé ou expiré.": "{} by OpenShift: wrong, already used or expired.",
    "Serveur de connexion OpenShift introuvable sur ce cluster.": "OpenShift login server not found on this cluster.",
    "Connexion OpenShift refusée (HTTP {}).": "OpenShift login refused (HTTP {}).",
    "Vérifie tes droits sur le cluster.": "Check your permissions on the cluster.",
    "Adresse de serveur invalide (https obligatoire) : {}": "Invalid server address (https required): {}",
    "Plusieurs comptes IBM Cloud : choisis celui à utiliser.": "Several IBM Cloud accounts: choose the one to use.",
    "Session IBM Cloud expirée : clic droit sur le compte › Se reconnecter, avec un nouveau code.":
        "IBM Cloud session expired: right-click the account › Reconnect, with a new passcode.",
    "Session IBM Cloud fermée : un nouveau code à usage unique est nécessaire.":
        "IBM Cloud session closed: a new one-time passcode is needed.",
    "Identifiant de compte IBM Cloud invalide.": "Invalid IBM Cloud account ID.",
    "IBM Cloud n'a pas fourni de jeton pour ce cluster Kubernetes.": "IBM Cloud did not provide a token for this Kubernetes cluster.",
    "Vérifie tes droits sur le cluster (rôle IAM « Lecteur » au moins).": "Check your permissions on the cluster (IAM “Reader” role at least).",
    "réponse illisible de l'API Containers : {}": "unreadable Containers API response: {}",
    "Cluster « {} » introuvable dans ce compte IBM Cloud": "Cluster “{}” not found in this IBM Cloud account",
    " ({})": " ({})",
    ": vérifie son nom et le compte choisi.": ": check its name and the chosen account.",
    "Cluster « {} » introuvable dans ce compte IBM Cloud : vérifie son nom et le compte choisi.":
        "Cluster “{}” not found in this IBM Cloud account: check its name and the chosen account.",
    "Cluster « {} » introuvable dans ce compte IBM Cloud ({}) : vérifie son nom et le compte choisi.":
        "Cluster “{}” not found in this IBM Cloud account ({}): check its name and the chosen account.",
    "IBM Cloud refuse l'accès au cluster « {} » (HTTP 403 : droits insuffisants sur ce cluster, ou mauvais compte).":
        "IBM Cloud denies access to cluster “{}” (HTTP 403: insufficient permissions on this cluster, or wrong account).",
    "IBM Cloud refuse de lister les clusters de ce compte (HTTP 403 : droits insuffisants).":
        "IBM Cloud refuses to list the clusters of this account (HTTP 403: insufficient permissions).",
    "Ajoute le cluster à la main avec le bouton « Connexion » (type « Cluster OpenShift » ou « Cluster Kubernetes (IKS) »).":
        "Add the cluster by hand with the “Connection” button (type “OpenShift cluster” or “Kubernetes cluster (IKS)”).",
    "Ajoute le cluster à la main avec le bouton « Connexion » (type « Cluster OpenShift »).":
        "Add the cluster by hand with the “Connection” button (type “OpenShift cluster”).",
    "Ce cluster n'expose aucun point d'accès (public ou privé).": "This cluster exposes no endpoint (public or private).",
    "Session OpenShift expirée : reconnecte-toi avec un nouveau code à usage unique.":
        "OpenShift session expired: reconnect with a new one-time passcode.",
    "Un code à usage unique est nécessaire pour se connecter.": "A one-time passcode is needed to connect.",
    "Le cluster refuse ce jeton (HTTP 401) : prends un nouveau code.": "The cluster rejects this token (HTTP 401): get a new passcode.",
    "Déjà {} logs suivis en direct sur ce cluster : arrête-en un d'abord.":
        "Already {} live log streams on this cluster: stop one first.",
    "Lecture seule : les modifications se font dans la console OpenShift.": "Read-only: changes are made in the OpenShift console.",
    "session expirée ou jeton refusé : reconnecte-toi avec un nouveau code":
        "session expired or token rejected: reconnect with a new passcode",
    "le cluster demande de ralentir (trop de requêtes) ; abandon après {} essais.":
        "the cluster asks to slow down (too many requests); giving up after {} attempts.",
    "Réessaie dans une minute.": "Try again in a minute.",
    "réponse illisible : {}": "unreadable response: {}",
    "[verrou] modules interdits déjà chargés :": "[lock] forbidden modules already loaded:",
    "[verrou] adresse non autorisée : {}:{}": "[lock] address not allowed: {}:{}",
    "[verrou] connexion refusée : {}": "[lock] connection refused: {}",
    "<masqué>": "<hidden>",
    "<masqué : {} octets>": "<hidden: {} bytes>",
    "<clé privée masquée : {} caractères>": "<private key hidden: {} characters>",
    "<{} caractères>": "<{} characters>",
    "<binaire, {} caractères>": "<binary, {} characters>",
    "Running (non prêt)": "Running (not ready)",
    "Compte de démonstration": "Demo account",
    "démo": "demo",
})

# --------------------------------------------------------------------------- noyau : colonnes, types, santé
EN.update({
    "Prêt": "Ready", "Prêts": "Ready", "Redémarrages": "Restarts", "Nœud": "Node", "Nœuds": "Nodes", "À jour": "Up to date",
    "Désirés": "Desired", "Propriétaire": "Owner", "Complétions": "Completions", "Durée": "Duration",
    "Dernière exécution": "Last run", "Hôtes": "Hosts", "Hôte": "Host", "Pods ciblés": "Targeted pods", "Clés": "Keys",
    "Réplicas": "Replicas", "Utilisé / commandé": "Used / provisioned", "Non prêts": "Not ready", "Capacité": "Capacity",
    "Règles": "Rules", "Rôle": "Role", "Rôles": "Roles", "Mémoire": "Memory", "Réclamé par": "Claimed by",
    "Récupération": "Reclaim", "Défaut": "Default", "Événements": "Events", "Réseau": "Network", "Accès": "Access",
    "Âge": "Age", "Nom": "Name", "Demandé par": "Requested by", "Description": "Description", "Création": "Creation",
    "(tous les pods)": "(all pods)", "Pods sans propriétaire": "Pods without owner",
    "Critique": "Critical", "Alerte": "Warning", "Risque": "Risk",
    "CPU réservé": "reserved CPU", "mémoire réservée": "reserved memory", "limite mémoire": "memory limit",
    "nom du pod": "pod name", "nom du nœud": "node name", "adresse IP du pod": "pod IP address",
    "adresse IP du nœud": "node IP address", "compte de service": "service account",
    "Chaîne de livraison": "Delivery pipeline", "Déploiement (ArgoCD)": "Deployment (ArgoCD)", "Qualité": "Quality",
    "Code source": "Source code", "Pipelines (GitLab CI)": "Pipelines (GitLab CI)", "Secrets (Vault)": "Secrets (Vault)",
    "Tickets (ServiceNow)": "Tickets (ServiceNow)", "Supervision": "Monitoring", "Documentation": "Documentation",
    "Autre lien": "Other link", "Lien": "Link",
    "L'adresse doit commencer par https://": "The address must start with https://",
    "L'adresse ne doit pas contenir d'espace.": "The address must not contain spaces.",
    "Pas d'identifiant dans l'adresse (https://utilisateur@…) : la connexion se fait dans le navigateur.":
        "No user name in the address (https://user@…): you sign in in the browser.",
    "L'adresse contient un jeton, un mot de passe ou une signature : enlève-le, la connexion se fait dans le navigateur.":
        "The address contains a token, a password or a signature: remove it, you sign in in the browser.",
    "Un seul réplica": "Single replica", "Pas de sonde de disponibilité": "No readiness probe",
    "Pas de sonde de vie": "No liveness probe", "Image en :latest ou sans version": "Image tagged :latest or without version",
    "Pas de limite mémoire ou de réservation": "No memory limit or request", "Service sans pod prêt": "Service without ready pod",
    "{} pod{} en échec": "{0} failed pod{1}",
    "pas prêts :": "not ready:",
    "révision {} · {}": "revision {} · {}",
    "révision {} ·": "revision {} ·",
    "Pods créés": "Pods created", "clés": "keys",
    "contenu ou réglages modifiés": "content or settings changed",
    "Mise à l'échelle": "Scaling", "Mise à jour du modèle": "Template update", "même image, réglages modifiés": "same image, settings changed",
    "Redémarrage": "Restart", "Nouvelle version": "New version", "Modification": "Change",
    "conteneur {} : {} (code {}) · {} redémarrage(s) en tout": "container {}: {} (code {}) · {} restart(s) in total",
    "Aucun pod prêt derrière ce service": "No ready pod behind this service",
    "Comparaison du namespace {} ({}) : photo du {} → maintenant": "Comparison of namespace {} ({}): snapshot of {} → now",
    "Les valeurs des secrets ne sont jamais enregistrées : seuls leur type et leur nombre de clés sont comparés.":
        "Secret values are never saved: only their type and number of keys are compared.",
    "Aucune différence.": "No difference.",
    "ajouté": "added", "supprimé": "removed", "modifié": "changed",
    "… et {} autres": "… and {} more",
    "{} cœur": "{} core", "il y a {}": "{} ago",
    "Limite mémoire : {}": "Memory limit: {}", "Aucune limite mémoire": "No memory limit",
    "Pod {} : le conteneur {} ne démarre pas": "Pod {}: container {} does not start",
    "Pod {} : tué faute de mémoire": "Pod {}: killed for lack of memory",
    "Conteneur {} arrêté par manque de mémoire (OOMKilled) {} · {} redémarrage{}":
        "Container {} stopped for lack of memory (OOMKilled) {} · {} restart{}",
    "Conteneur {} : {} redémarrages": "Container {}: {} restarts",
    "Dernier arrêt : {} (code {}) {}": "Last stop: {} (code {}) {}",
    "Pod {} : a redémarré récemment": "Pod {}: restarted recently",
    "Conteneur {} : {} (code {}) {} · {} redémarrage{}": "Container {}: {} (code {}) {} · {} restart{}",
    "Pod {} : bloqué au démarrage": "Pod {}: stuck at startup",
    "Pod {} : en échec": "Pod {}: failed",
    "(expulsé du nœud)": "(evicted from the node)",
    "Pod {} : mémoire à {} de sa limite": "Pod {}: memory at {} of its limit",
    "{} utilisés sur {}.": "{} used of {}.",
    "Au-delà de la limite, le pod est tué (OOMKilled).": "Beyond the limit, the pod is killed (OOMKilled).",
    "{} {} : déploiement bloqué": "{} {}: rollout stuck",
    "{}/{} pods prêts · délai de déploiement dépassé": "{}/{} pods ready · rollout deadline exceeded",
    "{} {} : aucun pod prêt": "{} {}: no ready pod",
    "0/{} pods prêts": "0/{} pods ready",
    "{} {} : {}/{} pods prêts": "{} {}: {}/{} pods ready",
    "{} utilisés sur {} commandés (quota « {} »).": "{} used of {} provisioned (quota “{}”).",
    "{} utilisés sur {} commandés (quota « {} »)": "{} used of {} provisioned (quota “{}”)",
    "Plus aucun pod ne peut être créé ou mis à jour.": "No pod can be created or updated any more.",
    "La prochaine mise à jour de {} sera bloquée par le quota": "The next update of {} will be blocked by the quota",
    "Pendant la mise à jour, il faut {} pod{} de plus, soit {} de {} ; il reste {} sur {} commandés (quota « {} »).":
        "During the update, {0} more pod{1} are needed, i.e. {2} of {3}; {4} of {5} provisioned remain (quota “{6}”).",
    "Route {} : certificat expiré": "Route {}: certificate expired",
    "Expiré le {} · {}": "Expired on {} · {}",
    "Route {} : certificat qui expire dans {} jour{}": "Route {}: certificate expiring in {} day{}",
    "Expiration le {} · {}": "Expires on {} · {}",
    "Service {} : aucun pod prêt derrière": "Service {}: no ready pod behind it",
    "{} pod{} non prêt{}": "{0} pod{1} not ready",
    "Aucun pod ne correspond au sélecteur": "No pod matches the selector",
    "La route {} ne répond plus": "Route {} no longer responds",
    "Job {} : en échec": "Job {}: failed",
    "{} {} : pods non créés (quota dépassé)": "{} {}: pods not created (quota exceeded)",
    "{} {} : volume non monté": "{} {}: volume not mounted",
    "{} {} : sonde en échec": "{} {}: probe failing",
    "{} fois, dernière {}": "{} times, last {}",
    "1 seul pod : un redémarrage de nœud ou une mise à jour coupe l'application":
        "Only 1 pod: a node restart or an update interrupts the application",
    "(namespace indiqué en prod)": "(namespace marked as prod)",
    "(environnement non indiqué : considéré comme de la prod)": "(environment not set: treated as prod)",
    "Conteneur {} : le trafic arrive sur le pod avant qu'il soit prêt": "Container {}: traffic reaches the pod before it is ready",
    "Conteneur {} : un conteneur bloqué n'est pas redémarré automatiquement": "Container {}: a stuck container is not restarted automatically",
    "Conteneur {} : {} — on ne sait pas exactement quelle version tourne": "Container {}: {} — the running version is not known exactly",
    "réservation CPU": "CPU request", "réservation mémoire": "memory request",
})

# --------------------------------------------------------------------------- noyau : quotas (GreenOps), rapports
EN.update({
    "Autoscaling non lisible avec tes droits : le maximum de pods retenu est le nombre de réplicas actuel.":
        "Autoscaling not readable with your permissions: the maximum number of pods used is the current replica count.",
    "{} daemonset(s) non compté(s) : leur nombre de pods dépend des nœuds.": "{} daemonset(s) not counted: their pod count depends on the nodes.",
    "Quota non lisible avec tes droits : impossible de comparer avec ce qui est commandé.":
        "Quota not readable with your permissions: cannot compare with what is provisioned.",
    "Consommation non disponible (métriques non lisibles).": "Consumption not available (metrics not readable).",
    "{} volume(s) demandé(s)": "{} volume(s) requested",
    "pendant l'exécution": "while running", "pod seul": "standalone pod",
    "pods au maximum + mise à jour du plus gros": "maximum pods + update of the largest",
    "réservé aujourd'hui + mise à jour du plus gros": "reserved today + update of the largest",
    "pas de quota sur cette ressource": "no quota on this resource",
    "trop bas : il manque {}": "too low: {} missing",
    "rendable sans risque : {}": "can be safely released: {}",
    "bien dimensionné": "well sized",
    "les pods réservent {} fois ce qu'ils consomment en ce moment (photo du moment, à confirmer sur plusieurs semaines)":
        "the pods reserve {} times what they consume right now (snapshot, to be confirmed over several weeks)",
    "Demande de modification du quota du namespace {} (cluster {}) — relevé le {}":
        "Quota change request for namespace {} (cluster {}) — taken on {}",
    "%d/%m/%Y à %H:%M": "%m/%d/%Y at %H:%M",
    "photo du %d/%m/%Y à %H:%M": "snapshot of %m/%d/%Y at %H:%M",
    "Aucune modification proposée : le quota correspond au besoin calculé.": "No change proposed: the quota matches the calculated need.",
    "Quota « {} » :": "Quota “{}”:",
    "{} : {} → {}   ({} ; besoin calculé {} + marge {})": "{}: {} → {}   ({}; calculated need {} + margin {})",
    "Détail du calcul (pods au maximum, réservation par pod) :": "Calculation details (maximum pods, request per pod):",
    "+ {} pendant la mise à jour": "+ {} during the update",
    "Relevé par {} {} (lecture seule).": "Taken by {} {} (read-only).",
    "Santé du namespace {} — cluster {} — relevé le {}": "Health of namespace {} — cluster {} — taken on {}",
    "{} critique(s), {} alerte(s), {} risque(s)": "{} critical, {} warning(s), {} risk(s)",
    "Rien à signaler.": "Nothing to report.",
    "{} ({}) : expire le {}": "{} ({}): expires on {}",
    "{} expiré le {}": "{} expired on {}",
    "{} expire dans {} jour{} ({})": "{} expires in {} day{} ({})",
    "OK · {} certificat{}, prochaine expiration le {}": "OK · {} certificate{}, next expiry on {}",
    "dossier vide temporaire": "temporary empty folder",
    "infos du pod (étiquettes, annotations…)": "pod info (labels, annotations…)",
    "infos du pod": "pod info",
    "dossier du nœud {}": "node folder {}",
    "jeton du compte de service": "service account token",
    "Rôle Vault": "Vault role", "(avec un modèle)": "(with a template)", "(au démarrage seulement)": "(at startup only)",
    "Les valeurs des secrets ne sont jamais lues : seuls le nom du secret et la clé sont affichés.":
        "Secret values are never read: only the secret name and the key are shown.",
    "Liste des {} refusée par le cluster : leur présence n'est pas vérifiée.": "List of {} refused by the cluster: their presence is not checked.",
    "et des": "and",
    "⚠ {} problème{} (le pod ne démarrera pas tant qu'il manque un élément obligatoire) :":
        "⚠ {} problem{} (the pod will not start while a required item is missing):",
    "Compte de service : {}": "Service account: {}",
    "Secrets de téléchargement d'image : {}": "Image pull secrets: {}",
    "Conteneur {}« {} » — {}": "Container {}“{}” — {}",
    "Variables : aucune": "Variables: none",
    "(toutes ses clés)": "(all its keys)", "(tout le ConfigMap)": "(whole ConfigMap)",
    "ConfigMap {} (tout le ConfigMap)": "ConfigMap {} (whole ConfigMap)",
    "Secret {} (toutes ses clés)": "Secret {} (all its keys)",
    "(remplacée plus bas)": "(overridden below)",
    "Fichiers montés ({})": "Mounted files ({})",
    "écrite dans le déploiement": "written in the deployment",
    "noms et valeurs jamais lus": "names and values never read",
    "{} clé{}, noms et valeurs jamais lus": "{} key{}, names and values never read",
    "(Vault : remplacée au démarrage)": "(Vault: replaced at startup)",
    "clé « {} » absente du ConfigMap {}": "key “{}” missing from ConfigMap {}",
    "(absente : facultative, la variable n'est pas posée)": "(missing: optional, the variable is not set)",
    "(calculée : {})": "(computed: {})",
    "volume « {} » déclaré mais monté dans aucun conteneur": "volume “{}” declared but mounted in no container",
    "secret de téléchargement d'image": "image pull secret",
    "conteneur {} : toutes ses clés en variables": "container {}: all its keys as variables",
    "conteneur {} : monté dans {}": "container {}: mounted in {}",
    "(préfixe {})": "(prefix {})",
    "le ConfigMap": "the ConfigMap", "le Secret": "the Secret", "le volume persistant": "the persistent volume",
    "Où est utilisé {} « {} » — namespace {} ({})": "Where {} “{}” is used — namespace {} ({})",
    "Aucun déploiement, statefulset, daemonset, deploymentconfig, cronjob ni job ne l'utilise dans ce namespace.":
        "No deployment, statefulset, daemonset, deploymentconfig, cronjob or job uses it in this namespace.",
    "Il peut encore servir à un opérateur, à un outil extérieur ou à un pod lancé à la main.":
        "It may still be used by an operator, an external tool or a pod started by hand.",
    "demande mémoire": "memory request",
    "{} à {}": "{} to {}",
    "réplicas (mise à l'échelle auto)": "replicas (autoscaling)", "réplicas": "replicas",
    "sonde de disponibilité": "readiness probe", "sonde de démarrage": "startup probe", "sonde de vie": "liveness probe",
    "clé {}": "key {}", "nombre de clés": "number of keys", "hôte": "host", "aucun": "none", "aucune": "none",
    "certificat dans la route": "certificate in the route", "accès": "access", "commandé : {}": "provisioned: {}",
    "Seules les différences sont affichées.": "Only differences are shown.",
    "Les valeurs des secrets ne sont jamais lues : seuls leur présence, leur type et leur nombre de clés sont comparés.":
        "Secret values are never read: only their presence, type and number of keys are compared.",
    "{} écart{} attendu{} masqué": "{0} expected difference{1} hidden",
    "(nom du namespace ou de l'environnement dans la valeur).": "(namespace or environment name in the value).",
    "Résumé : {} objet{} différent{} · {} seulement dans A · {} seulement dans B · {} identique{}":
        "Summary: {0} differing object{1} · {3} only in A · {4} only in B · {5} identical",
    "Aucune différence de configuration.": "No configuration difference.",
    "Seulement dans A ({})": "Only in A ({})", "Seulement dans B ({})": "Only in B ({})",
    "{}lignes différentes :": "{}differing lines:",
    "{}… et {} autre{}": "{}… and {} more",
    "{} installé.": "{} installed.",
    "Accès : kubectl -n {} port-forward svc/{} 8080:80": "Access: kubectl -n {} port-forward svc/{} 8080:80",
    "Chart Helm pour {}": "Helm chart for {}",
})

# --------------------------------------------------------------------------- vues : vue d'ensemble, santé, GreenOps, revue, changements
EN.update({
    "plus": "more", "nécessaire {}": "needed {}", "Enregistrer sous": "Save as", "Ce dossier est vide.": "This folder is empty.",
    "En erreur": "Failed", "Terminés": "Completed", "En cours": "Running", "En attente": "Pending", "Manquant": "Missing",
    "Commandé (quota) : {}": "Provisioned (quota): {}", "Nécessaire (calculé, marge comprise) : {}": "Needed (calculated, margin included): {}",
    "Réservé par les pods : {}": "Reserved by the pods: {}", "Consommé en ce moment : {}": "Consumed right now: {}",
    "Sélectionne un élément pour afficher ses détails.": "Select an item to show its details.",
    "Glisser pour changer la largeur · double-clic : largeur d'origine": "Drag to change the width · double-click: original width",
    "Aucune donnée": "No data", "Aucun {}": "No {}",
    "{} : {}/{} réplicas prêts — {}": "{}: {}/{} replicas ready — {}",
    "opérationnel": "operational", "dégradé": "degraded", "arrêté (0 réplica)": "stopped (0 replicas)",
    "Liens de « {} » :": "Links of “{}”:",
    "commandé {}": "provisioned {}", "pas de quota": "no quota", "(proposé : {})": "(proposed: {})",
    "Commandé (quota)": "Provisioned (quota)", "Réservé": "Reserved", "Consommé (maintenant)": "Consumed (now)",
    "Nécessaire (calculé)": "Needed (calculated)", "Rendable sans risque": "Can be safely released",
    "Commandé": "Provisioned", "Nécessaire": "Needed", "Consommé": "Consumed",
    "Copier pour la demande Terraform": "Copy for the Terraform request",
    "Texte prêt à coller : valeurs actuelles et proposées du quota, avec le détail du calcul.":
        "Text ready to paste: current and proposed quota values, with the calculation details.",
    "Commandé, nécessaire, réservé, consommé": "Provisioned, needed, reserved, consumed",
    "Une ligne par ressource du quota ; survole une ligne pour toutes les valeurs.": "One line per quota resource; hover a line for all values.",
    "Mémoire nécessaire par appli": "Memory needed per app", "pods au maximum × réservation par pod": "maximum pods × request per pod",
    "CPU nécessaire par appli": "CPU needed per app",
    "Rien à calculer : aucune appli dans ce namespace.": "Nothing to calculate: no app in this namespace.",
    "Aucune appli.": "No app.", "Pas de quota lisible sur ce namespace : seul le besoin est calculé.":
        "No readable quota on this namespace: only the need is calculated.",
    "Le quota correspond au besoin calculé.": "The quota matches the calculated need.",
    "Rendable sans risque :": "Can be safely released:",
    "Besoin = pods au maximum (autoscaling sinon réplicas) + place pour mettre à jour la plus grosse appli + cronjobs + volumes, jamais moins que ce qui est réservé aujourd'hui, avec {} de marge.":
        "Need = maximum pods (autoscaling, otherwise replicas) + room to update the largest app + cronjobs + volumes, never less than what is reserved today, with a {} margin.",
    "La consommation est une photo du moment.": "Consumption is a snapshot of the moment.",
    "Pistes (à vérifier) —": "Leads (to check) —",
    "Pods au maximum": "Maximum pods", "+ pendant sa mise à jour": "+ during its update", "Mémoire / pod": "Memory / pod",
    "Total mémoire": "Total memory", "CPU / pod": "CPU / pod", "Total CPU": "Total CPU", "Ressource": "Resource",
    "Constat": "Finding", "Appli": "App", "Conseil": "Advice", "Valeurs exactes": "Exact values",
    "{} {} : {} pod(s) × {}": "{} {}: {} pod(s) × {}", "GreenOps — {}": "GreenOps — {}", "Quota trop bas :": "Quota too low:",
    "À corriger": "To fix", "À vérifier": "To check", "Règles :": "Rules:", "Règle": "Rule", "Niveau": "Level",
    "Environnement : {} (indiqué sur le favori)": "Environment: {} (set on the favorite)",
    "Environnement non indiqué : considéré comme de la prod (clic droit sur le favori › Environnement pour le changer).":
        "Environment not set: treated as prod (right-click the favorite › Environment to change it).",
    "Rien à signaler pour les règles actives.": "Nothing to report for the active rules.",
    "Tout est conforme aux règles actives.": "Everything complies with the active rules.",
    "{} à corriger": "{} to fix", "{} à vérifier": "{} to check",
    "(double-clic : ouvrir l'objet dans la console OpenShift pour corriger)": "(double-click: open the object in the OpenShift console to fix it)",
    "Revue avant mise en prod — {}": "Pre-production review — {}",
    "Dernières 24 h": "Last 24 h", "7 derniers jours": "Last 7 days", "30 derniers jours": "Last 30 days", "Tout": "All",
    "Période :": "Period:", "Prendre une photo": "Take a snapshot",
    "Enregistre sur cet ordinateur la définition des objets du namespace (sans aucune valeur de secret), pour la comparer plus tard.":
        "Saves on this computer the definition of the namespace objects (without any secret value), to compare later.",
    "Enregistre sur ce Mac la définition des objets du namespace (sans aucune valeur de secret), pour la comparer plus tard.":
        "Saves on this computer the definition of the namespace objects (without any secret value), to compare later.",
    "Idéal juste avant une livraison.": "Ideal right before a release.",
    "Comparer avec maintenant": "Compare with now", "Supprimer…": "Delete…",
    "Effacer cette photo de cet ordinateur (une confirmation est demandée).": "Delete this snapshot from this computer (asks for confirmation).",
    "Effacer cette photo de ce Mac (une confirmation est demandée).": "Delete this snapshot from this computer (asks for confirmation).",
    "aucune photo": "no snapshot",
    "Kubernetes ne garde ses événements que quelques heures : pour remonter plus loin ou tout voir champ par champ, prends une photo avant une livraison et compare-la après.":
        "Kubernetes keeps its events only for a few hours: to go further back or see everything field by field, take a snapshot before a release and compare it afterwards.",
    "Aucun changement visible sur cette période.": "No visible change over this period.",
    "Quand": "When", "Quoi": "What", "Changements — {}": "Changes — {}", "Détail": "Detail",
    "sur {} (les {} premiers)": "of {} (the first {})", "Lignes par pod :": "Lines per pod:",
    "{} ligne(s) affichée(s) sur {}": "{} line(s) shown of {}",
    "Rechercher dans les logs": "Search the logs", "Suivre": "Follow", "Erreurs seulement": "Errors only",
    "Conteneur :": "Container:", "Chargement…": "Loading…", "Chargement de {} pod(s)… ·": "Loading {} pod(s)… ·",
    "· suivi en direct": "· live", "Lignes :": "Lines:", "Toutes": "All", "Horodatage": "Timestamps",
    "Effacer l'affichage": "Clear the display",
    "[PaaS Explorer] logs indisponibles : {}": "[PaaS Explorer] logs unavailable: {}",
    "[PaaS Explorer] flux interrompu : {}": "[PaaS Explorer] stream interrupted: {}",
    "Santé": "Health", "Copier pour le ticket": "Copy for the ticket",
    "Copie un résumé en texte (problèmes, preuves, liens vers la console) à coller dans un ticket ou un message.":
        "Copies a text summary (problems, evidence, console links) to paste in a ticket or a message.",
    "✓ Rien à signaler": "✓ Nothing to report", "Réduire": "Collapse", "Afficher les {} autres": "Show the {} others",
    "{} critique{}": "{} critical", "{} alerte{}": "{} warning{}", "{} risque{}": "{} risk{}",
    "Logs du plantage": "Crash logs", "Logs du conteneur avant son dernier arrêt (une seule requête, au clic).":
        "Container logs before its last stop (a single request, on click).",
    "Ouvrir cet objet dans la console OpenShift (c'est là que l'on corrige).": "Open this object in the OpenShift console (that is where you fix it).",
    "Console ↗": "Console ↗", "Qui contacter ?": "Who to contact?",
    "Vue d'ensemble — {}": "Overview — {}", "{} · {} · données lues à {}": "{} · {} · data read at {}",
    "{} non déployé(s)": "{} not deployed", "cumul des conteneurs": "sum of the containers",
    "Pods par état": "Pods by state", "{} pods dans le namespace": "{} pods in the namespace",
    "Réplicas prêts": "Ready replicas", "Deployments et StatefulSets": "Deployments and StatefulSets",
    "Aucune charge de travail": "No workload", "Consommation CPU": "CPU consumption",
    "Top 10 des pods · millicœurs (metrics-server)": "Top 10 pods · millicores (metrics-server)",
    "Consommation mémoire": "Memory consumption", "Top 10 des pods · Mio": "Top 10 pods · MiB", "Mio": "MiB",
    "Mémoire : {}": "Memory: {}", "CPU : {} m": "CPU: {} m",
    "Consommation CPU / mémoire": "CPU / memory consumption",
    "API metrics.k8s.io indisponible ou droits insuffisants sur ce namespace.": "metrics.k8s.io API unavailable or insufficient permissions on this namespace.",
    "Objets du namespace": "Namespace objects", "Nombre d'objets par type": "Number of objects by type",
    "Releases installées (dernière révision)": "Installed releases (last revision)",
    "Aucune release Helm dans ce namespace": "No Helm release in this namespace",
    "Aucune release Helm dans ce namespace.": "No Helm release in this namespace.",
    "{}-{} · app {} · rév. {} · {}": "{}-{} · app {} · rev. {} · {}",
    "{} — double-clic pour voir la configuration": "{} — double-click to see the configuration",
    "Charts Helm": "Helm charts", "Aucun objet dans ce namespace.": "No object in this namespace.",
    "Groupe": "Group", "Objet": "Object", "Type": "Type", "Statut": "Status",
})

# --------------------------------------------------------------------------- vues : onglets de texte, logs, Helm, détails
EN.update({
    "Copier tout": "Copy all", "Enregistrer sous…": "Save as…", "Rechercher (Entrée)": "Search (Enter)",
    "Copié dans le presse-papiers.": "Copied to the clipboard.", "Enregistré : {}": "Saved: {}",
    "{} occurrence(s) de « {} »": "{} occurrence(s) of “{}”", "Actualiser": "Refresh",
    "YAML non actualisé : {}": "YAML not refreshed: {}", "Décoder les valeurs (base64)": "Decode values (base64)",
    "Conteneur précédent": "Previous container", "Retour à la ligne": "Wrap lines", "Filtrer les lignes": "Filter lines",
    "Enregistrer les logs…": "Save logs…", "Logs enregistrés : {}": "Logs saved: {}",
    "Namespace {} · révision {} · statut {} · app {} · déployé le {}": "Namespace {} · revision {} · status {} · app {} · deployed on {}",
    "Valeurs personnalisées": "Custom values", "Valeurs calculées": "Computed values", "Valeurs par défaut du chart": "Chart default values",
    "# Aucune valeur personnalisée (valeurs par défaut du chart)": "# No custom value (chart default values)",
    "Révision": "Revision", "Révisions": "Revisions", "Créé le": "Created on", "IP du pod": "Pod IP", "Compte de service": "Service account",
    "Ouvre le terminal du pod dans la console OpenShift (navigateur)": "Opens the pod terminal in the OpenShift console (browser)",
    "Manifeste": "Manifest", "Notes": "Notes", "Chart": "Chart", "Version app": "App version", "Date": "Date",
    "Historique": "History", "Conteneurs": "Containers", "Terminal ↗": "Terminal ↗", "Logs": "Logs",
    "Version du chart": "Chart version", "Mise à jour": "Updated", "Voir la configuration": "See the configuration",
    "Label": "Label", "Namespace": "Namespace", "Message": "Message", "Images": "Images", "Labels": "Labels", "Sujets": "Subjects",
})

# --------------------------------------------------------------------------- fenêtre de connexion et petites fenêtres
EN.update({
    "Démonstration": "Demo",
    "Annuler": "Cancel", "Enregistrer": "Save", "Se connecter": "Connect", "Continuer": "Continue", "Oui": "Yes", "OK": "OK",
    "Nouvelle connexion": "New connection", "Nouvelle connexion…": "New connection…",
    "Seuls le serveur et le code sont obligatoires.": "Only the server and the passcode are required.",
    "Seuls le cluster et le code sont obligatoires.": "Only the cluster and the passcode are required.",
    "Seuls {} et le code sont obligatoires.": "Only {} and the passcode are required.",
    "Seul le code est obligatoire.": "Only the passcode is required.",
    "Seul {} est obligatoire.": "Only {} is required.",
    "Seul le serveur est obligatoire.": "Only the server is required.", "Seul le cluster est obligatoire.": "Only the cluster is required.",
    "Avec un code, la connexion s'ouvre tout de suite.": "With a passcode, the connection opens right away.",
    "le serveur": "the server", "le cluster": "the cluster", "le code": "the passcode",
    "Cluster OpenShift": "OpenShift cluster", "Cluster Kubernetes (IKS)": "Kubernetes cluster (IKS)", "Compte IBM Cloud": "IBM Cloud account",
    "Cluster Kubernetes": "Kubernetes cluster",
    "Liste les clusters du compte, si tes droits IBM le permettent (sinon, choisis le type du cluster).":
        "Lists the clusters of the account, if your IBM permissions allow it (otherwise, choose the cluster type).",
    "Serveur": "Server", "Cluster": "Cluster", "Code": "Passcode", "Namespace(s)": "Namespace(s)", "Nom ": "Name ",
    "https://…:31234   — ou colle la commande « oc login »": "https://…:31234   — or paste the “oc login” command",
    "« Master URL » de la console IBM Cloud, ou la commande « Copy login command » de la console OpenShift collée telle quelle.":
        "“Master URL” from the IBM Cloud console, or the “Copy login command” command from the OpenShift console pasted as is.",
    "nom ou ID, ex. ku00ei000006   — ou colle « ibmcloud ks cluster config »": "name or ID, e.g. ku00ei000006   — or paste “ibmcloud ks cluster config”",
    "Comme dans « ibmcloud ks cluster config --cluster <nom> ».": "As in “ibmcloud ks cluster config --cluster <name>”.",
    "Plusieurs : séparés par des virgules.": "Several: separated by commas.",
    "code à usage unique, jeton sha256~… ou clé API": "one-time passcode, sha256~… token or API key",
    "code à usage unique, jeton sha256~… ou clé API (facultatif ici)": "one-time passcode, sha256~… token or API key (optional here)",
    "Obtenir un code…": "Get a passcode…",
    "Le code ne sert qu'une fois.": "The passcode can only be used once.",
    "Rien de ce que tu tapes ici n'est enregistré.": "Nothing you type here is saved.",
    "Jeton OpenShift": "OpenShift token", "Clé API": "API key", "Code à usage unique": "One-time passcode",
    "Options facultatives": "Optional settings",
    "Le nom affiché dans la liste.": "The name shown in the list.", "Vide : donné automatiquement.": "Empty: set automatically.",
    "À remplir seulement si le cluster refuse de lister tes projets.": "Fill in only if the cluster refuses to list your projects.",
    "Souvent indispensable : un cluster Kubernetes refuse en général de lister ses namespaces.":
        "Often essential: a Kubernetes cluster usually refuses to list its namespaces.",
    "vide : tes projets sont listés tout seuls": "empty: your projects are listed automatically",
    "ex. ns005i000165, ns005i000166": "e.g. ns005i000165, ns005i000166",
    "vide : choisi à la connexion s'il y en a plusieurs": "empty: chosen when connecting if there are several",
    "Compte retenu : {}.": "Saved account: {}.",
    "Comme « Select an account » de « ibmcloud login --sso » ; identifiant de 32 caractères.":
        "Like “Select an account” in “ibmcloud login --sso”; 32-character ID.",
    "Point d'accès IAM": "IAM endpoint", "Réseau IBM Cloud": "IBM Cloud network", "Public": "Public",
    "Réseau privé IBM": "IBM private network", "réseau privé IBM": "IBM private network", "Autre…": "Other…",
    "Console web": "Web console", "vide : trouvée toute seule (comme oc whoami --show-console)":
        "empty: found automatically (like oc whoami --show-console)",
    "✓  Commande « oc login » reconnue : {} remplis.": "✓  “oc login” command recognized: {} filled in.",
    "✓  Commande « oc login » reconnue : {} rempli.": "✓  “oc login” command recognized: {} filled in.",
    "serveur et jeton": "server and token", "serveur et code": "server and passcode", "serveur": "server", "jeton": "token", "code": "passcode",
    "Commande « oc login » reconnue, mais sans serveur ni jeton utilisable : rien n'a été repris.":
        "“oc login” command recognized, but without a usable server or token: nothing was taken.",
    "✓  Commande reconnue : {} remplis.": "✓  Command recognized: {} filled in.",
    "✓  Commande reconnue : {} rempli.": "✓  Command recognized: {} filled in.",
    "cluster {} et namespace {}": "cluster {} and namespace {}", "cluster {}": "cluster {}", "namespace {}": "namespace {}",
    "Commande Kubernetes (IKS) reconnue : seuls les clusters OpenShift sont proposés.":
        "Kubernetes (IKS) command recognized: only OpenShift clusters are offered.",
    "Colle la commande « oc login » de la console OpenShift, ou l'adresse du serveur.":
        "Paste the “oc login” command from the OpenShift console, or the server address.",
    "Commande reconnue, mais sans nom de cluster valable : rien n'a été repris.":
        "Command recognized, but without a valid cluster name: nothing was taken.",
    "donné d'après {} une fois saisi": "set from {} once entered", "{}   (automatique)": "{}   (automatic)",
    "d'après {}": "from {}", "nom :": "name:", "compte :": "account:", "réseau :": "network:", "IAM :": "IAM:",
    "namespaces :": "namespaces:", "console :": "console:",
    "tes projets": "your projects", "choisi à la connexion": "chosen when connecting", "trouvée toute seule": "found automatically",
    "public": "public",
    "« {} » est réservé : choisis un autre nom.": "“{}” is reserved: choose another name.",
    "Une autre connexion porte déjà ce nom : choisis-en un autre.": "Another connection already has this name: choose another one.",
    "Indique l'adresse du serveur.": "Enter the server address.",
    "L'adresse doit commencer par https:// (ex. https://c100-e.eu-de.containers.cloud.ibm.com:31234).":
        "The address must start with https:// (e.g. https://c100-e.eu-de.containers.cloud.ibm.com:31234).",
    "Indique le nom ou l'ID du cluster (ex. ku00ei000006).": "Enter the name or ID of the cluster (e.g. ku00ei000006).",
    "Nom de cluster invalide : {} (lettres, chiffres, points, tirets et soulignés seulement).":
        "Invalid cluster name: {} (letters, digits, dots, hyphens and underscores only).",
    "Nom de namespace invalide : {} (minuscules, chiffres et tirets seulement).":
        "Invalid namespace name: {} (lowercase letters, digits and hyphens only).",
    "Identifiant de compte invalide : 32 caractères (chiffres et lettres a à f), ou vide pour le choisir à la connexion.":
        "Invalid account ID: 32 characters (digits and letters a to f), or empty to choose it when connecting.",
    "Point d'accès IAM : l'adresse doit commencer par https://": "IAM endpoint: the address must start with https://",
    "Point d'accès Containers : l'adresse doit commencer par https://": "Containers endpoint: the address must start with https://",
    "L'adresse de la console doit commencer par https://": "The console address must start with https://",
    "Saisis le code (bouton « Obtenir un code… »).": "Enter the passcode (“Get a passcode…” button).",
    "Ces adresses ne sont pas chez IBM Cloud :": "These addresses are not at IBM Cloud:",
    "Tes codes de connexion leur seront envoyés.": "Your login passcodes will be sent to them.", "Continuer ?": "Continue?",
    "Tes codes de connexion leur seront envoyés. Continuer ?": "Your login passcodes will be sent to them. Continue?",
    "https://…   (pour les pipelines, l'adresse du projet GitLab suffit)": "https://…   (for pipelines, the GitLab project address is enough)",
    "Automatique (d'après l'adresse)": "Automatic (from the address)", "Nom :": "Name:", "Adresse :": "Address:", "Type :": "Type:",
    "ex. : Pipeline de livraison (facultatif)": "e.g. Delivery pipeline (optional)",
    "Le lien s'ouvre dans ton navigateur, avec ta connexion habituelle.": "The link opens in your browser, with your usual login.",
    "Pas de jeton ni de mot de passe dans l'adresse.": "No token or password in the address.",
    "Icône : {}": "Icon: {}", "Icône : {} (reconnu)": "Icon: {} (detected)", "Ouvrira la page des pipelines : {}": "Will open the pipelines page: {}",
    "Adresse copiée : colle-la dans ton navigateur.": "Address copied: paste it in your browser.",
})

# --------------------------------------------------------------------------- fenêtre principale : menus, actions, barre d'outils
EN.update({
    "Fichier": "File", "Édition": "Edit", "Affichage": "View", "Cluster": "Cluster", "Aide": "Help", "Connexion": "Connection",
    "Console": "Console", "Terminal": "Terminal", "Lecture seule": "Read-only", "Favori": "Favorite", "Favoris": "Favorites",
    "Détails": "Details", "Explorateur": "Explorer", "Connexions": "Connections", "Paramètres": "Settings",
    "Ajouter un compte IBM Cloud…": "Add an IBM Cloud account…", "Modifier la connexion sélectionnée…": "Edit the selected connection…",
    "Retirer la connexion sélectionnée": "Remove the selected connection", "Fermer toutes les sessions": "Close all sessions",
    "Paramètres…": "Settings…", "Fermer l'onglet": "Close tab", "Quitter": "Quit", "Copier": "Copy", "Coller": "Paste",
    "Tout sélectionner": "Select all", "Rechercher": "Search", "Volet des détails": "Details pane",
    "Afficher les namespaces système": "Show system namespaces", "Précédent": "Back", "Suivant": "Forward",
    "Dossier parent": "Parent folder", "Onglet suivant": "Next tab", "Onglet précédent": "Previous tab",
    "Terminal du pod (console OpenShift)": "Pod terminal (OpenShift console)", "Afficher les logs": "Show logs",
    "Afficher le YAML": "Show YAML", "Ouvrir dans la console OpenShift (pour modifier)": "Open in the OpenShift console (to edit)",
    "Modifier le YAML dans la console OpenShift": "Edit the YAML in the OpenShift console",
    "Ouvrir la console du cluster": "Open the cluster console", "Ouvrir le cluster dans le portail IBM Cloud": "Open the cluster in the IBM Cloud portal",
    "Ajouter aux favoris": "Add to favorites", "Rechercher un namespace ou un favori": "Search a namespace or a favorite",
    "Utiliser le point d'accès privé du cluster": "Use the cluster private endpoint", "Reconnecter le cluster": "Reconnect the cluster",
    "Copier la commande de connexion (CLI)": "Copy the login command (CLI)", "Copier la commande oc de cette vue": "Copy the oc command for this view",
    "Mode démonstration": "Demo mode", "Verrou réseau et destinations autorisées…": "Network lock and allowed destinations…",
    "À propos de {}": "About {}", "Raccourcis clavier": "Keyboard shortcuts",
    "Ouvre la page de l'objet (ou du namespace) dans la console OpenShift : c'est là que se font les modifications (mettre à l'échelle, redémarrer, supprimer, modifier)":
        "Opens the object (or namespace) page in the OpenShift console: that is where changes are made (scale, restart, delete, edit)",
    "Ouvre le terminal du pod dans la console OpenShift": "Opens the pod terminal in the OpenShift console",
    "Ajouter ou retirer l'endroit affiché des favoris ({}D)": "Add or remove the current place from favorites ({}D)",
    "Cet outil ne modifie rien.": "This tool changes nothing.", "Pour modifier : bouton « Console » (console OpenShift).":
        "To make changes: “Console” button (OpenShift console).",
    "Namespace ou favori…": "Namespace or favorite…",
    "Filtre l'arbre : namespaces (nsxxxx), favoris, clusters.": "Filters the tree: namespaces (nsxxxx), favorites, clusters.",
    "Entrée : ouvrir le premier trouvé.": "Enter: open the first match.",
    "Non connecté": "Not connected", "non connecté": "not connected", "connecté": "connected", "connecté ({})": "connected ({})",
    "Requêtes envoyées à ce cluster dans la dernière minute.": "Requests sent to this cluster in the last minute.",
    "Limite de l'outil : {} par seconde (pointes à {}), {} à la fois, rien en tâche de fond.":
        "Tool limit: {} per second (bursts up to {}), {} at a time, nothing in the background.",
    "{} requête{}/min": "{} request{}/min",
    "Comptes repris du PaaSExplorer d'origine (sans leurs clés : tu les retaperas).": "Accounts imported from the original PaaSExplorer (without their keys: you will type them again).",
    "Réglages non enregistrés : {}": "Settings not saved: {}", "Erreur : {}": "Error: {}",
    "« {} » : ton code donne accès à plusieurs comptes IBM Cloud.": "“{}”: your passcode gives access to several IBM Cloud accounts.",
    "Lequel utiliser ?": "Which one should be used?",
    "Comme « ibmcloud login --sso » puis « ibmcloud ks cluster config » : un code suffit.":
        "Like “ibmcloud login --sso” then “ibmcloud ks cluster config”: one passcode is enough.",
    "Comme « ibmcloud login --sso » : un code à usage unique suffit.": "Like “ibmcloud login --sso”: one one-time passcode is enough.",
    "{} « {} »": "{} “{}”", "Compte IBM Cloud « {} »": "IBM Cloud account “{}”", "Cluster Kubernetes « {} »": "Kubernetes cluster “{}”",
    "Connexion « {} »": "Connection “{}”", "Connexion à « {} »": "Connection to “{}”", "Cluster « {} »": "Cluster “{}”",
    "Connexion à « {} » impossible :": "Cannot connect to “{}”:",
    "Sélectionne d'abord une connexion ou un compte.": "First select a connection or an account.",
    "Retirer « {} » de la liste ?": "Remove “{}” from the list?",
    "(Rien n'est supprimé chez IBM Cloud ni sur le cluster.)": "(Nothing is deleted at IBM Cloud or on the cluster.)",
    "Retirer": "Remove", "Sessions fermées : un nouveau code sera demandé.": "Sessions closed: a new passcode will be asked for.",
    "{} (données simulées)": "{} (simulated data)", "(données simulées)": "(simulated data)",
    "Mode démonstration : données simulées, aucune connexion.": "Demo mode: simulated data, no connection.",
    "Rechercher dans {}": "Search in {}", "la topologie": "the topology", "les clusters": "the clusters",
    "les namespaces": "the namespaces", "le dossier": "the folder", "la revue": "the review", "les changements": "the changes",
    "les types": "the types", "les connexions": "the connections", "les charts": "the charts", "les ressources": "the resources",
    "{} élément{}": "{} item{}", "{} sélectionné{}": "{} selected", "{} éléments sélectionnés": "{} items selected",
    "Compte : {}": "Account: {}",
    "IBM Cloud : {}": "IBM Cloud: {}", "Clusters indisponibles": "Clusters unavailable", "Réessayer": "Try again",
    "Aucun compte IBM Cloud choisi : connexion annulée.": "No IBM Cloud account chosen: connection cancelled.",
    "Erreur — voir la barre d'état": "Error — see the status bar",
    "(aucun cluster Kubernetes / OpenShift)": "(no Kubernetes / OpenShift cluster)",
    "Connexion indisponible : rouvre le compte ou la connexion.": "Connection unavailable: reopen the account or the connection.",
    "Code à saisir (clic pour se connecter)": "Passcode needed (click to connect)",
    "Connexion annulée : il faut un code à usage unique.": "Connection cancelled: a one-time passcode is needed.",
    "Connexion à {}…": "Connecting to {}…", "Connexion…": "Connecting…",
    "en tant que {}": "as {}", "Connecté à {}{} : {} namespace(s){}.": "Connected to {}{}: {} namespace(s){}.",
    " en tant que {}": " as {}", " (tes projets)": " (your projects)", " (indiqués dans la connexion)": " (set in the connection)",
    "(tes projets)": "(your projects)", "(indiqués dans la connexion)": "(set in the connection)",
    "Échec de connexion": "Connection failed", "Connexion impossible : {}": "Cannot connect: {}", "Connexion impossible": "Cannot connect",
    "Connexion au cluster {} impossible :": "Cannot connect to cluster {}:",
    "Il faut un nouveau code : chacun ne sert qu'une fois.": "A new passcode is needed: each one can only be used once.",
    "Ta session a expiré : saisis un nouveau code à usage unique": "Your session has expired: enter a new one-time passcode",
    "Session expirée": "Session expired", "Le cluster n'accepte plus ta session.": "The cluster no longer accepts your session.",
    "Reconnecte-toi avec un nouveau code à usage unique.": "Reconnect with a new one-time passcode.",
    "Se reconnecter…": "Reconnect…", "Se reconnecter (nouveau code)": "Reconnect (new passcode)", "HTTP 401": "HTTP 401",
    "Ressources du cluster": "Cluster resources", "Ressource du cluster": "Cluster resource", "Tous les objets": "All objects",
    "Vue d'ensemble": "Overview", "Vue d'ensemble indisponible": "Overview unavailable", "Topologie": "Topology",
    "Changements": "Changes", "Revue avant mise en prod": "Pre-production review", "Revue": "Review", "GreenOps": "GreenOps",
    "Point d'accès modifié : reconnexion.": "Endpoint changed: reconnecting.",
    "Bienvenue dans {}": "Welcome to {}",
    "Ajoute une connexion : un cluster OpenShift (adresse du serveur et code, comme « oc login -u passcode ») ou un cluster Kubernetes IKS (nom du cluster et code, comme « ibmcloud ks cluster config »).":
        "Add a connection: an OpenShift cluster (server address and passcode, like “oc login -u passcode”) or an IKS Kubernetes cluster (cluster name and passcode, like “ibmcloud ks cluster config”).",
    "Pas besoin de clé API.": "No API key needed.",
    "Ajoute une connexion à un cluster OpenShift : l'adresse du serveur et un code, comme « oc login -u passcode ».":
        "Add a connection to an OpenShift cluster: the server address and a passcode, like “oc login -u passcode”.",
    "Si tes droits IBM Cloud permettent de lister les clusters, tu peux aussi ajouter le compte IBM Cloud entier.":
        "If your IBM Cloud permissions allow listing clusters, you can also add the whole IBM Cloud account.",
    "Pour essayer sans rien connecter : Aide › Mode démonstration.": "To try without connecting anything: Help › Demo mode.",
    "Compte « {} »": "Account “{}”", "Ouvre une session avec un code à usage unique (comme « ibmcloud login --sso »).":
        "Open a session with a one-time passcode (like “ibmcloud login --sso”).",
    "Se connecter…": "Connect…", "Chargement des clusters…": "Loading clusters…",
    "Interrogation de l'API IBM Cloud Containers.": "Querying the IBM Cloud Containers API.",
    "Adresse": "Address", "Namespaces": "Namespaces", "État": "State", "Version": "Version", "Région": "Region",
    "Workers": "Workers", "Groupe de ressources": "Resource group", "Point d'accès": "Endpoint", "Fournisseur": "Provider",
    "Point d'accès public": "Public endpoint", "Point d'accès privé": "Private endpoint", "Point d'accès Containers": "Containers endpoint",
    "Cluster(s)": "Cluster(s)", "Compte": "Account", "Kubernetes": "Kubernetes", "OpenShift": "OpenShift",
    "données simulées": "simulated data", "simulé": "simulated", "code à saisir": "passcode needed", "session ouverte": "session open",
    "Aucun cluster Kubernetes ou OpenShift dans ce compte.": "No Kubernetes or OpenShift cluster in this account.",
    "Cluster inconnu": "Unknown cluster", "Rouvre le compte pour recharger la liste des clusters.": "Reopen the account to reload the cluster list.",
    "Ouvrir le compte": "Open the account", "Connexion au cluster…": "Connecting to the cluster…", "Pas encore connecté": "Not connected yet",
    "Connexion annulée": "Connection cancelled", "Aucun objet « {} » ici.": "No “{}” object here.",
    "Impossible de lister {}": "Cannot list {}", "Revue impossible": "Review failed", "GreenOps impossible": "GreenOps failed",
    "Chronologie impossible": "Timeline failed",
    "Photo enregistrée : {} objets (sans aucune valeur de secret).": "Snapshot saved: {} objects (without any secret value).",
    "Photo impossible :": "Snapshot failed:", "Supprimer la photo": "Delete the snapshot", "Supprimer la {} ?": "Delete the {}?",
    "Le fichier est effacé de cet ordinateur ; les autres photos sont gardées.": "The file is deleted from this computer; the other snapshots are kept.",
    "Le fichier est effacé de ce Mac ; les autres photos sont gardées.": "The file is deleted from this computer; the other snapshots are kept.",
    "Supprimer": "Delete", "Photo supprimée.": "Snapshot deleted.", "Suppression impossible :": "Deletion failed:",
    "Comparaison · {}": "Comparison · {}", "Comparaison impossible :": "Comparison failed:", "Comparaison impossible : {}": "Comparison failed: {}",
    "Topologie indisponible": "Topology unavailable", "Release Helm": "Helm release", "Release": "Release", "Helm": "Helm",
    "Charts Helm indisponibles": "Helm charts unavailable", "Groupe d'API": "API group", "Objets": "Objects",
    "Type de ressource": "Resource type", "Types d'objets indisponibles": "Object types unavailable",
    "Texte copié : colle-le dans la demande de modification Terraform.": "Text copied: paste it in the Terraform change request.",
    "Résumé copié : colle-le dans le ticket.": "Summary copied: paste it in the ticket.",
    "refusé": "refused",
})

# --------------------------------------------------------------------------- menus du clic droit, favoris, dossiers, liens
EN.update({
    "Retirer des favoris": "Remove from favorites", "Ouvrir": "Open", "Comparer avec": "Compare with",
    "Comparer ces deux environnements": "Compare these two environments", "Comparer : sélectionne deux namespaces ({}clic)":
        "Compare: select two namespaces ({}click)", "Logs de tous les pods ({} au plus)": "Logs of all pods ({} at most)",
    "Où est-ce utilisé ?": "Where is it used?", "Configuration (variables, fichiers, Vault)": "Configuration (variables, files, Vault)",
    "Ouvrir dans la console OpenShift (modifier, mettre à l'échelle, redémarrer, supprimer)":
        "Open in the OpenShift console (edit, scale, restart, delete)",
    "Ouvrir la liste dans la console OpenShift": "Open the list in the OpenShift console", "Copier le nom": "Copy name",
    "Nouveau dossier d'application…": "New application folder…", "Ouvrir dans le navigateur": "Open in the browser",
    "Copier l'adresse": "Copy address", "Modifier le lien…": "Edit link…", "Retirer le lien…": "Remove link…",
    "Ajouter un lien…": "Add a link…", "Ajouter les pipelines GitLab CI…": "Add the GitLab CI pipelines…",
    "Renommer le dossier…": "Rename folder…", "Supprimer le dossier…": "Delete folder…", "AUID…": "AUID…",
    "Monter": "Move up", "Descendre": "Move down", "Renommer…": "Rename…", "Environnement": "Environment",
    "non indiqué": "not set", "Ranger dans le dossier": "Put in folder", "Nouveau dossier…": "New folder…",
    "Sortir du dossier": "Remove from folder", "Ouvrir dans la console OpenShift": "Open in the OpenShift console",
    "Modifier…": "Edit…", "Copié : {}": "Copied: {}", "Pas de commande oc pour cette vue.": "No oc command for this view.",
    "Pas de sélecteur simple sur cet objet : ouvre les logs pod par pod.": "No simple selector on this object: open the logs pod by pod.",
    "Aucun pod pour {} {}.": "No pod for {} {}.",
    "Logs · {} ({} pods)": "Logs · {} ({} pods)", "Pods illisibles : {}": "Pods unreadable: {}",
    "Configuration · {}": "Configuration · {}", "Configuration illisible : {}": "Configuration unreadable: {}",
    "{} élément{} manquant{} dans la configuration de {}.": "{0} item{1} missing in the configuration of {3}.",
    "Utilisation · {}": "Usage · {}", "Lecture impossible : {}": "Read failed: {}", "Comparer · {} ↔ {}": "Compare · {} ↔ {}",
    "Plantage": "Crash", "Helm · {}": "Helm · {}",
    "Non comparés (lecture refusée d'un côté) :": "Not compared (read refused on one side):",
    "Masquer les écarts attendus": "Hide expected differences",
    "Écart attendu : la seule différence est le nom du namespace ou d'un environnement (« api-rec » / « api-prd »).":
        "Expected difference: the only difference is the namespace or environment name (“api-rec” / “api-prd”).",
    "Fermer les autres onglets": "Close other tabs", "Adresse refusée : {}": "Address refused: {}",
    "Adresse de la console inconnue : connecte-toi d'abord au cluster, ou indique-la dans la connexion (Modifier…).":
        "Console address unknown: connect to the cluster first, or set it in the connection (Edit…).",
    "Retiré des favoris : {}": "Removed from favorites: {}",
    "Ajouté aux favoris : {} (clic droit sur le favori › Renommer pour lui donner un nom parlant)":
        "Added to favorites: {} (right-click the favorite › Rename to give it a meaningful name)",
    "Renommer le favori": "Rename favorite", "Nom affiché pour {} :": "Name shown for {}:",
    "Clic droit sur un namespace › Ajouter aux favoris": "Right-click a namespace › Add to favorites",
    "Dossier d'application": "Application folder", "· AUID {}": "· AUID {}", "· {} favori{}": "· {} favorite{}",
    "Glisser sur un autre dossier (ou {}↑ / {}↓) pour changer l'ordre": "Drag onto another folder (or {}↑ / {}↓) to change the order",
    "Glisser sur un autre lien du dossier (ou {}↑ / {}↓) pour changer l'ordre": "Drag onto another link of the folder (or {}↑ / {}↓) to change the order",
    "Glisser sur un autre favori du dossier (ou {}↑ / {}↓) pour changer l'ordre": "Drag onto another favorite of the folder (or {}↑ / {}↓) to change the order",
    "Lien non ouvert :": "Link not opened:", "Ouvert dans le navigateur : {}": "Opened in the browser: {}",
    "Modifier le lien": "Edit link", "Ajouter un lien": "Add a link", "Ajouter les pipelines GitLab CI": "Add the GitLab CI pipelines",
    "{} à « {} »": "{} to “{}”", "Retirer le lien": "Remove link", "Retirer le lien « {} » du dossier « {} » ?":
        "Remove the link “{}” from the folder “{}”?",
    "Nouveau dossier d'application": "New application folder",
    "Nom de l'application (le dossier regroupe ses namespaces) :": "Application name (the folder groups its namespaces):",
    "Renommer le dossier": "Rename folder", "Nom de l'application :": "Application name:", "AUID": "AUID",
    "AUID de « {} » (facultatif) :": "AUID of “{}” (optional):",
    "Supprimer le dossier": "Delete folder", "Supprimer le dossier « {} » ?": "Delete the folder “{}”?",
    "Ses favoris sont gardés : ils repassent hors dossier.": "Its favorites are kept: they move out of the folder.",
    "« {} » rangé dans « {} ».": "“{}” put in “{}”.", "« {} » sorti de son dossier.": "“{}” removed from its folder.",
    "Dossier introuvable": "Folder not found", "Il a peut-être été renommé ou supprimé.": "It may have been renamed or deleted.",
    "vérification…": "checking…", "connexion à ouvrir (double-clic)": "connection to open (double-click)",
    "Versions déployées": "Deployed versions", "Certificats": "Certificates", "Certificat": "Certificate",
    "expiré": "expired", "à renouveler": "to renew", "certificat à renouveler": "certificate to renew", "certificat expiré": "certificate expired",
    "Le dossier « {} » est vide : glisse un namespace ou un favori dessus, ou clic droit › Ranger dans le dossier.":
        "The folder “{}” is empty: drag a namespace or a favorite onto it, or right-click › Put in folder.",
    "Liens": "Links", "dev": "dev", "hors-prod": "non-prod", "prod": "prod",
})

# --------------------------------------------------------------------------- paramètres, verrou, aide
EN.update({
    "Faire confiance aux certificats du Mac (trousseau Système, dont ceux de l'entreprise)":
        "Trust the Mac certificates (System keychain, including the corporate ones)",
    "Les certificats de Windows (dont ceux installés par l'entreprise) sont toujours utilisés.":
        "Windows certificates (including those installed by the company) are always used.",
    "Certificat racine de l'entreprise (.pem), si le proxy en ajoute un": "Corporate root certificate (.pem), if the proxy adds one",
    "Parcourir…": "Browse…", "Certificat racine": "Root certificate", "Certificat :": "Certificate:",
    "Certificats (*.pem *.crt *.cer);;Tous les fichiers (*)": "Certificates (*.pem *.crt *.cer);;All files (*)",
    "Ce certificat est illisible :": "This certificate is unreadable:",
    "Automatique (réglages du Mac)": "Automatic (Mac settings)", "Automatique (réglages de Windows)": "Automatic (Windows settings)",
    "Aucun": "None", "Proxy :": "Proxy:",
    "Domaines autorisés en plus de *.cloud.ibm.com (un par ligne) :": "Domains allowed besides *.cloud.ibm.com (one per line):",
    "Le programme refuse toute autre destination.": "The program refuses any other destination.",
    "Ajoute un domaine seulement si un cluster ou un point d'accès de ton entreprise est ailleurs (exemple : appdomain.cloud).":
        "Add a domain only if a cluster or an endpoint of your company is elsewhere (example: appdomain.cloud).",
    "(aucune connexion pour l'instant)": "(no connection yet)", "Adresses contactées depuis le lancement :": "Addresses contacted since launch:",
    "Lignes affichées par défaut": "Lines shown by default", "Paramètres enregistrés.": "Settings saved.",
    "Langue": "Language", "Langue de l'interface :": "Interface language:",
    "Le changement de langue s'applique au prochain lancement de {}.": "The language change applies the next time {} starts.",
    "Verrou réseau": "Network lock", "Verrou anti-exfiltration :": "Anti-exfiltration lock:", "actif": "active", "INACTIF": "INACTIVE",
    "Aucun autre programme ne peut être lancé.": "No other program can be started.", "Destinations permises :": "Allowed destinations:",
    "(aucune)": "(none)", "Certificats :": "Certificates:", "ceux du Mac et ceux de Python": "the Mac's and Python's",
    "ceux de Windows et ceux de Python": "Windows' and Python's", "ceux de Python": "Python's",
    "automatique": "automatic",
    "<b>{} {}</b> du {}<br><br>Explorateur de clusters IBM Cloud Kubernetes Service et Red Hat OpenShift on IBM Cloud, d'après le PaaSExplorer d'origine.<br><br>{}<br>Lecture seule : les modifications se font dans la console OpenShift.<br>Codes à usage unique, jetons et clés : en mémoire seulement, jamais enregistrés.<br>Réglages : {}<br>Script : {}":
        "<b>{} {}</b> of {}<br><br>Explorer for IBM Cloud Kubernetes Service and Red Hat OpenShift on IBM Cloud clusters, based on the original PaaSExplorer.<br><br>{}<br>Read-only: changes are made in the OpenShift console.<br>One-time passcodes, tokens and keys: in memory only, never saved.<br>Settings: {}<br>Script: {}",
    "Logs du pod, ou de tous les pods d'un deployment (5 au plus)": "Logs of the pod, or of all pods of a deployment (5 at most)",
    "YAML de l'objet": "Object YAML", "Copier la commande oc de cette vue ": "Copy the oc command for this view ",
    "Ajouter / retirer des favoris": "Add / remove favorites", "{} ou {}": "{} or {}",
    "Rechercher un namespace, un favori, un dossier ou un lien": "Search a namespace, a favorite, a folder or a link",
    "Rechercher dans la vue (liste, revue, changements, logs)": "Search the view (list, review, changes, logs)",
    "Précédent / Suivant": "Back / Forward", "Le verrou a détecté un module interdit :": "The lock detected a forbidden module:",
    "PySide6 {} plante avec Python {}.": "PySide6 {} crashes with Python {}.",
    "Corrige le venv avec :  pip install \"PySide6-Essentials<6.12\"": "Fix the venv with:  pip install \"PySide6-Essentials<6.12\"",
    "(ou recrée-le avec Python 3.12 ou plus récent).": "(or recreate it with Python 3.12 or newer).",
    "Ouvrir dans la console": "Open in the console",
})

# --------------------------------------------------------------------------- compléments (relevés par le parcours de l'interface)
EN.update({
    "{} cœurs": "{} cores", "{} Gio": "{} GiB", "{} Mio": "{} MiB", "{} Kio": "{} KiB", "{} Tio": "{} TiB", "{} o": "{} B",
    "{} (réplicas)": "{} (replicas)", "{} (pendant l'exécution)": "{} (while running)", "{} (pod seul)": "{} (standalone pod)",
    "{} de CPU réservé": "{} of reserved CPU", "{} de mémoire réservée": "{} of reserved memory",
    "{} de limite mémoire": "{} of memory limit", "{} de limite CPU": "{} of CPU limit", "limite CPU": "CPU limit",
    "Rendable sans risque : {}.": "Can be safely released: {}.", "Quota trop bas : {}.": "Quota too low: {}.",
    "Pistes (à vérifier)": "Leads (to check)", "{} (proposé : {})": "{} (proposed: {})",
    "1 seul pod : un redémarrage de nœud ou une mise à jour coupe l'application (namespace indiqué en prod)":
        "Only 1 pod: a node restart or an update interrupts the application (namespace marked as prod)",
    "1 seul pod : un redémarrage de nœud ou une mise à jour coupe l'application (environnement non indiqué : considéré comme de la prod)":
        "Only 1 pod: a node restart or an update interrupts the application (environment not set: treated as prod)",
    "Conteneur {} : sans {}": "Container {}: no {}",
    "{} conseil{}": "{} tip{}",
    "{}   (double-clic : ouvrir l'objet dans la console OpenShift pour corriger)":
        "{}   (double-click: open the object in the OpenShift console to fix it)",
    "Connecté à {} en tant que {} : {} namespace(s){}.": "Connected to {} as {}: {} namespace(s){}.",
    "Connecté à {} : {} namespace(s){}.": "Connected to {}: {} namespace(s){}.",
    "nom": "name", "compte": "account", "réseau": "network", "namespaces": "namespaces", "console": "console", "IAM": "IAM",
    "PaaS Explorer {} du {}": "PaaS Explorer {} of {}",
    "Enregistre sur cet ordinateur la définition des objets du namespace (sans aucune valeur de secret), pour la comparer plus tard.":
        "Saves on this computer the definition of the namespace objects (without any secret value), to compare later.",
    "autoscaling (max)": "autoscaling (max)",
})
EN.update({"rendable {}": "releasable {}", "rendable sans risque : {}": "can be safely released: {}"})
EN.update({"{} écart{} attendu{} masqué{} (nom du namespace ou de l'environnement dans la valeur).":
           "{0} expected difference{1} hidden (namespace or environment name in the value).",
           "manque {}": "missing {}"})
EN.update({
    "{} (ajouté)": "{} (added)", "{} (supprimé)": "{} (removed)", "{} (modifié)": "{} (changed)",
    "+ {} (ajouté)": "+ {} (added)", "~ {} (modifié)": "~ {} (changed)",
    "Dernier arrêt : {} (code {})": "Last stop: {} (code {})",
    "Qui contacter": "Who to contact", "Quota presque plein": "Quota almost full", "Quota plein": "Quota full",
    "Quota presque plein : {}": "Quota almost full: {}", "Quota plein : {}": "Quota full: {}",
    "stockage": "storage", "volumes": "volumes", "pods": "pods", "pas prêts": "not ready", "Note": "Note",
    "[ALERTE] {}": "[WARNING] {}", "[CRITIQUE] {}": "[CRITICAL] {}", "[RISQUE] {}": "[RISK] {}",
    "{} {} : {} pod(s) ({}) + {} pendant la mise à jour × {}": "{} {}: {} pod(s) ({}) + {} during the update × {}",
    "{} {} : {} pod(s) ({}) × {}": "{} {}: {} pod(s) ({}) × {}",
    "{} (il manque {})": "{} ({} missing)", "il manque {}": "{} missing",
    "photo du {} à {}": "snapshot of {} at {}",
    "Non comparés (lecture refusée d'un côté)": "Not compared (read refused on one side)",
})
EN.update({"({} ; besoin calculé {} + marge {})": "({}; calculated need {} + margin {})", "baisse": "decrease", "hausse": "increase"})

# --------------------------------------------------------------------------- noyau : colonnes et textes sans accent (relevés à part)
EN.update({
    "Disponibles": "Available", "Actuels": "Current", "Planification": "Schedule", "Suspendu": "Suspended", "Actifs": "Active",
    "IP externe": "External IP", "Classe": "Class", "Chemin": "Path", "Cible": "Target", "Raison": "Reason", "Nb": "Count",
    "Provisionneur": "Provisioner", "Charges de travail": "Workloads", "Stockage": "Storage", "Configuration": "Configuration",
    "Autre": "Other", "Espace DevOps": "DevOps space", "Infrastructure (Terraform)": "Infrastructure (Terraform)",
    "Oui": "Yes", "Non": "No", "Types": "Types", "Ports": "Ports", "Zone": "Zone", "Volume": "Volume", "Événement": "Event",
    "Pod {} : image introuvable": "Pod {}: image not found", "Image : {}": "Image: {}",
    "Pod {} : plante en boucle": "Pod {}: crash looping", "Pod {} : en attente de place": "Pod {}: waiting for room",
    "En attente depuis {}": "Pending for {}", "· consommation actuelle : {}": "· current consumption: {}",
    "consommation actuelle : {}": "current consumption: {}",
    "ConfigMap {} introuvable": "ConfigMap {} not found", "Secret {} introuvable": "Secret {} not found",
    "(ConfigMap non lu)": "(ConfigMap not read)", "•••• (secret, jamais lu)": "•••• (secret, never read)",
    "Secret {} (jamais lu)": "Secret {} (never read)", "Secret {} ({} fichier{}, jamais lus)": "Secret {} ({} file{}, never read)",
    "ConfigMap {} ({}{})": "ConfigMap {} ({}{})", "ConfigMap {} › {}": "ConfigMap {} › {}", "Secret {} › {}": "Secret {} › {}",
    "secrets externes (pilote {}, SecretProviderClass {})": "external secrets (driver {}, SecretProviderClass {})",
    "pilote CSI {}": "CSI driver {}", "partage NFS {}:{}": "NFS share {}:{}", "Injection": "Injection", "agent Vault": "Vault agent",
    "· lecture seule": "· read-only", "lecture seule": "read-only",
    "Configuration de {} {} — namespace {} ({})": "Configuration of {} {} — namespace {} ({})",
    "d’initialisation": "init", "Variables ({})": "Variables ({})", "(envFrom)": "(envFrom)",
    "{} objet{} l'utilise{}.": "{0} object{1} use{2} it.", "1 objet l'utilise.": "1 object uses it.",
    "demande CPU": "CPU request", "Vault : {}": "Vault: {}",
    "Comparaison de deux environnements": "Comparison of two environments",
    "A : {} — namespace {} ({})": "A: {} — namespace {} ({})", "B : {} — namespace {} ({})": "B: {} — namespace {} ({})",
    "Exposition (Routes / Ingress → Services → Pods)": "Exposure (Routes / Ingress → Services → Pods)",
    "Charges de travail (→ ReplicaSets → Pods → configuration)": "Workloads (→ ReplicaSets → Pods → configuration)",
    "(… {} lignes)": "(… {} lines)", "- Console : {}": "- Console: {}", "Note : {}": "Note: {}", "Qui contacter :": "Who to contact:",
    "Cluster injoignable : {}": "Cluster unreachable: {}", "HTTP {} : {}": "HTTP {}: {}",
    "certificat de l'entreprise illisible ({}) : {}": "corporate certificate unreadable ({}): {}",
    "Conteneur {} : sans": "Container {}: no", "Pipelines": "Pipelines", "Nouvelle version": "New version",
    "Ressource": "Resource", "Niveau": "Level", "Options": "Options", "Containers": "Containers",
})
EN.update({
    "{} objet{}": "{} object{}", "{} en cours": "{} running", "{} en attente": "{} pending", "{} en erreur": "{} failed",
    "{} terminé{}": "{} completed", "En cours ({})": "Running ({})", "En attente ({})": "Pending ({})",
    "En erreur ({})": "Failed ({})", "Terminés ({})": "Completed ({})",
    "de {}": "from {}", "{} pods de {}": "{} pods from {}", "{} pods de {} · {}": "{} pods from {} · {}", "{} pods · {}": "{} pods · {}",
})
EN.update({f"de {k} {{}}": f"from {k} {{}}" for k in ("ReplicaSet", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob",
                                                     "DeploymentConfig", "ReplicationController", "Pod")})
EN.update({"{} complet{}": "{} complete", "{} complets": "{} complete", "{} route(s) / ingress": "{} route(s) / ingress"})


# ======================================================================================
# Qt (uniquement QtCore, QtGui et QtWidgets)
# ======================================================================================

from PySide6.QtCore import (QByteArray, QEvent, QObject, QPoint, QPointF, QRect, QRectF, QSize,  # noqa: E402
                            Qt, QTimer, QUrl, Signal)
from PySide6.QtGui import (QAction, QBrush, QColor, QDesktopServices, QFont, QFontDatabase,  # noqa: E402
                           QFontMetricsF, QGuiApplication, QIcon, QImageReader, QKeySequence, QPainter, QPainterPath, QPalette,
                           QPen, QPixmap, QPolygonF, QShortcut, QSyntaxHighlighter, QTextCharFormat, QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox,  # noqa: E402
                               QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QFrame,
                               QGridLayout, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLayout,
                               QLineEdit, QMainWindow, QMenu, QMessageBox, QPlainTextEdit,
                               QPushButton, QScrollArea, QSplitter, QSplitterHandle,
                               QStackedWidget, QTabBar, QTabWidget, QTextEdit, QToolButton, QToolTip, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)


def _tr_all(args, only=None):
    """Arguments d'un appel Qt : chaque texte (ou liste de textes) aux positions « only » (toutes si None) traduit."""
    out = []
    for i, a in enumerate(args):
        if only is None or i in only:
            if isinstance(a, str):
                a = tr(a)
            elif isinstance(a, (list, tuple)) and a and all(isinstance(x, str) for x in a):
                a = type(a)(tr(x) for x in a)
        out.append(a)
    return tuple(out)


def _tr_first_text(args):
    """Premier texte seulement (QComboBox.addItem(texte, donnée) : la donnée n'est jamais traduite)."""
    out, done = [], False
    for a in args:
        if not done and isinstance(a, str):
            a, done = tr(a), True
        out.append(a)
    return tuple(out)


def _hook(cls, name, only=None, first=False):
    orig = cls.__dict__.get(name) or getattr(cls, name)

    def call(self, *a, **k):
        return orig(self, *(_tr_first_text(a) if first else _tr_all(a, only)), **k)
    call.__name__ = name
    setattr(cls, name, call)


def _hook_static(cls, name, only):
    orig = getattr(cls, name)

    def call(*a, **k):
        return orig(*_tr_all(a, only), **k)
    setattr(cls, name, staticmethod(call))


def installer_traduction():
    """Fait passer par tr() chaque texte donné à Qt pour être affiché (étiquettes, boutons, menus, infobulles,
    colonnes, onglets, fenêtres de message…). Les textes du programme restent en français dans le code ; les
    données (logs, YAML) ne passent jamais par ici. Une seule fois ; sans effet visible en français."""
    if getattr(installer_traduction, "done", False):
        return
    installer_traduction.done = True
    for cls in (QLabel, QPushButton, QCheckBox, QToolButton, QAction, QMenu, QTreeWidgetItem):
        _hook(cls, "__init__")
    from PySide6.QtWidgets import QAbstractButton, QGroupBox, QListWidgetItem, QMenuBar, QRadioButton, QStatusBar
    _hook(QMenuBar, "addMenu")
    for cls in (QRadioButton, QGroupBox, QListWidgetItem):
        _hook(cls, "__init__")
    for cls, names in ((QLabel, ("setText",)), (QAbstractButton, ("setText",)), (QAction, ("setText", "setToolTip", "setStatusTip", "setIconText")),
                       (QMenu, ("setTitle", "addAction", "addMenu", "addSection")), (QGroupBox, ("setTitle",)),
                       (QWidget, ("setToolTip", "setWindowTitle", "setStatusTip", "setWhatsThis")),
                       (QLineEdit, ("setPlaceholderText",)), (QPlainTextEdit, ("setPlaceholderText",)),
                       (QTextEdit, ("setPlaceholderText",)), (QTabWidget, ("addTab", "insertTab")),
                       (QTabBar, ("addTab", "insertTab")), (QComboBox, ("addItems",)), (QTreeWidget, ("setHeaderLabels",)),
                       (QFormLayout, ("addRow", "insertRow")), (QDialogButtonBox, ("addButton",)),
                       (QStatusBar, ("showMessage",)), (QMessageBox, ("__init__", "setText", "setInformativeText", "addButton")),
                       (QListWidgetItem, ("setText",)), (QPainter, ("drawText",))):
        for name in names:
            _hook(cls, name)
    _hook(QComboBox, "addItem", first=True)
    _hook(QComboBox, "insertItem", first=True)
    for cls, name, only in ((QTreeWidgetItem, "setText", {1}), (QTreeWidgetItem, "setToolTip", {1}),
                            (QTabWidget, "setTabText", {1}), (QTabWidget, "setTabToolTip", {1}),
                            (QTabBar, "setTabText", {1}), (QTabBar, "setTabToolTip", {1}), (QComboBox, "setItemText", {1})):
        _hook(cls, name, only)
    for cls, name, only in ((QMessageBox, "information", {1, 2}), (QMessageBox, "warning", {1, 2}),
                            (QMessageBox, "critical", {1, 2}), (QMessageBox, "question", {1, 2}),
                            (QMessageBox, "about", {1, 2}), (QInputDialog, "getText", {1, 2}),
                            (QInputDialog, "getItem", {1, 2}), (QInputDialog, "getInt", {1, 2}),
                            (QInputDialog, "getMultiLineText", {1, 2}), (QFileDialog, "getOpenFileName", {1, 3}),
                            (QFileDialog, "getSaveFileName", {1, 3}), (QFileDialog, "getExistingDirectory", {1}),
                            (QToolTip, "showText", {1})):
        _hook_static(cls, name, only)


# ======================================================================================
# Icônes des outils : une seule source, le dossier « icones » du dépôt (les mêmes images que
# les raccourcis). Le programme ne dessine aucune icône d'application.
# ======================================================================================

ICONES_OUTILS = {
    "explorateur": "icone-winexplorer.png",
    "annoteur": "icone-annoteur.png",
    "barre": "icone-winbarre.png",
    "blocnotes": "icone-blocnotespro.png",
    "terminal": "icone-terminal.png",
    "paas": "icone-paasexplorer.png",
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


# ======================================================================================
# Outils communs de l'interface
# ======================================================================================

def mono_font(family="", size=13):
    families = set(QFontDatabase.families())
    cands = ([family] if family else []) + (["SF Mono", "Menlo", "Monaco"] if IS_MAC else
                                            ["Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Liberation Mono"])
    for fam in cands:
        if fam in families:
            font = QFont(fam)
            break
    else:
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    font.setPointSizeF(float(size))
    font.setKerning(False)
    return font


class _Relay(QObject):
    done = Signal(object, object)


class ErrText(str):
    """Message d'erreur passé à l'interface ; garde le code HTTP (401 = session expirée, 403 = refusé) et, pour
    un choix de compte IBM Cloud, la liste des comptes proposés."""
    status = None
    accounts = None


def err_text(exc):
    e = ErrText(str(exc))
    e.status = getattr(exc, "status", None)
    e.accounts = getattr(exc, "accounts", None)
    return e


_JOBS = set()


def run_async(fn, callback):
    """Exécute fn() dans un fil à part (réseau) et rappelle callback(résultat, erreur) dans l'interface."""
    relay = _Relay()
    _JOBS.add(relay)

    def finish(res, err):
        _JOBS.discard(relay)
        callback(res, err)
    relay.done.connect(finish, Qt.ConnectionType.QueuedConnection)

    def work():
        try:
            res, err = fn(), None
        except (CloudError, KubeError, NetError) as exc:
            res, err = None, err_text(exc)
        except Exception as exc:  # noqa: BLE001
            res, err = None, ErrText(f"{type(exc).__name__} : {exc}")
        relay.done.emit(res, err)
    threading.Thread(target=work, daemon=True).start()


def confirm(parent, title, text, ok="Oui"):
    box = QMessageBox(QMessageBox.Icon.Question, title, text, QMessageBox.StandardButton.Cancel, parent)
    yes = box.addButton(ok, QMessageBox.ButtonRole.AcceptRole)
    box.setDefaultButton(QMessageBox.StandardButton.Cancel)
    box.exec()
    return box.clickedButton() is yes


# ======================================================================================
# Thème clair façon Windows 11 (même palette que l'Explorateur)
# ======================================================================================

C = {
    "strip": "#E9EDF2", "chrome": "#F7F9FC", "body": "#FFFFFF", "border": "#E3E3E3", "line": "#EBEBEB",
    "text": "#1A1A1A", "text2": "#616161", "disabled": "#A3A3A3", "hover": "#EEF4FB", "select": "#CCE4F7",
    "selhover": "#BDDCF5", "navsel": "#E6ECF4", "navhover": "#F1F4F8", "accent": "#005FB8", "menu": "#F9F9F9",
    "danger": "#C42B1C", "page": "#F3F3F3", "err": "#C42B1C", "warn": "#9D5D00", "off": "#8A8A8A",
}
LEVEL_COLOR = {"err": C["err"], "warn": C["warn"], "off": C["off"]}

STYLESHEET = """
QWidget { color: @text; }
QMainWindow, QStackedWidget, QWidget#page { background: @body; }
QFrame#cmdbar { background: @chrome; border-bottom: 1px solid @border; }
QFrame#cmdbar QToolButton { padding: 5px 8px; }
QFrame#cmdsep { background: @border; }
QFrame#addrRow { background: @chrome; }
QToolButton {
    background: transparent; border: 1px solid transparent; border-radius: 4px; padding: 4px; color: @text;
}
QToolButton:hover { background: rgba(0, 0, 0, 0.055); }
QToolButton:pressed { background: rgba(0, 0, 0, 0.09); }
QToolButton:checked { background: rgba(0, 0, 0, 0.07); }
QToolButton:disabled { color: @disabled; }
QFrame#addressBar { background: @body; border: 1px solid @border; border-radius: 4px; }
QFrame#addressBar QToolButton { padding: 2px 5px; border-radius: 3px; border: none; }
QFrame#addressBar QLabel#crumbSep { color: @text2; padding: 0 1px; }
QLineEdit#searchBox {
    background: @body; border: 1px solid @border; border-bottom: 1px solid #C9C9C9;
    border-radius: 4px; padding: 0 6px; min-height: 28px;
}
QLineEdit#searchBox:focus { border-bottom: 2px solid @accent; }
QLineEdit, QComboBox, QSpinBox {
    background: @body; border: 1px solid #D4D4D4; border-bottom: 1px solid #ABABAB;
    border-radius: 4px; padding: 3px 6px; selection-background-color: @accent; selection-color: white;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-bottom: 2px solid @accent; }
QComboBox::drop-down { border: none; width: 20px; }
QComboBox::down-arrow { image: url(@img_chevdown); width: 10px; height: 10px; }
QComboBox QAbstractItemView { background: @menu; border: 1px solid #D9D9D9; selection-background-color: @select; }
QTreeView, QTreeWidget, QListWidget {
    background: @body; border: none; outline: 0; selection-background-color: @select; selection-color: @text;
}
QTreeWidget#list::item, QTreeWidget#topo::item { height: 28px; border: none; padding-left: 2px; }
QTreeWidget#list::item:hover, QTreeWidget#topo::item:hover { background: @hover; }
QTreeWidget#list::item:selected, QTreeWidget#topo::item:selected { background: @select; color: @text; }
QTreeWidget#list::item:selected:hover, QTreeWidget#topo::item:selected:hover { background: @selhover; }
QTreeWidget#nav { background: @body; border: none; }
QWidget#navPane { background: @body; }
QLineEdit#navSearch {
    background: @chrome; border: 1px solid @border; border-radius: 4px; padding: 0 6px; min-height: 26px;
}
QLineEdit#navSearch:focus { background: @body; border-bottom: 2px solid @accent; }
QTreeWidget#nav::item { height: 28px; border-radius: 4px; padding-left: 2px; }
QTreeWidget#nav::item:hover { background: @navhover; }
QTreeWidget#nav::item:selected { background: @navsel; color: @text; }
QTreeView::branch { background: transparent; }
QTreeView::branch:has-children:closed { image: url(@img_chevright); }
QTreeView::branch:has-children:open { image: url(@img_chevdown); }
QHeaderView { background: @body; border: none; }
QHeaderView::section {
    background: @body; color: @text2; border: none; border-right: 1px solid @line; padding: 0 8px; height: 30px;
}
QHeaderView::section:hover { background: #F5F5F5; color: @text; }
QHeaderView::down-arrow { image: url(@img_chevup); subcontrol-position: top center; width: 9px; height: 7px; top: 1px; }
QHeaderView::up-arrow { image: url(@img_chevdown); subcontrol-position: top center; width: 9px; height: 7px; top: 1px; }
QSplitter::handle { background: @line; }
QSplitter::handle:horizontal { width: 1px; }
QTabWidget#main::pane { border: none; border-top: 1px solid @border; background: @body; }
QTabWidget#main > QTabBar { background: @strip; }
QTabWidget#main > QTabBar::tab {
    background: transparent; color: @text; border: none; margin-top: 4px; margin-right: 2px;
    padding: 0 6px 0 10px; height: 30px; min-width: 110px; max-width: 280px;
    border-top-left-radius: 8px; border-top-right-radius: 8px;
}
QTabWidget#main > QTabBar::tab:hover:!selected { background: rgba(255, 255, 255, 0.55); }
QTabWidget#main > QTabBar::tab:selected { background: @body; }
QTabBar::close-button { image: url(@img_close); subcontrol-position: right; border-radius: 4px; margin: 2px; }
QTabBar::close-button:hover { background: rgba(0, 0, 0, 0.07); }
QTabWidget#pivot::pane { border: none; border-top: 1px solid @border; }
QTabWidget#pivot > QTabBar::tab {
    background: transparent; border: none; padding: 6px 12px; margin-right: 4px; color: @text2;
    border-bottom: 2px solid transparent;
}
QTabWidget#pivot > QTabBar::tab:selected { color: @text; border-bottom: 2px solid @accent; }
QTabWidget#pivot > QTabBar::tab:hover { color: @text; }
QFrame#toolrow { background: @chrome; border-bottom: 1px solid @border; }
QPlainTextEdit#code { background: @body; border: none; selection-background-color: #ADD6FF; selection-color: @text; }
QPlainTextEdit#console { background: #0C0C0C; color: #CCCCCC; border: none; selection-background-color: #264F78;
    selection-color: #FFFFFF; }
QWidget#details, QScrollArea#details { background: @chrome; border: none; border-left: 1px solid @line; }
QLabel#detTitle { font-size: 17px; font-weight: 600; }
QLabel#detKind, QLabel#propKey, QLabel#hint { color: @text2; }
QLabel#h1 { font-size: 22px; font-weight: 600; }
QLabel#h2 { font-size: 17px; font-weight: 600; }
QLabel#sub { color: @text2; }
QLabel#failed { color: @danger; }
QStatusBar { background: @body; color: @text; border-top: 1px solid @line; }
QStatusBar::item { border: none; }
QStatusBar QLabel { color: @text2; padding: 0 6px; }
QLabel#badgeRO { background: #E6ECF4; color: #34495E; border-radius: 3px; padding: 1px 8px; }
QMenu { background: @menu; border: 1px solid #D9D9D9; border-radius: 8px; padding: 4px; }
QMenu::item { padding: 6px 32px 6px 10px; border-radius: 4px; margin: 1px 0; color: @text; }
QMenu::item:selected { background: rgba(0, 0, 0, 0.055); color: @text; }
QMenu::item:disabled { color: @disabled; }
QMenu::icon { padding-left: 8px; }
QMenu::separator { height: 1px; background: #E5E5E5; margin: 4px 6px; }
QMenu::right-arrow { image: url(@img_chevright); width: 10px; height: 10px; right: 8px; }
QMenu::indicator { width: 14px; height: 14px; padding-left: 6px; }
QMenu::indicator:non-exclusive:checked { image: url(@img_check); }
QMenu::indicator:exclusive:checked { image: url(@img_dot); }
QScrollBar:vertical { background: transparent; width: 12px; margin: 2px 1px; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 1px 2px; }
QScrollBar::handle:vertical { background: #C2C2C2; min-height: 32px; border-radius: 3px; margin: 0 3px; }
QScrollBar::handle:horizontal { background: #C2C2C2; min-width: 32px; border-radius: 3px; margin: 3px 0; }
QScrollBar::handle:hover { background: #8C8C8C; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QToolTip { background: @menu; color: @text; border: 1px solid #D9D9D9; padding: 4px 6px; border-radius: 4px; }
QDialog, QMessageBox, QInputDialog { background: @menu; }
QGroupBox { border: 1px solid @border; border-radius: 6px; margin-top: 14px; padding: 10px 8px 8px 8px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: @text2; }
QPushButton {
    background: @body; border: 1px solid #D4D4D4; border-bottom-color: #BDBDBD;
    border-radius: 4px; padding: 5px 16px; min-width: 64px; color: @text;
}
QPushButton:hover { background: #F6F6F6; }
QPushButton:pressed { background: #EDEDED; }
QPushButton:default { background: @accent; color: white; border: 1px solid #0054A3; }
QPushButton:default:hover { background: #1A6FC2; }
QPushButton:disabled { color: @disabled; }
QPushButton#small { padding: 2px 8px; min-width: 0; }
QPushButton:default:disabled { background: #EDEDED; color: @disabled; border: 1px solid #D4D4D4; }
QLabel#fieldLabel { font-weight: 600; }
QLabel#fieldError { color: @err; }
QLabel#chip { background: #EEF1F5; color: @text2; border-radius: 8px; padding: 1px 8px; font-size: 11px; }
QLabel#okNote { background: #E8F1FB; color: #0B4A8B; border-radius: 4px; padding: 5px 8px; }
QFrame#optPanel { background: @chrome; border: 1px solid @border; border-radius: 6px; }
QFrame#sepLine { background: @line; border: none; max-height: 1px; min-height: 1px; }
QToolButton#disclosure { font-weight: 600; padding: 2px 4px 2px 0; }
QToolButton#disclosure:checked { background: transparent; }
QPushButton#segL, QPushButton#segM, QPushButton#segR { min-width: 0; padding: 4px 12px; border-radius: 0; }
QPushButton#segM, QPushButton#segR { border-left: none; }
QPushButton#segL { border-top-left-radius: 4px; border-bottom-left-radius: 4px; }
QPushButton#segR { border-top-right-radius: 4px; border-bottom-right-radius: 4px; }
QPushButton#segL:checked, QPushButton#segM:checked, QPushButton#segR:checked {
    background: @accent; color: white; border: 1px solid #0054A3; }
QFrame#healthPanel { background: @body; border: 1px solid @border; border-radius: 8px; }
QFrame#healthRow { background: transparent; border-top: 1px solid @line; }
QLabel#healthTitle { font-size: 15px; font-weight: 600; }
QLabel#healthOk { color: #0F7B0F; font-weight: 600; }
QLabel#sevCritical { background: #FDE7E9; color: #A4262C; border-radius: 3px; padding: 1px 6px; font-weight: 600; }
QLabel#sevWarning { background: #FFF4CE; color: #7A4F01; border-radius: 3px; padding: 1px 6px; font-weight: 600; }
QLabel#sevInfo { background: #E6ECF4; color: #34495E; border-radius: 3px; padding: 1px 6px; font-weight: 600; }
QLabel#findTitle { font-weight: 600; }
QLabel#findDetail { color: @text2; }
QPushButton#link { border: none; background: transparent; color: @accent; padding: 2px 4px; min-width: 0; }
QPushButton#link:hover { text-decoration: underline; }
QLabel#ovTitle { font-size: 22px; font-weight: 600; }
QFrame#linksBar { background: @body; border-bottom: 1px solid @line; }
QToolButton#linkBtn { padding: 2px 6px; border-radius: 4px; }
QToolButton#linkBtn:hover { background: @hover; }
QLabel#ovSub { color: @text2; }
QCheckBox::indicator, QRadioButton::indicator { width: 15px; height: 15px; }
"""


def ui_font(px=13, bold=False):
    f = QFont(QApplication.font())
    f.setPixelSize(px)
    if bold:
        f.setWeight(QFont.Weight.DemiBold)
    return f


# ======================================================================================
# Icônes : traits (barre de commandes, menus) et couleurs (objets Kubernetes, comme l'original)
# ======================================================================================

_DRAW = {}


def _icon(name):
    def deco(fn):
        _DRAW[name] = fn
        return fn
    return deco


def _pen(p, color, width=1.2):
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)


def _poly(p, *pts):
    p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in pts]))


def _line(p, x1, y1, x2, y2):
    p.drawLine(QPointF(x1, y1), QPointF(x2, y2))


@_icon("back")
def _(p, c):
    _pen(p, c, 1.3); _line(p, 13, 8, 3, 8); _poly(p, (7.5, 3.5), (3, 8), (7.5, 12.5))


@_icon("forward")
def _(p, c):
    _pen(p, c, 1.3); _line(p, 3, 8, 13, 8); _poly(p, (8.5, 3.5), (13, 8), (8.5, 12.5))


@_icon("up")
def _(p, c):
    _pen(p, c, 1.3); _line(p, 8, 13.5, 8, 2.5); _poly(p, (3.5, 7), (8, 2.5), (12.5, 7))


@_icon("refresh")
def _(p, c):
    _pen(p, c, 1.3)
    p.drawArc(QRectF(2.5, 2.5, 11, 11), 50 * 16, 290 * 16)
    _poly(p, (12.6, 1.6), (12.0, 4.9), (8.8, 4.3))


@_icon("restart")
def _(p, c):
    _pen(p, c, 1.3)
    p.drawArc(QRectF(2.5, 2.5, 11, 11), 100 * 16, 250 * 16)
    _poly(p, (3.6, 1.8), (5.2, 4.8), (2.0, 5.6))
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(c))
    p.drawPolygon(QPolygonF([QPointF(7.0, 5.6), QPointF(10.6, 8.0), QPointF(7.0, 10.4)]))


@_icon("search")
def _(p, c):
    _pen(p, c, 1.3); p.drawEllipse(QRectF(2.2, 2.2, 8.4, 8.4)); _line(p, 9.4, 9.4, 13.8, 13.8)


@_icon("plus")
def _(p, c):
    _pen(p, c, 1.3); _line(p, 8, 2.5, 8, 13.5); _line(p, 2.5, 8, 13.5, 8)


@_icon("delete")
def _(p, c):
    _pen(p, c, 1.2)
    _line(p, 2.4, 4.0, 13.6, 4.0); _poly(p, (6.0, 4.0), (6.4, 2.2), (9.6, 2.2), (10.0, 4.0))
    path = QPainterPath(); path.moveTo(3.8, 4.0); path.lineTo(4.7, 13.0)
    path.quadTo(4.8, 14.2, 6.0, 14.2); path.lineTo(10.0, 14.2); path.quadTo(11.2, 14.2, 11.3, 13.0)
    path.lineTo(12.2, 4.0); p.drawPath(path)
    _line(p, 6.8, 6.6, 6.8, 11.6); _line(p, 9.2, 6.6, 9.2, 11.6)


@_icon("terminal")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(1.6, 2.6, 12.8, 10.8), 1.6, 1.6)
    _poly(p, (4.2, 6.2), (6.4, 8.0), (4.2, 9.8)); _line(p, 7.6, 10.2, 11.0, 10.2)


@_icon("logs")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(2.0, 1.6, 12.0, 12.8), 1.6, 1.6)
    for y, w in ((5.0, 7.0), (8.0, 5.0), (11.0, 6.0)):
        _line(p, 4.6, y, 4.6 + w, y)


@_icon("yaml")
def _(p, c):
    _pen(p, c, 1.3)
    _poly(p, (5.4, 4.4), (2.2, 8.0), (5.4, 11.6))
    _poly(p, (10.6, 4.4), (13.8, 8.0), (10.6, 11.6))
    _line(p, 9.1, 3.2, 6.9, 12.8)


@_icon("scale")
def _(p, c):
    _pen(p, c, 1.2)
    p.drawRoundedRect(QRectF(1.8, 5.2, 5.6, 5.6), 1.0, 1.0)
    p.drawRoundedRect(QRectF(9.4, 2.2, 4.8, 4.8), 1.0, 1.0)
    p.drawRoundedRect(QRectF(9.4, 9.0, 4.8, 4.8), 1.0, 1.0)
    _line(p, 7.4, 8.0, 9.4, 4.6); _line(p, 7.4, 8.0, 9.4, 11.4)


@_icon("lock")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(3.0, 7.0, 10.0, 7.4), 1.4, 1.4)
    p.drawArc(QRectF(5.0, 2.0, 6.0, 9.0), 0, 180 * 16)
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(c)); p.drawEllipse(QPointF(8, 10.6), 1.0, 1.0)


@_icon("unlock")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(3.0, 7.0, 10.0, 7.4), 1.4, 1.4)
    p.drawArc(QRectF(7.6, 1.6, 6.0, 9.0), 20 * 16, 160 * 16)
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(c)); p.drawEllipse(QPointF(8, 10.6), 1.0, 1.0)


@_icon("copy")
def _(p, c):
    _pen(p, c, 1.2)
    p.drawRoundedRect(QRectF(5.2, 5.0, 8.3, 9.2), 1.6, 1.6)
    _poly(p, (2.5, 10.8), (2.5, 3.6), (3.6, 2.4), (9.6, 2.4))


@_icon("save")
def _(p, c):
    _pen(p, c, 1.2)
    _poly(p, (2.2, 2.2), (11.2, 2.2), (13.8, 4.8), (13.8, 13.8), (2.2, 13.8), (2.2, 2.2))
    p.drawRect(QRectF(5.0, 2.2, 5.4, 3.6)); p.drawRect(QRectF(4.4, 9.0, 7.2, 4.8))


@_icon("settings")
def _(p, c):
    _pen(p, c, 1.2)
    p.drawEllipse(QPointF(8, 8), 2.3, 2.3)
    pts = []
    for i in range(16):
        a = i * math.pi / 8
        r = 6.2 if i % 2 == 0 else 4.9
        pts.append(QPointF(8 + r * math.cos(a), 8 + r * math.sin(a)))
    p.drawPolygon(QPolygonF(pts))


@_icon("external")
def _(p, c):
    _pen(p, c, 1.2)
    _poly(p, (7.0, 3.0), (3.0, 3.0), (3.0, 13.0), (13.0, 13.0), (13.0, 9.0))
    _line(p, 7.5, 8.5, 13.5, 2.5); _poly(p, (9.5, 2.5), (13.5, 2.5), (13.5, 6.5))


def _star(p, c, filled):
    pts = []
    for i in range(10):
        a = -math.pi / 2 + i * math.pi / 5
        r = 6.4 if i % 2 == 0 else 2.7
        pts.append(QPointF(8 + r * math.cos(a), 8.4 + r * math.sin(a)))
    _pen(p, c, 1.1)
    if filled:
        p.setBrush(QColor(c))
    p.drawPolygon(QPolygonF(pts))


@_icon("star")
def _(p, c):
    _star(p, c, False)


@_icon("starfill")
def _(p, c):
    _star(p, "#E8A200" if c == C["text"] else c, True)


@_icon("pane")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(1.6, 2.4, 12.8, 11.2), 1.6, 1.6); _line(p, 10.4, 2.4, 10.4, 13.6)


@_icon("chevdown")
def _(p, c):
    _pen(p, c, 1.3); _poly(p, (3.5, 6), (8, 10.5), (12.5, 6))


@_icon("chevup")
def _(p, c):
    _pen(p, c, 1.3); _poly(p, (3.5, 10), (8, 5.5), (12.5, 10))


@_icon("chevright")
def _(p, c):
    _pen(p, c, 1.3); _poly(p, (6, 3.5), (10.5, 8), (6, 12.5))


@_icon("close")
def _(p, c):
    _pen(p, c, 1.2); _line(p, 4.5, 4.5, 11.5, 11.5); _line(p, 11.5, 4.5, 4.5, 11.5)


@_icon("check")
def _(p, c):
    _pen(p, c, 1.4); _poly(p, (3.2, 8.4), (6.4, 11.6), (12.8, 4.6))


@_icon("dot")
def _(p, c):
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(c)); p.drawEllipse(QPointF(8, 8), 2.6, 2.6)


class Glyphs:
    """Icônes au trait, dessinées (aucun fichier externe)."""
    _cache = {}

    @classmethod
    def pixmap(cls, name, px, color=None):
        pm = QPixmap(px, px)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(px / 16.0, px / 16.0)
        draw = _DRAW.get(name)
        if draw is not None:                  # nom inconnu : icône vide plutôt qu'un menu qui ne s'ouvre pas
            draw(p, color or C["text"])
        p.end()
        return pm

    @classmethod
    def get(cls, name, color=None):
        key = (name, color)
        icon = cls._cache.get(key)
        if icon is None:
            icon = QIcon()
            for px in (16, 32):
                icon.addPixmap(cls.pixmap(name, px, color or C["text"]), QIcon.Mode.Normal)
                icon.addPixmap(cls.pixmap(name, px, C["disabled"]), QIcon.Mode.Disabled)
            cls._cache[key] = icon
        return icon


# Formes en coordonnées 16×16 (reprises du PaaSExplorer d'origine) :
# ('r', x0, y0, x1, y1, couleur) | ('c', cx, cy, r, couleur) | ('o', cx, cy, r, épaisseur, couleur)  (anneau)
_W = "#ffffff"
SHAPES = {
    "account": [("c", 5.5, 9.5, 3.3, "#2b88d8"), ("c", 9.5, 7.5, 4.2, "#2b88d8"), ("c", 12.6, 10.3, 2.7, "#2b88d8"),
                ("r", 2.4, 9.5, 15, 13, "#2b88d8")],
    "kubernetes": [("c", 8, 8, 7.4, "#326ce5"), ("o", 8, 8, 4.1, 1.4, _W), ("c", 8, 8, 1.3, _W),
                   ("r", 7.3, 1.6, 8.7, 4.3, _W), ("r", 7.3, 11.7, 8.7, 14.4, _W),
                   ("r", 1.6, 7.3, 4.3, 8.7, _W), ("r", 11.7, 7.3, 14.4, 8.7, _W)],
    "openshift": [("c", 8, 8, 7.4, "#ee0000"), ("o", 8, 8, 4.4, 1.9, _W), ("r", 3, 7.2, 13, 8.8, "#ee0000")],
    "folder": [("r", 1, 3, 7, 5.5, "#dba32b"), ("r", 1, 4.5, 15, 13.5, "#f5c242"), ("r", 1, 6, 15, 13.5, "#fad66b")],
    "folder_sys": [("r", 1, 3, 7, 5.5, "#8f9aa6"), ("r", 1, 4.5, 15, 13.5, "#b2bcc6"),
                   ("r", 1, 6, 15, 13.5, "#cbd3db")],
    "clusterres": [("r", 1, 3, 7, 5.5, "#4f6bed"), ("r", 1, 4.5, 15, 13.5, "#7088f2"),
                   ("r", 1, 6, 15, 13.5, "#93a6f7")],
    "pod": [("r", 2.5, 3.5, 13.5, 13.5, "#178a4a"), ("r", 2.5, 3.5, 13.5, 6.2, "#3fbf74"),
            ("r", 7.4, 6.2, 8.6, 13.5, "#3fbf74")],
    "deploy": [("r", 5, 1.5, 15, 8.5, "#8e7cf0"), ("r", 3, 4.5, 13, 11.5, "#6a4ce2"), ("r", 1, 7.5, 11, 14.5, "#4b31c2")],
    "net": [("c", 8, 8, 7, "#0f7b9a"), ("o", 8, 8, 4.2, 1.1, _W), ("r", 1.5, 7.4, 14.5, 8.6, _W),
            ("r", 7.4, 1.5, 8.6, 14.5, _W)],
    "config": [("r", 2.5, 1, 13.5, 15, "#7a7a7a"), ("r", 3.5, 2, 12.5, 14, _W), ("r", 5, 4.5, 11, 5.5, "#2b88d8"),
               ("r", 5, 7.5, 11, 8.5, "#7a7a7a"), ("r", 5, 10.5, 9.5, 11.5, "#7a7a7a")],
    "secret": [("o", 8, 6, 3.6, 1.5, "#9d7400"), ("r", 3, 7, 13, 14.5, "#e0a800"), ("r", 7.3, 9, 8.7, 12.5, "#7a5a00")],
    "disk": [("r", 2.5, 3.5, 13.5, 12.5, "#6b7c8f"), ("r", 2.5, 3.5, 13.5, 5.5, "#93a3b5"),
             ("c", 11.3, 10.3, 1, "#3fbf74")],
    "user": [("c", 8, 5, 3, "#5a6b7d"), ("c", 8, 14.5, 6, "#5a6b7d")],
    "event": [("c", 8, 8, 7.2, "#f2a600"), ("r", 7.1, 3.5, 8.9, 9.5, _W), ("r", 7.1, 11, 8.9, 12.8, _W)],
    "job": [("c", 8, 8, 7.2, "#257de0"), ("o", 8, 8, 5.2, 0.9, _W), ("r", 7.4, 4, 8.6, 8.6, _W),
            ("r", 7.4, 7.4, 11.5, 8.6, _W)],
    "node": [("r", 1.5, 2, 14.5, 7, "#4f5d6b"), ("r", 1.5, 9, 14.5, 14, "#4f5d6b"), ("c", 12, 4.5, 1, "#3fbf74"),
             ("c", 12, 11.5, 1, "#3fbf74"), ("r", 3.5, 4, 8, 5, "#93a3b5"), ("r", 3.5, 11, 8, 12, "#93a3b5")],
    "overview": [("r", 1, 1, 15, 15, "#e8eef7"), ("r", 3, 9, 5.5, 13, "#257de0"), ("r", 6.8, 5, 9.3, 13, "#f47230"),
                 ("r", 10.6, 3, 13.1, 13, "#00b894")],
    "helm": [("c", 8, 8, 7.2, "#0f1689"), ("o", 8, 8, 3.8, 1.3, _W), ("r", 7.4, 1, 8.6, 15, _W),
             ("r", 1, 7.4, 15, 8.6, _W), ("c", 8, 8, 1.6, "#0f1689")],
    "topology": [("c", 8, 3.2, 2.4, "#6a4ce2"), ("c", 3.2, 12.5, 2.4, "#257de0"), ("c", 12.8, 12.5, 2.4, "#00b894"),
                 ("r", 7.4, 5, 8.6, 8.5, "#8a8a8a"), ("r", 3, 8, 13, 9.2, "#8a8a8a"),
                 ("r", 2.6, 8, 3.8, 10.5, "#8a8a8a"), ("r", 12.2, 8, 13.4, 10.5, "#8a8a8a")],
    "all": [("r", 1.5, 1.5, 7, 7, "#257de0"), ("r", 9, 1.5, 14.5, 7, "#00b894"), ("r", 1.5, 9, 7, 14.5, "#f47230"),
            ("r", 9, 9, 14.5, 14.5, "#6a4ce2")],
    "doc": [("r", 2.5, 1, 13.5, 15, "#8a8a8a"), ("r", 3.5, 2, 12.5, 14, _W), ("r", 5, 5, 11, 6, "#b0b0b0"),
            ("r", 5, 8, 11, 9, "#b0b0b0")],
    "terminal": [("r", 1, 2, 15, 14, "#1e1e1e"), ("r", 3, 5, 5, 6.5, _W), ("r", 4.5, 6.5, 6.5, 8, _W),
                 ("r", 3, 8, 5, 9.5, _W), ("r", 7, 10, 12, 11.3, _W)],
    "logs": [("r", 1, 1, 15, 15, "#2b2b2b"), ("r", 3, 3.5, 13, 4.7, "#3fbf74"), ("r", 3, 6.5, 11, 7.7, _W),
             ("r", 3, 9.5, 13, 10.7, "#f2a600"), ("r", 3, 12.5, 9, 13.7, _W)],
    "yaml": [("r", 2.5, 1, 13.5, 15, "#8a8a8a"), ("r", 3.5, 2, 12.5, 14, _W), ("r", 5, 4.5, 8, 5.5, "#c42b1c"),
             ("r", 6.5, 7.5, 11, 8.5, "#2b88d8"), ("r", 6.5, 10.5, 10, 11.5, "#2b88d8")],
    "welcome": [("c", 8, 8, 7.4, "#2b88d8"), ("r", 7.2, 3.5, 8.8, 5, _W), ("r", 7.2, 6.5, 8.8, 12.5, _W)],
    "fav": [("p", [(8 + (7.0 if i % 2 == 0 else 3.0) * math.cos(-math.pi / 2 + i * math.pi / 5),
                    8.6 + (7.0 if i % 2 == 0 else 3.0) * math.sin(-math.pi / 2 + i * math.pi / 5))
                   for i in range(10)], "#f2a600")],
    "history": [("c", 8, 8, 7.2, "#6b69d6"), ("o", 8, 8, 5.2, 0.9, _W), ("r", 7.4, 4, 8.6, 8.6, _W),
                ("r", 7.4, 7.4, 11.5, 8.6, _W)],
    "review": [("r", 1, 1, 15, 15, "#0f7b0f"), ("p", [(3.5, 8.5), (5, 7), (7, 9), (11.5, 4.5), (13, 6), (7, 12)], _W)],
    "compare": [("r", 1, 2, 7.4, 14, "#2b88d8"), ("r", 2, 3, 6.4, 13, _W), ("r", 8.6, 2, 15, 14, "#ca5010"),
                ("r", 9.6, 3, 14, 13, _W), ("r", 3, 5, 5.4, 6, "#2b88d8"), ("r", 3, 8, 5.4, 9, "#2b88d8"),
                ("r", 10.6, 5, 13, 6, "#ca5010"), ("r", 10.6, 10, 13, 11, "#ca5010")],
    # liens d'un dossier : une icône par type d'outil (dessins maison, pas les logos des marques)
    "lk_gitlabci": [("l", [(3, 8), (13, 8)], 1.2, "#8a8886"), ("c", 3, 8, 2.6, "#108548"), ("c", 8, 8, 2.6, "#108548"),
                    ("c", 13, 8, 2.6, _W), ("o", 13, 8, 2.1, 1.1, "#1f75cb"), ("c", 13, 8, 0.9, "#1f75cb")],
    "lk_ci": [("l", [(2.5, 8), (13.5, 8)], 1.6, "#ca5010"), ("c", 3, 8, 2.3, "#ca5010"), ("c", 8, 8, 2.3, "#ca5010"),
              ("c", 13, 8, 2.3, "#ca5010")],
    "lk_code": [("l", [(5.5, 4), (1.8, 8), (5.5, 12)], 1.7, "#5d5d5d"),
                ("l", [(10.5, 4), (14.2, 8), (10.5, 12)], 1.7, "#5d5d5d"), ("l", [(9.2, 3), (6.8, 13)], 1.4, "#5d5d5d")],
    "lk_argo": [("a", 8, 8, 5.4, 60, 280, 1.9, "#00a3a3"), ("p", [(9.6, 0.6), (14.2, 2.6), (10.4, 5.8)], "#00a3a3")],
    "lk_vault": [("c", 5, 8, 3.9, "#c19c00"), ("c", 5, 8, 1.5, _W), ("r", 8, 7.1, 15, 8.9, "#c19c00"),
                 ("r", 12.2, 8.9, 13.6, 12, "#c19c00"), ("r", 9.8, 8.9, 11.1, 11.2, "#c19c00")],
    "lk_dyna": [("l", [(1, 9), (4.4, 9), (6.4, 3.4), (9.6, 13.2), (11.6, 7.6), (15, 7.6)], 1.8, "#6b2fa3")],
    "lk_jira": [("r", 1.5, 2, 5, 14, "#2b6cd8"), ("r", 6.3, 2, 9.7, 10.5, "#2b6cd8"), ("r", 11, 2, 14.5, 7, "#2b6cd8")],
    "lk_ticket": [("r", 1, 4, 15, 12, "#0063b1"), ("c", 1, 8, 1.7, _W), ("c", 15, 8, 1.7, _W),
                  ("l", [(10.2, 5.2), (10.2, 10.8)], 0.9, _W)],
    "lk_mon": [("l", [(1.6, 11.6), (5, 7.6), (8.2, 9.8), (14.4, 3.4)], 1.7, "#0f7b0f"), ("r", 1, 13.4, 15, 14.6, "#0f7b0f")],
    "lk_logs": [("r", 2, 2.6, 14, 4.2, "#2b88d8"), ("r", 2, 5.9, 11, 7.5, "#2b88d8"), ("r", 2, 9.2, 14, 10.8, "#2b88d8"),
                ("r", 2, 12.5, 9, 14.1, "#2b88d8")],
    "lk_doc": [("r", 2.5, 1.5, 13.5, 14.5, "#8764b8"), ("r", 4.2, 1.5, 5.2, 14.5, _W), ("r", 6.8, 4.5, 11.8, 5.6, _W),
               ("r", 6.8, 7.4, 11.8, 8.5, _W)],
    "lk_infra": [("p", [(8, 1.2), (14.6, 4.8), (8, 8.4), (1.4, 4.8)], "#a98ae0"),
                 ("p", [(1.4, 4.8), (8, 8.4), (8, 15.2), (1.4, 11.6)], "#7a4ec2"),
                 ("p", [(14.6, 4.8), (14.6, 11.6), (8, 15.2), (8, 8.4)], "#5b37a0")],
    "lk_quality": [("p", [(8, 1), (14, 3.4), (13.2, 9.8), (8, 15), (2.8, 9.8), (2, 3.4)], "#107c41"),
                   ("l", [(5, 8), (7.2, 10.2), (11, 5.6)], 1.5, _W)],
    "lk_devops": [("o", 4.9, 8, 3.3, 1.8, "#038387"), ("o", 11.1, 8, 3.3, 1.8, "#038387")],
    "lk_link": [("o", 5.4, 10.6, 3, 1.6, "#5d5d5d"), ("o", 10.6, 5.4, 3, 1.6, "#5d5d5d"),
                ("l", [(6.6, 9.4), (9.4, 6.6)], 1.6, "#5d5d5d")],
    "green": [("p", [(13.8, 2.2), (13.2, 9.5), (8.8, 13.8), (4, 13.2), (3.6, 8.8), (7.8, 4)], "#0f7b0f"),
              ("l", [(2.2, 14.2), (10.2, 6.2)], 1.3, _W)],
    "ok": [("c", 8, 8, 4.2, "#0aac23")],
    "warn": [("c", 8, 8, 4.2, "#e8a200")],
    "err": [("c", 8, 8, 4.2, "#dc3c3d")],
    "off": [("c", 8, 8, 4.2, "#a6a6a6")],
}


class Icons:
    """Icônes en couleur des objets (comptes, clusters, pods…)."""
    _cache = {}

    @staticmethod
    def pixmap(name, px):
        pm = QPixmap(px, px)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(px / 16.0, px / 16.0)
        for s in SHAPES.get(name) or SHAPES["doc"]:
            kind, color = s[0], s[-1]
            if kind == "o":
                pen = QPen(QColor(color), s[4])
                p.setPen(pen)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(s[1], s[2]), s[3], s[3])
                continue
            if kind in ("l", "a"):                      # ligne brisée, ou arc de cercle
                pen = QPen(QColor(color), s[-2])
                pen.setCapStyle(Qt.PenCapStyle.RoundCap)
                pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
                p.setPen(pen)
                p.setBrush(Qt.BrushStyle.NoBrush)
                if kind == "l":
                    p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in s[1]]))
                else:
                    cx, cy, r, start, span = s[1:6]
                    p.drawArc(QRectF(cx - r, cy - r, 2 * r, 2 * r), int(start * 16), int(span * 16))
                continue
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(color))
            if kind == "p":
                p.drawPolygon(QPolygonF([QPointF(x, y) for x, y in s[1]]))
            elif kind == "r":
                p.drawRect(QRectF(s[1], s[2], s[3] - s[1], s[4] - s[2]))
            elif kind == "c":
                p.drawEllipse(QPointF(s[1], s[2]), s[3], s[3])
        p.end()
        return pm

    @classmethod
    def get(cls, name):
        name = name if name in SHAPES else "doc"
        icon = cls._cache.get(name)
        if icon is None:
            icon = QIcon()
            for px in (16, 20, 24, 32, 48, 64, 128, 256):
                icon.addPixmap(cls.pixmap(name, px))
            cls._cache[name] = icon
        return icon


def apply_theme(app):
    import atexit
    import tempfile
    app.setStyle("Fusion")
    pal = QPalette()
    for role, value in ((QPalette.ColorRole.Window, C["body"]), (QPalette.ColorRole.Base, C["body"]),
                        (QPalette.ColorRole.AlternateBase, "#FAFAFA"), (QPalette.ColorRole.Text, C["text"]),
                        (QPalette.ColorRole.WindowText, C["text"]), (QPalette.ColorRole.Button, C["body"]),
                        (QPalette.ColorRole.ButtonText, C["text"]), (QPalette.ColorRole.Highlight, C["select"]),
                        (QPalette.ColorRole.HighlightedText, C["text"]), (QPalette.ColorRole.ToolTipBase, C["menu"]),
                        (QPalette.ColorRole.ToolTipText, C["text"]), (QPalette.ColorRole.PlaceholderText, "#767676"),
                        (QPalette.ColorRole.Link, C["accent"])):
        pal.setColor(role, QColor(value))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText):
        pal.setColor(QPalette.ColorGroup.Disabled, role, QColor(C["disabled"]))
    app.setPalette(pal)
    font = app.font()
    font.setPixelSize(13)
    app.setFont(font)
    img_dir = tempfile.mkdtemp(prefix="paas-explorer-theme-")
    atexit.register(shutil.rmtree, img_dir, True)
    images = {}
    for name, color in (("close", C["text"]), ("chevdown", C["text2"]), ("chevup", C["text2"]),
                        ("chevright", C["text2"]), ("check", C["text"]), ("dot", C["text"])):
        base = os.path.join(img_dir, name)
        Glyphs.pixmap(name, 16, color).save(base + ".png", "PNG")
        Glyphs.pixmap(name, 32, color).save(base + "@2x.png", "PNG")
        images["img_" + name] = (base + ".png").replace("\\", "/")
    css = STYLESHEET
    for key in sorted(images, key=len, reverse=True):
        css = css.replace("@" + key, images[key])
    for key in sorted(C, key=len, reverse=True):
        css = css.replace("@" + key, C[key])
    app.setStyleSheet(css)


def style_menu(menu):
    """Menus aux coins arrondis, comme Windows 11."""
    menu.setWindowFlags(menu.windowFlags() | Qt.WindowType.FramelessWindowHint)
    menu.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
    for action in menu.actions():
        sub = action.menu()
        if sub is not None and sub is not menu:
            style_menu(sub)
    return menu


class FlowLayout(QLayout):
    """Rangée qui passe à la ligne quand la place manque (cases à cocher, boutons) : une fenêtre étroite ou un
    panneau de gauche élargi ne coupent plus rien."""

    def __init__(self, hspacing=12, vspacing=6):
        super().__init__()
        self._items, self._h, self._v = [], hspacing, vspacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientation(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._place(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._place(rect, False)

    def sizeHint(self):
        w = sum(it.sizeHint().width() for it in self._items) + self._h * max(0, len(self._items) - 1)
        h = max([it.sizeHint().height() for it in self._items] or [0])
        return QSize(w, h)

    def minimumSize(self):
        s = QSize(0, 0)
        for it in self._items:
            s = s.expandedTo(it.minimumSize())
        return s

    def _place(self, rect, test):
        x, y, line_h, right = rect.x(), rect.y(), 0, rect.x() + rect.width()
        for it in self._items:
            if it.isEmpty():
                continue
            hint = it.sizeHint()
            if x > rect.x() and x + hint.width() > right:
                x, y, line_h = rect.x(), y + line_h + self._v, 0
            if not test:
                it.setGeometry(QRect(QPoint(x, y), hint))
            x += hint.width() + self._h
            line_h = max(line_h, hint.height())
        return y + line_h - rect.y()


def labeled(text, widget):
    """« Libellé : [champ] » gardés ensemble (pour FlowLayout)."""
    box = QWidget()
    lay = QHBoxLayout(box)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(6)
    lay.addWidget(QLabel(text))
    lay.addWidget(widget)
    return box


FOLDER_ROLE = Qt.ItemDataRole.UserRole + 1          # nom du dossier sur son élément de l'arbre
FAVKEY_ROLE = Qt.ItemDataRole.UserRole + 2          # identité du favori sur son élément de l'arbre
CENTER_MIN_WIDTH = 460                              # zone centrale : largeur minimale
NAV_WIDTH = 290                                     # largeur d'origine du panneau de gauche


class _GripHandle(QSplitterHandle):
    """Poignée large (facile à attraper au pavé tactile) qui ne montre qu'un trait fin ; bleue au survol."""

    def __init__(self, orientation, parent):
        super().__init__(orientation, parent)
        self._hot = self._down = False
        self.setToolTip("Glisser pour changer la largeur · double-clic : largeur d'origine")

    def enterEvent(self, ev):
        self._hot = True
        self.update()
        super().enterEvent(ev)

    def leaveEvent(self, ev):
        self._hot = False
        self.update()
        super().leaveEvent(ev)

    def mousePressEvent(self, ev):
        self._down = True
        self.update()
        super().mousePressEvent(ev)

    def mouseReleaseEvent(self, ev):
        self._down = False
        self.update()
        super().mouseReleaseEvent(ev)

    def mouseDoubleClickEvent(self, ev):
        sp = self.splitter()
        if callable(getattr(sp, "on_reset", None)):
            sp.on_reset(sp.indexOf(self))

    def paintEvent(self, ev):
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(C["body"]))
        x = self.width() // 2
        if self._hot or self._down:
            p.fillRect(x - 1, 0, 3, self.height(), QColor(C["selhover"]))
        else:
            p.fillRect(x, 0, 1, self.height(), QColor(C["line"]))
        p.end()


class GripSplitter(QSplitter):
    """Séparateur de la fenêtre principale : poignées larges de 7 px (voir _GripHandle)."""

    on_reset = None

    def createHandle(self):
        return _GripHandle(self.orientation(), self)


def popup(menu, global_pos):
    style_menu(menu)
    menu.exec(global_pos)
    menu.deleteLater()


def copy_text(text):
    QGuiApplication.clipboard().setText(text or "")


def drop_layout_items(layout):
    """Vide une mise en page : les widgets sont cachés tout de suite, puis libérés."""
    while layout.count():
        it = layout.takeAt(0)
        w = it.widget()
        if w is not None:
            w.hide()
            w.deleteLater()
        elif it.layout() is not None:
            drop_layout_items(it.layout())


def tool_row():
    """Bandeau d'outils en haut d'un onglet (YAML, logs…)."""
    bar = QFrame()
    bar.setObjectName("toolrow")
    lay = QHBoxLayout(bar)
    lay.setContentsMargins(8, 5, 8, 5)
    lay.setSpacing(6)
    return bar, lay


def tool_button(text, icon=None, slot=None, tip=""):
    b = QToolButton()
    b.setText(text)
    if icon:
        b.setIcon(Glyphs.get(icon))
        b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon if text
                             else Qt.ToolButtonStyle.ToolButtonIconOnly)
    if tip:
        b.setToolTip(tip)
    if slot:
        b.clicked.connect(lambda _c=False: slot())
    return b


def save_text_dialog(parent, default_name, text):
    path, _flt = QFileDialog.getSaveFileName(parent, "Enregistrer sous", os.path.join(os.path.expanduser("~"),
                                                                                       default_name))
    if not path:
        return None
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


# ======================================================================================
# Vue « Détails » (liste triable et filtrable, icônes d'état)
# ======================================================================================

def _num(v):
    m = re.match(r"^(\d+)(?:/(\d+))?$", str(v))
    return int(m.group(1)) if m else str(v)


def object_rows(res, items):
    rows = []
    for o in items:
        md = o.get("metadata", {})
        extra, level = row_for(res, o)
        ts = md.get("creationTimestamp")
        if res["key"] == "events":
            ts = o.get("lastTimestamp") or o.get("eventTime") or ts
        values = [md.get("name", "")] + extra + [age(ts)]
        sort = [md.get("name", "")] + [_num(v) for v in extra] + [age_seconds(ts)]
        ns = md.get("namespace", "")
        rows.append({"id": f"{ns}/{md.get('name', '')}/{md.get('uid', '')}", "values": values, "sort": sort,
                     "icon": level if res["key"] in ("pods", "nodes") or level in ("err", "warn")
                     else res.get("icon", "doc"),
                     "level": level, "obj": o, "res": res})
    return rows


class ListView(QWidget):
    """Liste façon Explorateur : colonnes triables, filtre, icônes d'état."""
    selection_changed = Signal()
    activated = Signal()
    menu_requested = Signal(QPoint)
    counts_changed = Signal()
    view_moved = Signal()                  # défilement ou redimensionnement : d'autres lignes sont visibles

    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.tree = QTreeWidget()
        self.tree.setObjectName("list")
        self.tree.verticalScrollBar().valueChanged.connect(lambda _v: self.view_moved.emit())
        self.tree.setRootIsDecorated(False)
        self.tree.setUniformRowHeights(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setIconSize(QSize(16, 16))
        self.tree.setAllColumnsShowFocus(True)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(lambda pos: self.menu_requested.emit(
            self.tree.viewport().mapToGlobal(pos)))
        self.tree.itemSelectionChanged.connect(self._on_sel)
        self.tree.itemDoubleClicked.connect(lambda *_a: self.activated.emit())
        enter = QAction(self.tree)
        enter.setShortcuts([QKeySequence(Qt.Key.Key_Return), QKeySequence(Qt.Key.Key_Enter)])
        enter.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        enter.triggered.connect(lambda: self.activated.emit())
        self.tree.addAction(enter)
        hdr = self.tree.header()
        hdr.setSectionsClickable(True)
        hdr.setSortIndicatorShown(True)
        hdr.setHighlightSections(False)
        hdr.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hdr.sectionClicked.connect(self.sort_by)
        lay.addWidget(self.tree)
        self.empty = QLabel("", self.tree.viewport())
        self.empty.setObjectName("hint")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.hide()
        self.rows, self.by_id, self.items = [], {}, {}
        self.columns = []
        self.sort_col, self.sort_rev = 0, False
        self.filter_text = ""
        self._filling = False

    def configure_columns(self, columns):
        """columns : [(titre, largeur, ancre)] — la 1re colonne porte l'icône et le nom."""
        if [c[0] for c in columns] == [c[0] for c in self.columns]:
            return
        self.columns = columns
        self.sort_col, self.sort_rev = 0, False
        self.tree.clear()
        self.tree.setColumnCount(len(columns))
        self.tree.setHeaderLabels([c[0] for c in columns])
        hdr = self.tree.header()
        hdr.setStretchLastSection(True)
        for i, (_t, w, anchor) in enumerate(columns):
            hdr.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
            self.tree.setColumnWidth(i, w)
            self.tree.headerItem().setTextAlignment(i, (Qt.AlignmentFlag.AlignRight if anchor == "e" else
                                                        Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter)

    def set_rows(self, rows, empty_text="Ce dossier est vide."):
        """rows : [{'id','values':[...], 'icon', 'level', 'obj', 'sort':[...]}]"""
        self.rows = rows
        self.by_id = {r["id"]: r for r in rows}
        self.empty.setText(empty_text)
        self._refill()

    def _key(self, r):
        vals = r.get("sort") or r["values"]
        v = vals[self.sort_col] if self.sort_col < len(vals) else ""
        return (0, v, "") if isinstance(v, (int, float)) else (1, 0, str(v).lower())

    def _refill(self):
        sel = {r["id"] for r in self.selected()}
        q = self.filter_text.lower()
        rows = [r for r in self.rows if not q or any(q in str(v).lower() for v in r["values"])]
        rows.sort(key=self._key, reverse=self.sort_rev)
        self._filling = True
        self.tree.setUpdatesEnabled(False)
        try:
            self.tree.clear()
            self.items = {}
            right = [i for i, c in enumerate(self.columns) if c[2] == "e"]
            for r in rows:
                it = QTreeWidgetItem([str(v) for v in r["values"]])
                it.setIcon(0, Icons.get(r.get("icon") or "doc"))
                it.setData(0, Qt.ItemDataRole.UserRole, r["id"])
                color = LEVEL_COLOR.get(r.get("level") or "ok")
                for i in range(len(r["values"])):
                    if color:
                        it.setForeground(i, QBrush(QColor(color)))
                    if i in right:
                        it.setTextAlignment(i, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.items[r["id"]] = it
                self.tree.addTopLevelItem(it)
            for rid in sel:
                if rid in self.items:
                    self.items[rid].setSelected(True)
        finally:
            self.tree.setUpdatesEnabled(True)
            self._filling = False
        self.tree.header().setSortIndicator(self.sort_col, Qt.SortOrder.DescendingOrder if self.sort_rev
                                            else Qt.SortOrder.AscendingOrder)
        self.empty.setVisible(not rows)
        if not rows:
            self.empty.setGeometry(0, 40, self.tree.viewport().width(), 60)
        self.counts_changed.emit()
        self.selection_changed.emit()

    def resizeEvent(self, ev):
        super().resizeEvent(ev)
        self.empty.setGeometry(0, 40, self.tree.viewport().width(), 60)
        self.view_moved.emit()

    def visible_ids(self):
        """Identifiants des lignes visibles à l'écran (pour ne compter que ce que l'on voit)."""
        vp = self.tree.viewport().rect()
        out = []
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            r = self.tree.visualItemRect(it)
            if r.isValid() and r.intersects(vp):
                out.append(it.data(0, Qt.ItemDataRole.UserRole))
        return out

    def update_row(self, row):
        it = self.items.get(row["id"])
        if it is None:
            return
        color = LEVEL_COLOR.get(row.get("level") or "ok")
        if row.get("icon"):
            it.setIcon(0, Icons.get(row["icon"]))
        for i, v in enumerate(row["values"]):
            it.setText(i, str(v))
            it.setForeground(i, QBrush(QColor(color or C["text"])))

    def _on_sel(self):
        if not self._filling:
            self.selection_changed.emit()
            self.counts_changed.emit()

    def sort_by(self, i):
        if self.sort_col == i:
            self.sort_rev = not self.sort_rev
        else:
            self.sort_col, self.sort_rev = i, False
        self._refill()

    def set_filter(self, text):
        self.filter_text = text
        self._refill()

    def selected(self):
        out = []
        for it in self.tree.selectedItems():
            r = self.by_id.get(it.data(0, Qt.ItemDataRole.UserRole))
            if r:
                out.append(r)
        return out

    def select_id(self, rid):
        it = self.items.get(rid)
        if it is not None:
            self.tree.clearSelection()
            it.setSelected(True)
            self.tree.setCurrentItem(it)

    def visible_count(self):
        return self.tree.topLevelItemCount()


# ======================================================================================
# Vue d'ensemble d'un namespace (tableau de bord dessiné, infobulles au survol)
# ======================================================================================

VIZ = {
    "surface": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e7e7e7", "border": "#e5e5e5",
    "series": ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"],
    "good": "#0aac23", "warning": "#fbb315", "serious": "#f18a59", "critical": "#dc3c3d", "neutral": "#a6a6a6",
}
STATUS_LABELS = [("good", "En cours"), ("warning", "En attente"), ("critical", "En erreur"), ("neutral", "Terminés")]


class _Draw:
    """Petite surface de dessin : dessine si un QPainter est fourni, sinon ne fait que mesurer
    (la même fonction sert à calculer la hauteur puis à peindre)."""

    def __init__(self, p, fonts):
        self.p = p
        self.fonts = fonts
        self.hits = []
        self._fm = {}

    def measure(self, font, text):
        fm = self._fm.get(font)
        if fm is None:
            fm = self._fm[font] = QFontMetricsF(self.fonts[font])
        return fm.horizontalAdvance(tr(str(text)))          # mesuré dans la langue où il sera écrit

    def rect(self, x0, y0, x1, y1, fill, outline=None, radius=0):
        if not self.p:
            return
        self.p.setPen(QPen(QColor(outline), 1) if outline else Qt.PenStyle.NoPen)
        self.p.setBrush(QColor(fill) if fill else Qt.BrushStyle.NoBrush)
        r = QRectF(x0, y0, max(0.5, x1 - x0), max(0.5, y1 - y0))
        if radius:
            self.p.drawRoundedRect(r, radius, radius)
        else:
            self.p.drawRect(r)

    def ellipse(self, x0, y0, x1, y1, fill):
        if self.p:
            self.p.setPen(Qt.PenStyle.NoPen)
            self.p.setBrush(QColor(fill))
            self.p.drawEllipse(QRectF(x0, y0, x1 - x0, y1 - y0))

    def line(self, x0, y0, x1, y1, color):
        if self.p:
            self.p.setPen(QPen(QColor(color), 1))
            self.p.drawLine(QPointF(x0, y0), QPointF(x1, y1))

    def text(self, x, y, text, color, font, anchor="nw", max_w=None):
        if not self.p:
            return
        f = self.fonts[font]
        fm = QFontMetricsF(f)
        text = tr(str(text))                  # traduit avant d'être raccourci (sinon « Rendable sans… » resterait)
        if max_w is not None:
            text = fm.elidedText(str(text), Qt.TextElideMode.ElideRight, max(10.0, max_w))
        w, h = fm.horizontalAdvance(str(text)), fm.height()
        if anchor in ("w", "e", "center"):
            y -= h / 2
        if anchor == "e":
            x -= w
        elif anchor == "center":
            x -= w / 2
        self.p.setFont(f)
        self.p.setPen(QColor(color))
        self.p.drawText(QPointF(x, y + fm.ascent()), str(text))

    def hit(self, x0, y0, x1, y1, tip, action=None):
        self.hits.append((QRectF(x0, y0, x1 - x0, y1 - y0), tip, action))


def bar_end(d, x0, y0, x1, y1, color, r=4):
    """Barre horizontale à extrémité arrondie (ancrée à gauche)."""
    if x1 - x0 < 2 * r:
        d.rect(x0, y0, max(x1, x0 + 1), y1, color)
        return
    d.rect(x0, y0, x1 - r, y1, color)
    d.rect(x1 - 2 * r, y0, x1, y1, color, radius=r)


def card(d, x, y, w, h, title, subtitle=""):
    d.rect(x, y, x + w, y + h, VIZ["surface"], VIZ["border"], radius=6)
    d.text(x + 16, y + 14, title, VIZ["ink"], "title")
    if subtitle:
        d.text(x + 16, y + 38, subtitle, VIZ["ink2"], "small")


def stat_tile(d, x, y, w, h, label, value, sub="", level=None):
    d.rect(x, y, x + w, y + h, VIZ["surface"], VIZ["border"], radius=6)
    d.text(x + 16, y + 12, label, VIZ["ink2"], "small")
    d.text(x + 16, y + 30, str(value), VIZ["ink"], "hero")
    if sub:
        if level:
            d.ellipse(x + 16, y + h - 24, x + 26, y + h - 14, VIZ[level])
        d.text(x + (32 if level else 16), y + h - 19, sub, VIZ["ink2"], "small", "w",
               max_w=w - (48 if level else 32))


def hbar_chart(d, x, y, w, items, fmt=str, color=None, label_w=None, bar_h=14, gap=10, unit=""):
    """items : [(libellé, valeur, info_infobulle)] — une seule série, triée par l'appelant."""
    color = color or VIZ["series"][0]
    if not items:
        d.text(x, y + 6, "Aucune donnée", VIZ["ink2"], "small")
        return y + 30
    label_w = label_w or min(220, max(d.measure("small", lbl) for lbl, _, _ in items) + 12)
    plot_w = max(40, w - label_w - 70)
    vmax = max(v for _, v, _ in items) or 1
    cy = y
    for lbl, v, info in items:
        short = lbl if len(lbl) <= 34 else lbl[:32] + "…"
        d.text(x + label_w - 10, cy + bar_h / 2, short, VIZ["ink2"], "small", "e")
        d.line(x + label_w, cy - gap / 2 + 1, x + label_w, cy + bar_h + gap / 2 - 1, VIZ["grid"])
        bw = plot_w * (v / vmax)
        bar_end(d, x + label_w, cy, x + label_w + max(bw, 2), cy + bar_h, color)
        d.hit(x, cy - gap / 2, x + w, cy + bar_h + gap / 2, info or f"{lbl} : {fmt(v)}{unit}")
        d.text(x + label_w + bw + 8, cy + bar_h / 2, fmt(v) + unit, VIZ["ink"], "small", "w")
        cy += bar_h + gap
    return cy


def status_bar(d, x, y, w, counts, total_label="pods"):
    """Barre segmentée des états (couleurs d'état + libellé dans la légende)."""
    total = sum(counts.values())
    h = 22
    if not total:
        d.text(x, y, f"Aucun {total_label}", VIZ["ink2"], "small")
        return y + 30
    cx = x
    order = [k for k, _ in STATUS_LABELS if counts.get(k)]
    labels = dict(STATUS_LABELS)
    for i, key in enumerate(order):
        n = counts[key]
        seg = w * n / total
        x1 = cx + seg - (2 if i < len(order) - 1 else 0)
        d.rect(cx, y, max(x1, cx + 1), y + h, VIZ[key])
        d.hit(cx, y, max(x1, cx + 1), y + h, f"{labels[key]} : {n} {total_label} ({n * 100 // total} %)")
        if seg > 36:
            d.text(cx + seg / 2, y + h / 2, str(n), "#0b0b0b" if key == "warning" else "#ffffff", "small_bold",
                   "center")
        cx += seg
    ly, lx = y + h + 14, x
    for key in order:
        label = f"{labels[key]} ({counts[key]})"
        d.ellipse(lx, ly - 5, lx + 10, ly + 5, VIZ[key])
        d.text(lx + 15, ly, label, VIZ["ink2"], "small", "w")
        lx += 30 + d.measure("small", label)
    return ly + 18


def progress_rows(d, x, y, w, rows, bar_h=10, gap=16):
    """rows : [(libellé, prêts, voulus)] — barre de complétude + « prêts/voulus » + état."""
    label_w = min(220, max([d.measure("small", r[0]) for r in rows] + [60]) + 12)
    plot_w = max(40, w - label_w - 70)
    cy = y
    for lbl, ready, want in rows:
        level = "neutral" if want == 0 else ("good" if ready >= want else ("critical" if ready == 0 else "warning"))
        d.text(x + label_w - 10, cy + bar_h / 2, lbl, VIZ["ink2"], "small", "e")
        d.rect(x + label_w, cy, x + label_w + plot_w, cy + bar_h, "#f0f0f0", radius=3)
        frac = (ready / want) if want else 0
        if frac > 0:
            bar_end(d, x + label_w, cy, x + label_w + plot_w * min(frac, 1), cy + bar_h, VIZ[level], r=3)
        state = {"good": "opérationnel", "warning": "dégradé", "critical": "indisponible",
                 "neutral": "arrêté (0 réplica)"}[level]
        d.hit(x, cy - 4, x + w, cy + bar_h + 4, f"{lbl} : {ready}/{want} réplicas prêts — {state}")
        d.ellipse(x + label_w + plot_w + 8, cy, x + label_w + plot_w + 8 + bar_h, cy + bar_h, VIZ[level])
        d.text(x + label_w + plot_w + 24, cy + bar_h / 2, f"{ready}/{want}", VIZ["ink"], "small", "w")
        cy += bar_h + gap
    return cy


class _OverviewCanvas(QWidget):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.setMouseTracking(True)
        self.hits = []
        self.fonts = {"title": ui_font(15, True), "small": ui_font(12), "small_bold": ui_font(12, True),
                      "hero": ui_font(28, True), "h1": ui_font(20, True)}

    def relayout(self):
        d = _Draw(None, self.fonts)
        h = self.owner.draw(d, max(640, self.width()))
        self.hits = d.hits
        self.setMinimumHeight(int(h))
        self.update()

    def resizeEvent(self, ev):
        super().resizeEvent(ev)
        if ev.size().width() != ev.oldSize().width():
            self.relayout()

    def paintEvent(self, ev):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(C["page"]))
        d = _Draw(p, self.fonts)
        self.owner.draw(d, max(640, self.width()))
        self.hits = d.hits
        p.end()

    def _hit(self, pos):
        for rect, tip, action in reversed(self.hits):
            if rect.contains(QPointF(pos)):
                return tip, action
        return None, None

    def mouseMoveEvent(self, ev):
        tip, action = self._hit(ev.position())
        if tip:
            QToolTip.showText(ev.globalPosition().toPoint(), tip, self)
        else:
            QToolTip.hideText()
        self.setCursor(Qt.CursorShape.PointingHandCursor if action else Qt.CursorShape.ArrowCursor)

    def mouseDoubleClickEvent(self, ev):
        _tip, action = self._hit(ev.position())
        if action:
            action()



class LinksBar(QFrame):
    """Liens du dossier d'application de ce que l'on regarde : un bouton par lien, avec l'icône de son type."""

    def __init__(self, on_open):
        super().__init__()
        self.setObjectName("linksBar")
        self.on_open = on_open
        self.lay = QHBoxLayout(self)
        self.lay.setContentsMargins(12, 4, 12, 4)
        self.lay.setSpacing(4)
        self.folder = ""
        self.hide()

    def show_links(self, folder, links):
        drop_layout_items(self.lay)
        self.folder = folder
        if not links:
            self.hide()
            return
        lab = QLabel(f"Liens de « {folder} » :")
        lab.setObjectName("ovSub")
        self.lay.addWidget(lab)
        for ln in links:
            kind = link_type(ln)
            b = QToolButton()
            b.setObjectName("linkBtn")
            b.setIcon(Icons.get(LINK_TYPE[kind][1]))
            b.setText(ln.get("name") or LINK_TYPE[kind][0])
            b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            b.setAutoRaise(True)
            b.setToolTip(f"{LINK_TYPE[kind][0]}\n{ln.get('url', '')}")
            b.clicked.connect(lambda _c=False, ln=ln: self.on_open(ln))
            self.lay.addWidget(b)
        self.lay.addStretch(1)
        self.show()


def _alpha(hex_color, a):
    """« #RRGGBB » + opacité (0–1) -> couleur Qt « #AARRGGBB »."""
    return f"#{int(a * 255):02x}{hex_color.lstrip('#')}"


GREEN_SERIES = {"reserved": VIZ["series"][0], "usage": VIZ["series"][1]}


def bullet_row(d, x, y, w, r):
    """Une ligne du quota en « bullet chart » : piste = commandé ; barre = réservé ; barre fine = consommé ;
    trait = nécessaire (calculé) ; zone verte = rendable sans risque ; zone rouge = ce qui manque."""
    res = r["res"]
    f = (lambda v: _fmt_qty(res, v))
    label_w, right_w = 150, 190
    px, pw = x + label_w, max(80, w - label_w - right_w)
    vals = [v for v in (r["hard"], r["need"], r["used"], r["usage"]) if v]
    vmax = max(vals or [1]) * 1.04
    sx = (lambda v: px + pw * min(v, vmax) / vmax)
    track_h, bar_h, use_h = 26, 14, 6
    cy = y + 18                                       # place pour l'étiquette « nécessaire »
    d.text(x, cy + track_h / 2, r["label"], VIZ["ink"], "small_bold", "w", max_w=label_w - 10)
    if r["hard"]:
        d.rect(px, cy, sx(r["hard"]), cy + track_h, VIZ["grid"], radius=4)
        if r.get("gain"):
            d.rect(sx(r["proposed"]), cy, sx(r["hard"]), cy + track_h, _alpha(VIZ["good"], 0.22), radius=4)
            d.rect(sx(r["proposed"]), cy + track_h - 3, sx(r["hard"]), cy + track_h, VIZ["good"])
        elif r["need"] > r["hard"]:
            d.rect(sx(r["hard"]), cy, sx(r["need"]), cy + track_h, _alpha(VIZ["critical"], 0.22), radius=4)
            d.rect(sx(r["hard"]), cy + track_h - 3, sx(r["need"]), cy + track_h, VIZ["critical"])
    else:
        d.line(px, cy + track_h, px + pw, cy + track_h, VIZ["grid"])
    by = cy + (track_h - bar_h) / 2
    if r["used"]:
        bar_end(d, px, by, max(px + 2, sx(r["used"])), by + bar_h, GREEN_SERIES["reserved"])
    if r["usage"]:
        uy = cy + (track_h - use_h) / 2
        ux = max(px + 2, sx(r["usage"]))
        d.rect(px - 1, uy - 2, ux + 2, uy + use_h + 2, VIZ["surface"], radius=4)   # anneau de 2 px (surface)
        bar_end(d, px, uy, ux, uy + use_h, GREEN_SERIES["usage"], r=3)
    nx = sx(r["need"])
    d.rect(nx - 1, cy - 5, nx + 1, cy + track_h + 5, VIZ["ink"])          # trait du besoin calculé
    lab = f"nécessaire {f(r['need'])}"
    lw = d.measure("small", lab)
    lx = min(max(px, nx - lw / 2), px + pw - lw)
    d.text(lx, cy - 20, lab, VIZ["ink"], "small")
    # à droite : le commandé et le constat
    rx = px + pw + 14
    if r["hard"]:
        d.text(rx, cy + 4, f"commandé {f(r['hard'])}", VIZ["ink"], "small")
    else:
        d.text(rx, cy + 4, "pas de quota", VIZ["ink2"], "small")
    if r.get("gain"):
        d.ellipse(rx, cy + 24, rx + 8, cy + 32, VIZ["good"])
        d.text(rx + 13, cy + 28, f"rendable {f(r['gain'])}", VIZ["ink"], "small", "w", max_w=right_w - 20)
    elif r["hard"] and r["need"] > r["hard"]:
        d.ellipse(rx, cy + 24, rx + 8, cy + 32, VIZ["critical"])
        d.text(rx + 13, cy + 28, f"manque {f(r['need'] - r['hard'])}", VIZ["ink"], "small", "w", max_w=right_w - 20)
    tip = (f"{r['label']}\nCommandé (quota) : {f(r['hard']) if r['hard'] else '—'}\n"
           f"Nécessaire (calculé, marge comprise) : {f(r['need'])}\n"
           f"Réservé par les pods : {f(r['used']) if r['used'] is not None else '—'}\n"
           f"Consommé en ce moment : {f(r['usage']) if r['usage'] is not None else '—'}\n{r['verdict']}" +
           (f" (proposé : {_k8s_qty(res, r['proposed'])})" if r.get("proposed") is not None else ""))
    d.hit(x, y, x + w, cy + track_h + 8, tip)
    return cy + track_h + 22


def green_legend(d, x, y, w):
    items = [("track", "Commandé (quota)"), ("reserved", "Réservé"), ("usage", "Consommé (maintenant)"),
             ("need", "Nécessaire (calculé)"), ("good", "Rendable sans risque"), ("critical", "Manquant")]
    cx = x
    for key, label in items:
        if key == "track":
            d.rect(cx, y + 3, cx + 18, y + 13, VIZ["grid"], radius=3)
        elif key in GREEN_SERIES:
            h = 10 if key == "reserved" else 5
            d.rect(cx, y + 8 - h / 2, cx + 18, y + 8 + h / 2, GREEN_SERIES[key], radius=2)
        elif key == "need":
            d.rect(cx + 8, y, cx + 10, y + 16, VIZ["ink"])
        else:
            d.rect(cx, y + 3, cx + 18, y + 13, _alpha(VIZ[key], 0.22), radius=3)
            d.rect(cx, y + 11, cx + 18, y + 13, VIZ[key])
        d.text(cx + 24, y + 8, label, VIZ["ink2"], "small", "w")
        cx += 24 + d.measure("small", label) + 18
        if cx > x + w - 120:
            break
    return y + 26


class GreenOpsView(QScrollArea):
    """GreenOps d'un namespace : graphiques (commandé / nécessaire / réservé / consommé, besoin par appli),
    puis les tableaux avec les valeurs exactes."""

    def __init__(self, on_copy):
        super().__init__()
        self.on_copy = on_copy
        self.report = None
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        page = QWidget()
        page.setObjectName("gPage")
        page.setStyleSheet(f"QWidget#gPage {{ background: {C['page']}; }}")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 14, 20, 16)
        lay.setSpacing(6)
        head = QHBoxLayout()
        self.title = QLabel("")
        self.title.setObjectName("ovTitle")
        self.copy_btn = QPushButton("Copier pour la demande Terraform")
        self.copy_btn.setToolTip("Texte prêt à coller : valeurs actuelles et proposées du quota, avec le détail du calcul.")
        self.copy_btn.clicked.connect(lambda: self.on_copy())
        head.addWidget(self.title)
        head.addStretch(1)
        head.addWidget(self.copy_btn)
        lay.addLayout(head)
        self.summary = QLabel("")
        self.summary.setObjectName("findTitle")
        self.summary.setWordWrap(True)
        lay.addWidget(self.summary)
        self.notes = QLabel("")
        self.notes.setObjectName("ovSub")
        self.notes.setWordWrap(True)
        lay.addWidget(self.notes)
        self.canvas = _OverviewCanvas(self)
        lay.addWidget(self.canvas)
        self.pistes = QLabel("")
        self.pistes.setObjectName("ovSub")
        self.pistes.setWordWrap(True)
        lay.addWidget(self.pistes)
        t1 = QLabel("Valeurs exactes")
        t1.setObjectName("healthTitle")
        lay.addWidget(t1)
        self.dims = ListView()
        self.dims.configure_columns([("Ressource", 170, "w"), ("Commandé", 120, "e"), ("Nécessaire", 120, "e"),
                                     ("Réservé", 110, "e"), ("Consommé", 110, "e"), ("Constat", 520, "w")])
        lay.addWidget(self.dims)
        self.loads = ListView()
        self.loads.configure_columns([("Appli", 230, "w"), ("Pods au maximum", 150, "w"),
                                      ("+ pendant sa mise à jour", 170, "e"), ("CPU / pod", 100, "e"),
                                      ("Mémoire / pod", 120, "e"), ("Total CPU", 100, "e"), ("Total mémoire", 120, "e")])
        lay.addWidget(self.loads)
        self.setWidget(page)

    # ---- graphiques
    def draw(self, d, W):
        rep_ = self.report
        if not rep_:
            return 40
        y = 6
        card_h = 0
        rows = [r for r in rep_["rows"] if r["dim"] in ("cpu", "mem", "count") and (r["hard"] or r["need"])]
        card_h = 92 + 66 * len(rows)
        card(d, 0, y, W, card_h, "Commandé, nécessaire, réservé, consommé",
             "Une ligne par ressource du quota ; survole une ligne pour toutes les valeurs.")
        ly = green_legend(d, 16, y + 58, W - 32)
        cy = ly + 4
        for r in rows:
            cy = bullet_row(d, 16, cy, W - 32, r)
        y += card_h + 16
        loads = rep_["workloads"]
        if loads:
            colw = (W - 16) / 2
            mem = sorted(((f"{w['name']}", w["mem"] * w["pods"], f"{w['kind']} {w['name']} : {w['pods']} pod(s) × "
                           f"{_fmt_qty('requests.memory', w['mem'])}") for w in loads), key=lambda i: -i[1])[:8]
            cpu = sorted(((f"{w['name']}", w["cpu"] * w["pods"], f"{w['kind']} {w['name']} : {w['pods']} pod(s) × "
                           f"{_fmt_qty('requests.cpu', w['cpu'])}") for w in loads), key=lambda i: -i[1])[:8]
            h = 70 + max(len(mem), 1) * 24 + 10
            card(d, 0, y, colw, h, "Mémoire nécessaire par appli", "pods au maximum × réservation par pod")
            hbar_chart(d, 16, y + 68, colw - 32, mem, lambda v: _fmt_qty("requests.memory", v),
                       color=GREEN_SERIES["reserved"])
            card(d, colw + 16, y, colw, h, "CPU nécessaire par appli", "pods au maximum × réservation par pod")
            hbar_chart(d, colw + 32, y + 68, colw - 32, cpu, lambda v: _fmt_qty("requests.cpu", v),
                       color=GREEN_SERIES["reserved"])
            y += h
        return y + 6

    def show_data(self, ns, report):
        self.report = report
        self.title.setText(f"GreenOps — {ns}")
        rows = []
        for i, r in enumerate(report["rows"]):
            f = (lambda v, r=r: "—" if v is None else _fmt_qty(r["res"], v))
            verdict = r["verdict"]
            if r.get("proposed") is not None:
                verdict += f" (proposé : {_k8s_qty(r['res'], r['proposed'])})"
            rows.append({"id": f"g{i}", "icon": {"err": "err", "off": "off"}.get(r["level"], "ok"),
                         "level": "warn" if r["gain"] else r["level"],
                         "values": [r["label"], f(r["hard"]), f(r["need"]), f(r["used"]), f(r["usage"]), verdict],
                         "sort": [r["label"], r["hard"] or 0, r["need"], r["used"] or 0, r["usage"] or 0, verdict]})
        self.dims.set_rows(rows, "Rien à calculer : aucune appli dans ce namespace.")
        self.dims.setFixedHeight(44 + 28 * max(3, len(rows)))
        loads = []
        for i, w in enumerate(report["workloads"]):
            loads.append({"id": f"w{i}", "icon": "deploy", "level": "ok",
                          "values": [f"{w['kind']} {w['name']}", f"{w['pods']} ({w['source']})", w["surge"] or "—",
                                     _fmt_qty("requests.cpu", w["cpu"]), _fmt_qty("requests.memory", w["mem"]),
                                     _fmt_qty("requests.cpu", w["cpu"] * w["pods"]),
                                     _fmt_qty("requests.memory", w["mem"] * w["pods"])],
                          "sort": [w["name"], w["pods"], w["surge"], w["cpu"], w["mem"], w["cpu"] * w["pods"],
                                   w["mem"] * w["pods"]]})
        self.loads.set_rows(loads, "Aucune appli.")
        self.loads.setFixedHeight(44 + 28 * max(2, min(len(loads), 15)))
        pistes = [f"{r['label']} : {r['piste']}" for r in report["rows"] if r.get("piste")]
        self.pistes.setText("Pistes (à vérifier) — " + " · ".join(pistes) if pistes else "")
        self.pistes.setVisible(bool(pistes))
        gains = [f"{_fmt_qty(r['res'], r['gain'])} de {r['label']}" for r in report["rows"] if r["gain"]]
        short = [f"{r['label']} ({r['verdict'].split(': ', 1)[-1]})" for r in report["rows"] if r["level"] == "err"]
        parts = []
        if gains:
            parts.append("Rendable sans risque : " + ", ".join(gains) + ".")
        if short:
            parts.append("Quota trop bas : " + ", ".join(short) + ".")
        if not report["has_quota"]:
            parts.append("Pas de quota lisible sur ce namespace : seul le besoin est calculé.")
        self.summary.setText(" ".join(parts) or "Le quota correspond au besoin calculé.")
        self.notes.setText(" ".join([f"Besoin = pods au maximum (autoscaling sinon réplicas) + place pour mettre à "
                                     "jour la plus grosse appli + cronjobs + volumes, jamais moins que ce qui est "
                                     f"réservé aujourd'hui, avec {report['margin']:.0%} de marge. La consommation est "
                                     "une photo du moment."] + report["notes"]))
        self.copy_btn.setEnabled(any(r.get("proposed") is not None for r in report["rows"]))
        self.canvas.relayout()


class ReviewView(QWidget):
    """Revue avant mise en prod : règles vérifiées sur la définition des objets, désactivables une par une."""
    LEVEL = {"err": ("À corriger", "err"), "warn": ("À vérifier", "warn"), "info": ("Conseil", "off")}

    def __init__(self, on_console, on_rule):
        super().__init__()
        self.on_console, self.on_rule = on_console, on_rule
        self.findings, self.rules = [], {}
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 0)
        lay.setSpacing(6)
        self.title = QLabel("")
        self.title.setObjectName("healthTitle")
        self.env = QLabel("")
        self.env.setObjectName("ovSub")
        self.env.setWordWrap(True)
        lay.addWidget(self.title)
        lay.addWidget(self.env)
        row = FlowLayout(12, 4)
        row.addWidget(QLabel("Règles :"))
        self.boxes = {}
        for rule, label in REVIEW_RULES:
            b = QCheckBox(label)
            b.toggled.connect(lambda on, r=rule: self._toggle(r, on))
            self.boxes[rule] = b
            row.addWidget(b)
        lay.addLayout(row)
        self.summary = QLabel("")
        self.summary.setWordWrap(True)
        lay.addWidget(self.summary)
        self.list = ListView()
        self.list.configure_columns([("Niveau", 100, "w"), ("Règle", 250, "w"), ("Objet", 230, "w"),
                                     ("Détail", 560, "w")])
        self.list.activated.connect(self._open)
        lay.addWidget(self.list, 1)

    def show_data(self, ns, env, findings, rules):
        self.findings, self.rules = findings, dict(rules)
        self.title.setText(f"Revue avant mise en prod — {ns}")
        self.env.setText(f"Environnement : {env} (indiqué sur le favori)" if env else
                         "Environnement non indiqué : considéré comme de la prod (clic droit sur le favori "
                         "› Environnement pour le changer).")
        for rule, b in self.boxes.items():
            b.blockSignals(True)
            b.setChecked(self.rules.get(rule, True))
            b.blockSignals(False)
        self._render()

    def _toggle(self, rule, on):
        self.rules[rule] = on
        self.on_rule(rule, on)
        self._render()

    def _render(self):
        shown = [f for f in self.findings if self.rules.get(f["rule"], True)]
        rows = []
        for i, f in enumerate(shown):
            text, icon = self.LEVEL[f["level"]]
            rows.append({"id": f"r{i}", "values": [text, REVIEW_LABEL[f["rule"]], f"{f['kind']} {f['name']}",
                                                   f["detail"]],
                         "sort": [{"err": 0, "warn": 1, "info": 2}[f["level"]], REVIEW_LABEL[f["rule"]],
                                  f"{f['kind']} {f['name']}", f["detail"]],
                         "icon": icon, "level": icon, "finding": f})
        self.list.set_rows(rows, "Rien à signaler pour les règles actives.")
        n = {k: sum(1 for f in shown if f["level"] == k) for k in self.LEVEL}
        self.summary.setText("Tout est conforme aux règles actives." if not shown else
                             " · ".join(x for x in (f"{n['err']} à corriger" if n["err"] else "",
                                                    f"{n['warn']} à vérifier" if n["warn"] else "",
                                                    f"{n['info']} conseil{'s' if n['info'] > 1 else ''}"
                                                    if n["info"] else "") if x) +
                             "   (double-clic : ouvrir l'objet dans la console OpenShift pour corriger)")

    def _open(self):
        sel = self.list.selected()
        if sel:
            self.on_console(sel[0]["finding"])


class ChangesView(QWidget):
    """« Qu'est-ce qui a changé ? » : chronologie du namespace, et photos à comparer avec l'état actuel."""
    PERIODS = [("Dernières 24 h", 86400), ("7 derniers jours", 7 * 86400), ("30 derniers jours", 30 * 86400),
               ("Tout", 0)]

    def __init__(self, on_console, on_snapshot, on_compare, on_delete=None):
        super().__init__()
        self.on_console, self.on_snapshot, self.on_compare = on_console, on_snapshot, on_compare
        self.on_delete = on_delete or (lambda path, label: None)
        self.timeline = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 0)
        lay.setSpacing(6)
        self.title = QLabel("")
        self.title.setObjectName("healthTitle")
        lay.addWidget(self.title)
        bar = FlowLayout(8, 6)
        self.period = QComboBox()
        self.period.addItems([p for p, _ in self.PERIODS])
        self.period.setCurrentIndex(1)
        self.period.currentIndexChanged.connect(lambda _i: self._render())
        bar.addWidget(labeled("Période :", self.period))
        self.snap_btn = QPushButton("Prendre une photo")
        self.snap_btn.setToolTip("Enregistre sur cet ordinateur la définition des objets du namespace (sans aucune valeur "
                                 "de secret), pour la comparer plus tard. Idéal juste avant une livraison.")
        self.snap_btn.clicked.connect(lambda: self.on_snapshot())
        self.photos = QComboBox()
        self.photos.setMinimumWidth(200)
        self.cmp_btn = QPushButton("Comparer avec maintenant")
        self.cmp_btn.clicked.connect(lambda: self.on_compare(self.photos.currentData()))
        self.del_btn = QPushButton("Supprimer…")
        self.del_btn.setToolTip("Effacer cette photo de cet ordinateur (une confirmation est demandée).")
        self.del_btn.clicked.connect(lambda: self.on_delete(self.photos.currentData(), self.photos.currentText()))
        bar.addWidget(self.snap_btn)
        bar.addWidget(self.photos)
        bar.addWidget(self.cmp_btn)
        bar.addWidget(self.del_btn)
        lay.addLayout(bar)
        self.list = ListView()
        self.list.configure_columns([("Quand", 120, "w"), ("Quoi", 150, "w"), ("Objet", 260, "w"),
                                     ("Détail", 560, "w")])
        self.list.activated.connect(self._open)
        lay.addWidget(self.list, 1)
        note = QLabel("Kubernetes ne garde ses événements que quelques heures : pour remonter plus loin ou tout voir "
                      "champ par champ, prends une photo avant une livraison et compare-la après.")
        note.setObjectName("ovSub")
        note.setWordWrap(True)
        lay.addWidget(note)

    def show_data(self, ns, timeline, photos):
        self.title.setText(f"Changements — {ns}")
        self.timeline = timeline
        self.set_photos(photos)
        self._render()

    def set_photos(self, photos):
        self.photos.clear()
        for path, label in photos:
            self.photos.addItem(label, path)
        self.cmp_btn.setEnabled(bool(photos))
        self.del_btn.setEnabled(bool(photos))
        if not photos:
            self.photos.addItem("aucune photo")
        self.photos.setEnabled(bool(photos))

    def _render(self):
        span = self.PERIODS[self.period.currentIndex()][1]
        since = time.time() - span if span else 0
        rows = []
        for i, e in enumerate(x for x in self.timeline if x["t"] >= since):
            icon = {"Nouvelle version": "deploy", "Création": "ok", "Helm": "helm", "Modification": "config",
                    "Redémarrage": "warn", "Alerte": "warn", "Mise à l'échelle": "deploy",
                    "Pods créés": "pod"}.get(e["what"], "history")
            rows.append({"id": f"c{i}", "values": [time.strftime("%d/%m %H:%M", time.localtime(e["t"])), e["what"],
                                                   f"{e['kind']} {e['name']}", e["detail"]],
                         "sort": [e["t"], e["what"], e["name"], e["detail"]], "icon": icon, "level": "ok",
                         "change": e})
        self.list.sort_col, self.list.sort_rev = 0, True        # le plus récent en haut
        self.list.set_rows(rows, "Aucun changement visible sur cette période.")

    def _open(self):
        sel = self.list.selected()
        if sel:
            self.on_console(sel[0]["change"])


class MergedLogsTab(QWidget):
    """Logs de tous les pods d'une charge de travail, mélangés dans l'ordre du temps, une couleur par pod.
    MAX_PODS pods au plus (le reste est indiqué), une requête par pod, suivi en direct au choix."""
    MAX_PODS = 5
    MAX_LINES = 5000
    COLORS = ["#2b88d8", "#c239b3", "#0f7b0f", "#ca5010", "#8764b8"]
    ERR = re.compile(r"error|exception|fatal|panic|traceback|\bERR\b|level=err|\bE\d{4} |severe|critical", re.I)

    def __init__(self, app, kube, ns, kind, name, selector, pods):
        super().__init__()
        self.app, self.kube, self.ns, self.kind, self.name, self.selector = app, kube, ns, kind, name, selector
        self.total = len(pods)
        self.pods = sorted(pods, key=lambda p: p["metadata"]["name"])[:self.MAX_PODS]
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 6, 8, 6)
        lay.setSpacing(4)
        bar = QHBoxLayout()
        bar.setSpacing(8)
        info = QLabel(f"{kind} {name} : {len(self.pods)} pod{'s' if len(self.pods) > 1 else ''}" +
                      (f" sur {self.total} (les {self.MAX_PODS} premiers)" if self.total > self.MAX_PODS else ""))
        bar.addWidget(info)
        self.container = QComboBox()
        names = [c["name"] for c in (self.pods[0].get("spec", {}).get("containers", []) if self.pods else [])]
        self.container.addItems(names or ["—"])
        self.tail = QComboBox()
        self.tail.addItems(["100", "500", "2000"])
        self.tail.setCurrentText("500")
        self.follow = QCheckBox("Suivre")
        self.errors = QCheckBox("Erreurs seulement")
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Rechercher dans les logs")
        self.filter.setClearButtonEnabled(True)
        for w in (QLabel("Conteneur :"), self.container, QLabel("Lignes par pod :"), self.tail, self.follow,
                  self.errors):
            bar.addWidget(w)
        bar.addWidget(self.filter, 1)
        lay.addLayout(bar)
        legend = QHBoxLayout()
        legend.setSpacing(12)
        for i, p in enumerate(self.pods):
            lab = QLabel(f"■ {p['metadata']['name']}")
            lab.setStyleSheet(f"color: {self.COLORS[i]};")
            legend.addWidget(lab)
        legend.addStretch(1)
        lay.addLayout(legend)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setFont(mono_font(12))
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        lay.addWidget(self.text, 1)
        self.status = QLabel("")
        self.status.setObjectName("ovSub")
        lay.addWidget(self.status)
        self.lines = []                     # (horodatage, n° du pod, texte)
        self.q = queue.Queue()
        self.stop = threading.Event()
        self._seq = 0
        self.pump = QTimer(self)
        self.pump.setInterval(250)
        self.pump.timeout.connect(self._drain)
        self.pump.start()
        self.container.currentIndexChanged.connect(lambda _i: self.reload())
        self.tail.currentIndexChanged.connect(lambda _i: self.reload())
        self.follow.toggled.connect(lambda _on: self.reload())
        self.errors.toggled.connect(lambda _on: self._render())
        self.filter.textChanged.connect(lambda _t: self._render())
        self.reload()

    @staticmethod
    def _split(line):
        line = line.rstrip("\n")
        ts, _, msg = line.partition(" ")
        return (ts, msg) if ts[:4].isdigit() and "T" in ts else ("", line)

    def reload(self):
        self.stop.set()
        self.stop = threading.Event()
        self._seq += 1
        seq, stop = self._seq, self.stop
        self.lines = []
        self.text.clear()
        self.status.setText("Chargement…")
        container = self.container.currentText()
        tail = int(self.tail.currentText())
        follow = self.follow.isChecked()

        def fetch(i, pod):
            last = ""
            try:
                txt = self.kube.logs(self.ns, pod, container, tail, timestamps=True)
                for line in txt.splitlines():
                    self.q.put((seq, i, line))
                    last = self._split(line)[0] or last
            except KubeError as exc:
                self.q.put((seq, i, f"[logs illisibles : {exc}]"))
            self.q.put((seq, i, None))
            if follow and not stop.is_set():
                # suite en direct : seulement les lignes écrites depuis la dernière reçue (pas de doublon)
                since = last[:19] + "Z" if last else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

                def on_line(line, last=last):
                    if self._split(line)[0] > last:
                        self.q.put((seq, i, line))
                try:
                    self.kube.logs_follow(self.ns, pod, container, 0, True, stop, on_line, since_time=since)
                except KubeError as exc:
                    self.q.put((seq, i, f"[suivi impossible : {exc}]"))
        self._waiting = len(self.pods)
        for i, p in enumerate(self.pods):
            threading.Thread(target=fetch, args=(i, p["metadata"]["name"]), daemon=True).start()

    def _drain(self):
        added = False
        while True:
            try:
                seq, i, line = self.q.get_nowait()
            except queue.Empty:
                break
            if seq != self._seq:
                continue
            if line is None:
                self._waiting -= 1
                if self._waiting == 0:
                    self.lines.sort(key=lambda x: x[0])
                    added = True
                continue
            ts, msg = self._split(line)
            self.lines.append((ts, i, msg))
            added = True
        if len(self.lines) > self.MAX_LINES:
            self.lines = self.lines[-self.MAX_LINES:]
        if added:
            self._render()

    def visible_lines(self):
        q = self.filter.text().strip().lower()
        out = []
        for ts, i, msg in self.lines:
            if self.errors.isChecked() and not self.ERR.search(msg):
                continue
            if q and q not in msg.lower():
                continue
            out.append((ts, i, msg))
        return out

    def _render(self):
        shown = self.visible_lines()[-3000:]
        sb = self.text.verticalScrollBar()
        at_end = sb.value() >= sb.maximum() - 4
        self.text.setUpdatesEnabled(False)
        self.text.clear()
        html = []
        for ts, i, msg in shown:
            short = self.pods[i]["metadata"]["name"][-5:] if i < len(self.pods) else "?"
            html.append(f'<span style="color:{self.COLORS[i % len(self.COLORS)]}">[{short}]</span> '
                        f'<span style="color:{C["text2"]}">{ts[11:23]}</span> {html_escape(msg)}')
        self.text.appendHtml("<br>".join(html) if html else "")
        self.text.setUpdatesEnabled(True)
        if at_end:
            sb.setValue(sb.maximum())
        waiting = getattr(self, "_waiting", 0)
        self.status.setText((f"Chargement de {waiting} pod(s)… · " if waiting > 0 else "") +
                            f"{len(shown)} ligne(s) affichée(s) sur {len(self.lines)}" +
                            (" · suivi en direct" if self.follow.isChecked() else ""))

    def oc_command(self, openshift=True):
        oc = "oc" if openshift else "kubectl"
        return (f"{oc} logs -n {self.ns} -l {self.selector} --prefix -c {self.container.currentText()} "
                f"--tail={self.tail.currentText()} --max-log-requests={self.MAX_PODS}" +
                (" -f" if self.follow.isChecked() else ""))

    def close_tab(self):
        self.stop.set()
        self.pump.stop()

class HealthPanel(QFrame):
    """Panneau « Santé » : les problèmes constatés, du plus grave au moins grave, avec leur preuve,
    le lien vers la console (où l'on corrige) et, pour un plantage, les logs du conteneur qui a planté."""
    MAX_ROWS = 8
    SEV_NAME = {"critical": "sevCritical", "warning": "sevWarning", "info": "sevInfo"}

    def __init__(self, on_console, on_logs, on_copy):
        super().__init__()
        self.setObjectName("healthPanel")
        self.on_console, self.on_logs, self.on_copy = on_console, on_logs, on_copy
        self.findings, self.expanded = [], False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 10)
        lay.setSpacing(6)
        head = QHBoxLayout()
        head.setSpacing(10)
        title = QLabel("Santé")
        title.setObjectName("healthTitle")
        self.summary = QLabel("")
        self.copy_btn = QPushButton("Copier pour le ticket")
        self.copy_btn.setObjectName("small")
        self.copy_btn.setToolTip("Copie un résumé en texte (problèmes, preuves, liens vers la console) à coller "
                                 "dans un ticket ou un message.")
        self.copy_btn.clicked.connect(lambda: self.on_copy())
        head.addWidget(title)
        head.addWidget(self.summary)
        head.addStretch(1)
        head.addWidget(self.copy_btn)
        lay.addLayout(head)
        self.rows = QVBoxLayout()
        self.rows.setSpacing(0)
        lay.addLayout(self.rows)
        self.more = QPushButton("")
        self.more.setObjectName("link")
        self.more.clicked.connect(self._toggle)
        lay.addWidget(self.more, 0, Qt.AlignmentFlag.AlignLeft)

    def show_findings(self, findings):
        self.findings, self.expanded = list(findings or []), False
        self._render()

    def _toggle(self):
        self.expanded = not self.expanded
        self._render()

    def _render(self):
        drop_layout_items(self.rows)
        n = {k: sum(1 for f in self.findings if f["level"] == k) for k in SEV_LABEL}
        if not self.findings:
            self.summary.setObjectName("healthOk")
            self.summary.setText("✓ Rien à signaler")
        else:
            self.summary.setObjectName("")
            parts = [f"{n['critical']} critique{'s' if n['critical'] > 1 else ''}" if n["critical"] else "",
                     f"{n['warning']} alerte{'s' if n['warning'] > 1 else ''}" if n["warning"] else "",
                     f"{n['info']} risque{'s' if n['info'] > 1 else ''}" if n["info"] else ""]
            self.summary.setText(" · ".join(x for x in parts if x))
        self.summary.style().unpolish(self.summary)
        self.summary.style().polish(self.summary)
        shown = self.findings if self.expanded else self.findings[:self.MAX_ROWS]
        for f in shown:
            self.rows.addWidget(self._row(f))
        extra = len(self.findings) - self.MAX_ROWS
        self.more.setVisible(extra > 0)
        self.more.setText("Réduire" if self.expanded else f"Afficher les {extra} autres")

    def _row(self, f):
        row = QFrame()
        row.setObjectName("healthRow")
        h = QHBoxLayout(row)
        h.setContentsMargins(0, 6, 0, 6)
        h.setSpacing(10)
        sev = QLabel(SEV_LABEL[f["level"]])
        sev.setObjectName(self.SEV_NAME[f["level"]])
        sev.setFixedWidth(62)
        sev.setAlignment(Qt.AlignmentFlag.AlignCenter)
        h.addWidget(sev, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(1)
        title = QLabel(f["title"])
        title.setObjectName("findTitle")
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setWordWrap(True)
        col.addWidget(title)
        for d in f["details"]:
            lab = QLabel(d)
            lab.setObjectName("findDetail")
            lab.setTextFormat(Qt.TextFormat.PlainText)
            lab.setWordWrap(True)
            lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            col.addWidget(lab)
        h.addLayout(col, 1)
        if f.get("logs"):
            b = QPushButton("Logs du plantage")
            b.setObjectName("link")
            b.setToolTip("Logs du conteneur avant son dernier arrêt (une seule requête, au clic).")
            b.clicked.connect(lambda _c=False, f=f: self.on_logs(f))
            h.addWidget(b, 0, Qt.AlignmentFlag.AlignTop)
        b = QPushButton("Console ↗")
        b.setObjectName("link")
        b.setToolTip("Ouvrir cet objet dans la console OpenShift (c'est là que l'on corrige).")
        b.clicked.connect(lambda _c=False, f=f: self.on_console(f))
        h.addWidget(b, 0, Qt.AlignmentFlag.AlignTop)
        return row


class OverviewView(QScrollArea):
    """Tableau de bord d'un namespace : panneau Santé, puis tuiles, états des pods, réplicas, CPU/mémoire,
    objets par type."""

    def __init__(self, on_helm, on_console=None, on_logs=None, on_copy=None):
        super().__init__()
        self.on_helm = on_helm
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        page = QWidget()
        page.setObjectName("ovPage")
        page.setStyleSheet(f"QWidget#ovPage {{ background: {C['page']}; }}")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 0)
        lay.setSpacing(4)
        self.title = QLabel("")
        self.title.setObjectName("ovTitle")
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.sub = QLabel("")
        self.sub.setObjectName("ovSub")
        self.contacts = QLabel("")
        self.contacts.setObjectName("ovSub")
        self.contacts.setTextFormat(Qt.TextFormat.PlainText)
        self.contacts.setWordWrap(True)
        self.contacts.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(self.title)
        lay.addWidget(self.sub)
        lay.addWidget(self.contacts)
        lay.addSpacing(8)
        self.health = HealthPanel(on_console or (lambda f: None), on_logs or (lambda f: None),
                                  on_copy or (lambda: None))
        lay.addWidget(self.health)
        self.canvas = _OverviewCanvas(self)
        lay.addWidget(self.canvas)
        lay.addStretch(1)
        self.page = page
        self.setWidget(page)
        self.data = None

    def show_data(self, data):
        self.data = data
        self.title.setText(f"Vue d'ensemble — {data['ns']}")
        self.sub.setText(f"{data['cluster']} · {data['flavor']} · données lues à {data['time']}")
        contacts = data.get("contacts") or []
        self.contacts.setText("Qui contacter ?  " + "  ·  ".join(f"{k} : {v}" for k, v in contacts))
        self.contacts.setVisible(bool(contacts))
        self.health.show_findings(data.get("health", []))
        self.canvas.relayout()

    def draw(self, d, W):
        data = self.data
        if not data:
            return 100
        pad, gap = 0, 16
        y = 14
        pods = data["pods"]
        counts = {"good": 0, "warning": 0, "critical": 0, "neutral": 0}
        restarts = 0
        for p in pods:
            _, lvl = pod_status(p)
            counts[{"ok": "good", "warn": "warning", "err": "critical", "off": "neutral"}[lvl]] += 1
            restarts += sum(cs.get("restartCount", 0) for cs in p.get("status", {}).get("containerStatuses", []) or [])
        deps = data["deployments"]
        complete = sum(1 for x in deps if x.get("status", {}).get("readyReplicas", 0) >= x.get("spec", {}).get("replicas", 0))
        helm = data["helm"]
        not_deployed = sum(1 for r in helm if r.get("info", {}).get("status") != "deployed")
        tiles = [("Pods", len(pods), f"{counts['good']} en cours", "good" if not counts["critical"] else "critical"),
                 ("Deployments", len(deps), f"{complete} complets", None),
                 ("Services", len(data["services"]), f"{len(data['routes'])} route(s) / ingress", None),
                 ("Charts Helm", len(helm), f"{not_deployed} non déployé(s)", "warning" if not_deployed else None),
                 ("Redémarrages", restarts, "cumul des conteneurs", "warning" if restarts > 20 else None)]
        tw = (W - 2 * pad - gap * (len(tiles) - 1)) / len(tiles)
        for i, (lbl, val, sub, lvl) in enumerate(tiles):
            stat_tile(d, pad + i * (tw + gap), y, tw, 96, lbl, val, sub, lvl)
        y += 96 + gap
        colw = (W - 2 * pad - gap) / 2

        dep_rows = [(x["metadata"]["name"], x.get("status", {}).get("readyReplicas", 0),
                     x.get("spec", {}).get("replicas", 0)) for x in deps + data["statefulsets"]]
        dep_rows.sort(key=lambda r: (r[1] >= r[2], r[0]))
        h = max(120, 70 + max(1, len(dep_rows[:20])) * 26)
        card(d, pad, y, colw, h, "Pods par état", f"{len(pods)} pods dans le namespace")
        status_bar(d, pad + 16, y + 64, colw - 32, counts)
        card(d, pad + colw + gap, y, colw, h, "Réplicas prêts", "Deployments et StatefulSets")
        if dep_rows:
            progress_rows(d, pad + colw + gap + 16, y + 66, colw - 32, dep_rows[:20])
        else:
            d.text(pad + colw + gap + 16, y + 66, "Aucune charge de travail", VIZ["ink2"], "small")
        y += h + gap

        m = data["metrics"]
        if m:
            cpu = sorted(((k, v[0]) for k, v in m.items()), key=lambda t: -t[1])[:10]
            mem = sorted(((k, v[1]) for k, v in m.items()), key=lambda t: -t[1])[:10]
            h = 70 + max(len(cpu), 1) * 24
            card(d, pad, y, colw, h, "Consommation CPU", "Top 10 des pods · millicœurs (metrics-server)")
            hbar_chart(d, pad + 16, y + 68, colw - 32, [(k, v, f"{k}\nCPU : {v:.0f} m") for k, v in cpu],
                       fmt=lambda v: f"{v:.0f}", unit=" m")
            card(d, pad + colw + gap, y, colw, h, "Consommation mémoire", "Top 10 des pods · Mio")
            hbar_chart(d, pad + colw + gap + 16, y + 68, colw - 32,
                       [(k, v / 2 ** 20, f"{k}\nMémoire : {human_bytes(v)}") for k, v in mem],
                       fmt=lambda v: f"{v:.0f}", unit=" Mio")
            y += h + gap
        else:
            card(d, pad, y, W - 2 * pad, 70, "Consommation CPU / mémoire",
                 "API metrics.k8s.io indisponible ou droits insuffisants sur ce namespace.")
            y += 70 + gap

        objs = sorted(((k, v) for k, v in data["counts"].items() if v), key=lambda t: -t[1])
        h = max(70 + max(len(objs), 1) * 24, 70 + max(len(helm[:12]), 1) * 44)
        card(d, pad, y, colw, h, "Objets du namespace", "Nombre d'objets par type")
        hbar_chart(d, pad + 16, y + 68, colw - 32, [(k, v, f"{k} : {v} objet(s)") for k, v in objs])
        card(d, pad + colw + gap, y, colw, h, "Charts Helm", "Releases installées (dernière révision)")
        hy, hx = y + 66, pad + colw + gap + 16
        if not helm:
            d.text(hx, hy, "Aucune release Helm dans ce namespace", VIZ["ink2"], "small")
        for r in helm[:12]:
            st = r.get("info", {}).get("status", "")
            lvl = {"deployed": "good", "failed": "critical", "pending-upgrade": "warning",
                   "pending-install": "warning", "superseded": "neutral"}.get(st, "warning")
            meta = r.get("chart", {}).get("metadata", {})
            d.ellipse(hx, hy + 4, hx + 10, hy + 14, VIZ[lvl])
            d.text(hx + 18, hy, f"{r.get('name')}", VIZ["ink"], "small_bold")
            d.text(hx + 18, hy + 18, f"{meta.get('name')}-{meta.get('version')} · app {meta.get('appVersion', '?')} · "
                                     f"rév. {r.get('version')} · {st}", VIZ["ink2"], "small")
            d.hit(hx - 4, hy - 4, pad + 2 * colw + gap - 16, hy + 38,
                  f"{r.get('name')} — double-clic pour voir la configuration",
                  lambda r=r: self.on_helm(r))
            hy += 44
        y += h + gap
        return y + pad


# ======================================================================================
# Topologie (arbre : exposition → services → pods ; charges de travail → ReplicaSets → pods)
# ======================================================================================

class TopologyView(QWidget):
    KIND_ICON = {"Deployment": "deploy", "StatefulSet": "deploy", "DaemonSet": "deploy", "ReplicaSet": "deploy",
                 "DeploymentConfig": "deploy", "Job": "job", "Pod": "pod", "Service": "net", "Route": "net",
                 "Ingress": "net", "ConfigMap": "config", "Secret": "secret", "PersistentVolumeClaim": "disk",
                 "Groupe": "topology"}

    def __init__(self, on_open):
        super().__init__()
        self.on_open = on_open
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.tree = QTreeWidget()
        self.tree.setObjectName("topo")
        self.tree.setColumnCount(4)
        self.tree.setHeaderLabels(["Objet", "Type", "Statut", "Détail"])
        for i, w in enumerate((380, 150, 160, 320)):
            self.tree.setColumnWidth(i, w)
        self.tree.setUniformRowHeights(True)
        self.tree.itemDoubleClicked.connect(self._open)
        enter = QAction(self.tree)
        enter.setShortcuts([QKeySequence(Qt.Key.Key_Return), QKeySequence(Qt.Key.Key_Enter)])
        enter.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        enter.triggered.connect(lambda: self.tree.currentItem() and self._open(self.tree.currentItem()))
        self.tree.addAction(enter)
        lay.addWidget(self.tree)
        self.forest = []
        self.filter_text = ""
        self.count = 0

    def show_forest(self, forest):
        self.forest = forest
        self._fill()

    def set_filter(self, text):
        self.filter_text = text.lower()
        self._fill()

    def _fill(self):
        t = self.tree
        t.clear()
        self.count = 0
        q = self.filter_text
        bold = ui_font(13, True)

        def match(n):
            return not q or q in n["name"].lower() or any(match(ch) for ch in n["children"])

        def add(parent, n, depth):
            if not match(n):
                return
            icon = n["level"] if n["kind"] == "Pod" else self.KIND_ICON.get(n["kind"], "doc")
            it = QTreeWidgetItem([n["name"], "" if n["kind"] == "Groupe" else n["kind"], n["status"], n["note"]])
            it.setIcon(0, Icons.get(icon))
            it.setData(0, Qt.ItemDataRole.UserRole, n)
            if n["kind"] == "Groupe":
                it.setFont(0, bold)
            else:
                self.count += 1
                color = LEVEL_COLOR.get(n["level"])
                if color:
                    for i in range(4):
                        it.setForeground(i, QBrush(QColor(color)))
            if parent is None:
                t.addTopLevelItem(it)
            else:
                parent.addChild(it)
            for ch in n["children"]:
                add(it, ch, depth + 1)
            it.setExpanded(depth < 2 or bool(q))
        for n in self.forest:
            add(None, n, 0)
        if not self.forest:
            t.addTopLevelItem(QTreeWidgetItem(["Aucun objet dans ce namespace."]))

    def _open(self, item, _col=0):
        n = item.data(0, Qt.ItemDataRole.UserRole)
        if n and n["kind"] != "Groupe":
            self.on_open(n["kind"], n["name"], n.get("obj"))

    def visible_count(self):
        return self.count


# ======================================================================================
# Onglets de contenu : texte (YAML, manifeste…), logs, Helm
# ======================================================================================

class YamlHighlighter(QSyntaxHighlighter):
    _KEY = re.compile(r"^(\s*-?\s*)([^:#\s][^:]*?):(\s|$)")

    def __init__(self, doc):
        super().__init__(doc)
        self.f_key = self._fmt("#0451A5")
        self.f_str = self._fmt("#A31515")
        self.f_num = self._fmt("#098658")
        self.f_com = self._fmt("#008000")

    @staticmethod
    def _fmt(color):
        f = QTextCharFormat()
        f.setForeground(QColor(color))
        return f

    def highlightBlock(self, line):
        if line.lstrip().startswith("#"):
            self.setFormat(0, len(line), self.f_com)
            return
        m = self._KEY.match(line)
        if not m:
            return
        self.setFormat(len(m.group(1)), m.end(2) - len(m.group(1)), self.f_key)
        rest = line[m.end():]
        val = rest.strip()
        start = m.end() + (len(rest) - len(rest.lstrip()))
        if val.startswith('"'):
            self.setFormat(start, len(line) - start, self.f_str)
        elif re.match(r"^-?[0-9.]+$", val) or val in ("true", "false", "null"):
            self.setFormat(start, len(line) - start, self.f_num)


class TextTab(QWidget):
    """Texte en lecture seule avec bandeau d'outils (YAML, manifeste, notes…)."""

    def __init__(self, app, text="", filename="export.txt", yaml_highlight=True):
        super().__init__()
        self.app = app
        self.filename = filename
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.bar, self.bar_lay = tool_row()
        self.bar_lay.addWidget(tool_button("Copier tout", "copy", self.copy_all))
        self.bar_lay.addWidget(tool_button("Enregistrer sous…", "save", self.save_as))
        self.extra_at = self.bar_lay.count()
        self.bar_lay.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Rechercher (Entrée)")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(110)
        self.search.setMaximumWidth(220)
        self.search.returnPressed.connect(self.find)
        self.bar_lay.addWidget(self.search, 1)
        lay.addWidget(self.bar)
        self.text = QPlainTextEdit()
        self.text.setObjectName("code")
        self.text.setReadOnly(True)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.text.setFont(mono_font("", 12))
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                          Qt.TextInteractionFlag.TextSelectableByKeyboard)
        lay.addWidget(self.text)
        self.highlighter = YamlHighlighter(self.text.document()) if yaml_highlight else None
        find = QAction(self)
        find.setShortcut(QKeySequence("Ctrl+F"))
        find.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        find.triggered.connect(lambda: (self.search.setFocus(), self.search.selectAll()))
        self.addAction(find)
        if text:
            self.set_text(text)

    def add_tool(self, widget):
        self.bar_lay.insertWidget(self.extra_at, widget)
        self.extra_at += 1
        return widget

    def set_text(self, text):
        sb = self.text.verticalScrollBar()
        pos = sb.value()
        self.text.setPlainText(text)
        sb.setValue(pos)

    def copy_all(self):
        copy_text(self.text.toPlainText())
        self.app.flash("Copié dans le presse-papiers.")

    def save_as(self):
        path = save_text_dialog(self, self.filename, self.text.toPlainText())
        if path:
            self.app.flash(f"Enregistré : {path.replace(os.path.expanduser('~'), '~', 1)}")

    def find(self):
        q = self.search.text()
        sels = []
        first = None
        if q:
            doc = self.text.document()
            cur = doc.find(q, 0)
            fmt = QTextCharFormat()
            fmt.setBackground(QColor("#FFE08A"))
            while not cur.isNull() and len(sels) < 5000:
                sel = QTextEdit.ExtraSelection()
                sel.cursor = cur
                sel.format = fmt
                sels.append(sel)
                first = first or QTextCursor(cur)
                cur = doc.find(q, cur)
        self.text.setExtraSelections(sels)
        if first is not None:
            self.text.setTextCursor(first)
            self.text.centerCursor()
        self.app.flash(f"{len(sels)} occurrence(s) de « {q} »" if q else "")


class ReportHighlighter(QSyntaxHighlighter):
    """Rapports en texte (configuration, utilisation, comparaison) : titres en gras, problèmes en rouge."""

    def __init__(self, doc):
        super().__init__(doc)
        self.title = QTextCharFormat()
        self.title.setFontWeight(QFont.Weight.Bold)
        self.warn = QTextCharFormat()
        self.warn.setForeground(QColor("#C42B1C"))
        self.side_a = QTextCharFormat()
        self.side_a.setForeground(QColor("#2B88D8"))
        self.side_b = QTextCharFormat()
        self.side_b.setForeground(QColor("#CA5010"))

    _HEAD = re.compile(r"^(Vault$|Conteneur |Container |Seulement dans |Only in |Résumé |Summary |(" + "|".join(sorted(
        {r["kind"] for r in CATALOG}, key=len, reverse=True)) + r") \S)")

    def highlightBlock(self, line):
        if line.startswith("⚠"):
            self.setFormat(0, len(line), self.warn)
        elif self.currentBlock().blockNumber() == 0 or self._HEAD.match(line):
            self.setFormat(0, len(line), self.title)
        else:
            m = re.search(r"\s(A|B) │ ", line)
            if m:
                self.setFormat(m.start(1), len(line) - m.start(1), self.side_a if m.group(1) == "A" else self.side_b)


class ReportTab(TextTab):
    """Rapport en texte, copiable et enregistrable ; refresh() le recalcule sans rien redemander au cluster."""

    def __init__(self, app, text, filename, render=None):
        super().__init__(app, text, filename, yaml_highlight=False)
        self.highlighter = ReportHighlighter(self.text.document())
        self.render = render

    def refresh(self):
        if self.render:
            self.set_text(self.render())

    def set_text(self, text):
        super().set_text(tr_report(text))      # rapport dans la langue choisie (les données ne changent pas)


class YamlTab(TextTab):
    def __init__(self, app, kube, res, ns, name, obj=None):
        super().__init__(app, filename=f"{name}.yaml")
        self.kube, self.res, self.ns, self.name = kube, res, ns, name
        self.obj = obj
        self.add_tool(tool_button("Actualiser", "refresh", self.reload))
        self.managed = self.add_tool(QCheckBox("managedFields"))
        self.managed.toggled.connect(lambda _v: self.render())
        self.decode = None
        if res["kind"] == "Secret":
            self.decode = self.add_tool(QCheckBox("Décoder les valeurs (base64)"))
            self.decode.toggled.connect(lambda _v: self.render())
        if obj:
            self.render()
        self.reload()

    def reload(self):
        run_async(lambda: self.kube.get(self.res, self.ns, self.name), self._loaded)

    def _loaded(self, obj, err):
        if err:
            self.app.flash(f"YAML non actualisé : {err}", 10000)
            return
        self.obj = obj
        self.render()

    def render(self):
        if not self.obj:
            return
        o = clean_for_display(self.obj, self.managed.isChecked())
        if self.decode is not None and self.decode.isChecked() and isinstance(o.get("data"), dict):
            dec = {}
            for k, v in o["data"].items():
                try:
                    dec[k] = base64.b64decode(v).decode("utf-8")
                except Exception:  # noqa: BLE001
                    dec[k] = f"<binaire, {len(v)} car. base64>"
            o["data"] = dec
        self.set_text(to_yaml(o) + "\n")


class LogHighlighter(QSyntaxHighlighter):
    def __init__(self, doc):
        super().__init__(doc)
        self.f = {}
        for k, c in (("ERROR", "#F14C4C"), ("WARN", "#E5C07B"), ("DEBUG", "#808080")):
            f = QTextCharFormat()
            f.setForeground(QColor(c))
            self.f[k] = f

    def highlightBlock(self, line):
        up = line[:120].upper()
        if "ERROR" in up or "FATAL" in up or "EXCEPTION" in up or line.startswith("\tat "):
            self.setFormat(0, len(line), self.f["ERROR"])
        elif "WARN" in up:
            self.setFormat(0, len(line), self.f["WARN"])
        elif "DEBUG" in up or "TRACE" in up:
            self.setFormat(0, len(line), self.f["DEBUG"])


class LogsTab(QWidget):
    MAX_LINES = 200000

    def __init__(self, app, kube, ns, pod_obj, container=None, previous=False):
        super().__init__()
        self.app, self.kube, self.ns = app, kube, ns
        self.pod = pod_obj["metadata"]["name"]
        containers = [c["name"] for c in pod_obj.get("spec", {}).get("containers", [])]
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        bar, bl = tool_row()
        bl.addWidget(QLabel("Conteneur :"))
        self.container = QComboBox()
        self.container.addItems(containers)
        if container in containers:
            self.container.setCurrentText(container)
        bl.addWidget(self.container)
        bl.addSpacing(8)
        bl.addWidget(QLabel("Lignes :"))
        self.tail = QComboBox()
        self.tail.addItems(["100", "500", "1000", "5000", "Toutes"])
        self.tail.setCurrentText(str(app.config.settings.get("logTail", 500)))
        bl.addWidget(self.tail)
        bl.addSpacing(8)
        self.follow = QCheckBox("Suivre")
        bl.addWidget(self.follow)
        opts = QToolButton()
        opts.setText("Options")
        opts.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        om = QMenu(opts)
        self.ts = om.addAction("Horodatage")
        self.prev = om.addAction("Conteneur précédent")
        self.wrap = om.addAction("Retour à la ligne")
        for a in (self.ts, self.prev, self.wrap):
            a.setCheckable(True)
        self.prev.setChecked(bool(previous))           # « Logs du plantage » : le conteneur d'avant l'arrêt
        style_menu(om)
        opts.setMenu(om)
        bl.addWidget(opts)
        bl.addStretch(1)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filtrer les lignes")
        self.filter.setClearButtonEnabled(True)
        self.filter.setMinimumWidth(110)
        self.filter.setMaximumWidth(220)
        bl.addWidget(self.filter, 1)
        b_clear = tool_button("", "delete", self.clear, "Effacer l'affichage")
        b_save = tool_button("", "save", self.save, "Enregistrer les logs…")
        bl.addWidget(b_clear)
        bl.addWidget(b_save)
        lay.addWidget(bar)
        self.text = QPlainTextEdit()
        self.text.setObjectName("console")
        self.text.setReadOnly(True)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.text.setFont(mono_font("", 12))
        self.text.setMaximumBlockCount(self.MAX_LINES)
        lay.addWidget(self.text)
        self.highlighter = LogHighlighter(self.text.document())
        self.lines = deque(maxlen=self.MAX_LINES)
        self._partial = ""
        self.q = queue.Queue()
        self.stop = threading.Event()
        self._seq = 0
        self.pump = QTimer(self)
        self.pump.setInterval(150)
        self.pump.timeout.connect(self._pump)
        self.pump.start()
        self.container.currentIndexChanged.connect(lambda _i: self.reload())
        self.tail.currentIndexChanged.connect(lambda _i: self.reload())
        for cb in (self.follow, self.ts, self.prev):
            cb.toggled.connect(lambda _v: self.reload())
        self.wrap.toggled.connect(lambda v: self.text.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth if v else QPlainTextEdit.LineWrapMode.NoWrap))
        self.filter.textChanged.connect(lambda _t: self._render_all())
        self.reload()

    def _tail(self):
        v = self.tail.currentText()
        return None if v == "Toutes" else int(v)

    def reload(self):
        self.stop.set()
        self.stop = threading.Event()
        self._seq += 1
        seq = self._seq
        self.q = queue.Queue()
        self.lines.clear()
        self._partial = ""
        self.text.clear()
        c, tail, ts, prev = self.container.currentText() or None, self._tail(), self.ts.isChecked(), self.prev.isChecked()
        if self.follow.isChecked() and not prev:
            stop, q = self.stop, self.q
            threading.Thread(target=self._follow, args=(c, tail, ts, stop, q), daemon=True).start()
        else:
            def done(txt, err):
                if seq != self._seq:
                    return
                if err:
                    self._append(f"[PaaS Explorer] logs indisponibles : {err}\n")
                else:
                    self._append(txt or "")
                    self.text.moveCursor(QTextCursor.MoveOperation.End)
            run_async(lambda: self.kube.logs(self.ns, self.pod, c, tail, ts, prev), done)

    def _follow(self, c, tail, ts, stop, q):
        try:
            self.kube.logs_follow(self.ns, self.pod, c, tail, ts, stop, q.put)
        except Exception as exc:  # noqa: BLE001
            q.put(f"\n[PaaS Explorer] flux interrompu : {exc}\n")

    def _pump(self):
        chunk = []
        try:
            while len(chunk) < 5000:
                chunk.append(self.q.get_nowait())
        except queue.Empty:
            pass
        if chunk:
            self._append("".join(chunk))

    def _append(self, txt):
        txt = self._partial + txt
        parts = txt.split("\n")
        self._partial = parts.pop()
        if not parts:
            return
        self.lines.extend(parts)
        q = self.filter.text().lower()
        shown = [ln for ln in parts if q in ln.lower()] if q else parts
        if not shown:
            return
        sb = self.text.verticalScrollBar()
        at_end = sb.value() >= sb.maximum() - 2
        self.text.appendPlainText("\n".join(shown))
        if at_end:
            sb.setValue(sb.maximum())

    def _render_all(self):
        q = self.filter.text().lower()
        lines = [ln for ln in self.lines if q in ln.lower()] if q else list(self.lines)
        self.text.setPlainText("\n".join(lines))
        self.text.moveCursor(QTextCursor.MoveOperation.End)

    def clear(self):
        self.lines.clear()
        self.text.clear()

    def save(self):
        path = save_text_dialog(self, f"{self.pod}.log", "\n".join(self.lines) + "\n")
        if path:
            self.app.flash(f"Logs enregistrés : {path.replace(os.path.expanduser('~'), '~', 1)}")

    def close_tab(self):
        self.stop.set()
        self.pump.stop()


class HelmTab(QWidget):
    def __init__(self, app, release):
        super().__init__()
        self.app = app
        meta = release.get("chart", {}).get("metadata", {})
        info = release.get("info", {})
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 6)
        head = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(Icons.get("helm").pixmap(32, 32))
        head.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        txt = QVBoxLayout()
        t = QLabel(f"{release.get('name')}  —  {meta.get('name')} {meta.get('version')}")
        t.setObjectName("h2")
        txt.addWidget(t)
        sub = QLabel(f"Namespace {release.get('namespace')} · révision {release.get('version')} · "
                     f"statut {info.get('status')} · app {meta.get('appVersion', '?')} · "
                     f"déployé le {fmt_time(info.get('last_deployed'))}")
        sub.setObjectName("sub")
        sub.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        txt.addWidget(sub)
        if info.get("description"):
            de = QLabel(info["description"])
            de.setObjectName("failed" if info.get("status") == "failed" else "sub")
            de.setWordWrap(True)
            txt.addWidget(de)
        head.addLayout(txt, 1)
        lay.addLayout(head)
        nb = QTabWidget()
        nb.setObjectName("pivot")
        nb.setDocumentMode(True)
        user = release.get("config") or {}
        defaults = release.get("chart", {}).get("values") or {}
        for title, content in (
                ("Valeurs personnalisées", to_yaml(user) if user else
                 "# Aucune valeur personnalisée (valeurs par défaut du chart)"),
                ("Valeurs calculées", to_yaml(deep_merge(defaults, user))),
                ("Valeurs par défaut du chart", to_yaml(defaults)),
                ("Manifeste", release.get("manifest", "")),
                ("Notes", info.get("notes", "") or "")):
            tab = TextTab(app, content, f"{release.get('name')}-{title.split()[0].lower()}.yaml",
                          yaml_highlight=title != "Notes")
            nb.addTab(tab, title)
        hist = ListView()
        hist.configure_columns([("Révision", 90, "w"), ("Statut", 110, "w"), ("Chart", 200, "w"),
                                ("Version app", 110, "w"), ("Date", 160, "w"), ("Description", 380, "w")])
        rows = []
        for r in reversed(release.get("_history", [release])):
            m = r.get("chart", {}).get("metadata", {})
            st = r.get("info", {}).get("status", "")
            rows.append({"id": str(r.get("version")), "icon": "helm",
                         "level": "err" if st == "failed" else ("off" if st == "superseded" else "ok"),
                         "values": [r.get("version"), st, f"{m.get('name')}-{m.get('version')}", m.get("appVersion", ""),
                                    fmt_time(r.get("info", {}).get("last_deployed")),
                                    r.get("info", {}).get("description", "")],
                         "sort": [r.get("version", 0)] + [""] * 5})
        hist.sort_rev = True
        hist.set_rows(rows)
        nb.addTab(hist, "Historique")
        lay.addWidget(nb, 1)


# ======================================================================================
# Volet des détails
# ======================================================================================

class DetailsPane(QScrollArea):
    def __init__(self, app):
        super().__init__()
        self.app = app
        self.setObjectName("details")
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setMinimumWidth(240)
        self.inner = QWidget()
        self.inner.setObjectName("details")
        self.setWidget(self.inner)
        self.lay = QVBoxLayout(self.inner)
        self.lay.setContentsMargins(16, 14, 14, 14)
        self.lay.setSpacing(6)
        self.clear()

    def _reset(self):
        drop_layout_items(self.lay)

    def clear(self, text="Sélectionne un élément pour afficher ses détails."):
        self._reset()
        lab = QLabel(text)
        lab.setObjectName("detKind")
        lab.setWordWrap(True)
        self.lay.addWidget(lab)
        self.lay.addStretch(1)

    def show_row(self, row):
        self._reset()
        obj = row.get("obj") or {}
        res = row.get("res") or {}
        md = obj.get("metadata", {})
        head = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(Icons.get(res.get("icon", row.get("icon", "doc"))).pixmap(32, 32))
        head.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
        title = QLabel(str(md.get("name") or row["values"][0]))
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setObjectName("detTitle")
        title.setWordWrap(True)
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        head.addWidget(title, 1)
        self.lay.addLayout(head)
        kind = QLabel(res.get("kind") or row.get("kind_label", ""))
        kind.setTextFormat(Qt.TextFormat.PlainText)
        kind.setObjectName("detKind")
        self.lay.addWidget(kind)
        props = []
        if obj:
            if md.get("namespace"):
                props.append(("Namespace", md["namespace"]))
            props.append(("Créé le", fmt_time(md.get("creationTimestamp"))))
            if res.get("kind") == "Pod":
                txt, _ = pod_status(obj)
                props += [("Statut", txt), ("Nœud", obj.get("spec", {}).get("nodeName", "")),
                          ("IP du pod", obj.get("status", {}).get("podIP", "")),
                          ("Compte de service", obj.get("spec", {}).get("serviceAccountName", ""))]
            for ref in md.get("ownerReferences", []) or []:
                props.append(("Propriétaire", f"{ref.get('kind')}/{ref.get('name')}"))
            for k, v in (md.get("labels") or {}).items():
                props.append(("Label", f"{k}={v}"))
        props += list(row.get("props", []))
        if res.get("kind") == "Pod":
            sec = QLabel("Conteneurs")
            sec.setFont(ui_font(13, True))
            self.lay.addSpacing(6)
            self.lay.addWidget(sec)
            css = {c["name"]: c for c in obj.get("status", {}).get("containerStatuses", []) or []}
            for cont in obj.get("spec", {}).get("containers", []):
                cs = css.get(cont["name"], {})
                line = QHBoxLayout()
                lvl = "ok" if cs.get("ready") else ("err" if cs.get("restartCount", 0) > 3 else "warn")
                dot = QLabel()
                dot.setPixmap(Icons.get(lvl).pixmap(16, 16))
                line.addWidget(dot)
                line.addWidget(QLabel(cont["name"]), 1)
                b_term = QPushButton("Terminal ↗")
                b_term.setObjectName("small")
                b_term.setToolTip("Ouvre le terminal du pod dans la console OpenShift (navigateur)")
                b_term.clicked.connect(lambda _c=False: self.app.open_console(obj=obj, res=res, page="terminal"))
                b_logs = QPushButton("Logs")
                b_logs.setObjectName("small")
                b_logs.clicked.connect(lambda _c=False, c=cont["name"]: self.app.open_logs(obj, c))
                line.addWidget(b_term)
                line.addWidget(b_logs)
                self.lay.addLayout(line)
                img = QLabel(cont.get("image", ""))
                img.setObjectName("detKind")
                img.setWordWrap(True)
                img.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                self.lay.addWidget(img)
        elif row.get("actions"):
            for label, cmd in row["actions"]:
                b = QPushButton(label)
                b.clicked.connect(lambda _c=False, f=cmd: f())
                self.lay.addWidget(b, 0, Qt.AlignmentFlag.AlignLeft)
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {C['line']};")
        self.lay.addSpacing(4)
        self.lay.addWidget(sep)
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(3)
        for i, (k, v) in enumerate(props[:40]):
            kl = QLabel(k)
            kl.setObjectName("propKey")
            vl = QLabel(str(v))
            vl.setTextFormat(Qt.TextFormat.PlainText)
            vl.setWordWrap(True)
            vl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            grid.addWidget(kl, i, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(vl, i, 1)
        grid.setColumnStretch(1, 1)
        self.lay.addLayout(grid)
        self.lay.addStretch(1)


# ======================================================================================
# Dialogues
# ======================================================================================

SEP = "::"
DEMO_NAME = "Démonstration"


def is_system_ns(ns):
    return ns.startswith(("openshift", "kube-", "ibm-", "calico-", "tigera-")) or ns in (
        "default", "kube-system", "kube-public", "kube-node-lease")


def short_path(path):
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home) else path


def _hint(text):
    lab = QLabel(text)
    lab.setTextFormat(Qt.TextFormat.PlainText)       # « <code> » doit s'afficher tel quel
    lab.setObjectName("hint")
    lab.setWordWrap(True)
    return lab


class LinkDialog(QDialog):
    """Nom, adresse et type d'un lien (type reconnu tout seul d'après l'adresse, modifiable)."""

    def __init__(self, parent, title, link=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(520)
        link = link or {}
        lay = QVBoxLayout(self)
        form = QFormLayout()
        self.name = QLineEdit(link.get("name", ""))
        self.name.setPlaceholderText("ex. : Pipeline de livraison (facultatif)")
        self.url = QLineEdit(link.get("url", ""))
        self.url.setPlaceholderText("https://…   (pour les pipelines, l'adresse du projet GitLab suffit)")
        self.kind = QComboBox()
        self.kind.addItem("Automatique (d'après l'adresse)", "")
        for key, label, icon, _w in LINK_TYPES:
            self.kind.addItem(Icons.get(icon), label, key)
        i = self.kind.findData(link.get("type", ""))
        self.kind.setCurrentIndex(max(0, i))
        self.detected = QLabel("")
        self.detected.setObjectName("ovSub")
        self.error = QLabel("")
        self.error.setStyleSheet("color: #A4262C;")
        self.error.setWordWrap(True)
        form.addRow("Nom :", self.name)
        form.addRow("Adresse :", self.url)
        form.addRow("Type :", self.kind)
        form.addRow("", self.detected)
        lay.addLayout(form)
        lay.addWidget(self.error)
        note = QLabel("Le lien s'ouvre dans ton navigateur, avec ta connexion habituelle. Pas de jeton ni de mot de "
                      "passe dans l'adresse.")
        note.setObjectName("ovSub")
        note.setWordWrap(True)
        lay.addWidget(note)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self._ok)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.url.textChanged.connect(lambda _t: self._update())
        self.kind.currentIndexChanged.connect(lambda _i: self._update())
        self._update()

    def _final_url(self):
        url = self.url.text().strip()
        return pipelines_url(url) if self.kind.currentData() == "gitlabci" else url

    def _update(self):
        kind = self.kind.currentData() or detect_link_type(self.url.text())
        text = f"Icône : {LINK_TYPE[kind][0]}" + ("" if self.kind.currentData() else " (reconnu)")
        final = self._final_url()
        if final != self.url.text().strip():
            text += f"\nOuvrira la page des pipelines : {final}"
        self.detected.setText(text)

    def value(self):
        return {"name": " ".join(self.name.text().split())[:60], "url": self._final_url(),
                "type": self.kind.currentData() or ""}

    def _ok(self):
        err = check_link(self.url.text())
        if err:
            self.error.setText(err)
            return
        self.accept()

    @classmethod
    def ask(cls, parent, title, link=None):
        dlg = cls(parent, title, link)
        return dlg.value() if dlg.exec() == QDialog.DialogCode.Accepted else None


def folder_text(d):
    """Nom d'un dossier d'application dans l'arbre et les menus : « AUID - nom » (2.23), le nom seul sans AUID."""
    return f"{d['code']} - {d['name']}" if d.get("code") else d["name"]


def split_namespaces(text):
    return [n for n in re.split(r"[\s,;]+", (text or "").strip().lower()) if n]


def open_passcode_page(parent, iam_url):
    """Ouvre la page IBM du code à usage unique dans le navigateur (seulement cette page-là, chez IBM)."""
    url = passcode_url(iam_url)
    u = urlsplit(url)
    ok = u.scheme == "https" and NET.permitted(u.hostname or "") and u.path == "/identity/passcode" \
        and QDesktopServices.openUrl(QUrl(url))
    if not ok:
        copy_text(url)
        QMessageBox.information(parent, APP_NAME, f"Adresse copiée : colle-la dans ton navigateur.\n\n{url}")


def dialog_buttons(dialog, layout, ok_text, cancel_text="Annuler"):
    """Boutons du bas : « ok_text » est le bouton par défaut (Entrée), « Annuler » ne l'est jamais.
    La boîte est mise dans la fenêtre AVANT de choisir le bouton par défaut : sinon, sur Mac (Annuler à gauche,
    donc avant dans l'ordre de tabulation), Qt faisait d'« Annuler » le bouton bleu et Entrée annulait (2.20)."""
    bb = QDialogButtonBox(dialog)
    layout.addWidget(bb)
    ok = bb.addButton(ok_text, QDialogButtonBox.ButtonRole.AcceptRole)
    cancel = bb.addButton(cancel_text, QDialogButtonBox.ButtonRole.RejectRole)
    cancel.setAutoDefault(False)
    ok.setAutoDefault(True)
    ok.setDefault(True)
    bb.rejected.connect(dialog.reject)
    return bb, ok


_OC_FLAG = re.compile(r"^(--?[a-z][a-z-]*)(?:=(.*))?$")
_OC_TAKES_VALUE = ("--server", "-s", "--token", "-u", "--username", "-p", "--password")


def _unquote(v):
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v.strip()


def parse_oc_login(text):
    """Commande « oc login » collée (bouton « Copy login command » de la console OpenShift, ou
    « oc login -u passcode -p <code> --server=… ») → {"server": …, "code": …} ; {} si c'en est une sans rien
    d'utilisable (elle est alors effacée du champ) ; None si ce n'en est pas une.
    Seuls le serveur et le jeton (ou le code, ou la clé API) sont repris. Les autres options sont ignorées,
    en particulier --insecure-skip-tls-verify : les certificats restent toujours vérifiés. Un vrai mot de passe
    (-u <utilisateur> -p <mot de passe>) n'est jamais repris."""
    text = (text or "").strip()
    if not re.search(r"(^|\s)(oc|kubectl)\s+login(\s|$)|--token[=\s]|--server[=\s]", text):
        return None
    words = [_unquote(w) for w in re.findall(r"'[^']*'|\"[^\"]*\"|\S+", text)]
    out, user, password, i = {}, "", "", 0
    while i < len(words):
        m = _OC_FLAG.match(words[i])
        if m:
            flag, val = m.group(1), m.group(2)
            if flag in _OC_TAKES_VALUE and val is None and i + 1 < len(words) and not words[i + 1].startswith("-"):
                i += 1
                val = words[i]
            val = _unquote(val)
            if flag in ("--server", "-s"):
                out["server"] = val
            elif flag == "--token":
                out["code"] = val
            elif flag in ("-u", "--username"):
                user = val.lower()
            elif flag in ("-p", "--password"):
                password = val
        elif words[i].lower().startswith("https://") and "server" not in out:
            out["server"] = words[i]
        i += 1
    if password and user in ("passcode", "apikey") and "code" not in out:
        out["code"] = password
    return {k: v for k, v in out.items() if v and not re.search(r"\s", v)}


def code_kind(code):
    """Ce qui a été collé dans le champ du code (affiché à côté du libellé)."""
    code = (code or "").strip()
    if not code:
        return ""
    if code.startswith("sha256~"):
        return "Jeton OpenShift"
    return "Clé API" if is_api_key(code) else "Code à usage unique"


def server_label(server):
    """Nom court d'un serveur : « c100-e · eu-fr2 · 31234 » (IBM Cloud), « moncluster » (api.moncluster.…)."""
    server = (server or "").strip()
    try:
        u = urlsplit(server if "://" in server else "https://" + server)
        host, port = (u.hostname or "").lower(), u.port
    except ValueError:
        return ""
    if not host:
        return ""
    labels = host.split(".")
    if re.fullmatch(r"[\d.]+", host) or ":" in host:
        base = host
    elif labels[0] == "api" and len(labels) > 2:
        base = labels[1]
    elif "containers" in labels[1:]:
        region = [x for x in labels[1:labels.index("containers", 1)] if x != "private"]
        base = " · ".join([labels[0]] + region[-1:])
    else:
        base = labels[0]
    if port and port not in (443, 6443):
        base += f" · {port}"
    return base


def parse_iks_command(text):
    """Commande collée de la documentation d'équipe : « ibmcloud ks cluster config --cluster <nom> » ou
    « kubectl config set-context <nom>/<identifiant> --namespace=<ns> » → {"cluster": …, "namespace": …} ;
    None si ce n'en est pas une. Seuls un nom de cluster et un namespace valides sont repris."""
    text = (text or "").strip()
    if not re.search(r"ibmcloud\s+(ks|cs)\s+cluster\s+config|kubectl\s+config\s+set-context", text):
        return None
    words = [_unquote(w) for w in re.findall(r"'[^']*'|\"[^\"]*\"|\S+", text)]
    out, i = {}, 0
    while i < len(words):
        w = words[i]
        m = re.match(r"^(--cluster|-c|--namespace|-n)(?:=(.*))?$", w)
        if m:
            val = m.group(2)
            if val is None and i + 1 < len(words) and not words[i + 1].startswith("-"):
                i += 1
                val = words[i]
            val = _unquote(val)
            if m.group(1) in ("--cluster", "-c") and CLUSTER_RE.match(val):
                out["cluster"] = val
            elif m.group(1) in ("--namespace", "-n") and NS_RE.match(val.lower()):
                out["namespace"] = val.lower()
        elif w == "set-context" and i + 1 < len(words) and not words[i + 1].startswith("-"):
            ctx = words[i + 1].split("/")[0]
            if CLUSTER_RE.match(ctx):
                out["cluster"] = ctx
            i += 1
        i += 1
    return out


def auto_connection_name(server="", namespaces=(), taken=(), kind="cluster", clusters=()):
    """Nom donné quand le champ « Nom » reste vide : cluster IKS, sinon premier namespace indiqué, sinon d'après
    le serveur ; « (2) », « (3) »… si le nom est déjà pris (une connexion du même nom serait remplacée)."""
    nss = [n for n in namespaces if n]
    cls = [c for c in clusters if c]
    if kind == "ibm":
        base = tr("Compte IBM Cloud")                # nom enregistré : dans la langue de l'interface
    elif kind == "iks" and cls:
        base = cls[0] + (f" +{len(cls) - 1}" if len(cls) > 1 else "")
    elif nss:
        base = nss[0] + (f" +{len(nss) - 1}" if len(nss) > 1 else "")
    else:
        base = server_label(server) or tr("Cluster Kubernetes" if kind == "iks" else "Connexion")
    base = base.replace(SEP, ":")[:60]
    used = {t.casefold() for t in taken} | {DEMO_NAME.casefold()}
    name, i = base, 2
    while name.casefold() in used:
        name, i = f"{base} ({i})", i + 1
    return name


KIND_LABELS = (("cluster", "Cluster OpenShift"), ("iks", "Cluster Kubernetes (IKS)"), ("ibm", "Compte IBM Cloud"))
NS_HINT_OPT = "À remplir seulement si le cluster refuse de lister tes projets. Plusieurs : séparés par des virgules."
NS_HINT_IKS = ("Souvent indispensable : un cluster Kubernetes refuse en général de lister ses namespaces. "
               "Plusieurs : séparés par des virgules.")


class LoginDialog(QDialog):
    """Fenêtre de connexion (2.20, IKS en 2.21) : seuls les champs obligatoires sont visibles ; le reste est rangé
    dans « Options facultatives », fermées par défaut, avec une ligne qui résume ce qui sera utilisé.
    Trois types (choose_kind) : « cluster » OpenShift (serveur + code, comme « oc login »), « iks » Kubernetes
    (nom du cluster + code, comme « ibmcloud ks cluster config »), « ibm » compte entier (code). Un champ n'existe
    que s'il est demandé : nom, serveur, clusters, namespaces, console, compte, réseau IBM (IAM, Containers).
    taken : noms déjà utilisés par d'autres connexions (refusés, et évités par le nom automatique)."""

    def __init__(self, parent, title, intro="", iam_url=IAM_DEFAULT, name=None, server=None, namespaces=None,
                 code_required=True, cs_url=None, code_hint=None, console=None, choose_kind=None, taken=(),
                 clusters=None, account=None, account_name=""):
        super().__init__(parent)
        self.setWindowTitle(APP_NAME)
        self.setMinimumWidth(560)
        self.code_required = code_required
        self.taken = [t for t in taken if t]
        self.iam_url = (iam_url or IAM_DEFAULT).strip().rstrip("/")
        self.account0, self.account_name = (account or "").strip().lower(), account_name or ""
        self.result_data = None
        self.err = {}
        self._filling = False
        self.name = self.server = self.namespaces = self.iam = self.cs = self.console = None
        self.cluster = self.account = None
        self.opt_btn = self.opt_panel = self.summary = self.net_btns = self.kind_btns = None
        self._net = None
        self._kind = choose_kind if choose_kind in dict(KIND_LABELS) else None
        self._fixed = "cluster" if server is not None else "iks" if clusters is not None else \
            "ibm" if cs_url is not None else "code"
        lay = self._lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 16)
        lay.setSpacing(10)
        t = QLabel(title)
        t.setTextFormat(Qt.TextFormat.PlainText)
        t.setObjectName("h2")
        t.setWordWrap(True)
        lay.addWidget(t)
        if intro:                            # message du moment (code expiré, refusé…) : avant tout le reste
            lay.addWidget(_hint(intro))
        self.subtitle = _hint("")
        lay.addWidget(self.subtitle)
        if self._kind:
            shown = [kl for kl in KIND_LABELS if kl[0] in KINDS_SHOWN or kl[0] == self._kind]
            seg, self.kind_btns = self._segmented(shown, self._kind, self._set_kind)
            if len(shown) > 1:
                row = QHBoxLayout()
                row.addWidget(seg)
                row.addStretch(1)
                lay.addLayout(row)
            else:                            # un seul type proposé (2.24) : rien à choisir, le sélecteur est masqué
                seg.setParent(self)
                seg.hide()
            self.kind_note = _hint("")
            lay.addWidget(self.kind_note)
        self.note = QLabel()                 # « Commande reconnue : … remplis »
        self.note.setObjectName("okNote")
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setWordWrap(True)
        self.note.hide()
        lay.addWidget(self.note)
        if server is not None:
            self.server = QLineEdit(server)
            self.server.setPlaceholderText("https://…:31234   — ou colle la commande « oc login »")
            self.server_box = self._block(lay, "server", "Serveur", self.server, hint=(
                "« Master URL » de la console IBM Cloud, ou la commande « Copy login command » de la console "
                "OpenShift collée telle quelle."))
            self.server.textChanged.connect(lambda txt: self._typed("server", txt))
        if clusters is not None:
            self.cluster = QLineEdit(clusters)
            self.cluster.setPlaceholderText("nom ou ID, ex. ku00ei000006   — ou colle « ibmcloud ks cluster config »")
            self.cluster_box = self._block(lay, "cluster", "Cluster", self.cluster, hint=(
                "Comme dans « ibmcloud ks cluster config --cluster <nom> ». Plusieurs : séparés par des virgules."))
            self.cluster.textChanged.connect(lambda txt: self._typed("cluster", txt))
        self.code = QLineEdit()
        self.code.setEchoMode(QLineEdit.EchoMode.Password)
        self.code.setPlaceholderText("code à usage unique, jeton sha256~… ou clé API"
                                     + ("" if code_required else " (facultatif ici)"))
        self.chip = QLabel()
        self.chip.setObjectName("chip")
        self.chip.hide()
        get = QPushButton("Obtenir un code…")
        get.setAutoDefault(False)
        get.clicked.connect(lambda: open_passcode_page(self, self._iam_value()))
        code_row = QWidget()
        cr = QHBoxLayout(code_row)
        cr.setContentsMargins(0, 0, 0, 0)
        cr.addWidget(self.code, 1)
        cr.addWidget(get)
        self.code_box = self._block(lay, "code", "Code", code_row, chip=self.chip, hint=code_hint or (
            "Le code ne sert qu'une fois. Rien de ce que tu tapes ici n'est enregistré."))
        self.code.textChanged.connect(lambda txt: self._typed("code", txt))
        if namespaces is not None:
            self.namespaces = QLineEdit(namespaces)
            self.ns_box = self._block(None, "namespaces", "Namespace(s)", self.namespaces, hint=NS_HINT_OPT)
            self.namespaces.textChanged.connect(lambda _t: self._typed("namespaces"))

        has_net = cs_url is not None or (server is not None and name is not None)
        self._ol = None
        if name is not None or namespaces is not None or console is not None or account is not None or has_net:
            sep = QFrame()
            sep.setObjectName("sepLine")
            lay.addWidget(sep)
            self.opt_btn = QToolButton()
            self.opt_btn.setObjectName("disclosure")
            self.opt_btn.setText("Options facultatives")
            self.opt_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            self.opt_btn.setArrowType(Qt.ArrowType.RightArrow)
            self.opt_btn.setCheckable(True)
            lay.addWidget(self.opt_btn)
            self.summary = _hint("")
            self.summary.setIndent(20)
            lay.addWidget(self.summary)
            self.opt_panel = QFrame()
            self.opt_panel.setObjectName("optPanel")
            ol = self._ol = QVBoxLayout(self.opt_panel)
            ol.setContentsMargins(14, 12, 14, 12)
            ol.setSpacing(10)
            if name is not None:
                self.name = QLineEdit(name)
                self.name_box = self._block(ol, "name", "Nom", self.name,
                                            hint="Le nom affiché dans la liste. Vide : donné automatiquement.")
                self.name.textChanged.connect(lambda _t: self._typed("name"))
            if namespaces is not None:
                ol.addWidget(self.ns_box)
            if account is not None:
                self.account = QLineEdit(self.account0)
                self.account.setPlaceholderText("vide : choisi à la connexion s'il y en a plusieurs")
                self.account_box = self._block(ol, "account", "Compte IBM Cloud", self.account, hint=(
                    f"Compte retenu : {self.account_name}." if self.account_name and self.account0 else
                    "Comme « Select an account » de « ibmcloud login --sso » ; identifiant de 32 caractères."))
                self.account.textChanged.connect(lambda _t: self._typed("account"))
            if has_net:
                cs0 = (cs_url or CS_DEFAULT).strip().rstrip("/")
                if self.iam_url == IAM_DEFAULT and (cs_url is None or cs0 == CS_DEFAULT):
                    net = "public"
                elif self.iam_url == IAM_PRIVATE and (cs_url is None or cs0 == CS_PRIVATE):
                    net = "prive"
                else:
                    net = "autre"
                self._net = net
                box = QWidget()
                bl = QVBoxLayout(box)
                bl.setContentsMargins(0, 0, 0, 0)
                bl.setSpacing(6)
                seg, self.net_btns = self._segmented(
                    [("public", "Public"), ("prive", "Réseau privé IBM"), ("autre", "Autre…")], net,
                    self._net_changed)
                row = QHBoxLayout()
                row.addWidget(seg)
                row.addStretch(1)
                bl.addLayout(row)
                self.net_other = QWidget()
                nf = QFormLayout(self.net_other)
                nf.setContentsMargins(0, 0, 0, 0)
                self.iam = QLineEdit(self.iam_url)
                self.iam.setPlaceholderText(IAM_DEFAULT)
                nf.addRow("IAM", self.iam)
                self.iam.textChanged.connect(lambda _t: self._typed("net"))
                if cs_url is not None:
                    self.cs = QLineEdit(cs0)
                    self.cs.setPlaceholderText(CS_DEFAULT)
                    self.cs_label = QLabel("Containers")
                    nf.addRow(self.cs_label, self.cs)
                    self.cs.textChanged.connect(lambda _t: self._typed("net"))
                bl.addWidget(self.net_other)
                self.net_hint = _hint("")
                bl.addWidget(self.net_hint)
                self.net_box = self._block(ol, "net", "Point d'accès IAM" if self._mode() in ("cluster", "code")
                                           else "Réseau IBM Cloud", box)
            if console is not None:
                self.console = QLineEdit(console)
                self.console.setPlaceholderText("vide : trouvée toute seule (comme oc whoami --show-console)")
                self.console_box = self._block(ol, "console", "Console web", self.console)
                self.console.textChanged.connect(lambda _t: self._typed("console"))
            lay.addWidget(self.opt_panel)
            self.opt_btn.toggled.connect(self._show_options)
        elif namespaces is not None:
            lay.addWidget(self.ns_box)

        self.bb, self.ok = dialog_buttons(self, lay, "Se connecter" if code_required else "Enregistrer")
        self.bb.accepted.connect(self._ok)
        self._place_namespaces()
        if self.kind_btns:
            self._set_kind(self._kind, initial=True)
        if self.net_btns:
            self._net_changed(self._net)
        opened = (not code_required and name is not None) or (self.net_btns and self._net == "autre") or (
            self.namespaces is not None and self._mode() != "iks" and "namespace" in (intro or "").lower())
        if self.opt_btn is not None:
            self.opt_btn.setChecked(bool(opened))
            self._show_options(bool(opened), resize=False)
        self._refresh()
        first = {"cluster": self.server, "iks": self.cluster}.get(self._mode())
        (first if first is not None and not first.text() else self.code).setFocus()

    # ---------------------------------------------------------------- construction
    def _block(self, layout, key, label, field, hint=None, chip=None):
        """Libellé (+ étiquette), champ, message d'erreur (caché), aide : un bloc qu'on peut masquer d'un coup."""
        box = QWidget()
        v = QVBoxLayout(box)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(4)
        head = QHBoxLayout()
        head.setSpacing(8)
        lab = QLabel(label)
        lab.setObjectName("fieldLabel")
        head.addWidget(lab)
        if chip is not None:
            head.addWidget(chip)
        head.addStretch(1)
        v.addLayout(head)
        v.addWidget(field)
        err = QLabel()
        err.setObjectName("fieldError")
        err.setTextFormat(Qt.TextFormat.PlainText)
        err.setWordWrap(True)
        err.hide()
        v.addWidget(err)
        box.hint = _hint(hint or "")
        box.hint.setVisible(bool(hint))
        v.addWidget(box.hint)
        if layout is not None:
            layout.addWidget(box)
        self.err[key] = err
        box.label = lab
        return box

    def _segmented(self, choices, current, on_change):
        box = QWidget()
        h = QHBoxLayout(box)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        btns = {}
        for i, (key, text) in enumerate(choices):
            b = QPushButton(text)
            b.setCheckable(True)
            b.setAutoDefault(False)
            b.setObjectName("segL" if i == 0 else "segR" if i == len(choices) - 1 else "segM")
            b.setChecked(key == current)
            b.clicked.connect(lambda _c=False, k=key: (self._check(btns, k), on_change(k)))
            h.addWidget(b)
            btns[key] = b
        return box, btns

    @staticmethod
    def _check(btns, key):
        for k, b in btns.items():
            b.setChecked(k == key)

    def _place_namespaces(self):
        """Namespaces : sous le code pour un cluster Kubernetes (souvent indispensables), dans les options sinon."""
        if self.namespaces is None:
            return
        iks = self._mode() == "iks"
        self.ns_box.hint.setText(NS_HINT_IKS if iks else NS_HINT_OPT)
        self.namespaces.setPlaceholderText("ex. ns005i000165, ns005i000166" if iks
                                           else "vide : tes projets sont listés tout seuls")
        if self._ol is None or self.ns_box.parentWidget() is (self if iks else self.opt_panel):
            return
        self.ns_box.setParent(None)
        if iks:
            self._lay.insertWidget(self._lay.indexOf(self.code_box) + 1, self.ns_box)
        else:
            self._ol.insertWidget(1 if self.name is not None else 0, self.ns_box)
        self.ns_box.show()

    # ---------------------------------------------------------------- état
    def _mode(self):
        return self._kind if self.kind_btns else self._fixed

    def _is_ibm(self):
        """Connexion qui passe par IBM Cloud (compte entier ou cluster Kubernetes) plutôt que par le serveur."""
        return self._mode() in ("ibm", "iks")

    def _iam_value(self):
        if not self.net_btns:
            return self.iam_url
        if self._net == "public":
            return IAM_DEFAULT
        if self._net == "prive":
            return IAM_PRIVATE
        return (self.iam.text().strip() or IAM_DEFAULT).rstrip("/")

    def _cs_value(self):
        if self._net == "public":
            return CS_DEFAULT
        if self._net == "prive":
            return CS_PRIVATE
        return (self.cs.text().strip() or CS_DEFAULT).rstrip("/")

    def _clusters(self):
        return [c for c in re.split(r"[\s,;]+", self.cluster.text().strip()) if c] if self.cluster is not None else []

    def _auto_name(self):
        srv = self.server.text() if self.server is not None else ""
        nss = [n for n in split_namespaces(self.namespaces.text()) if NS_RE.match(n)] \
            if self.namespaces is not None else []
        mode = self._mode()
        return auto_connection_name(srv, nss, self.taken, mode if mode in ("ibm", "iks") else "cluster",
                                    [c for c in self._clusters() if CLUSTER_RE.match(c)])

    def _set_kind(self, kind, initial=False):
        self._kind = kind
        if self.kind_btns:
            self._check(self.kind_btns, kind)
        self.kind_note.setText({"ibm": "Liste les clusters du compte, si tes droits IBM le permettent (sinon, choisis "
                                       "le type du cluster)."}.get(kind, ""))
        self.kind_note.setVisible(kind == "ibm")
        for attr, kinds in (("server_box", ("cluster",)), ("cluster_box", ("iks",)), ("console_box", ("cluster",)),
                            ("account_box", ("iks", "ibm"))):
            if hasattr(self, attr):
                getattr(self, attr).setVisible(kind in kinds)
        if self.namespaces is not None:
            self._place_namespaces()
            self.ns_box.setVisible(kind != "ibm")
        if self.net_btns:
            self.net_box.label.setText("Réseau IBM Cloud" if kind != "cluster" else "Point d'accès IAM")
            self._net_changed(self._net)
        if not initial:
            self.note.hide()
            self._clear_errors()
            self._refresh()
            self._fit()
            first = {"cluster": self.server, "iks": self.cluster}.get(kind)
            (first if first is not None else self.code).setFocus()

    def _net_changed(self, key):
        self._net = key
        ibm = self._is_ibm()
        self.net_other.setVisible(key == "autre")
        if self.cs is not None:
            self.cs.setVisible(ibm)
            self.cs_label.setVisible(ibm)
        if key == "autre":
            self.net_hint.setText("")
        elif ibm and self.cs is not None:
            self.net_hint.setText(f"{self._iam_value()} · {self._cs_value()}")
        else:
            self.net_hint.setText(self._iam_value())
        self.net_hint.setVisible(key != "autre")
        self._typed("net")

    def _show_options(self, on, resize=True):
        self.opt_panel.setVisible(on)
        self.summary.setVisible(not on)
        self.opt_btn.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)
        if resize:
            self._fit()

    def _fit(self):
        """Hauteur ajustée au contenu (les options ouvertes agrandissent la fenêtre, fermées la réduisent)."""
        lay = self.layout()
        lay.activate()
        h = lay.totalHeightForWidth(self.width()) if lay.hasHeightForWidth() else self.sizeHint().height()
        self.resize(self.width(), max(h, lay.totalMinimumSize().height()))

    def _typed(self, key, text=None):
        """Un champ a changé : commande collée reconnue, étiquette du code, erreur effacée, résumé."""
        if self._filling:
            return
        if key in ("server", "code", "cluster"):
            cmd = parse_oc_login(text)
            if cmd is not None and (key != "cluster" or self.server is not None):
                self._apply_command(cmd, key)
                return
            iks = parse_iks_command(text) if key != "code" else None
            if iks is not None and (key == "cluster" or self.cluster is not None):
                if self._mode() == "iks" or (self.kind_btns and "iks" in self.kind_btns):
                    self._apply_iks(iks, key)
                else:
                    self._iks_refused(key)
                return
            if key in ("server", "cluster"):
                self.note.hide()
        self._clear_errors(key)
        self._refresh()

    def _apply_command(self, cmd, source):
        """Commande « oc login » collée : le serveur et le jeton vont chacun dans leur champ ; le champ où elle a été
        collée est toujours réécrit (le jeton ne reste pas affiché en clair, et setText efface l'historique)."""
        self._filling = True
        try:
            if cmd.get("server") and self.kind_btns and self._kind != "cluster":
                self._set_kind("cluster")
            if source == "cluster":
                self.cluster.setText("")
            if self.server is not None and (cmd.get("server") or source == "server"):
                self.server.setText(cmd.get("server", ""))
            if cmd.get("code") or source == "code":
                self.code.setText(cmd.get("code", ""))
        finally:
            self._filling = False
        got = [w for w, k in (("serveur", "server"), ("jeton" if cmd.get("code", "").startswith("sha256~")
                                                        else "code", "code")) if cmd.get(k)]
        if self.server is None:
            got = [g for g in got if g != "serveur"]
        self._noted("✓  Commande « oc login » reconnue : " + " et ".join(got) + (
            " remplis." if len(got) > 1 else " rempli.") if got else
            "Commande « oc login » reconnue, mais sans serveur ni jeton utilisable : rien n'a été repris.")
        if cmd.get("code") and self.ok.isEnabled():
            self.ok.setFocus()

    def _apply_iks(self, cmd, source):
        """« ibmcloud ks cluster config --cluster … » ou « kubectl config set-context …/… --namespace=… » collé :
        le cluster (et le namespace) vont dans leur champ ; le champ où la commande a été collée est réécrit."""
        self._filling = True
        try:
            if self.kind_btns and self._kind != "iks":
                self._set_kind("iks")
            if source == "server":
                self.server.setText("")
            if cmd.get("cluster") or source == "cluster":
                self.cluster.setText(cmd.get("cluster", ""))
            if cmd.get("namespace") and self.namespaces is not None:
                have = split_namespaces(self.namespaces.text())
                if cmd["namespace"] not in have:
                    self.namespaces.setText(", ".join(have + [cmd["namespace"]]))
        finally:
            self._filling = False
        got = ([f"cluster {cmd['cluster']}"] if cmd.get("cluster") else []) + (
            [f"namespace {cmd['namespace']}"] if cmd.get("namespace") and self.namespaces is not None else [])
        self._noted("✓  Commande reconnue : " + " et ".join(got) + (" remplis." if len(got) > 1 else " rempli.")
                    if got else "Commande reconnue, mais sans nom de cluster valable : rien n'a été repris.")
        (self.code if cmd.get("cluster") else self.cluster).setFocus()

    def _iks_refused(self, source):
        """Commande IKS collée alors que seuls les clusters OpenShift sont proposés (2.24) : le champ est vidé et
        une erreur dit quoi coller à la place (on ne bascule pas vers un type masqué)."""
        self._filling = True
        try:
            {"server": self.server, "cluster": self.cluster}[source].setText("")
        finally:
            self._filling = False
        self.note.hide()
        self._clear_errors()
        self._refresh()
        self.err[source].setText("Commande Kubernetes (IKS) reconnue : seuls les clusters OpenShift sont proposés. "
                                 "Colle la commande « oc login » de la console OpenShift, ou l'adresse du serveur.")
        self.err[source].show()
        self._fit()

    def _noted(self, text):
        self.note.setText(text)
        self.note.show()
        for k in ("server", "cluster", "code", "namespaces"):
            self._clear_errors(k)
        self._refresh()
        self._fit()

    def _refresh(self):
        kind = code_kind(self.code.text())
        self.chip.setText(kind)
        self.chip.setVisible(bool(kind))
        mode = self._mode()
        ibm = self._is_ibm()
        need = ["le serveur"] if mode == "cluster" else ["le cluster"] if mode == "iks" else []
        if self.code_required:
            need.append("le code")
        text = ""
        if self.opt_btn is not None:
            if len(need) == 2:
                text = f"Seuls {need[0]} et le code sont obligatoires."
            elif need == ["le code"]:
                text = "Seul le code est obligatoire."
            elif need:
                text = f"Seul {need[0]} est obligatoire. Avec un code, la connexion s'ouvre tout de suite."
        self.subtitle.setText(text)
        self.subtitle.setVisible(bool(text))
        empty = (mode == "cluster" and self.server is not None and not self.server.text().strip() and not (
            self.namespaces is not None and self.namespaces.text().strip())) or (mode == "iks" and not self._clusters())
        what = "le cluster" if mode == "iks" else "le serveur"
        if self.name is not None:
            self.name.setPlaceholderText(f"donné d'après {what} une fois saisi" if empty
                                         else f"{self._auto_name()}   (automatique)")
        if self.summary is not None:
            parts = []
            if self.name is not None:
                parts.append("nom : " + (" ".join(self.name.text().split()) or (
                    f"d'après {what}" if empty else self._auto_name())))
            if self.namespaces is not None and mode in ("cluster", "code"):
                nss = split_namespaces(self.namespaces.text())
                parts.append("namespaces : " + (", ".join(nss) if nss else "tes projets"))
            if self.account is not None and ibm:
                acct = self.account.text().strip().lower()
                parts.append("compte : " + ((self.account_name if acct == self.account0 and self.account_name
                                             else acct) or "choisi à la connexion"))
            if self.net_btns:
                where = {"public": "public", "prive": "réseau privé IBM"}.get(self._net) or self._iam_value()
                parts.append(("réseau : " if ibm else "IAM : ") + where)
            if self.console is not None and mode == "cluster":
                parts.append("console : " + (self.console.text().strip() or "trouvée toute seule"))
            self.summary.setText(" · ".join(parts))
        ready = (mode != "cluster" or self.server is None or bool(self.server.text().strip())) and (
            mode != "iks" or bool(self._clusters())) and (not self.code_required or bool(self.code.text().strip()))
        self.ok.setEnabled(ready)

    def _clear_errors(self, key=None):
        for k, lab in self.err.items():
            if key is None or k == key:
                lab.clear()
                lab.hide()

    # ---------------------------------------------------------------- validation
    @staticmethod
    def _bad_https(url):
        try:
            u = urlsplit(url)
            u.port
        except ValueError:
            return True
        return u.scheme != "https" or not u.hostname or "@" in u.netloc or bool(re.search(r"\s", url))

    def _validate(self):
        """Champs relus et nettoyés → (résultat, erreurs par champ)."""
        mode = self._mode()
        ibm = self._is_ibm()
        r, errs = {"code": self.code.text().strip()}, {}
        if self.name is not None:
            nm = " ".join(self.name.text().split()).replace(SEP, ":")
            if nm.casefold() == DEMO_NAME.casefold():
                errs["name"] = f"« {DEMO_NAME} » est réservé : choisis un autre nom."
            elif nm and nm.casefold() in {t.casefold() for t in self.taken}:
                errs["name"] = "Une autre connexion porte déjà ce nom : choisis-en un autre."
            r["name"] = nm or self._auto_name()
        if self.server is not None and mode == "cluster":
            srv = self.server.text().strip().rstrip("/")
            if srv and "://" not in srv:
                srv = "https://" + srv
            if not srv:
                errs["server"] = "Indique l'adresse du serveur."
            elif self._bad_https(srv):
                errs["server"] = "L'adresse doit commencer par https:// (ex. https://c100-e.eu-de.containers." \
                                 "cloud.ibm.com:31234)."
            r["server"] = srv
        if self.cluster is not None and mode == "iks":
            cls = self._clusters()
            bad = [c for c in cls if not CLUSTER_RE.match(c)]
            if not cls:
                errs["cluster"] = "Indique le nom ou l'ID du cluster (ex. ku00ei000006)."
            elif bad:
                errs["cluster"] = "Nom de cluster invalide : " + ", ".join(bad[:3]) + \
                                  " (lettres, chiffres, points, tirets et soulignés seulement)."
            r["clusters"] = cls
        if self.namespaces is not None and mode != "ibm":
            nss = split_namespaces(self.namespaces.text())
            bad = [n for n in nss if not NS_RE.match(n) or len(n) > 63]
            if bad:
                errs["namespaces"] = "Nom de namespace invalide : " + ", ".join(bad) + \
                                     " (minuscules, chiffres et tirets seulement)."
            r["namespaces"] = nss
        if self.account is not None and ibm:
            acct = self.account.text().strip().lower()
            if acct and not ACCOUNT_RE.match(acct):
                errs["account"] = "Identifiant de compte invalide : 32 caractères (chiffres et lettres a à f), " \
                                  "ou vide pour le choisir à la connexion."
            r["account"] = acct
            r["accountName"] = self.account_name if acct and acct == self.account0 else ""
        if self.net_btns:
            r["iamUrl"] = self._iam_value()
            if self._bad_https(r["iamUrl"]):
                errs["net"] = "Point d'accès IAM : l'adresse doit commencer par https://"
            if self.cs is not None and ibm:
                r["csUrl"] = self._cs_value()
                if self._bad_https(r["csUrl"]):
                    errs["net"] = "Point d'accès Containers : l'adresse doit commencer par https://"
        if self.console is not None and mode == "cluster":
            r["console"] = self.console.text().strip().rstrip("/")
            if r["console"] and self._bad_https(r["console"]):
                errs["console"] = "L'adresse de la console doit commencer par https://"
        if self.code_required and not r["code"]:
            errs["code"] = "Saisis le code (bouton « Obtenir un code… »)."
        if ibm and self.kind_btns:
            r["kind"] = "ibm"
        return r, errs

    def _ok(self):
        r, errs = self._validate()
        self._clear_errors()
        for k, msg in errs.items():
            self.err[k].setText(msg)
            self.err[k].show()
        if errs:
            order = ("server", "cluster", "code", "namespaces", "name", "account", "net", "console")
            first = next(k for k in order if k in errs)
            in_options = first in ("name", "account", "net", "console") or (
                first == "namespaces" and self._mode() != "iks")
            if in_options and self.opt_btn is not None and not self.opt_btn.isChecked():
                self.opt_btn.setChecked(True)
            widget = {"server": self.server, "cluster": self.cluster, "code": self.code, "name": self.name,
                      "namespaces": self.namespaces, "account": self.account,
                      "net": self.iam if self._net == "autre" else None, "console": self.console}.get(first)
            if widget is not None:
                widget.setFocus()
            self._fit()
            return
        outside = [r[k] for k in ("server", "iamUrl", "csUrl") if r.get(k)]
        outside = [u for u in outside if not NET.permitted(urlsplit(u).hostname or "")]
        if outside and not confirm(self, APP_NAME, "Ces adresses ne sont pas chez IBM Cloud :\n\n  "
                                   + "\n  ".join(outside) + "\n\nTes codes de connexion leur seront envoyés. "
                                   "Continuer ?", ok="Continuer"):
            return
        self.result_data = r
        self.accept()


def ask_login(parent, **kw):
    """Affiche la fenêtre de connexion ; renvoie les champs saisis, ou None si annulé."""
    d = LoginDialog(parent, **kw)
    return d.result_data if d.exec() == QDialog.DialogCode.Accepted else None


class SettingsDialog(QDialog):
    def __init__(self, parent, settings):
        super().__init__(parent)
        self.setWindowTitle("Paramètres")
        self.setMinimumWidth(620)
        self.s = dict(settings)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        tabs = QTabWidget()
        tabs.setObjectName("pivot")
        tabs.setDocumentMode(True)
        lay.addWidget(tabs, 1)

        net = QWidget()
        nl = QVBoxLayout(net)
        self.mac = QCheckBox("Faire confiance aux certificats du Mac (trousseau Système, dont ceux de l'entreprise)")
        self.mac.setChecked(bool(self.s.get("useMacCerts", True)))
        nl.addWidget(self.mac)
        if not IS_MAC:                 # Windows : le magasin de certificats de Windows est toujours utilisé
            self.mac.hide()
            if IS_WIN:
                nl.addWidget(_hint("Les certificats de Windows (dont ceux installés par l'entreprise) sont toujours "
                                   "utilisés."))
        row = QHBoxLayout()
        self.ca = QLineEdit(self.s.get("caFile", ""))
        self.ca.setPlaceholderText("Certificat racine de l'entreprise (.pem), si le proxy en ajoute un")
        b = QPushButton("Parcourir…")
        b.clicked.connect(self._pick_ca)
        row.addWidget(QLabel("Certificat :"))
        row.addWidget(self.ca, 1)
        row.addWidget(b)
        nl.addLayout(row)
        row = QHBoxLayout()
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItems(["Automatique (réglages de Windows)" if IS_WIN else "Automatique (réglages du Mac)",
                                  "Aucun", "Adresse :"])
        self.proxy_url = QLineEdit()
        self.proxy_url.setPlaceholderText("http://proxy.entreprise:8080")
        mode = self.s.get("proxy", "auto")
        if mode == "auto":
            self.proxy_mode.setCurrentIndex(0)
        elif mode == "none":
            self.proxy_mode.setCurrentIndex(1)
        else:
            self.proxy_mode.setCurrentIndex(2)
            self.proxy_url.setText(mode)
        self.proxy_mode.currentIndexChanged.connect(lambda i: self.proxy_url.setEnabled(i == 2))
        self.proxy_url.setEnabled(self.proxy_mode.currentIndex() == 2)
        row.addWidget(QLabel("Proxy :"))
        row.addWidget(self.proxy_mode)
        row.addWidget(self.proxy_url, 1)
        nl.addLayout(row)
        nl.addWidget(QLabel("Domaines autorisés en plus de *.cloud.ibm.com (un par ligne) :"))
        self.domains = QPlainTextEdit("\n".join(self.s.get("extraDomains") or []))
        self.domains.setFixedHeight(70)
        nl.addWidget(self.domains)
        nl.addWidget(_hint("Le programme refuse toute autre destination. Ajoute un domaine seulement si un cluster "
                           "ou un point d'accès de ton entreprise est ailleurs (exemple : appdomain.cloud)."))
        opened = hotes_autorises()
        info = QPlainTextEdit("\n".join(opened) if opened else "(aucune connexion pour l'instant)")
        info.setReadOnly(True)
        info.setFixedHeight(80)
        nl.addWidget(QLabel("Adresses contactées depuis le lancement :"))
        nl.addWidget(info)
        nl.addStretch(1)
        tabs.addTab(net, "Réseau")

        logs = QWidget()
        lf = QFormLayout(logs)
        self.tail = QComboBox()
        self.tail.addItems(["100", "500", "1000", "5000"])
        self.tail.setCurrentText(str(self.s.get("logTail", 500)))
        lf.addRow("Lignes affichées par défaut", self.tail)
        tabs.addTab(logs, "Logs")

        lang = QWidget()
        gf = QFormLayout(lang)
        self.lang = QComboBox()
        self.lang.addItem("English", "en")      # noms des langues jamais traduits
        self.lang.addItem("Français", "fr")
        self.lang.setCurrentIndex(1 if self.s.get("language") == "fr" else 0)
        gf.addRow("Langue de l'interface :", self.lang)
        gf.addRow("", _hint(f"Le changement de langue s'applique au prochain lancement de {APP_NAME}."))
        tabs.addTab(lang, "Langue")

        bb, _ok_btn = dialog_buttons(self, lay, "Enregistrer")
        bb.accepted.connect(self._ok)

    def _pick_ca(self):
        path, _f = QFileDialog.getOpenFileName(self, "Certificat racine", os.path.expanduser("~"),
                                               "Certificats (*.pem *.crt *.cer);;Tous les fichiers (*)")
        if path:
            self.ca.setText(path)

    def _ok(self):
        ca = self.ca.text().strip()
        if ca:
            try:
                ssl.create_default_context().load_verify_locations(cafile=os.path.expanduser(ca))
            except (OSError, ssl.SSLError) as exc:
                QMessageBox.warning(self, APP_NAME, f"Ce certificat est illisible :\n{exc}")
                return
        idx = self.proxy_mode.currentIndex()
        proxy = "auto" if idx == 0 else "none" if idx == 1 else (self.proxy_url.text().strip() or "auto")
        doms = []
        for d in self.domains.toPlainText().split():
            d = d.strip().lower().lstrip("*.").lstrip(".")
            if d and "." in d and re.match(r"^[a-z0-9.-]+$", d) and d not in doms:
                doms.append(d)
        self.s.update(useMacCerts=self.mac.isChecked(), caFile=ca, proxy=proxy, extraDomains=doms,
                      logTail=int(self.tail.currentText()), language=self.lang.currentData() or "en")
        self.accept()


# ======================================================================================
# Fenêtre principale
# ======================================================================================

class PaaSWindow(QMainWindow):
    def __init__(self, config):
        super().__init__()
        self.config = config
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icone_outil("paas"))
        self.account_meta = {a["name"]: a for a in config.accounts}
        self.accounts = {}       # nom -> IbmAccount | DemoAccount (seulement quand la clé est connue)
        self.clusters = {}       # (compte, id) -> cluster
        self.kubes = {}          # (compte, id) -> client
        self.namespaces = {}     # (compte, id) -> [noms]
        self.loc = {"view": "home"}
        self.back, self.fwd = [], []
        self._load_seq = 0
        self._shown_loc = None
        self._busy = 0
        self._flash_token = 0
        self._syncing = False
        self.nav_items = {}
        self._notice = {}        # (compte, cluster) -> message à afficher dans la prochaine fenêtre du code
        self._auto_prompt = {}   # (compte, cluster) -> heure de la dernière demande automatique de code
        self._relays = []
        self._pending = {}       # (compte, cluster) -> rappels en attente d'une connexion en cours
        self._listing = set()    # comptes IBM dont la liste des clusters est en cours de chargement

        self._build_actions()
        self._build_menus()
        central = QWidget()
        cl = QVBoxLayout(central)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        cl.addWidget(self._build_commandbar())
        cl.addWidget(self._build_addressbar())
        cl.addWidget(self._build_body(), 1)
        self.setCentralWidget(central)
        self._build_statusbar()
        self._load_accounts()
        self._restore_geometry()
        self.navigate({"view": "home"}, push=False)
        if config.imported:
            QTimer.singleShot(400, lambda: self.flash(
                "Comptes repris du PaaSExplorer d'origine (sans leurs clés : tu les retaperas).", 12000))

    # ------------------------------------------------------------------ actions
    def _action(self, text, slot, keys=(), icon=None, checkable=False):
        act = QAction(text, self)
        act.setMenuRole(QAction.MenuRole.NoRole)
        if icon:
            act.setIcon(Glyphs.get(icon))
        if keys:
            act.setShortcuts([QKeySequence(k) for k in keys])
        act.setCheckable(checkable)
        if checkable:
            act.toggled.connect(lambda on, f=slot: f(on))
        else:
            act.triggered.connect(lambda _c=False, f=slot: f())
        self.addAction(act)
        return act

    def _build_actions(self):
        A = self._action
        mac = IS_MAC
        self.act_add = A("Nouvelle connexion…", self.add_connection, ["Ctrl+N"], "plus")
        self.act_add_ibm = A("Ajouter un compte IBM Cloud…", self.add_account)
        self.act_add_ibm.setVisible("ibm" in KINDS_SHOWN)         # masqué en 2.24 (voir KINDS_SHOWN)
        self.act_edit = A("Modifier la connexion sélectionnée…", self.edit_account)
        self.act_remove = A("Retirer la connexion sélectionnée", self.remove_account)
        self.act_forget = A("Fermer toutes les sessions", self.forget_secrets)
        self.act_settings = A("Paramètres…", self.open_settings, ["Ctrl+,"], "settings")
        self.act_close_tab = A("Fermer l'onglet", lambda: self.close_tab(self.tabs.currentIndex()), ["Ctrl+W"])
        self.act_quit = A("Quitter", self.close, ["Ctrl+Q"])
        self.act_copy = A("Copier", self.edit_copy, ["Ctrl+C"], "copy")
        self.act_paste = A("Coller", self.edit_paste, ["Ctrl+V"])
        self.act_select_all = A("Tout sélectionner", self.edit_select_all, ["Ctrl+A"])
        self.act_find = A("Rechercher", self.focus_search, ["Ctrl+F"], "search")
        self.act_refresh = A("Actualiser", self.refresh, ["F5", "Ctrl+R"], "refresh")
        self.act_details = A("Volet des détails", self.toggle_details, ["Ctrl+Alt+P", "Alt+Shift+P"], "pane",
                             checkable=True)
        self.act_system = A("Afficher les namespaces système", self.toggle_system, (), checkable=True)
        self.act_back = A("Précédent", self.go_back, ["Alt+Left", "Ctrl+["], "back")
        self.act_fwd = A("Suivant", self.go_forward, ["Alt+Right", "Ctrl+]"], "forward")
        self.act_up = A("Dossier parent", self.go_up, ["Alt+Up", "Ctrl+Up"], "up")
        self.act_next_tab = A("Onglet suivant", lambda: self.cycle_tab(1),
                              ["Meta+Tab", "Ctrl+Shift+]"] if mac else ["Ctrl+Tab"])
        self.act_prev_tab = A("Onglet précédent", lambda: self.cycle_tab(-1),
                              ["Meta+Shift+Tab", "Ctrl+Shift+["] if mac else ["Ctrl+Shift+Tab"])
        self.act_terminal = A("Terminal du pod (console OpenShift)", self.action_terminal, ["Ctrl+T"], "terminal")
        self.act_logs = A("Afficher les logs", self.action_logs, ["Ctrl+L"], "logs")
        self.act_yaml = A("Afficher le YAML", self.action_yaml, ["Ctrl+Y"], "yaml")
        self.act_console = A("Ouvrir dans la console OpenShift (pour modifier)", lambda: self.open_console(),
                             ["Ctrl+Shift+O"], "external")
        self.act_console_yaml = A("Modifier le YAML dans la console OpenShift", lambda: self.open_console(page="yaml"))
        self.act_cluster_console = A("Ouvrir la console du cluster", lambda: self.open_console(scope="cluster"))
        self.act_portal = A("Ouvrir le cluster dans le portail IBM Cloud", self.open_portal)
        self.act_fav = A("Ajouter aux favoris", self.toggle_favorite, ["Ctrl+D"], "star")
        self.act_goto = A("Rechercher un namespace ou un favori", self.focus_nav_search, ["Ctrl+P", "Ctrl+K"])
        self.act_private = A("Utiliser le point d'accès privé du cluster", self.toggle_private, (), checkable=True)
        self.act_reconnect = A("Reconnecter le cluster", self.reconnect)
        self.act_copy_cli = A("Copier la commande de connexion (CLI)", self.copy_cli, (), "copy")
        self.act_copy_oc = A("Copier la commande oc de cette vue", self.copy_oc, ["Ctrl+Shift+C"], "copy")
        self.act_shortcuts = A("Raccourcis clavier", self.show_shortcuts)
        self.act_demo = A("Mode démonstration", self.toggle_demo, (), checkable=True)
        self.act_lock = A("Verrou réseau et destinations autorisées…", self.show_lock)
        self.act_about = A(f"À propos de {APP_NAME}", self.about)
        self.act_details.blockSignals(True)
        self.act_details.setChecked(bool(self.config.settings.get("detailsPane", True)))
        self.act_details.blockSignals(False)
        self.act_system.blockSignals(True)
        self.act_system.setChecked(bool(self.config.settings.get("showSystemNamespaces", False)))
        self.act_system.blockSignals(False)

    def _build_menus(self):
        mb = self.menuBar()

        def menu(title, items):
            m = mb.addMenu(title)
            for it in items:
                m.addSeparator() if it is None else m.addAction(it)
            style_menu(m)
            return m
        menu("Fichier", [self.act_add, self.act_add_ibm, None, self.act_edit, self.act_remove, self.act_forget, None,
                         self.act_settings, None,
                         self.act_close_tab, None, self.act_quit])
        menu("Édition", [self.act_copy, self.act_paste, self.act_select_all, None, self.act_find])
        menu("Affichage", [self.act_refresh, None, self.act_details, self.act_system, None, self.act_back,
                           self.act_fwd, self.act_up, None, self.act_next_tab, self.act_prev_tab, None,
                           self.act_fav, self.act_goto])
        menu("Cluster", [self.act_logs, self.act_yaml, None, self.act_console, self.act_console_yaml,
                         self.act_terminal, self.act_cluster_console, self.act_portal, None,
                         self.act_private, self.act_reconnect,
                         self.act_copy_cli, self.act_copy_oc])
        menu("Aide", [self.act_shortcuts, None, self.act_demo, None, self.act_lock, self.act_about])

    def _build_commandbar(self):
        bar = QFrame()
        bar.setObjectName("cmdbar")
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(8, 4, 8, 4)
        lay.setSpacing(2)
        self.cmd = {}

        def btn(key, text, act, tip=""):
            b = QToolButton()
            b.setText(text)
            b.setIcon(act.icon())
            b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            b.setToolTip(tip or act.text())
            b.clicked.connect(lambda _c=False: act.trigger())
            lay.addWidget(b)
            self.cmd[key] = b
            return b

        def sep():
            s = QFrame()
            s.setObjectName("cmdsep")
            s.setFixedSize(1, 22)
            lay.addSpacing(4)
            lay.addWidget(s)
            lay.addSpacing(4)
        btn("add", "Connexion", self.act_add)
        sep()
        btn("refresh", "Actualiser", self.act_refresh)
        sep()
        btn("logs", "Logs", self.act_logs)
        btn("yaml", "YAML", self.act_yaml)
        sep()
        cons = btn("console", "Console", self.act_console,
                   "Ouvre la page de l'objet (ou du namespace) dans la console OpenShift : c'est là que se font "
                   "les modifications (mettre à l'échelle, redémarrer, supprimer, modifier)")
        cmenu = QMenu(cons)
        for act in (self.act_console, self.act_console_yaml, self.act_terminal, None, self.act_cluster_console,
                    self.act_portal):
            cmenu.addSeparator() if act is None else cmenu.addAction(act)
        style_menu(cmenu)
        cons.setMenu(cmenu)
        cons.setPopupMode(QToolButton.ToolButtonPopupMode.MenuButtonPopup)
        btn("terminal", "Terminal", self.act_terminal, "Ouvre le terminal du pod dans la console OpenShift")
        sep()
        fav = btn("fav", "Favori", self.act_fav, f"Ajouter ou retirer l'endroit affiché des favoris ({KEY_CMD}D)")
        fav.setCheckable(True)
        lay.addStretch(1)
        ro = QLabel("Lecture seule")
        ro.setObjectName("badgeRO")
        ro.setToolTip("Cet outil ne modifie rien. Pour modifier : bouton « Console » (console OpenShift).")
        lay.addWidget(ro)
        lay.addSpacing(6)
        b = btn("details", "Détails", self.act_details)
        b.setCheckable(True)
        b.setChecked(self.act_details.isChecked())
        self.act_details.toggled.connect(b.setChecked)
        return bar

    def _build_addressbar(self):
        row = QFrame()
        row.setObjectName("addrRow")
        lay = QHBoxLayout(row)
        lay.setContentsMargins(6, 6, 8, 6)
        lay.setSpacing(4)
        for act in (self.act_back, self.act_fwd, self.act_up):
            b = QToolButton()
            b.setIcon(act.icon())
            b.setToolTip(act.text())
            b.clicked.connect(lambda _c=False, a=act: a.trigger())
            lay.addWidget(b)
        self.crumbs = QFrame()
        self.crumbs.setObjectName("addressBar")
        self.crumbs.setFixedHeight(32)
        self.crumb_lay = QHBoxLayout(self.crumbs)
        self.crumb_lay.setContentsMargins(6, 0, 6, 0)
        self.crumb_lay.setSpacing(0)
        lay.addWidget(self.crumbs, 1)
        self.search = QLineEdit()
        self.search.setObjectName("searchBox")
        self.search.setClearButtonEnabled(True)
        self.search.setFixedWidth(280)
        self.search.addAction(Glyphs.get("search", C["text2"]), QLineEdit.ActionPosition.LeadingPosition)
        self.search.textChanged.connect(lambda _t: self._apply_filter())
        lay.addWidget(self.search)
        esc = QAction(self.search)
        esc.setShortcut(QKeySequence(Qt.Key.Key_Escape))
        esc.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        esc.triggered.connect(self.search.clear)
        self.search.addAction(esc)
        return row

    def _build_body(self):
        self.split = GripSplitter(Qt.Orientation.Horizontal)
        self.split.setObjectName("mainSplit")
        self.split.setHandleWidth(7)                   # large à attraper ; un trait fin au milieu (GripSplitter)
        self.split.setChildrenCollapsible(False)
        self.split.on_reset = self._reset_split
        self._split_timer = QTimer(self)               # largeur du panneau de gauche enregistrée dès qu'on la change
        self._split_timer.setSingleShot(True)
        self._split_timer.setInterval(600)
        self._split_timer.timeout.connect(self._store_split)
        self.split.splitterMoved.connect(lambda _pos, _i: self._split_timer.start())
        self.nav = QTreeWidget()
        self.nav.setObjectName("nav")
        self.nav.setHeaderHidden(True)
        self.nav.setIconSize(QSize(16, 16))
        self.nav.setIndentation(14)
        self.nav.setMinimumWidth(180)
        self.nav.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.nav.customContextMenuRequested.connect(self._nav_menu)
        self.nav.setDragEnabled(True)                  # glisser un favori ou un namespace sur un dossier
        self.nav.setAcceptDrops(True)
        self.nav.setDragDropMode(QAbstractItemView.DragDropMode.DragDrop)
        self.nav.viewport().installEventFilter(self)
        for keys, step in (("Alt+Up", -1), ("Alt+Down", 1)):        # ⌥↑ / ⌥↓ : ordre (dossier, favori, lien)
            QShortcut(QKeySequence(keys), self.nav, activated=lambda s=step: self._move_current_item(s),
                      context=Qt.ShortcutContext.WidgetShortcut)
        self.nav.itemExpanded.connect(lambda it: self._expand(it.data(0, Qt.ItemDataRole.UserRole)))
        self.nav.currentItemChanged.connect(self._nav_current)
        self.nav.itemClicked.connect(self._nav_clicked)
        pane = QWidget()
        pane.setObjectName("navPane")
        pl = QVBoxLayout(pane)
        pl.setContentsMargins(6, 6, 0, 0)
        pl.setSpacing(4)
        self.nav_search = QLineEdit()
        self.nav_search.setObjectName("navSearch")
        self.nav_search.setClearButtonEnabled(True)
        self.nav_search.setPlaceholderText("Namespace ou favori…")
        self.nav_search.setToolTip("Filtre l'arbre : namespaces (nsxxxx), favoris, clusters. Entrée : ouvrir le "
                                   "premier trouvé. " + QKeySequence("Ctrl+P").toString(
                                       QKeySequence.SequenceFormat.NativeText))
        self.nav_search.addAction(Glyphs.get("search", C["text2"]), QLineEdit.ActionPosition.LeadingPosition)
        self.nav_search.textChanged.connect(self._filter_nav)
        self.nav_search.returnPressed.connect(self._nav_search_go)
        esc = QAction(self.nav_search)
        esc.setShortcut(QKeySequence(Qt.Key.Key_Escape))
        esc.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        esc.triggered.connect(self.nav_search.clear)
        self.nav_search.addAction(esc)
        down = QAction(self.nav_search)
        down.setShortcut(QKeySequence(Qt.Key.Key_Down))
        down.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        down.triggered.connect(self.nav.setFocus)
        self.nav_search.addAction(down)
        pl.addWidget(self.nav_search)
        pl.addWidget(self.nav, 1)
        self.split.addWidget(pane)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("main")
        self.tabs.setDocumentMode(True)
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setElideMode(Qt.TextElideMode.ElideRight)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.tabBar().setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tabs.tabBar().customContextMenuRequested.connect(self._tab_menu)
        self.tabs.tabBar().installEventFilter(self)
        self.stack = QStackedWidget()
        self.stack.setObjectName("page")
        self.listview = ListView()
        self.listview.selection_changed.connect(self._selection_changed)
        self._count_timer = QTimer(self)               # « Tous les objets » : compter ce qui défile à l'écran
        self._count_timer.setSingleShot(True)
        self._count_timer.setInterval(300)
        self._count_timer.timeout.connect(self._count_visible)
        self.listview.view_moved.connect(self._count_timer.start)
        self.listview.activated.connect(self._list_open)
        self.listview.menu_requested.connect(self._list_menu)
        self.listview.counts_changed.connect(self.update_status_counts)
        up = QAction(self.listview.tree)
        up.setShortcut(QKeySequence(Qt.Key.Key_Backspace))
        up.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        up.triggered.connect(self.go_up)
        self.listview.tree.addAction(up)
        self.overview = OverviewView(self.open_helm_tab, on_console=self._health_console,
                                     on_logs=self._health_logs, on_copy=self.copy_health)
        self.topology = TopologyView(self.open_yaml_by_kind)
        self.review = ReviewView(self._health_console, self._review_rule)
        self.greenops = GreenOpsView(self.copy_terraform)
        self.changes = ChangesView(self._change_console, self.take_snapshot, self.compare_snapshot,
                                   self.delete_snapshot)
        self.message = QWidget()
        self.message.setObjectName("page")
        for w in (self.listview, self.overview, self.topology, self.review, self.changes, self.greenops,
                  self.message):
            self.stack.addWidget(w)
        self.links_bar = LinksBar(self.open_user_link)
        explorer = QWidget()
        ev = QVBoxLayout(explorer)
        ev.setContentsMargins(0, 0, 0, 0)
        ev.setSpacing(0)
        ev.addWidget(self.links_bar)
        ev.addWidget(self.stack, 1)
        self.tabs.addTab(explorer, Icons.get("folder"), "Explorateur")
        for side in (QTabBar.ButtonPosition.LeftSide, QTabBar.ButtonPosition.RightSide):
            self.tabs.tabBar().setTabButton(0, side, None)
        self.tabs.setMinimumWidth(CENTER_MIN_WIDTH)     # jamais bloqué par le contenu d'une vue
        self.split.addWidget(self.tabs)
        self.details = DetailsPane(self)
        self.split.addWidget(self.details)
        self.split.setStretchFactor(0, 0)
        self.split.setStretchFactor(1, 1)
        self.split.setStretchFactor(2, 0)
        try:
            nav_w = int(self.config.settings.get("navWidth", NAV_WIDTH) or NAV_WIDTH)
        except (TypeError, ValueError):
            nav_w = NAV_WIDTH
        self.split.setSizes([max(180, min(nav_w, 900)), 900, 300])
        self.details.setVisible(self.act_details.isChecked())
        return self.split

    def _store_split(self):
        sizes = self.split.sizes()
        if sizes and sizes[0] > 0 and self.config.settings.get("navWidth") != sizes[0]:
            self.config.settings["navWidth"] = sizes[0]
            self._save()

    def _reset_split(self, index):
        """Double-clic sur la poignée du panneau de gauche : largeur d'origine."""
        if index != 1:
            return
        sizes = self.split.sizes()
        sizes[1] += sizes[0] - NAV_WIDTH
        sizes[0] = NAV_WIDTH
        self.split.setSizes(sizes)
        self._store_split()

    def _build_statusbar(self):
        sb = self.statusBar()
        sb.setSizeGripEnabled(False)
        self.st_count = QLabel("")
        self.st_msg = QLabel("")
        sb.addWidget(self.st_count)
        sb.addWidget(self.st_msg, 1)
        self.st_conn = QLabel("Non connecté")
        self.st_req = QLabel("")
        self.st_req.setToolTip(f"Requêtes envoyées à ce cluster dans la dernière minute. Limite de l'outil : "
                               f"{RATE_PER_S} par seconde (pointes à {RATE_BURST}), {MAX_PARALLEL} à la fois, "
                               "rien en tâche de fond.")
        self.st_ver = QLabel(f"v{VERSION}")
        self.st_ver.setToolTip(version_details())
        for w in (self.st_conn, self.st_req, self.st_ver):
            sb.addPermanentWidget(w)
        self._req_timer = QTimer(self)                 # simple relecture du compteur : aucune requête réseau
        self._req_timer.setInterval(2000)
        self._req_timer.timeout.connect(self._update_req_counter)
        self._req_timer.start()

    def _restore_geometry(self):
        geo = self.config.settings.get("windowGeometry") or ""
        ok = False
        if geo:
            try:
                ok = self.restoreGeometry(QByteArray.fromBase64(geo.encode()))
            except Exception:  # noqa: BLE001
                ok = False
        if not ok:
            self.resize(1320, 820)

    # ------------------------------------------------------------------ utilitaires
    def flash(self, text, ms=5000):
        self._flash_token += 1
        tok = self._flash_token
        self.st_msg.setText(text)
        QTimer.singleShot(ms, lambda: tok == self._flash_token and self.st_msg.setText(""))

    def bg(self, fn, ok=None, err=None):
        """Lance fn() en arrière-plan ; ok(résultat) ou err(message) ensuite, dans l'interface."""
        self._busy += 1
        if self._busy == 1:
            QApplication.setOverrideCursor(Qt.CursorShape.BusyCursor)

        def done(res, error):
            self._busy = max(0, self._busy - 1)
            if self._busy == 0:
                QApplication.restoreOverrideCursor()
            if error is not None:
                if err:
                    err(error)
                else:
                    self.flash(f"Erreur : {error}", 10000)
                    QMessageBox.warning(self, APP_NAME, str(error))
            elif ok:
                ok(res)
        run_async(fn, done)

    def _save(self):
        try:
            self.config.save()
        except OSError as exc:
            self.flash(f"Réglages non enregistrés : {exc}", 10000)

    def _kube(self):
        return self.kubes.get((self.loc.get("acc"), self.loc.get("cid")))

    # ------------------------------------------------------------------ arbre de navigation
    def _nav_add(self, parent_iid, iid, text, icon=None, index=None, placeholder=None, color=None):
        it = QTreeWidgetItem([text])
        it.setData(0, Qt.ItemDataRole.UserRole, iid)
        if icon:
            it.setIcon(0, Icons.get(icon))
        if color:
            it.setForeground(0, QBrush(QColor(color)))
        parent = self.nav_items.get(parent_iid) if parent_iid else None
        if parent is None:
            if index is None:
                self.nav.addTopLevelItem(it)
            else:
                if index == 0 and iid != "FAVS" and "FAVS" in self.nav_items:
                    index = 1                          # les favoris restent tout en haut
                self.nav.insertTopLevelItem(index, it)
        else:
            parent.addChild(it)
        self.nav_items[iid] = it
        if placeholder is not None:
            ph = QTreeWidgetItem([placeholder])
            ph.setData(0, Qt.ItemDataRole.UserRole, iid + SEP + "~")
            ph.setFlags(Qt.ItemFlag.ItemIsEnabled)
            ph.setForeground(0, QBrush(QColor(C["text2"])))
            it.addChild(ph)
            self.nav_items[iid + SEP + "~"] = ph
        return it

    def _nav_children(self, iid):
        it = self.nav_items.get(iid)
        if it is None:
            return []
        return [it.child(i).data(0, Qt.ItemDataRole.UserRole) for i in range(it.childCount())]

    def _nav_is_lazy(self, iid):
        kids = self._nav_children(iid)
        return len(kids) == 1 and str(kids[0]).endswith(SEP + "~")

    def _nav_set_placeholder(self, iid, text):
        ph = self.nav_items.get(iid + SEP + "~")
        if ph is not None:
            ph.setText(0, text)

    def _nav_clear(self, iid):
        it = self.nav_items.get(iid)
        if it is None:
            return
        for child_iid in list(self._descendants(it)):
            self.nav_items.pop(child_iid, None)
        it.takeChildren()

    def _descendants(self, it):
        for i in range(it.childCount()):
            ch = it.child(i)
            yield ch.data(0, Qt.ItemDataRole.UserRole)
            yield from self._descendants(ch)

    def _nav_remove(self, iid):
        it = self.nav_items.get(iid)
        if it is None:
            return
        self._nav_clear(iid)
        self.nav_items.pop(iid, None)
        parent = it.parent()
        if parent is None:
            self.nav.takeTopLevelItem(self.nav.indexOfTopLevelItem(it))
        else:
            parent.removeChild(it)

    def _nav_current(self, cur, _prev):
        if self._syncing or cur is None:
            return
        loc = self._loc_from_iid(cur.data(0, Qt.ItemDataRole.UserRole) or "")
        if loc and loc != self.loc:
            self.navigate(loc)

    def _nav_clicked(self, item, _col):
        if self._syncing:
            return
        iid = str(item.data(0, Qt.ItemDataRole.UserRole) or "")
        if iid.startswith("LNK" + SEP):              # lien d'un dossier : ouvert dans le navigateur
            ln = self._link_from_iid(iid)
            if ln:
                self.open_user_link(ln)
            return
        loc = self._loc_from_iid(item.data(0, Qt.ItemDataRole.UserRole) or "")
        if loc and loc != self.loc:
            self.navigate(loc)
        elif not loc and self._base_iid(item.data(0, Qt.ItemDataRole.UserRole)).startswith("G" + SEP):
            item.setExpanded(not item.isExpanded())

    # ------------------------------------------------------------------ connexions et comptes
    def _load_accounts(self):
        self._render_favorites()
        for a in self.config.accounts:
            self._register_account(a)

    @staticmethod
    def _is_direct(meta):
        return (meta or {}).get("kind") == "cluster"

    def _acc_iid(self, name):
        meta = self.account_meta.get(name)
        return f"C{SEP}{name}{SEP}{DirectAccount.CID}" if self._is_direct(meta) else f"A{SEP}{name}"

    def _known_namespaces(self, acc, cid):
        """Namespaces déjà connus d'une connexion (indiqués à la main + vus à la dernière connexion)."""
        meta = self.account_meta.get(acc, {})
        cached = self.config.data.get("nsCache", {}).get(f"{acc}{SEP}{cid}", [])
        names = set(meta.get("namespaces", []) if self._is_direct(meta) else []) | set(cached)
        show_sys = self.act_system.isChecked()
        return sorted(n for n in names if show_sys or not is_system_ns(n) or n in meta.get("namespaces", []))

    def _register_account(self, meta, index=None):
        name = meta["name"]
        self.account_meta[name] = meta
        if self._is_direct(meta):
            acc = self.accounts[name] = DirectAccount(meta)
            self.clusters[(name, acc.CID)] = acc.cluster()
            iid = self._acc_iid(name)
            if iid not in self.nav_items:
                known = self._known_namespaces(name, acc.CID)
                self._nav_add(None, iid, name, "openshift", index=index,
                              placeholder=None if known else "Code à saisir (clic pour se connecter)")
                for ns in known:            # namespaces déjà connus : visibles (et cherchables) avant connexion
                    self._nav_add(iid, f"N{SEP}{name}{SEP}{acc.CID}{SEP}{ns}", ns,
                                  "folder_sys" if is_system_ns(ns) else "folder", placeholder="")
            return
        secret = SESSION_SECRETS.get(name)
        if secret:
            self.accounts[name] = self._ibm_session(meta, apikey=secret)
        iid = f"A{SEP}{name}"
        if iid not in self.nav_items:
            self._nav_add(None, iid, name, "account", index=index,
                          placeholder="Chargement…" if secret else "Code à saisir (clic pour se connecter)")

    def _ensure_account(self, name, ask=True, notice=""):
        """Compte IBM Cloud ouvert ; demande un code à usage unique (ou une clé API) si besoin."""
        acc = self.accounts.get(name)
        if acc is not None or not ask:
            return acc
        meta = self.account_meta.get(name)
        if not meta:
            return None
        iks = bool(meta.get("clusters"))
        r = ask_login(self, title=f"{'Cluster Kubernetes' if iks else 'Compte IBM Cloud'} « {name} »",
                      intro=(notice.rstrip(".") + ". " if notice else "") + (
                          "Comme « ibmcloud login --sso » puis « ibmcloud ks cluster config » : un code suffit."
                          if iks else "Comme « ibmcloud login --sso » : un code à usage unique suffit."),
                      iam_url=meta.get("iamUrl"))
        if not r or not r.get("code"):
            return None
        return self._open_ibm(meta, r["code"])

    @staticmethod
    def _ibm_session(meta, apikey=None, passcode=None):
        acc = IbmAccount(meta["name"], apikey=apikey, passcode=passcode, iam_url=meta.get("iamUrl"),
                         cs_url=meta.get("csUrl"), account=meta.get("account"), only=meta.get("clusters"))
        acc.account_name = meta.get("accountName", "")
        return acc

    def _choose_account(self, name, choices):
        """Comme « Select an account » de « ibmcloud login --sso » : le compte choisi est retenu pour cette
        connexion (son identifiant n'est pas un secret) ; la session est gardée, pas besoin d'un nouveau code."""
        labels = [f"{n}  ({g})" for g, n in choices]
        item, ok = QInputDialog.getItem(self, APP_NAME, f"« {name} » : ton code donne accès à plusieurs comptes "
                                        "IBM Cloud. Lequel utiliser ?", labels, 0, False)
        if not ok or item not in labels:
            return None
        guid, acc_name = choices[labels.index(item)]
        meta = self.account_meta.get(name)
        if meta is not None:
            new = clean_account(dict(meta, account=guid, accountName=acc_name))
            self.account_meta[name] = new
            self.config.data["accounts"] = [new if a["name"] == name else a for a in self.config.accounts]
            self._save()
        acc = self.accounts.get(name)
        if acc is not None and hasattr(acc, "choose_account"):
            acc.choose_account(guid, acc_name)
        return guid

    def _open_ibm(self, meta, code):
        name = meta["name"]
        if is_api_key(code):
            SESSION_SECRETS[name] = code
            acc = self._ibm_session(meta, apikey=code)
        else:
            acc = self._ibm_session(meta, passcode=code)
        self.accounts[name] = acc
        self._nav_set_placeholder(f"A{SEP}{name}", "Chargement…")
        return acc

    def _names(self):
        return [a["name"] for a in self.config.accounts]

    def add_connection(self, *_args, kind="cluster"):
        """Nouvelle connexion, type choisi en haut de la fenêtre : cluster OpenShift (serveur + code, comme
        « oc login »), cluster Kubernetes IKS (nom du cluster + code, comme « ibmcloud ks cluster config ») ou
        compte IBM Cloud entier (code, comme « ibmcloud login --sso »). Le reste est facultatif.
        Depuis la 2.24, seuls les types de KINDS_SHOWN sont proposés (OpenShift seul : le choix du type est masqué)."""
        r = ask_login(self, title="Nouvelle connexion", name="", server="", namespaces="", console="",
                      clusters="", account="", iam_url=IAM_DEFAULT, cs_url=CS_DEFAULT, choose_kind=kind,
                      taken=self._names())
        if r:
            if r.get("kind") == "ibm" or not r.get("server"):
                r = dict(r, kind="ibm")
            self._store_meta(r, None, r.get("code"))

    def add_account(self, *_args):
        self.add_connection(kind="ibm")

    def _store_meta(self, r, old_name, code=None):
        meta = clean_account(r)
        if old_name:
            secret = SESSION_SECRETS.pop(old_name, None)
            self._forget_account(old_name)
            if secret and not code:
                SESSION_SECRETS[meta["name"]] = secret
        self._forget_account(meta["name"])
        self.config.data["accounts"] = [a for a in self.config.accounts if a["name"] not in (meta["name"], old_name)]
        self.config.data["accounts"].append(meta)
        self.account_meta.pop(old_name, None)
        if old_name and old_name != meta["name"]:          # les favoris suivent la connexion renommée
            for f in self.config.data.get("favorites", []):
                if f.get("acc") == old_name:
                    f["acc"] = meta["name"]
        if meta.get("kind") == "cluster":
            for f in self.config.data.get("favorites", []):
                if f.get("acc") == meta["name"]:
                    f["server"] = meta.get("server", "")
        self._save()
        self._register_account(meta)
        if self._is_direct(meta):
            loc = {"view": "cluster", "acc": meta["name"], "cid": DirectAccount.CID}
            if code:
                def failed(e):
                    QMessageBox.warning(self, APP_NAME, f"Connexion à « {meta['name']} » impossible :\n\n{e}")
                    self.navigate({"view": "home"}) if self.loc.get("view") != "home" else self.load_view()
                self._connect(meta["name"], DirectAccount.CID,
                              lambda kube: (self._fill_cluster(meta["name"], DirectAccount.CID), self.navigate(loc)),
                              on_err=failed, code=code)
                return
            self.navigate(loc)
            return
        if code and meta["name"] not in self.accounts:
            self._open_ibm(meta, code)
        it = self.nav_items.get(f"A{SEP}{meta['name']}")
        if it is not None and meta["name"] in self.accounts:
            it.setExpanded(True)
        self.navigate({"view": "account", "acc": meta["name"]})

    def _selected_account(self):
        name = self.loc.get("acc")
        if self.loc.get("view") == "home":
            sel = self.listview.selected()
            name = sel[0]["id"] if sel else None
        return name if name and name != DEMO_NAME and name in self.account_meta else None

    def edit_account(self):
        name = self._selected_account()
        if not name:
            QMessageBox.information(self, APP_NAME, "Sélectionne d'abord une connexion ou un compte.")
            return
        meta = self.account_meta[name]
        if self._is_direct(meta):
            r = ask_login(self, title=f"Connexion « {name} »", name=name, server=meta["server"],
                          namespaces=", ".join(meta.get("namespaces", [])), iam_url=meta.get("iamUrl"),
                          code_required=False, console=meta.get("console", ""),
                          taken=[n for n in self._names() if n != name])
        else:
            iks = bool(meta.get("clusters"))
            r = ask_login(self, title=f"{'Cluster Kubernetes' if iks else 'Compte IBM Cloud'} « {name} »",
                          name=name, iam_url=meta.get("iamUrl"), cs_url=meta.get("csUrl"), code_required=False,
                          clusters=", ".join(meta.get("clusters", [])) if iks else None,
                          namespaces=", ".join(meta.get("namespaces", [])) if iks else None,
                          account=meta.get("account", ""), account_name=meta.get("accountName", ""),
                          taken=[n for n in self._names() if n != name])
            if r:
                r["kind"] = "ibm"
        if r:
            self._store_meta(r, name, r.get("code"))

    def remove_account(self):
        name = self._selected_account()
        if not name:
            QMessageBox.information(self, APP_NAME, "Sélectionne d'abord une connexion ou un compte.")
            return
        if not confirm(self, APP_NAME, f"Retirer « {name} » de la liste ?\n\n(Rien n'est supprimé chez IBM Cloud "
                                       "ni sur le cluster.)", ok="Retirer"):
            return
        self._forget_account(name)
        SESSION_SECRETS.pop(name, None)
        self.account_meta.pop(name, None)
        self.config.data["accounts"] = [a for a in self.config.accounts if a["name"] != name]
        self._save()
        self.navigate({"view": "home"})

    def _forget_account(self, name):
        iid = self._acc_iid(name) if name in self.account_meta else None
        self.accounts.pop(name, None)
        for k in [k for k in self.kubes if k[0] == name]:
            self.kubes.pop(k)
        for k in [k for k in self.clusters if k[0] == name]:
            self.clusters.pop(k)
        for i in {iid, f"A{SEP}{name}", f"C{SEP}{name}{SEP}{DirectAccount.CID}"} - {None}:
            self._nav_remove(i)

    def forget_secrets(self):
        """Ferme toutes les sessions : codes, jetons et clés sont oubliés (ils seront redemandés)."""
        SESSION_SECRETS.clear()
        for name, meta in list(self.account_meta.items()):
            self._forget_account(name)
            self._register_account(meta)
        self.flash("Sessions fermées : un nouveau code sera demandé.")
        if self.loc.get("acc") in self.account_meta:
            self.navigate({"view": "home"})

    def toggle_demo(self, on):
        iid = f"A{SEP}{DEMO_NAME}"
        if on:
            self.accounts[DEMO_NAME] = DemoAccount()
            if iid not in self.nav_items:          # discrète : en bas de l'arbre, en gris
                self._nav_add(None, iid, f"{DEMO_NAME} (données simulées)", "account",
                              placeholder="Chargement…", color=C["text2"])
            self.nav_items[iid].setExpanded(True)
            self.navigate({"view": "account", "acc": DEMO_NAME})
            self.flash("Mode démonstration : données simulées, aucune connexion.")
        else:
            self._forget_account(DEMO_NAME)
            for i in reversed(range(1, self.tabs.count())):
                if getattr(self.tabs.widget(i), "demo_tab", False):
                    self.close_tab(i)
            if self.loc.get("acc") == DEMO_NAME:
                self.navigate({"view": "home"})

    # ------------------------------------------------------------------ navigation
    def _nav_iid(self, loc):
        v = loc.get("view")
        acc, cid, ns = loc.get("acc"), loc.get("cid"), loc.get("ns")
        if v == "account":
            return f"A{SEP}{acc}"
        if v == "cluster":
            return f"C{SEP}{acc}{SEP}{cid}"
        if v == "clusterres":
            return f"R{SEP}{acc}{SEP}{cid}"
        if v == "list" and not ns:
            return f"RV{SEP}{acc}{SEP}{cid}{SEP}{loc['res']['key']}"
        if v == "list":
            return f"V{SEP}{acc}{SEP}{cid}{SEP}{ns}{SEP}{loc['res']['key']}"
        if v in ("overview", "topology", "helm", "all", "review", "changes", "greenops"):
            return f"V{SEP}{acc}{SEP}{cid}{SEP}{ns}{SEP}{v}"
        if v == "folder":
            names = [d["name"] for d in self.config.data.get("folders", [])]
            return f"FOLD{SEP}{names.index(loc['folder'])}" if loc.get("folder") in names else None
        return None

    def _loc_from_iid(self, iid):
        p = str(iid).split(SEP)
        t = p[0]
        if p[-1] == "~":
            return None
        if t == "FX" and len(p) > 2:
            return self._loc_from_iid(SEP.join(p[2:]))
        if t == "FAV" and len(p) == 2 and p[1].isdigit():
            favs = self.config.data.get("favorites", [])
            return self._fav_loc(favs[int(p[1])]) if int(p[1]) < len(favs) else None
        if t == "FOLD" and len(p) == 2 and p[1].isdigit():
            folders = self.config.data.get("folders", [])
            return {"view": "folder", "folder": folders[int(p[1])]["name"]} if int(p[1]) < len(folders) else None
        if t == "A" and len(p) == 2:
            return {"view": "account", "acc": p[1]}
        if t == "C" and len(p) == 3:
            return {"view": "cluster", "acc": p[1], "cid": p[2]}
        if t == "R" and len(p) == 3:
            return {"view": "clusterres", "acc": p[1], "cid": p[2]}
        if t == "RV" and len(p) == 4 and p[3] in CATALOG_BY_KEY:
            return {"view": "list", "acc": p[1], "cid": p[2], "res": CATALOG_BY_KEY[p[3]]}
        if t == "N" and len(p) == 4:
            return {"view": "overview", "acc": p[1], "cid": p[2], "ns": p[3]}
        if t == "V" and len(p) == 5:
            if p[4] in ("overview", "topology", "helm", "all", "review", "changes", "greenops"):
                return {"view": p[4], "acc": p[1], "cid": p[2], "ns": p[3]}
            if p[4] in CATALOG_BY_KEY:
                return {"view": "list", "acc": p[1], "cid": p[2], "ns": p[3], "res": CATALOG_BY_KEY[p[4]]}
        return None

    def navigate(self, loc, push=True):
        if push and self.loc != loc:
            self.back.append(self.loc)
            del self.back[:-50]
            self.fwd.clear()
        self.loc = loc
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.listview.filter_text = ""
        self.topology.filter_text = ""
        self._render_crumbs()
        self._sync_nav()
        self._update_conn()
        self.details.clear()
        self.listview.tree.clearSelection()
        self._update_commands()
        self.act_back.setEnabled(bool(self.back))
        self.act_fwd.setEnabled(bool(self.fwd))
        self.load_view()

    def _sync_nav(self):
        loc = self.loc
        cur = self.nav.currentItem()
        ciid = str(cur.data(0, Qt.ItemDataRole.UserRole) or "") if cur is not None else ""
        if ciid.startswith(("FAV" + SEP, "FOLD" + SEP, "FX" + SEP)) and self._loc_from_iid(ciid) == loc:
            return               # ouvert depuis un favori (ou son arbre) : la sélection y reste, l'arbre des clusters ne bouge pas
        if loc.get("ns") and loc.get("cid"):
            niid = f"N{SEP}{loc['acc']}{SEP}{loc['cid']}{SEP}{loc['ns']}"
            if niid in self.nav_items:
                if self._nav_is_lazy(niid):
                    self._fill_namespace(loc["acc"], loc["cid"], loc["ns"])
                self.nav_items[niid].setExpanded(True)
                if loc["view"] == "list":
                    for g in self._nav_children(niid):
                        if str(g).startswith("G" + SEP) and any(str(c).endswith(SEP + loc["res"]["key"])
                                                                for c in self._nav_children(g)):
                            self.nav_items[g].setExpanded(True)
        iid = self._nav_iid(loc)
        it = self.nav_items.get(iid) if iid else None
        self._syncing = True
        try:
            if it is not None:
                self.nav.setCurrentItem(it)
                self.nav.scrollToItem(it)
            else:
                self.nav.clearSelection()
                self.nav.setCurrentItem(None)
        finally:
            self._syncing = False

    def go_back(self):
        if self.back:
            self.fwd.append(self.loc)
            self.navigate(self.back.pop(), push=False)

    def go_forward(self):
        if self.fwd:
            self.back.append(self.loc)
            self.navigate(self.fwd.pop(), push=False)

    def go_up(self):
        loc = self.loc
        v = loc["view"]
        direct = self._is_direct(self.account_meta.get(loc.get("acc")))
        if v == "account" or (v == "cluster" and direct):
            self.navigate({"view": "home"})
        elif v == "cluster":
            self.navigate({"view": "account", "acc": loc["acc"]})
        elif v == "overview" or (v == "list" and not loc.get("ns")) or v == "clusterres":
            self.navigate({"view": "cluster", "acc": loc["acc"], "cid": loc["cid"]})
        elif loc.get("ns"):
            self.navigate({"view": "overview", "acc": loc["acc"], "cid": loc["cid"], "ns": loc["ns"]})

    def refresh(self):
        loc = self.loc
        kube = self.kubes.get((loc.get("acc"), loc.get("cid")))
        if kube is not None:                           # « Actualiser » relit vraiment le cluster
            kube.forget(loc.get("ns"))
        if loc.get("view") == "folder":
            favs = self.config.data.get("favorites", [])
            for i in self._fav_members(loc.get("folder")):
                k = self.kubes.get((favs[i].get("acc"), favs[i].get("cid")))
                if k is not None and favs[i].get("ns"):
                    k.forget(favs[i]["ns"])
        if loc.get("cid") and loc["view"] == "cluster":
            self.namespaces.pop((loc["acc"], loc["cid"]), None)
        if loc["view"] == "account":
            for k in [k for k in self.clusters if k[0] == loc["acc"]]:
                self.clusters.pop(k)
            iid = f"A{SEP}{loc['acc']}"
            if iid in self.nav_items:
                self._nav_clear(iid)
                ph = QTreeWidgetItem(["Chargement…"])
                ph.setData(0, Qt.ItemDataRole.UserRole, iid + SEP + "~")
                ph.setFlags(Qt.ItemFlag.ItemIsEnabled)
                self.nav_items[iid].addChild(ph)
                self.nav_items[iid + SEP + "~"] = ph
        self._shown_loc = None
        self.load_view()

    def cycle_tab(self, d):
        n = self.tabs.count()
        if n:
            self.tabs.setCurrentIndex((self.tabs.currentIndex() + d) % n)

    # ------------------------------------------------------------------ fil d'Ariane, barre d'état
    @staticmethod
    def _view_label(loc):
        v = loc.get("view")
        if v == "list":
            return loc["res"]["label"]
        if v == "folder":
            return loc.get("folder", "")
        return {"overview": "Vue d'ensemble", "topology": "Topologie", "helm": "Charts Helm",
                "all": "Tous les objets", "clusterres": "Ressources du cluster", "review": "Revue avant mise en prod",
                "changes": "Changements", "greenops": "GreenOps"}.get(v, "")

    def _render_crumbs(self):
        drop_layout_items(self.crumb_lay)
        loc = self.loc
        parts = [("Connexions", {"view": "home"})]
        if loc.get("acc") and not self._is_direct(self.account_meta.get(loc["acc"])):
            parts.append((loc["acc"], {"view": "account", "acc": loc["acc"]}))
        if loc.get("cid"):
            cl = self.clusters.get((loc["acc"], loc["cid"]), {})
            parts.append((cl.get("name", loc["cid"]), {"view": "cluster", "acc": loc["acc"], "cid": loc["cid"]}))
        if loc.get("ns"):
            parts.append((loc["ns"], {"view": "overview", "acc": loc["acc"], "cid": loc["cid"], "ns": loc["ns"]}))
        label = self._view_label(loc)
        if label and loc["view"] not in ("home", "account", "cluster", "overview"):
            parts.append((label, dict(loc)))
        icon = QLabel()
        icon.setPixmap(Icons.get("account").pixmap(16, 16))
        self.crumb_lay.addWidget(icon)
        self.crumb_lay.addSpacing(4)
        for i, (txt, target) in enumerate(parts):
            if i:
                s = QLabel("›")
                s.setObjectName("crumbSep")
                self.crumb_lay.addWidget(s)
            b = QToolButton()
            b.setText(txt)
            b.clicked.connect(lambda _c=False, t=target: self.navigate(t))
            self.crumb_lay.addWidget(b)
        self.crumb_lay.addStretch(1)
        what = {"list": label, "topology": "la topologie", "account": "les clusters", "cluster": "les namespaces",
                "folder": "le dossier", "review": "la revue", "changes": "les changements", "greenops": "GreenOps",
                "all": "les types", "home": "les connexions", "helm": "les charts", "clusterres": "les ressources"}.get(
            loc["view"], "")
        self.search.setPlaceholderText(f"Rechercher dans {what}" if what else "Rechercher")

    def update_status_counts(self):
        w = self.stack.currentWidget()
        if w is self.listview:
            n = self.listview.visible_count()
            s = len(self.listview.tree.selectedItems())
            self.st_count.setText(f"{n} élément{'s' if n > 1 else ''}" +
                                  (f"    {s} sélectionné{'s' if s > 1 else ''}" if s else ""))
        elif w is self.topology:
            self.st_count.setText(f"{self.topology.visible_count()} objets")
        else:
            self.st_count.setText("")

    def _update_conn(self):
        loc = self.loc
        if loc.get("cid"):
            cl = self.clusters.get((loc["acc"], loc["cid"]), {})
            kube = self.kubes.get((loc["acc"], loc["cid"]))
            state = (f"connecté ({kube.user})" if getattr(kube, "user", "") else "connecté") if kube \
                else "non connecté"
            self.st_conn.setText(f"{cl.get('name')} · {'OpenShift' if cl.get('type') == 'openshift' else 'Kubernetes'} "
                                 f"{cl.get('version', '')} · {cl.get('region', '')} · {state}")
            self.act_private.blockSignals(True)
            self.act_private.setChecked(bool(self.config.cluster_pref(loc["cid"]).get("private", False)))
            self.act_private.blockSignals(False)
        elif loc.get("acc"):
            self.st_conn.setText(f"Compte : {loc['acc']}" + (" (données simulées)" if loc["acc"] == DEMO_NAME else ""))
        else:
            self.st_conn.setText("Non connecté")
        cl = self.clusters.get((loc.get("acc"), loc.get("cid")), {})
        self.act_private.setEnabled(bool(cl.get("private")) and loc.get("acc") != DEMO_NAME)
        self.act_reconnect.setEnabled(bool(loc.get("cid")))
        self.act_copy_cli.setEnabled(bool(loc.get("cid")))
        self.act_copy_oc.setEnabled(bool(loc.get("cid")))



    def _update_req_counter(self):
        kube = self.kubes.get((self.loc.get("acc"), self.loc.get("cid")))
        n = kube.requests_last_minute() if kube is not None else None
        self.st_req.setText("" if n is None else f"{n} requête{'s' if n > 1 else ''}/min")

    # ------------------------------------------------------------------ pages
    def _show(self, widget):
        self.stack.setCurrentWidget(widget)
        self._update_links_bar()
        self.tabs.setCurrentIndex(0)
        self.update_status_counts()

    def _show_message(self, title, text="", icon="welcome", buttons=()):
        old = self.message.layout()
        if old is not None:
            drop_layout_items(old)
            QWidget().setLayout(old)
        lay = QVBoxLayout(self.message)
        lay.setContentsMargins(40, 40, 40, 40)
        lay.addStretch(2)
        ic = QLabel()
        ic.setPixmap(Icons.get(icon).pixmap(48, 48))
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(ic)
        t = QLabel(title)
        t.setTextFormat(Qt.TextFormat.PlainText)
        t.setObjectName("h1")
        t.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t.setWordWrap(True)
        lay.addWidget(t)
        if text:
            s = QLabel(text)
            s.setTextFormat(Qt.TextFormat.PlainText)
            s.setObjectName("sub")
            s.setWordWrap(True)
            s.setAlignment(Qt.AlignmentFlag.AlignCenter)
            s.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            s.setMaximumWidth(620)
            lay.addWidget(s, 0, Qt.AlignmentFlag.AlignHCenter)
        for label, cmd in buttons:
            b = QPushButton(label)
            b.clicked.connect(lambda _c=False, f=cmd: f())
            lay.addWidget(b, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addStretch(3)
        self._show(self.message)

    # ------------------------------------------------------------------ remplissage de l'arbre
    def _expand(self, iid):
        if not iid or not self._nav_is_lazy(iid):
            return
        p = str(iid).split(SEP)
        t = p[0]
        if t == "A":
            name = p[1]
            if name in self._listing:               # liste déjà demandée : on attend sa réponse
                return
            acc = self._ensure_account(name)
            if acc is None:
                self.nav_items[iid].setExpanded(False)
                return
            self._listing.add(name)

            def err(e):
                self._listing.discard(name)
                if getattr(e, "accounts", None):         # plusieurs comptes IBM Cloud : comme « Select an account »
                    if self._choose_account(name, e.accounts):
                        QTimer.singleShot(0, lambda: self._expand(iid))
                        return
                    self.accounts.pop(name, None)            # aucun compte choisi : la session est abandonnée
                    self._nav_set_placeholder(iid, "Code à saisir (clic pour se connecter)")
                    self.nav_items[iid].setExpanded(False)
                    self.flash("Aucun compte IBM Cloud choisi : connexion annulée.", 8000)
                    return
                if getattr(e, "status", None) in (400, 401) and name != DEMO_NAME:
                    self.accounts.pop(name, None)            # code refusé ou session finie : on en redemande un
                    self._nav_set_placeholder(iid, "Code à saisir (clic pour se connecter)")
                    self.nav_items[iid].setExpanded(False)
                    if time.time() - self._auto_prompt.get(name, 0) > 20:
                        self._auto_prompt[name] = time.time()
                        QTimer.singleShot(0, lambda: self._expand_account(name, notice=str(e)))
                        return
                else:
                    self._nav_set_placeholder(iid, "Erreur — voir la barre d'état")
                self.flash(f"IBM Cloud : {e}", 15000)
                if self.loc.get("view") == "account" and self.loc.get("acc") == name:
                    buttons = [("Réessayer", self.refresh)]
                    if getattr(e, "status", None) == 403:
                        buttons = [("Nouvelle connexion…", self.add_connection)]
                    self._show_message("Clusters indisponibles", str(e), "err", buttons)
            self.bg(acc.list_clusters, lambda cls: (self._listing.discard(name), self._fill_clusters(name, cls)), err)
        elif t == "C":
            self._connect(p[1], p[2], lambda kube: self._fill_cluster(p[1], p[2]),
                          on_err=lambda e: self.nav_items.get(iid) and self.nav_items[iid].setExpanded(False))
        elif t == "N":
            self._fill_namespace(p[1], p[2], p[3])
        elif t == "FAV" and len(p) >= 2 and p[1].isdigit():
            self._fill_fav(int(p[1]))

    def _fill_clusters(self, acc, clusters):
        iid = f"A{SEP}{acc}"
        if iid not in self.nav_items:
            return
        self._nav_clear(iid)
        for c in clusters:
            self.clusters[(acc, c["id"])] = c
            ciid = f"C{SEP}{acc}{SEP}{c['id']}"
            self._nav_add(iid, ciid, c["name"], c["type"], placeholder="Connexion…")
        if not clusters:
            self._nav_add(iid, iid + SEP + "none", "(aucun cluster Kubernetes / OpenShift)")
            self.nav_items[iid + SEP + "none"].setFlags(Qt.ItemFlag.ItemIsEnabled)
        self.nav_items[iid].setExpanded(True)
        if self.loc.get("view") == "account" and self.loc.get("acc") == acc:
            self.load_view()

    def _connect(self, acc, cid, then, on_err=None, code=None, attempt=0, waiting=None):
        key = (acc, cid)
        if key in self.kubes:
            then(self.kubes[key])
            return
        if key in self._pending:                     # connexion déjà en cours : on attend son résultat
            self._pending[key].append((then, on_err))
            return
        account = self.accounts.get(acc)
        cluster = self.clusters.get(key)
        if not account or not cluster:
            if on_err:
                on_err(ErrText("Connexion indisponible : rouvre le compte ou la connexion."))
            return
        private = bool(self.config.cluster_pref(cid).get("private", False)) and bool(cluster.get("private"))
        ciid = f"C{SEP}{acc}{SEP}{cid}"
        self._pending[key] = waiting or [(then, on_err)]
        needs = getattr(account, "needs_code", None)
        if not code and needs and needs(cluster, private):
            r = self._ask_cluster_code(acc, cid)
            if not r or not r.get("code"):
                self._nav_set_placeholder(ciid, "Code à saisir (clic pour se connecter)")
                for _then, fail in self._pending.pop(key, []):
                    if fail:
                        fail(ErrText("Connexion annulée : il faut un code à usage unique."))
                return
            code = r["code"]
            cluster = self.clusters.get(key, cluster)
        meta = self.account_meta.get(acc, {})
        declared = meta.get("namespaces", []) if self._is_direct(meta) else \
            (self.config.cluster_pref(cid).get("namespaces") or meta.get("namespaces", []))
        self.flash(f"Connexion à {cluster['name']}…", 30000)
        self._nav_set_placeholder(ciid, "Connexion…")

        console_set = meta.get("console", "") if self._is_direct(meta) else ""
        ingress = cluster.get("ingress", "")

        def work():
            kube = account.connect(cluster, private, code) if code else account.connect(cluster, private)
            names, how = kube.namespaces(declared)
            fallback = f"https://console-openshift-console.{ingress}" if ingress and cluster["type"] == "openshift" \
                else ""
            kube.console = console_set or kube.find_console(fallback)
            return kube, names, how

        def ok(res):
            kube, nss, how = res
            self.kubes[key] = kube
            self.namespaces[key] = nss
            who = f" en tant que {kube.user}" if getattr(kube, "user", "") else ""
            note = {"tous": "", "projets": " (tes projets)", "déclarés": " (indiqués dans la connexion)"}.get(how, "")
            self.flash(f"Connecté à {cluster['name']}{who} : {len(nss)} namespace(s){note}.", 8000)
            self.config.data.setdefault("nsCache", {})[f"{acc}{SEP}{cid}"] = list(nss)[:3000]
            self._save()
            if ciid in self.nav_items:
                self._fill_cluster(acc, cid)
            self._update_conn()
            self._update_commands()
            for then_cb, _fail in self._pending.pop(key, []):
                if then_cb:
                    then_cb(kube)

        def err(e):
            if getattr(e, "status", None) == 401 and needs and attempt < 2 and acc != DEMO_NAME:
                self._notice[key] = str(e)              # code refusé ou expiré : on en redemande un tout de suite
                self._connect(acc, cid, None, attempt=attempt + 1, waiting=self._pending.pop(key, []))
                return
            needs_now = needs and needs(cluster, private)
            self._nav_set_placeholder(ciid, "Code à saisir (clic pour se connecter)" if needs_now
                                      else "Échec de connexion")
            self.flash(f"Connexion impossible : {e}", 20000)
            waiting = self._pending.pop(key, [])
            if any(fail for _then, fail in waiting):
                for _then, fail in waiting:
                    if fail:
                        fail(e)
            else:
                QMessageBox.warning(self, APP_NAME, f"Connexion au cluster {cluster['name']} impossible :\n\n{e}")
        self.bg(work, ok, err)

    def _ask_cluster_code(self, acc, cid):
        """Fenêtre du code pour un cluster ; pour une connexion directe, serveur et namespaces y sont modifiables."""
        meta = self.account_meta.get(acc, {})
        cluster = self.clusters[(acc, cid)]
        notice = self._notice.pop((acc, cid), "")
        lead = (notice.rstrip(".") + ".\n\n") if notice else ""
        if self._is_direct(meta):
            r = ask_login(self, title=f"Connexion à « {acc} »", intro=lead.strip(),
                          server=meta["server"], namespaces=", ".join(meta.get("namespaces", [])),
                          iam_url=meta.get("iamUrl"))
            if r and (r["server"] != meta["server"] or r["namespaces"] != meta.get("namespaces", [])):
                new = clean_account(dict(meta, server=r["server"], namespaces=r["namespaces"]))
                self.config.data["accounts"] = [new if a["name"] == acc else a for a in self.config.accounts]
                self.account_meta[acc] = new
                self.accounts[acc].update(new)
                self.clusters[(acc, cid)] = self.accounts[acc].cluster()
                self._save()
            return r
        prefs = self.config.cluster_pref(cid)
        account = self.accounts.get(acc)
        r = ask_login(self, title=f"Cluster « {cluster['name']} »",
                      intro=lead + "Il faut un nouveau code : chacun ne sert qu'une fois.",
                      namespaces=", ".join(prefs.get("namespaces", [])),
                      iam_url=getattr(account, "iam_url", IAM_DEFAULT))
        if r and r.get("namespaces") != prefs.get("namespaces", []):
            prefs["namespaces"] = r.get("namespaces", [])
            self._save()
        return r

    def _drop_session(self, key):
        """Session refusée (HTTP 401) : on oublie le jeton ; la prochaine connexion redemandera un code."""
        self.kubes.pop(key, None)
        acc, cl = self.accounts.get(key[0]), self.clusters.get(key)
        if acc is not None and cl is not None and hasattr(acc, "invalidate"):
            acc.invalidate(cl)
        self._update_conn()

    def _load_error(self, seq, title, e):
        if seq != self._load_seq:
            return
        if getattr(e, "status", None) == 401 or "HTTP 401" in str(e):
            key = (self.loc.get("acc"), self.loc.get("cid"))
            self._drop_session(key)
            if time.time() - self._auto_prompt.get(key, 0) > 20:       # session expirée : nouveau code demandé
                self._auto_prompt[key] = time.time()
                self._notice[key] = "Ta session a expiré : saisis un nouveau code à usage unique"
                self.load_view()
                return
            self._show_message("Session expirée", "Le cluster n'accepte plus ta session. Reconnecte-toi avec un "
                               "nouveau code à usage unique.", "warn", [("Se reconnecter…", self.load_view)])
            return
        self._show_message(title, str(e), "err", [("Réessayer", self.load_view)])

    def _fill_cluster(self, acc, cid):
        ciid = f"C{SEP}{acc}{SEP}{cid}"
        if ciid not in self.nav_items:
            return
        expanded = {i for i, it in self.nav_items.items() if it.isExpanded()}
        self._nav_clear(ciid)
        riid = f"R{SEP}{acc}{SEP}{cid}"
        self._nav_add(ciid, riid, "Ressources du cluster", "clusterres")
        for k in CLUSTER_KEYS:
            r = CATALOG_BY_KEY[k]
            self._nav_add(riid, f"RV{SEP}{acc}{SEP}{cid}{SEP}{k}", r["label"], r["icon"])
        show_sys = self.act_system.isChecked()
        for ns in self.namespaces.get((acc, cid), []):
            if not show_sys and is_system_ns(ns):
                continue
            niid = f"N{SEP}{acc}{SEP}{cid}{SEP}{ns}"
            self._nav_add(ciid, niid, ns, "folder_sys" if is_system_ns(ns) else "folder", placeholder="")
            if niid in expanded:
                self._fill_namespace(acc, cid, ns)
                self.nav_items[niid].setExpanded(True)
        self.nav_items[ciid].setExpanded(True)
        self._sync_nav()

    def _fill_namespace(self, acc, cid, ns):
        niid = f"N{SEP}{acc}{SEP}{cid}{SEP}{ns}"
        if niid not in self.nav_items:
            return
        self._nav_clear(niid)
        self._ns_tree(niid, acc, cid, ns, None, self.clusters.get((acc, cid), {}).get("type"))

    def _ns_tree(self, parent, acc, cid, ns, wrap, cl_type):
        """Les vues d'un namespace (vue d'ensemble, topologie, groupes de ressources…) sous parent. wrap change les
        identifiants (sous un favori : FX::n° du favori::identifiant habituel). Aucune requête."""
        wrap = wrap or (lambda x: x)
        base = f"V{SEP}{acc}{SEP}{cid}{SEP}{ns}{SEP}"
        for v, label, icon in (("overview", "Vue d'ensemble", "overview"), ("topology", "Topologie", "topology"),
                               ("helm", "Charts Helm", "helm")):
            self._nav_add(parent, wrap(base + v), label, icon)
        for gname, _gicon, keys in NAV_GROUPS:
            giid = wrap(f"G{SEP}{acc}{SEP}{cid}{SEP}{ns}{SEP}{gname}")
            self._nav_add(parent, giid, gname, "folder")
            for k in keys:
                if k in OPENSHIFT_ONLY and cl_type != "openshift":
                    continue
                r = CATALOG_BY_KEY[k]
                self._nav_add(giid, wrap(base + k), r["label"], r["icon"])
        self._nav_add(parent, wrap(base + "events"), "Événements", "event")
        self._nav_add(parent, wrap(base + "changes"), "Changements", "history")
        self._nav_add(parent, wrap(base + "review"), "Revue avant mise en prod", "review")
        self._nav_add(parent, wrap(base + "greenops"), "GreenOps", "green")
        self._nav_add(parent, wrap(base + "all"), "Tous les objets", "all")

    def _fill_fav(self, i):
        """Sous un favori de namespace : le même arbre que sous le namespace dans les clusters (sans requête ; la
        connexion se fait quand on ouvre une vue, comme pour le favori lui-même)."""
        favs = self.config.data.get("favorites", [])
        iid = f"FAV{SEP}{i}"
        if not 0 <= i < len(favs) or iid not in self.nav_items:
            return
        f = favs[i]
        loc = self._fav_loc(f) or {}
        if not loc.get("ns"):
            return
        cl_type = self.clusters.get((loc["acc"], loc["cid"]), {}).get("type")
        if cl_type and f.get("type") != cl_type:
            f["type"] = cl_type                        # retenu pour la prochaine fois (cluster pas encore connu)
            self._save()
        self._nav_clear(iid)
        prefix = f"FX{SEP}{i}{SEP}"
        self._ns_tree(iid, loc["acc"], loc["cid"], loc["ns"], lambda x: prefix + x,
                      cl_type or f.get("type") or "openshift")

    @staticmethod
    def _base_iid(iid):
        """Identifiant habituel d'un élément de l'arbre (sans le préfixe FX::n° des vues sous un favori)."""
        p = str(iid or "").split(SEP)
        return SEP.join(p[2:]) if p[0] == "FX" and len(p) > 2 else str(iid or "")

    def toggle_system(self, on):
        self.config.settings["showSystemNamespaces"] = bool(on)
        self._save()
        for (acc, cid) in list(self.kubes):
            self._fill_cluster(acc, cid)
        if self.loc.get("view") == "cluster":
            self.load_view()

    def toggle_details(self, on):
        self.config.settings["detailsPane"] = bool(on)
        self.details.setVisible(bool(on))
        self._save()

    def toggle_private(self, on):
        loc = self.loc
        if not loc.get("cid"):
            return
        self.config.cluster_pref(loc["cid"])["private"] = bool(on)
        self._save()
        self.kubes.pop((loc["acc"], loc["cid"]), None)
        self.flash("Point d'accès modifié : reconnexion.")
        self.load_view()

    def reconnect(self):
        loc = self.loc
        if loc.get("cid"):
            self._drop_session((loc["acc"], loc["cid"]))
            self._shown_loc = None
            self.load_view()



    # ------------------------------------------------------------------ contenus
    def load_view(self):
        self._load_seq += 1
        seq = self._load_seq
        loc = self.loc
        v = loc["view"]
        if v == "home":
            self._shown_loc = loc
            names = list(self.account_meta) + ([DEMO_NAME] if DEMO_NAME in self.accounts else [])
            if names:
                rows = []
                for a in names:
                    meta = self.account_meta.get(a, {})
                    if a == DEMO_NAME:
                        vals, icon, lvl, props = [a, "Démonstration", "données simulées", "", "simulé"], "account", \
                            "ok", []
                    elif self._is_direct(meta):
                        on = (a, DirectAccount.CID) in self.kubes
                        vals = [a, "Cluster OpenShift", meta["server"], ", ".join(meta.get("namespaces", [])),
                                "connecté" if on else "code à saisir"]
                        icon, lvl = "openshift", "ok" if on else "off"
                        props = [("Serveur", meta["server"]), ("Namespaces", ", ".join(meta.get("namespaces", [])))]
                    else:
                        on = a in self.accounts
                        iks = ", ".join(meta.get("clusters", []))
                        vals = [a, "Cluster Kubernetes" if iks else "Compte IBM Cloud", iks or meta.get("csUrl", ""),
                                ", ".join(meta.get("namespaces", [])), "session ouverte" if on else "code à saisir"]
                        icon, lvl = "kubernetes" if iks else "account", "ok" if on else "off"
                        props = ([("Cluster(s)", iks), ("Namespaces", ", ".join(meta.get("namespaces", [])))]
                                 if iks else []) + [
                            ("Compte", meta.get("accountName") or meta.get("account") or "choisi à la connexion"),
                            ("Point d'accès IAM", meta.get("iamUrl", "")),
                            ("Point d'accès Containers", meta.get("csUrl", ""))]
                    rows.append({"id": a, "values": vals, "icon": icon, "level": lvl, "props": props,
                                 "kind_label": vals[1]})
                self.listview.configure_columns([("Nom", 240, "w"), ("Type", 150, "w"), ("Adresse", 360, "w"),
                                                 ("Namespaces", 200, "w"), ("État", 120, "w")])
                self.listview.set_rows(rows)
                self._show(self.listview)
            elif "iks" in KINDS_SHOWN or "ibm" in KINDS_SHOWN:
                self._show_message(f"Bienvenue dans {APP_NAME}",
                                   "Ajoute une connexion : un cluster OpenShift (adresse du serveur et code, comme "
                                   "« oc login -u passcode ») ou un cluster Kubernetes IKS (nom du cluster et code, "
                                   "comme « ibmcloud ks cluster config »). Pas besoin de clé API.\n\n"
                                   "Si tes droits IBM Cloud permettent de lister les clusters, tu peux aussi ajouter "
                                   "le compte IBM Cloud entier. Pour essayer sans rien connecter : Aide › Mode "
                                   "démonstration.",
                                   "welcome", [("Nouvelle connexion…", self.add_connection),
                                               ("Ajouter un compte IBM Cloud…", self.add_account)])
            else:                                    # 2.24 : OpenShift seul (KINDS_SHOWN)
                self._show_message(f"Bienvenue dans {APP_NAME}",
                                   "Ajoute une connexion à un cluster OpenShift : l'adresse du serveur et un code, "
                                   "comme « oc login -u passcode ». Pas besoin de clé API.\n\n"
                                   "Pour essayer sans rien connecter : Aide › Mode démonstration.",
                                   "welcome", [("Nouvelle connexion…", self.add_connection)])
            return
        if v == "account":
            acc = loc["acc"]
            if acc not in self.accounts:
                self._show_message(f"Compte « {acc} »", "Ouvre une session avec un code à usage unique (comme "
                                   "« ibmcloud login --sso »).", "account",
                                   [("Se connecter…", lambda: self._expand_account(acc))])
                return
            cls = [c for (a, _), c in self.clusters.items() if a == acc]
            iid = f"A{SEP}{acc}"
            if not cls and self._nav_is_lazy(iid):
                self._show_message("Chargement des clusters…", "Interrogation de l'API IBM Cloud Containers.", "account")
                self.nav_items[iid].setExpanded(True)
                self._expand(iid)
                return
            self._shown_loc = loc
            self.listview.configure_columns([("Nom", 230, "w"), ("Type", 110, "w"), ("Version", 150, "w"),
                                             ("Région", 90, "w"), ("État", 90, "w"), ("Workers", 70, "e"),
                                             ("Groupe de ressources", 150, "w"), ("Point d'accès", 320, "w")])
            rows = []
            for c in cls:
                lvl = "ok" if c["state"] == "normal" else ("warn" if c["state"] in ("warning", "pending", "deploying")
                                                           else "err")
                private = self.config.cluster_pref(c["id"]).get("private") and c["private"]
                rows.append({"id": c["id"], "icon": c["type"], "level": lvl, "cluster": c,
                             "values": [c["name"], "OpenShift" if c["type"] == "openshift" else "Kubernetes",
                                        c["version"], c["region"], c["state"], c["workers"], c["resourceGroup"],
                                        c["private"] if private else c["public"]],
                             "kind_label": "Cluster " + ("OpenShift" if c["type"] == "openshift" else "Kubernetes"),
                             "props": [("ID", c["id"]), ("Fournisseur", c["provider"]), ("Ingress", c["ingress"]),
                                       ("Point d'accès public", c["public"] or "—"),
                                       ("Point d'accès privé", c["private"] or "—")]})
            self.listview.set_rows(rows, "Aucun cluster Kubernetes ou OpenShift dans ce compte.")
            self._show(self.listview)
            return
        if v == "folder":
            self._load_folder(seq, loc)
            return
        key = (loc["acc"], loc["cid"])
        if key not in self.kubes:
            cl = self.clusters.get(key)
            if cl is None:
                self._show_message("Cluster inconnu", "Rouvre le compte pour recharger la liste des clusters.", "err",
                                   [("Ouvrir le compte", lambda: self.navigate({"view": "account",
                                                                                "acc": loc["acc"]}))])
                return
            self._show_message("Connexion au cluster…", cl.get("name", ""), cl.get("type", "kubernetes"))

            def failed(e):
                if self.loc is loc:
                    cancelled = str(e).startswith("Connexion annulée")
                    self._show_message("Pas encore connecté" if cancelled else "Connexion impossible", str(e),
                                       "openshift" if cancelled else "err",
                                       [("Se connecter…" if cancelled else "Réessayer", self.load_view)])
            self._connect(loc["acc"], loc["cid"], lambda kube: self.loc is loc and self._after_connect(loc),
                          on_err=failed)
            return
        kube = self.kubes[key]
        if self._shown_loc != loc and v != "clusterres":
            label = self._view_label(loc) or (self.clusters.get(key, {}).get("name", "") if v == "cluster" else "")
            self._show_message("Chargement…", label, {"overview": "overview", "topology": "topology",
                                                      "helm": "helm"}.get(v, "folder"))
        self._shown_loc = loc
        if v == "cluster":
            if self._nav_is_lazy(f"C{SEP}{loc['acc']}{SEP}{loc['cid']}"):
                self._fill_cluster(*key)
            self._load_list(seq, kube, CATALOG_BY_KEY["namespaces"], None, ns_mode=True)
        elif v == "clusterres":
            rows = [{"id": k, "values": [CATALOG_BY_KEY[k]["label"], "Ressource du cluster"],
                     "icon": CATALOG_BY_KEY[k]["icon"], "goto": k} for k in CLUSTER_KEYS]
            self.listview.configure_columns([("Nom", 300, "w"), ("Type", 200, "w")])
            self.listview.set_rows(rows)
            self._show(self.listview)
        elif v == "list":
            self._load_list(seq, kube, loc["res"], loc.get("ns"))
        elif v == "overview":
            self._load_overview(seq, kube, loc)
        elif v == "topology":
            self._load_topology(seq, kube, loc)
        elif v == "helm":
            self._load_helm(seq, kube, loc)
        elif v == "all":
            self._load_all(seq, kube, loc)
        elif v == "review":
            self._load_review(seq, kube, loc)
        elif v == "changes":
            self._load_changes(seq, kube, loc)
        elif v == "greenops":
            self._load_greenops(seq, kube, loc)

    def _reopen_account(self, name):
        """Nouvelle session IBM Cloud (nouveau code) pour ce compte."""
        meta = self.account_meta.get(name)
        if not meta or self._is_direct(meta):
            return
        SESSION_SECRETS.pop(name, None)
        self._forget_account(name)
        self._register_account(meta)
        self.navigate({"view": "account", "acc": name}) if self.loc.get("acc") != name else self.load_view()

    def _expand_account(self, name, notice=""):
        if self._ensure_account(name, notice=notice) is not None:
            iid = f"A{SEP}{name}"
            if iid in self.nav_items:
                self.nav_items[iid].setExpanded(True)
            self.load_view()

    def _after_connect(self, loc):
        if loc["view"] == "cluster" or self._nav_is_lazy(f"C{SEP}{loc['acc']}{SEP}{loc['cid']}"):
            self._fill_cluster(loc["acc"], loc["cid"])
        self._sync_nav()
        self.load_view()

    def _load_list(self, seq, kube, res, ns, ns_mode=False):
        cols = [("Nom", 280, "w")] + [(h, 380 if h in ("Message", "Images", "Labels", "Sujets") else 140, "w")
                                      for h in res.get("headers", [])] + [("Âge", 60, "e")]

        def ok(items):
            if seq != self._load_seq:
                return
            self.listview.configure_columns(cols)
            rows = object_rows(res, items)
            if ns_mode:
                for r in rows:
                    r["icon"] = "folder_sys" if is_system_ns(r["values"][0]) else "folder"
                if not self.act_system.isChecked():
                    rows = [r for r in rows if not is_system_ns(r["values"][0])]
            self.listview.set_rows(rows, f"Aucun objet « {res['label']} » ici.")
            self._show(self.listview)
            self._apply_filter()

        key = (self.loc.get("acc"), self.loc.get("cid"))

        def err(e):
            if seq != self._load_seq:
                return
            if ns_mode and getattr(e, "status", None) == 403:       # pas le droit de lister : ceux qu'on connaît
                ok([{"metadata": {"name": n, "uid": n}, "status": {"phase": ""}}
                    for n in self.namespaces.get(key, [])])
                return
            self._load_error(seq, f"Impossible de lister {res['label']}", e)
        self.bg(lambda: kube.list(res, ns), ok, err)

    @staticmethod
    def _parallel_lists(kube, keys, ns, failed=None):
        out, lock, todo = {}, threading.Lock(), list(keys)

        def worker():
            while True:
                with lock:
                    if not todo:
                        return
                    k = todo.pop()
                try:
                    items = kube.list(CATALOG_BY_KEY[k], ns)
                except KubeError:
                    items = []
                    if failed is not None:
                        failed.add(k)
                with lock:
                    out[k] = items
        threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(MAX_PARALLEL, len(keys)))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return out

    def _load_overview(self, seq, kube, loc):
        ns = loc["ns"]
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})

        def work():
            out = {"ns": ns, "cluster": cl.get("name", ""),
                   "flavor": "OpenShift" if cl.get("type") == "openshift" else "Kubernetes",
                   "time": time.strftime("%H:%M:%S")}
            keys = [k for g in NAV_GROUPS for k in g[2]] + ["events", "endpoints"]
            keys = [k for k in keys if not (k in OPENSHIFT_ONLY and cl.get("type") != "openshift")]
            failed = set()
            lists = self._parallel_lists(kube, keys, ns, failed)
            out.update(pods=lists.get("pods", []), deployments=lists.get("deployments", []),
                       statefulsets=lists.get("statefulsets", []), services=lists.get("services", []),
                       routes=lists.get("routes", []) + lists.get("ingresses", []))
            has_helm = any(s.get("type") == "helm.sh/release.v1" for s in lists.get("secrets", []))
            out["helm"] = helm_releases(kube.list(CATALOG_BY_KEY["secrets"], ns, "owner=helm")) if has_helm else []
            out["counts"] = {CATALOG_BY_KEY[k]["label"]: len(v) for k, v in lists.items() if k != "endpoints"}
            stamps = [s for s in (kube.fetched_at(CATALOG_BY_KEY[k], ns) for k in lists) if s]
            if stamps:                                 # heure réelle de lecture (listes gardées 30 s au plus)
                out["time"] = time.strftime("%H:%M:%S", time.localtime(min(stamps)))
            out["metrics"] = kube.pod_metrics(ns)
            try:
                out["contacts"] = contacts_from(kube.project_info(ns))
            except KubeError:
                out["contacts"] = []
            out["health"] = health_findings({
                "pods": out["pods"], "deployments": out["deployments"], "statefulsets": out["statefulsets"],
                "jobs": lists.get("jobs", []), "events": lists.get("events", []),
                "quotas": lists.get("resourcequotas", []), "services": out["services"],
                "endpoints": None if "endpoints" in failed else lists.get("endpoints", []),
                "routes": lists.get("routes", []), "metrics": out["metrics"]})
            return out

        def ok(data):
            if seq == self._load_seq:
                self.overview.show_data(data)
                self._show(self.overview)

        def err(e):
            self._load_error(seq, "Vue d'ensemble indisponible", e)
        self.bg(work, ok, err)

    def _review_rule(self, rule, on):
        self.config.data.setdefault("reviewRules", {})[rule] = bool(on)
        self._save()

    def _load_review(self, seq, kube, loc):
        ns = loc["ns"]
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})
        env = self.env_for(loc["acc"], loc["cid"], ns)

        def work():
            keys = ["deployments", "statefulsets", "daemonsets", "deploymentconfigs", "hpa", "services", "endpoints"]
            keys = [k for k in keys if not (k in OPENSHIFT_ONLY and cl.get("type") != "openshift")]
            failed = set()
            lists = self._parallel_lists(kube, keys, ns, failed)
            if "endpoints" in failed:
                lists["endpoints"] = None
            return review_findings(lists, env)

        def ok(findings):
            if seq != self._load_seq:
                return
            self.review.show_data(ns, env, findings, self.config.data.get("reviewRules", {}))
            self._show(self.review)
        self.bg(work, ok, lambda e: self._load_error(seq, "Revue impossible", e))

    def _load_greenops(self, seq, kube, loc):
        ns = loc["ns"]
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})

        def work():
            keys = ["deployments", "statefulsets", "deploymentconfigs", "daemonsets", "cronjobs", "hpa", "pvc",
                    "resourcequotas", "pods"]
            keys = [k for k in keys if not (k in OPENSHIFT_ONLY and cl.get("type") != "openshift")]
            failed = set()
            lists = self._parallel_lists(kube, keys, ns, failed)
            data = dict(lists, quotas=None if "resourcequotas" in failed else lists.get("resourcequotas", []),
                        hpa=None if "hpa" in failed else lists.get("hpa", []), metrics=kube.pod_metrics(ns))
            return greenops_report(data)

        def ok(report):
            if seq != self._load_seq:
                return
            self.greenops.show_data(ns, report)
            self._show(self.greenops)
        self.bg(work, ok, lambda e: self._load_error(seq, "GreenOps impossible", e))

    def copy_terraform(self):
        rep_ = self.greenops.report
        if not rep_:
            return
        cl = self.clusters.get((self.loc.get("acc"), self.loc.get("cid")), {})
        QApplication.clipboard().setText(tr_report(greenops_terraform(rep_, self.loc.get("ns", ""), cl.get("name", ""))))
        self.flash("Texte copié : colle-le dans la demande de modification Terraform.")

    def _load_changes(self, seq, kube, loc):
        ns = loc["ns"]

        def work():
            lists = self._parallel_lists(kube, ["replicasets", "configmaps", "pods", "events"], ns)
            try:
                lists["helm_meta"] = kube.list_meta(CATALOG_BY_KEY["secrets"], ns, "owner=helm")
            except KubeError:
                lists["helm_meta"] = []
            return change_timeline(lists)

        def ok(timeline):
            if seq != self._load_seq:
                return
            self.changes.show_data(ns, timeline, self._photos(loc))
            self._show(self.changes)
        self.bg(work, ok, lambda e: self._load_error(seq, "Chronologie impossible", e))

    def _change_console(self, e):
        if e.get("kind") == "Release":
            base = self._console_base()
            if base:
                self.open_url(console_link(base, "helm", self.loc.get("ns"), name=e["name"]))
            return
        self._health_console(e)

    # ---- photos d'un namespace (enregistrées sur cet ordinateur, jamais de valeur de secret)
    def _photo_dir(self):
        return os.path.join(self.config.dir, "photos")

    @staticmethod
    def _safe(s):
        return re.sub(r"[^A-Za-z0-9._-]+", "_", str(s or ""))[:60]

    def _photos(self, loc):
        prefix = f"{self._safe(loc['acc'])}__{self._safe(loc['cid'])}__{self._safe(loc['ns'])}__"
        try:
            files = sorted((f for f in os.listdir(self._photo_dir()) if f.startswith(prefix) and f.endswith(".json")),
                           reverse=True)
        except OSError:
            return []
        out = []
        for f in files:
            stamp = f[len(prefix):-5]
            try:
                label = time.strftime("photo du %d/%m/%Y à %H:%M", time.strptime(stamp, "%Y%m%d-%H%M%S"))
            except ValueError:
                label = f
            out.append((os.path.join(self._photo_dir(), f), label))
        return out

    def _snapshot_now(self, kube, loc, fresh=False):
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})
        keys = [k for k in SNAPSHOT_KEYS if not (k in OPENSHIFT_ONLY and cl.get("type") != "openshift")]
        if fresh:
            kube.forget(loc["ns"])
        failed = set()
        lists = self._parallel_lists(kube, keys, loc["ns"], failed)
        return {k: {o["metadata"]["name"]: snapshot_object(o) for o in v} for k, v in lists.items()
                if k not in failed}

    def take_snapshot(self):
        loc, kube = dict(self.loc), self._kube()
        if kube is None or not loc.get("ns"):
            return
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})

        def work():
            objs = self._snapshot_now(kube, loc, fresh=True)
            os.makedirs(self._photo_dir(), exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            path = os.path.join(self._photo_dir(), f"{self._safe(loc['acc'])}__{self._safe(loc['cid'])}__"
                                                   f"{self._safe(loc['ns'])}__{stamp}.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"acc": loc["acc"], "cid": loc["cid"], "ns": loc["ns"], "cluster": cl.get("name", ""),
                           "taken": time.strftime("%d/%m/%Y à %H:%M"), "app": f"{APP_NAME} {VERSION}",
                           "objects": objs}, fh, ensure_ascii=False, indent=1)
            return sum(len(v) for v in objs.values())

        def ok(n):
            self.flash(f"Photo enregistrée : {n} objets (sans aucune valeur de secret).", 6000)
            if self.loc == loc and self.stack.currentWidget() is self.changes:
                self.changes.set_photos(self._photos(loc))
        self.bg(work, ok, lambda e: QMessageBox.warning(self, APP_NAME, f"Photo impossible :\n\n{e}"))

    def delete_snapshot(self, path, label=""):
        folder = os.path.realpath(self._photo_dir())
        if not path or not os.path.realpath(path).startswith(folder + os.sep) or not path.endswith(".json"):
            return
        if not confirm(self, "Supprimer la photo", f"Supprimer la {label or 'photo'} ?\n\nLe fichier est effacé de "
                       "cet ordinateur ; les autres photos sont gardées.", "Supprimer"):
            return
        try:
            os.remove(path)
        except OSError as exc:
            QMessageBox.warning(self, APP_NAME, f"Suppression impossible :\n\n{exc}")
            return
        self.flash("Photo supprimée.")
        if self.stack.currentWidget() is self.changes and self.loc.get("ns"):
            self.changes.set_photos(self._photos(self.loc))

    def compare_snapshot(self, path):
        loc, kube = dict(self.loc), self._kube()
        if kube is None or not path:
            return
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})

        def work():
            with open(path, encoding="utf-8") as fh:
                old = json.load(fh)
            new = self._snapshot_now(kube, loc, fresh=True)
            return compare_report(compare_snapshots(old.get("objects", {}), new), loc["ns"], old.get("taken", "?"),
                                  cl.get("name", ""))

        def ok(report):
            tab = TextTab(self, tr_report(report), f"comparaison_{loc['ns']}.txt", yaml_highlight=False)
            self._add_tab(tab, f"Comparaison · {loc['ns']}", "history")
        self.bg(work, ok, lambda e: QMessageBox.warning(self, APP_NAME, f"Comparaison impossible :\n\n{e}"))

    def _load_topology(self, seq, kube, loc):
        ns = loc["ns"]
        cl = self.clusters.get((loc["acc"], loc["cid"]), {})

        def work():
            keys = [k for k in ("pods", "replicasets", "deployments", "statefulsets", "daemonsets", "jobs", "services",
                                "ingresses", "routes", "deploymentconfigs")
                    if not (k in OPENSHIFT_ONLY and cl.get("type") != "openshift")]
            return build_topology(self._parallel_lists(kube, keys, ns))

        def ok(forest):
            if seq == self._load_seq:
                self.topology.show_forest(forest)
                self._show(self.topology)

        def err(e):
            self._load_error(seq, "Topologie indisponible", e)
        self.bg(work, ok, err)

    def _load_helm(self, seq, kube, loc):
        def ok(releases):
            if seq != self._load_seq:
                return
            self.listview.configure_columns([("Release", 220, "w"), ("Chart", 200, "w"), ("Version du chart", 120, "w"),
                                             ("Version app", 110, "w"), ("Révision", 70, "e"), ("Statut", 110, "w"),
                                             ("Mise à jour", 150, "w"), ("Âge", 50, "e")])
            rows = []
            for r in releases:
                m = r.get("chart", {}).get("metadata", {})
                info = r.get("info", {})
                st = info.get("status", "")
                rows.append({"id": r.get("name"), "icon": "helm", "helm": r,
                             "level": "ok" if st == "deployed" else ("err" if st == "failed" else "warn"),
                             "values": [r.get("name"), m.get("name"), m.get("version"), m.get("appVersion", ""),
                                        r.get("version"), st, fmt_time(info.get("last_deployed")),
                                        age(info.get("first_deployed"))],
                             "kind_label": "Release Helm",
                             "props": [("Chart", f"{m.get('name')} {m.get('version')}"),
                                       ("Description", m.get("description", "")), ("Statut", st),
                                       ("Révisions", len(r.get("_history", [])))],
                             "actions": [("Voir la configuration", lambda r=r: self.open_helm_tab(r))]})
            self.listview.set_rows(rows, "Aucune release Helm dans ce namespace.")
            self._show(self.listview)

        def err(e):
            self._load_error(seq, "Charts Helm indisponibles", e)
        self.bg(lambda: helm_releases(kube.list(CATALOG_BY_KEY["secrets"], loc["ns"], "owner=helm")), ok, err)

    def _load_all(self, seq, kube, loc):
        ns = loc["ns"]

        def ok(disc):
            if seq != self._load_seq:
                return
            known = {(r["group"], r["name"]): r for r in CATALOG}
            res_list = []
            for d in disc:
                if not d["namespaced"] or "list" not in d["verbs"] or d["name"] in ("events", "bindings"):
                    continue
                if d["group"] in ("events.k8s.io", "metrics.k8s.io", "authorization.k8s.io", "authentication.k8s.io"):
                    continue
                r = dict(known.get((d["group"], d["name"])) or generic_resource(d))
                r["version"] = d["version"]
                res_list.append(r)
            self.listview.configure_columns([("Type", 260, "w"), ("Groupe d'API", 260, "w"), ("Objets", 80, "e")])
            rows = [{"id": f"{r['group']}/{r['name']}", "icon": r.get("icon", "doc"), "goto_res": r,
                     "values": [r["kind"], f"{r['group'] or 'core'}/{r['version']}", "…"],
                     "sort": [r["kind"], r["group"], -1], "kind_label": "Type de ressource",
                     "props": [("Ressource", r["name"])]} for r in res_list]
            self.listview.set_rows(rows)
            self._show(self.listview)
            self._count_all(seq, kube, ns, rows)

        def err(e):
            self._load_error(seq, "Types d'objets indisponibles", e)
        self.bg(kube.discovery, ok, err)

    def _count_all(self, seq, kube, ns, rows):
        """Compte les objets des types affichés à l'écran seulement (puis au fil du défilement), une petite
        requête par type (« limit=1 »), 2 à la fois, en passant par le limiteur. Les listes déjà lues : sans requête."""
        relay = _Relay()
        self._relays = [r for r in self._relays if r is not None][-3:] + [relay]
        relay.done.connect(lambda row, n: self._set_count(seq, row, n), Qt.ConnectionType.QueuedConnection)
        st = {"seq": seq, "kube": kube, "ns": ns, "relay": relay, "rows": {r["id"]: r for r in rows},
              "queue": [], "done": set(), "workers": 0, "lock": threading.Lock()}
        self._counting = st
        for r in rows:
            n = kube.cached_len(r["goto_res"], ns)
            if n is not None:
                st["done"].add(r["id"])
                self._set_count(seq, r, n)
        QTimer.singleShot(150, self._count_visible)

    def _count_visible(self):
        st = getattr(self, "_counting", None)
        if not st or st["seq"] != self._load_seq or self.stack.currentWidget() is not self.listview:
            return
        with st["lock"]:
            for rid in self.listview.visible_ids():
                if rid in st["rows"] and rid not in st["done"]:
                    st["done"].add(rid)
                    st["queue"].append(st["rows"][rid])
            start = max(0, min(2 - st["workers"], len(st["queue"])))
            st["workers"] += start

        def worker():
            while True:
                with st["lock"]:
                    if not st["queue"] or st["seq"] != self._load_seq:
                        st["workers"] -= 1
                        return
                    row = st["queue"].pop(0)
                try:
                    n = st["kube"].count(row["goto_res"], st["ns"])
                except KubeError as exc:
                    n = -1
                    if exc.status in (401, 429):           # session finie ou cluster saturé : on arrête là
                        with st["lock"]:
                            st["queue"].clear()
                except Exception:  # noqa: BLE001
                    n = -1
                st["relay"].done.emit(row, n)
        for _ in range(start):
            threading.Thread(target=worker, daemon=True).start()

    def _set_count(self, seq, row, n):
        if seq != self._load_seq:
            return
        if isinstance(n, str):                          # « 500+ » : le cluster n'a pas donné le total
            num = int(n.rstrip("+") or 0)
            row["values"][2], row["sort"][2], row["level"] = n, num, "ok"
        else:
            row["values"][2] = n if n >= 0 else "refusé"
            row["sort"][2] = n
            row["level"] = "off" if n == 0 else ("warn" if n < 0 else "ok")
        self.listview.update_row(row)

    # ------------------------------------------------------------------ interaction
    def _apply_filter(self):
        txt = self.search.text()
        w = self.stack.currentWidget()
        if w is self.listview:
            self.listview.set_filter(txt)
        elif w is self.topology:
            self.topology.set_filter(txt)
        elif w is self.review:
            self.review.list.set_filter(txt)
        elif w is self.changes:
            self.changes.list.set_filter(txt)
        elif w is self.greenops:
            self.greenops.dims.set_filter(txt)
            self.greenops.loads.set_filter(txt)
        self.update_status_counts()

    def focus_search(self):
        tab = self.tabs.currentWidget()
        if isinstance(tab, TextTab):
            tab.search.setFocus()
            tab.search.selectAll()
            return
        if isinstance(tab, (LogsTab, MergedLogsTab)):
            tab.filter.setFocus()
            tab.filter.selectAll()
            return
        self.tabs.setCurrentIndex(0)
        self.search.setFocus()
        self.search.selectAll()

    def _selection_changed(self):
        sel = self.listview.selected()
        if len(sel) == 1:
            self.details.show_row(sel[0])
        elif sel:
            self.details.clear(f"{len(sel)} éléments sélectionnés")
        else:
            self.details.clear()
        self._update_commands()

    def _sel_objects(self):
        if self.stack.currentWidget() is not self.listview or self.tabs.currentIndex() != 0:
            return []
        return [r for r in self.listview.selected() if r.get("obj") and r.get("res")]

    def _update_commands(self):
        objs = self._sel_objects()
        kinds = {r["res"]["kind"] for r in objs}
        one = len(objs) == 1
        loc = self.loc
        in_cluster = bool(loc.get("cid"))
        states = {
            self.act_terminal: one and kinds == {"Pod"},
            self.act_logs: one and bool(kinds & {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
                                                 "DeploymentConfig", "Job"}),
            self.act_yaml: one,
            self.act_console: in_cluster,
            self.act_console_yaml: one,
            self.act_cluster_console: in_cluster,
            self.act_portal: in_cluster and loc.get("acc") != DEMO_NAME,
            self.act_fav: in_cluster,
        }
        for act, on in states.items():
            act.setEnabled(bool(on))
        for key, act in (("terminal", self.act_terminal), ("logs", self.act_logs), ("yaml", self.act_yaml),
                         ("console", self.act_console), ("fav", self.act_fav)):
            b = self.cmd.get(key)
            if b is not None:
                b.setEnabled(act.isEnabled())
        is_fav = self._fav_index(self._fav_key(loc)) is not None
        self.act_fav.setText("Retirer des favoris" if is_fav else "Ajouter aux favoris")
        self.act_fav.setIcon(Glyphs.get("starfill" if is_fav else "star"))
        b = self.cmd.get("fav")
        if b is not None:
            b.setChecked(is_fav)
            b.setIcon(self.act_fav.icon())

    def _list_open(self):
        sel = self.listview.selected()
        if not sel:
            return
        r = sel[0]
        loc = self.loc
        if loc["view"] == "folder":
            if r.get("loc"):
                self.navigate(r["loc"])
            return
        if r.get("goto_loc"):
            self.navigate(r["goto_loc"])
            return
        if loc["view"] == "home":
            if self._is_direct(self.account_meta.get(r["id"])):
                self.navigate({"view": "cluster", "acc": r["id"], "cid": DirectAccount.CID})
            else:
                self.navigate({"view": "account", "acc": r["id"]})
        elif loc["view"] == "account" and r.get("cluster"):
            self.navigate({"view": "cluster", "acc": loc["acc"], "cid": r["cluster"]["id"]})
        elif loc["view"] == "cluster" and r.get("obj"):
            ns = r["obj"]["metadata"]["name"]
            niid = f"N{SEP}{loc['acc']}{SEP}{loc['cid']}{SEP}{ns}"
            if niid in self.nav_items:
                self.nav_items[niid].setExpanded(True)
            self.navigate({"view": "overview", "acc": loc["acc"], "cid": loc["cid"], "ns": ns})
        elif r.get("goto"):
            self.navigate({"view": "list", "acc": loc["acc"], "cid": loc["cid"], "res": CATALOG_BY_KEY[r["goto"]]})
        elif r.get("goto_res"):
            self.navigate({"view": "list", "acc": loc["acc"], "cid": loc["cid"], "ns": loc["ns"],
                           "res": r["goto_res"]})
        elif r.get("helm"):
            self.open_helm_tab(r["helm"])
        elif r.get("obj"):
            if r["res"]["kind"] == "Pod":
                self.action_logs()
            else:
                self.action_yaml()

    def _list_menu(self, gpos):
        m = QMenu(self)
        sel = self.listview.selected()
        objs = self._sel_objects()
        if sel and not objs:
            a = m.addAction("Ouvrir", self._list_open)
            f = a.font()
            f.setBold(True)
            a.setFont(f)
        pair = [r for r in sel if (r.get("loc") or {}).get("ns")] if self.loc["view"] == "folder" else []
        if len(pair) == 2 and len(sel) == 2:
            m.addAction(Icons.get("compare"), "Comparer ces deux environnements",
                        lambda: self.compare_locs((pair[0]["loc"], self._side_label(pair[0])),
                                                  (pair[1]["loc"], self._side_label(pair[1]))))
        elif self.loc["view"] == "folder" and sel:
            a = m.addAction(Icons.get("compare"), f"Comparer : sélectionne deux namespaces ({KEY_CMD}clic)")
            a.setEnabled(False)
        if objs:
            kinds = {r["res"]["kind"] for r in objs}
            one = len(objs) == 1
            if one and kinds == {"Pod"}:
                obj = objs[0]["obj"]
                conts = [c["name"] for c in obj.get("spec", {}).get("containers", [])]
                if len(conts) > 1:
                    sub2 = m.addMenu(Glyphs.get("logs"), "Afficher les logs")
                    for c in conts:
                        sub2.addAction(c, lambda c=c: self.open_logs(obj, c))
                else:
                    m.addAction(self.act_logs)
            elif one and kinds & {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "DeploymentConfig", "Job"}:
                m.addAction(Glyphs.get("logs"), f"Logs de tous les pods ({MergedLogsTab.MAX_PODS} au plus)",
                            lambda: self.open_merged_logs(objs[0]["obj"]))
            if one and kinds <= CONFIG_KINDS:
                m.addAction(Icons.get("config"), "Configuration (variables, fichiers, Vault)",
                            lambda: self.open_config(objs[0]["obj"]))
            if one and kinds <= USAGE_KINDS:
                m.addAction(Icons.get("topology"), "Où est-ce utilisé ?", lambda: self.open_usage(objs[0]["obj"]))
            if one:
                m.addAction(self.act_yaml)
            m.addSeparator()
            act = m.addAction(Glyphs.get("external"), "Ouvrir dans la console OpenShift (modifier, mettre à "
                              "l'échelle, redémarrer, supprimer)" if one else "Ouvrir la liste dans la console OpenShift",
                              lambda: self.open_console())
            f = act.font()
            f.setBold(not sel or bool(objs))
            if one:
                m.addAction(self.act_console_yaml)
            if one and kinds == {"Pod"}:
                m.addAction(self.act_terminal)
            m.addSeparator()
            m.addAction(Glyphs.get("copy"), "Copier le nom",
                        lambda: self._copy("\n".join(r["obj"]["metadata"]["name"] for r in objs)))
            m.addAction(self.act_copy_oc)
            if self.loc["view"] == "cluster" and one:
                ns = objs[0]["obj"]["metadata"]["name"]
                loc_ns = {"view": "overview", "acc": self.loc["acc"], "cid": self.loc["cid"], "ns": ns}
                in_fav = self._fav_index(self._fav_key(loc_ns)) is not None
                m.addAction(Glyphs.get("starfill" if in_fav else "star"),
                            "Retirer des favoris" if in_fav else "Ajouter aux favoris",
                            lambda: self.toggle_favorite(loc_ns))
        if self.loc["view"] == "account" and sel and sel[0].get("cluster"):
            m.addAction(Glyphs.get("copy"), "Copier la commande de connexion (CLI)",
                        lambda c=sel[0]["cluster"]: self._copy(self._cli_for(c, self.loc.get("acc"))))
        m.addSeparator()
        m.addAction(self.act_refresh)
        popup(m, gpos)

    def _nav_menu(self, pos):
        it = self.nav.itemAt(pos)
        gpos = self.nav.viewport().mapToGlobal(pos)
        m = QMenu(self)
        if it is None:
            m.addAction(self.act_add)
            popup(m, gpos)
            return
        iid = self._base_iid(it.data(0, Qt.ItemDataRole.UserRole) or "")
        loc = self._loc_from_iid(iid)
        kind = str(iid).split(SEP)[0]
        if loc:
            m.addAction("Ouvrir", lambda: self.navigate(loc))
        if kind == "FAVS":
            m.addAction(Icons.get("folder"), "Nouveau dossier d'application…", lambda: self.new_folder())
        if kind == "LNK":
            k, j = (int(x) for x in str(iid).split(SEP)[1:3])
            ln = self._link_from_iid(iid)
            m.addAction(Glyphs.get("external"), "Ouvrir dans le navigateur", lambda: self.open_user_link(ln))
            m.addAction(Glyphs.get("copy"), "Copier l'adresse", lambda: self._copy(ln.get("url", "")))
            m.addAction("Modifier le lien…", lambda: self.edit_link(k, j))
            n_links = len(self.config.data["folders"][k].get("links", []))
            up = m.addAction(Glyphs.get("chevup"), f"Monter\t{KEY_ALT}↑", lambda: self.move_link(k, j, j - 1))
            up.setEnabled(j > 0)
            down = m.addAction(Glyphs.get("chevdown"), f"Descendre\t{KEY_ALT}↓", lambda: self.move_link(k, j, j + 1))
            down.setEnabled(j < n_links - 1)
            m.addAction("Retirer le lien…", lambda: self.remove_link(k, j))
        if kind == "FOLD":
            k = int(str(iid).split(SEP)[1])
            m.addAction(Glyphs.get("external"), "Ajouter un lien…", lambda: self.add_link(k))
            m.addAction(Icons.get("lk_gitlabci"), "Ajouter les pipelines GitLab CI…",
                        lambda: self.add_link(k, kind="gitlabci"))
            m.addAction("Renommer le dossier…", lambda: self.rename_folder(k))
            m.addAction("AUID…", lambda: self.set_folder_code(k))
            n_folders = len(self.config.data.get("folders", []))
            up = m.addAction(Glyphs.get("chevup"), f"Monter\t{KEY_ALT}↑", lambda: self.move_folder(k, k - 1))
            up.setEnabled(k > 0)
            down = m.addAction(Glyphs.get("chevdown"), f"Descendre\t{KEY_ALT}↓", lambda: self.move_folder(k, k + 1))
            down.setEnabled(k < n_folders - 1)
            m.addAction("Supprimer le dossier…", lambda: self.delete_folder(k))
        if kind == "FAV":
            i = int(str(iid).split(SEP)[1])
            fav = self.config.data["favorites"][i]
            m.addAction("Renommer…", lambda: self.rename_favorite(i))
            sub = m.addMenu("Environnement")
            for env in [""] + ENVS:
                a = sub.addAction(env or "non indiqué", lambda env=env: self.set_favorite_env(i, env))
                a.setCheckable(True)
                a.setChecked(fav.get("env", "") == env)
            style_menu(sub)
            self._folder_menu(m, lambda n: self.move_favorite(i, n), fav.get("folder", ""),
                              lambda: self.new_folder(fav_index=i))
            sib = self._fav_siblings(i)
            up = m.addAction(Glyphs.get("chevup"), f"Monter\t{KEY_ALT}↑", lambda: self.move_favorite_order(i, -1))
            up.setEnabled(sib.index(i) > 0)
            down = m.addAction(Glyphs.get("chevdown"), f"Descendre\t{KEY_ALT}↓", lambda: self.move_favorite_order(i, 1))
            down.setEnabled(sib.index(i) < len(sib) - 1)
            m.addAction(Glyphs.get("star"), "Retirer des favoris", lambda: self.remove_favorite(i))
            if fav.get("ns"):
                self._compare_menu(m, self._fav_loc(fav), self._fav_side(fav), skip=i, folder=fav.get("folder", ""))
        elif loc and loc.get("cid") and kind in ("N", "V", "C"):
            in_fav = self._fav_index(self._fav_key(loc)) is not None
            m.addAction(Glyphs.get("starfill" if in_fav else "star"),
                        "Retirer des favoris" if in_fav else "Ajouter aux favoris", lambda: self.toggle_favorite(loc))
            if kind == "N":
                self._folder_menu(m, lambda n: self.add_to_folder(loc, n) if n else None, None,
                                  lambda: self.new_folder(loc=loc))
                self._compare_menu(m, {"view": "overview", "acc": loc["acc"], "cid": loc["cid"], "ns": loc["ns"]},
                                   self.env_for(loc["acc"], loc["cid"], loc["ns"]) or loc["ns"])
        if loc and loc.get("cid") and kind in ("N", "V", "C", "FAV"):
            m.addAction(Glyphs.get("external"), "Ouvrir dans la console OpenShift",
                        lambda: (self.navigate(loc) if self.loc != loc else None, self.open_console()))
        if str(iid).startswith("C" + SEP) and loc:
            if loc["acc"] != DEMO_NAME:
                cl = self.clusters.get((loc["acc"], loc["cid"]), {})
                m.addAction("Ouvrir le cluster dans le portail IBM Cloud", lambda: self.open_url(portal_link(cl)))
            cl = self.clusters.get((loc["acc"], loc["cid"]))
            if cl:
                m.addAction(Glyphs.get("copy"), "Copier la commande de connexion (CLI)",
                            lambda: self._copy(self._cli_for(cl, loc["acc"])))
            m.addAction(Glyphs.get("refresh"), "Se reconnecter (nouveau code)",
                        lambda: (self._drop_session((loc["acc"], loc["cid"])), self.navigate(loc)
                                 if self.loc != loc else self.load_view()))
        if loc and loc.get("acc") in self.account_meta and loc.get("view") in ("account", "cluster") \
                and (loc["view"] == "account" or self._is_direct(self.account_meta[loc["acc"]])):
            if loc["view"] == "account":
                m.addAction(Glyphs.get("refresh"), "Se reconnecter (nouveau code)",
                            lambda: self._reopen_account(loc["acc"]))
            m.addAction("Modifier…", lambda: (self.navigate(loc), self.edit_account()))
            m.addAction("Retirer", lambda: (self.navigate(loc), self.remove_account()))
        m.addSeparator()
        m.addAction(self.act_refresh)
        popup(m, gpos)

    def _copy(self, text):
        copy_text(text)
        self.flash("Copié dans le presse-papiers.")

    def _cli_for(self, cl, acc=None):
        if cl["type"] == "openshift":
            cmd = f'oc login -u passcode -p "<code>" --server={cl["public"] or cl["private"]}'
            meta = self.account_meta.get(acc or self.loc.get("acc"), {})
            nss = meta.get("namespaces") if self._is_direct(meta) else \
                self.config.cluster_pref(cl["id"]).get("namespaces")
            return cmd + (f" && oc project {nss[0]}" if nss else "")
        return f"ibmcloud ks cluster config --cluster {cl['id']}"

    def copy_cli(self):
        cl = self.clusters.get((self.loc.get("acc"), self.loc.get("cid")))
        if cl:
            self._copy(self._cli_for(cl))

    def oc_for_view(self):
        """Commande oc équivalente à l'onglet ou à la vue affichée (sélection comprise)."""
        loc = self.loc
        cl = self.clusters.get((loc.get("acc"), loc.get("cid")), {})
        openshift = cl.get("type", "openshift") == "openshift"
        tab = self.tabs.currentWidget()
        if isinstance(tab, LogsTab):
            return oc_command("logs", tab.ns, openshift=openshift, logs=(
                tab.pod, tab.container.currentText(), tab.prev.isChecked(), tab.follow.isChecked()))
        if isinstance(tab, MergedLogsTab):
            return tab.oc_command(openshift)
        names = [r["obj"]["metadata"]["name"] for r in self._sel_objects()] if loc.get("view") == "list" else []
        return oc_command(loc.get("view"), loc.get("ns"), loc.get("res"), names, openshift)

    def copy_oc(self):
        cmd = self.oc_for_view()
        if cmd:
            QApplication.clipboard().setText(cmd)
            self.flash(f"Copié : {cmd}", 6000)
        else:
            self.flash("Pas de commande oc pour cette vue.")

    # ------------------------------------------------------------------ édition (copier / coller)


    def edit_copy(self):
        w = QApplication.focusWidget()
        if isinstance(w, (QLineEdit, QPlainTextEdit)):
            w.copy()
            return
        objs = self._sel_objects()
        if objs:
            self._copy("\n".join(r["obj"]["metadata"]["name"] for r in objs))

    def edit_paste(self):
        w = QApplication.focusWidget()
        if isinstance(w, QLineEdit):
            w.paste()

    def edit_select_all(self):
        w = QApplication.focusWidget()
        if isinstance(w, (QLineEdit, QPlainTextEdit)):
            w.selectAll()
        elif w is self.listview.tree:
            self.listview.tree.selectAll()

    # ------------------------------------------------------------------ actions sur les objets
    def action_terminal(self):
        objs = self._sel_objects()
        if len(objs) == 1 and objs[0]["res"]["kind"] == "Pod":
            self.open_console(page="terminal")

    def action_logs(self):
        objs = self._sel_objects()
        if len(objs) == 1 and objs[0]["res"]["kind"] == "Pod":
            self.open_logs(objs[0]["obj"])
        elif len(objs) == 1:
            self.open_merged_logs(objs[0]["obj"])

    def open_merged_logs(self, obj):
        """Logs de tous les pods d'une charge de travail (5 au plus), mélangés dans l'ordre du temps."""
        kube = self._kube()
        if kube is None:
            return
        sp = obj.get("spec") or {}
        sel = sp.get("selector") or {}
        labels = sel.get("matchLabels", sel) if isinstance(sel, dict) else {}
        labels = {k: v for k, v in labels.items() if isinstance(v, str)}
        if not labels:
            self.flash("Pas de sélecteur simple sur cet objet : ouvre les logs pod par pod.")
            return
        selector = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
        ns = obj["metadata"].get("namespace") or self.loc.get("ns")
        kind, name = obj.get("kind", ""), obj["metadata"]["name"]

        def ok(pods):
            pods = [p for p in pods if (p.get("status") or {}).get("phase") != "Succeeded"] or pods
            if not pods:
                self.flash(f"Aucun pod pour {kind} {name}.")
                return
            tab = MergedLogsTab(self, kube, ns, kind, name, selector, pods)
            self._add_tab(tab, f"Logs · {name[:28]} ({min(len(pods), MergedLogsTab.MAX_PODS)} pods)", "logs")
        self.bg(lambda: kube.list(CATALOG_BY_KEY["pods"], ns, selector), ok,
                lambda e: self.flash(f"Pods illisibles : {e}", 8000))

    # ------------------------------------------------------------------ configuration, utilisation, comparaison
    def _cluster_name(self, loc):
        return self.clusters.get((loc.get("acc"), loc.get("cid")), {}).get("name") or loc.get("acc", "")

    def _report_tab(self, text, filename, title, icon, render=None):
        tab = ReportTab(self, text, filename, render)
        self._add_tab(tab, title, icon)
        return tab

    def open_config(self, obj):
        """Variables (avec leur origine), fichiers montés et Vault d'un objet qui lance des pods. Lit les ConfigMaps
        et la liste des secrets sans valeurs : 2 requêtes au plus, souvent 0 (cache)."""
        kube, loc = self._kube(), dict(self.loc)
        if kube is None:
            return
        ns = obj["metadata"].get("namespace") or loc.get("ns")
        name = obj["metadata"]["name"]

        def fetch():
            failed = set()
            lists = self._parallel_lists(kube, ["configmaps", "secrets"], ns, failed)
            return config_report(obj, None if "configmaps" in failed else lists["configmaps"],
                                 None if "secrets" in failed else lists["secrets"])

        def ok(rep):
            self._report_tab(config_text(rep, ns, self._cluster_name(loc)), f"configuration-{name}.txt",
                             f"Configuration · {name[:28]}", "config")
            n = len(set(rep["problems"]))
            if n:
                self.flash(f"{n} élément{'s' if n > 1 else ''} manquant{'s' if n > 1 else ''} dans la configuration "
                           f"de {name}.", 8000)
        self.bg(fetch, ok, lambda e: self.flash(f"Configuration illisible : {e}", 8000))

    def open_usage(self, obj):
        """Qui utilise ce ConfigMap, ce Secret ou ce volume : les objets qui lancent des pods dans le namespace
        (6 listes au plus, souvent en cache)."""
        kube, loc = self._kube(), dict(self.loc)
        if kube is None:
            return
        ns = obj["metadata"].get("namespace") or loc.get("ns")
        kind, name = obj.get("kind", ""), obj["metadata"]["name"]
        ocp = self.clusters.get((loc.get("acc"), loc.get("cid")), {}).get("type") == "openshift"
        keys = [k for k in WORKLOAD_KEYS if ocp or k not in OPENSHIFT_ONLY]

        def fetch():
            lists = self._parallel_lists(kube, keys, ns)
            return config_usage(kind, name, [o for k in keys for o in lists.get(k, [])])

        def ok(found):
            self._report_tab(usage_text(kind, name, found, ns, self._cluster_name(loc)), f"utilisation-{name}.txt",
                             f"Utilisation · {name[:28]}", "topology")
        self.bg(fetch, ok, lambda e: self.flash(f"Lecture impossible : {e}", 8000))

    def _side_label(self, row):
        """Libellé court d'un côté de la comparaison : l'environnement du favori, sinon son nom."""
        env, label = row["values"][0], row["values"][1]
        return env if env and env != "—" else label or (row.get("loc") or {}).get("ns", "")

    def _fav_side(self, fav):
        return fav.get("env") or fav.get("label") or fav.get("ns", "")

    def _compare_menu(self, m, loc, label, skip=None, folder=""):
        """Sous-menu « Comparer avec » : les favoris de namespace (ceux du même dossier d'abord)."""
        favs = self.config.data.get("favorites", [])
        others = [(i, f) for i, f in enumerate(favs) if i != skip and f.get("ns")
                  and (f.get("acc"), f.get("cid"), f.get("ns")) != (loc.get("acc"), loc.get("cid"), loc.get("ns"))]
        if not others:
            return
        sub = m.addMenu(Icons.get("compare"), "Comparer avec")
        same = [x for x in others if folder and x[1].get("folder", "") == folder]
        rest = [x for x in others if x not in same]
        for group in (same, rest):
            if group and sub.actions():
                sub.addSeparator()
            for i, f in group:
                text = f"{f.get('label') or f['ns']}" + (f"  · {f['env']}" if f.get("env") else "")
                sub.addAction(text, lambda f=f: self.compare_locs((loc, label), (self._fav_loc(f), self._fav_side(f))))
        style_menu(sub)

    def compare_locs(self, side_a, side_b):
        """Compare la configuration de deux namespaces (même cluster ou deux clusters : un code par cluster si sa
        session n'est pas ouverte). 12 listes au plus de chaque côté, passées au limiteur et au cache."""
        (la, lab_a), (lb, lab_b) = side_a, side_b
        if not la or not lb:
            return
        if lab_a == lab_b:
            lab_a, lab_b = f"{lab_a} ({la['ns']})", f"{lab_b} ({lb['ns']})"

        def fail(e):
            self.flash(f"Comparaison impossible : {e}", 8000)
        self._connect(la["acc"], la["cid"], lambda _k: self._connect(
            lb["acc"], lb["cid"], lambda _k2: self._compare_go((la, lab_a), (lb, lab_b)), on_err=fail), on_err=fail)

    def _compare_keys(self, loc):
        ocp = self.clusters.get((loc["acc"], loc["cid"]), {}).get("type") == "openshift"
        return [k for k in COMPARE_KEYS if ocp or k not in OPENSHIFT_ONLY]

    def _compare_go(self, side_a, side_b):
        (la, lab_a), (lb, lab_b) = side_a, side_b
        ka, kb = self.kubes.get((la["acc"], la["cid"])), self.kubes.get((lb["acc"], lb["cid"]))
        if ka is None or kb is None:
            return

        def fetch():
            fa, fb = set(), set()
            a = self._parallel_lists(ka, self._compare_keys(la), la["ns"], fa)
            b = self._parallel_lists(kb, self._compare_keys(lb), lb["ns"], fb)
            for k in fa | fb:                          # refusé d'un côté : on ne compare pas ce type
                a.pop(k, None)
                b.pop(k, None)
            return a, b, sorted(fa | fb)

        def ok(res):
            a, b, failed = res
            state = {"hide": True}
            sides = ((lab_a, la["ns"], self._cluster_name(la)), (lab_b, lb["ns"], self._cluster_name(lb)))

            def render():
                txt = compare_envs_text(compare_envs(a, b, la["ns"], lb["ns"], state["hide"]), *sides,
                                        hide_expected=state["hide"])
                if failed:
                    txt += "\n\nNon comparés (lecture refusée d'un côté) : " + ", ".join(
                        CATALOG_BY_KEY[k]["label"] for k in failed)
                return txt
            tab = self._report_tab(render(), f"comparaison-{la['ns']}-{lb['ns']}.txt",
                                   f"Comparer · {lab_a[:18]} ↔ {lab_b[:18]}", "compare", render)
            cb = QCheckBox("Masquer les écarts attendus")
            cb.setChecked(True)
            cb.setToolTip("Écart attendu : la seule différence est le nom du namespace ou d'un environnement "
                          "(« api-rec » / « api-prd »).")
            cb.toggled.connect(lambda on: (state.update(hide=on), tab.refresh()))
            tab.add_tool(cb)
            tab.hide_expected = cb
        self.bg(fetch, ok, lambda e: self.flash(f"Comparaison impossible : {e}", 8000))

    def action_yaml(self):
        objs = self._sel_objects()
        if len(objs) == 1:
            r = objs[0]
            md = r["obj"]["metadata"]
            self.open_yaml(r["res"], md.get("namespace"), md["name"], r["obj"])



    # ------------------------------------------------------------------ onglets
    def _add_tab(self, widget, title, icon):
        widget.demo_tab = self.loc.get("acc") == DEMO_NAME
        i = self.tabs.addTab(widget, Icons.get(icon), title)
        self.tabs.setTabToolTip(i, title)
        self.tabs.setCurrentIndex(i)
        return i

    def close_tab(self, index):
        if index <= 0 or index >= self.tabs.count():
            return
        w = self.tabs.widget(index)
        if hasattr(w, "close_tab"):
            w.close_tab()
        self.tabs.removeTab(index)
        w.deleteLater()

    def eventFilter(self, obj, ev):
        nav = getattr(self, "nav", None)
        if nav is not None and obj is nav.viewport():
            return self._nav_drop_filter(ev)
        tabs = getattr(self, "tabs", None)
        if tabs is not None and obj is tabs.tabBar() and ev.type() == QEvent.Type.MouseButtonRelease \
                and ev.button() == Qt.MouseButton.MiddleButton:
            self.close_tab(obj.tabAt(ev.position().toPoint()))
            return True
        return super().eventFilter(obj, ev)

    def _tab_menu(self, pos):
        bar = self.tabs.tabBar()
        i = bar.tabAt(pos)
        if i <= 0:
            return
        m = QMenu(self)
        m.addAction("Fermer l'onglet", lambda: self.close_tab(i))
        m.addAction("Fermer les autres onglets",
                    lambda: [self.close_tab(j) for j in reversed(range(1, self.tabs.count())) if j != i])
        popup(m, bar.mapToGlobal(pos))

    def open_logs(self, pod_obj, container=None, previous=False):
        kube = self._kube()
        if kube is None:
            return
        tab = LogsTab(self, kube, pod_obj["metadata"].get("namespace") or self.loc.get("ns"), pod_obj, container,
                      previous)
        self._add_tab(tab, f"{'Plantage' if previous else 'Logs'} · {pod_obj['metadata']['name'][:28]}", "logs")

    # ------------------------------------------------------------------ panneau Santé
    def _health_obj(self, f):
        return {"metadata": {"name": f["name"], "namespace": self.loc.get("ns")}}

    def _health_console(self, f):
        self.open_console(obj=self._health_obj(f), res=CATALOG_BY_KEY[f["res"]], page=f.get("page", ""))

    def _health_logs(self, f):
        pod, container = f["logs"]
        self.open_logs(pod, container, previous=True)

    def copy_health(self):
        data = self.overview.data or {}
        base = self._console_base()

        def link(f):
            return console_link(base, res=CATALOG_BY_KEY[f["res"]], ns=data.get("ns"), name=f["name"]) if base else ""
        QApplication.clipboard().setText(tr_report(health_report(data.get("health", []), data.get("ns", ""),
                                                       data.get("cluster", ""), link, data.get("contacts"))))
        self.flash("Résumé copié : colle-le dans le ticket.")

    def open_yaml(self, res, ns, name, obj=None):
        kube = self._kube()
        if kube is None:
            return
        self._add_tab(YamlTab(self, kube, res, ns, name, obj), f"{res['kind']} · {name[:30]}", "yaml")

    def open_yaml_by_kind(self, kind, name, obj=None):
        res = next((r for r in CATALOG if r["kind"] == kind), None)
        if res:
            self.open_yaml(res, self.loc.get("ns"), name, obj)

    def open_helm_tab(self, release):
        self._add_tab(HelmTab(self, release), f"Helm · {release.get('name')}", "helm")

    # ------------------------------------------------------------------ console OpenShift et portail IBM Cloud
    def _console_base(self, acc=None, cid=None):
        acc, cid = acc or self.loc.get("acc"), cid or self.loc.get("cid")
        kube = self.kubes.get((acc, cid))
        if kube is not None and getattr(kube, "console", ""):
            return kube.console
        meta = self.account_meta.get(acc, {})
        if self._is_direct(meta) and meta.get("console"):
            return meta["console"]
        cl = self.clusters.get((acc, cid), {})
        if cl.get("ingress") and cl.get("type") == "openshift":
            return f"https://console-openshift-console.{cl['ingress']}"
        server = cl.get("public") or cl.get("private") or ""
        return server.rstrip("/") + "/console" if server else ""

    def open_url(self, url):
        """Ouvre une page dans le navigateur : https seulement, chez IBM Cloud ou sur la console du cluster."""
        u = urlsplit(url or "")
        host = (u.hostname or "").lower()
        consoles = {urlsplit(self._console_base(a, c)).hostname for (a, c) in self.clusters}
        ok = u.scheme == "https" and host and (NET.permitted(host) or host.endswith(".appdomain.cloud")
                                               or host in consoles)
        if not ok:
            QMessageBox.warning(self, APP_NAME, f"Adresse refusée : {url}")
            return False
        if not QDesktopServices.openUrl(QUrl(url)):
            copy_text(url)
            QMessageBox.information(self, APP_NAME, f"Adresse copiée : colle-la dans ton navigateur.\n\n{url}")
        else:
            self.flash(f"Ouvert dans le navigateur : {url}", 8000)
        return True

    def open_console(self, obj=None, res=None, page="", scope=""):
        """Page de la console OpenShift qui correspond à ce qui est affiché ou sélectionné (là où l'on modifie)."""
        loc = self.loc
        base = self._console_base()
        if not base:
            QMessageBox.information(self, APP_NAME, "Adresse de la console inconnue : connecte-toi d'abord au "
                                                    "cluster, ou indique-la dans la connexion (Modifier…).")
            return
        if scope == "cluster":
            return self.open_url(base)
        if obj is None and self.tabs.currentIndex() == 0 and self.stack.currentWidget() is self.listview:
            sel = self.listview.selected()
            if len(sel) == 1 and sel[0].get("helm"):
                r = sel[0]["helm"]
                return self.open_url(console_link(base, "helm", r.get("namespace") or loc.get("ns"), name=r.get("name")))
            objs = self._sel_objects()
            if len(objs) == 1:
                obj, res = objs[0]["obj"], objs[0]["res"]
        if obj is not None and res is not None:
            md = obj.get("metadata", {})
            ns = md.get("namespace") or loc.get("ns")
            if res.get("key") == "namespaces":
                return self.open_url(console_link(base, ns=md.get("name")))
            return self.open_url(console_link(base, res=res, ns=ns, name=md.get("name"), page=page))
        v = loc.get("view")
        if v == "list":
            return self.open_url(console_link(base, res=loc["res"], ns=loc.get("ns")))
        if v in ("topology", "helm"):
            return self.open_url(console_link(base, v, loc.get("ns")))
        return self.open_url(console_link(base, ns=loc.get("ns")))

    def open_portal(self):
        cl = self.clusters.get((self.loc.get("acc"), self.loc.get("cid")))
        if cl is not None:
            self.open_url(portal_link(cl))

    # ------------------------------------------------------------------ favoris
    @staticmethod
    def _fav_key(loc):
        if not loc or not loc.get("cid") or loc.get("view") not in ("cluster", "overview", "list", "topology",
                                                                     "helm", "all", "review", "changes", "greenops"):
            return None
        return (loc.get("acc"), loc.get("cid"), loc.get("ns") or "", loc.get("view"),
                (loc.get("res") or {}).get("key", "") if loc.get("view") == "list" else "")

    def _fav_index(self, key):
        if key is None:
            return None
        for i, f in enumerate(self.config.data.get("favorites", [])):
            if (f.get("acc"), f.get("cid"), f.get("ns", ""), f.get("view"), f.get("res", "")) == key:
                return i
        return None

    def _fav_loc(self, f):
        if f.get("acc") not in self.account_meta and f.get("acc") != DEMO_NAME and f.get("server"):
            for name, meta in self.account_meta.items():     # connexion renommée ou recréée : même serveur
                if self._is_direct(meta) and meta.get("server", "").rstrip("/") == f["server"].rstrip("/"):
                    f["acc"] = name
                    self._save()
                    break
        loc = {"view": f.get("view", "overview"), "acc": f.get("acc"), "cid": f.get("cid")}
        if f.get("ns"):
            loc["ns"] = f["ns"]
        if loc["view"] == "list":
            res = CATALOG_BY_KEY.get(f.get("res", ""))
            if res is None:
                return None
            loc["res"] = res
        return loc

    def _fav_default_label(self, loc):
        if loc.get("ns"):
            extra = {"list": (loc.get("res") or {}).get("label", ""), "topology": "Topologie", "helm": "Charts Helm",
                     "all": "Tous les objets", "review": "Revue", "changes": "Changements",
                     "greenops": "GreenOps"}.get(loc["view"], "")
            return loc["ns"] + (f" · {extra}" if extra else "")
        return self.clusters.get((loc.get("acc"), loc.get("cid")), {}).get("name") or loc.get("acc", "")

    def toggle_favorite(self, loc=None):
        loc = loc or self.loc
        key = self._fav_key(loc)
        if key is None:
            return
        favs = self.config.data.setdefault("favorites", [])
        i = self._fav_index(key)
        if i is not None:
            removed = favs.pop(i)
            self.flash(f"Retiré des favoris : {removed.get('label')}")
        else:
            label = self._fav_default_label(loc)
            meta = self.account_meta.get(key[0], {})
            favs.append({"acc": key[0], "cid": key[1], "ns": key[2], "view": key[3], "res": key[4], "label": label,
                         "folder": "", "env": "",
                         "server": meta.get("server", "") if self._is_direct(meta) else ""})
            self.flash(f"Ajouté aux favoris : {label} (clic droit sur le favori › Renommer pour lui donner un nom "
                       "parlant)", 8000)
        self._save()
        self._render_favorites()
        self._update_commands()

    def rename_favorite(self, i):
        favs = self.config.data.get("favorites", [])
        if not 0 <= i < len(favs):
            return
        text, ok = QInputDialog.getText(self, "Renommer le favori",
                                        f"Nom affiché pour {favs[i].get('ns') or favs[i].get('acc')} :",
                                        QLineEdit.EchoMode.Normal, favs[i].get("label", ""))
        if ok and text.strip():
            favs[i]["label"] = text.strip()[:80]
            self._save()
            self._render_favorites()

    def remove_favorite(self, i):
        favs = self.config.data.get("favorites", [])
        if 0 <= i < len(favs):
            favs.pop(i)
            self._save()
            self._render_favorites()
            self._update_commands()

    def _fav_text(self, f):
        label = f.get("label") or f.get("ns") or f.get("acc")
        text = label if not f.get("ns") or f["ns"] in label else f"{label}  ({f['ns']})"
        return text + (f"  · {f['env']}" if f.get("env") else "")

    def _fav_members(self, folder):
        """Favoris d'un dossier, dans l'ordre choisi par l'utilisateur (ordre de la liste enregistrée)."""
        return [i for i, f in enumerate(self.config.data.get("favorites", [])) if f.get("folder", "") == folder]

    def _ensure_fav_order(self):
        """Une seule fois (2.12) : l'ordre manuel remplace le tri automatique (environnement puis nom) ; on part de
        l'ordre affiché jusque-là pour que rien ne bouge."""
        data = self.config.data
        if data.get("favOrder"):
            return
        favs = data.get("favorites", [])
        for d in data.get("folders", []):
            idx = [i for i, f in enumerate(favs) if f.get("folder", "") == d["name"]]
            ordered = sorted(idx, key=lambda i: (ENV_ORDER.get(favs[i].get("env", ""), 3),
                                                 self._fav_text(favs[i]).lower()))
            picked = [favs[i] for i in ordered]
            for pos, fav in zip(idx, picked):
                favs[pos] = fav
        data["favOrder"] = 1
        self._save()

    def _fav_group(self, f):
        names = {d["name"] for d in self.config.data.get("folders", [])}
        return f.get("folder", "") if f.get("folder", "") in names else ""

    def _fav_siblings(self, i):
        """Favoris affichés au même niveau que le favori i (même dossier, ou hors dossier), dans l'ordre."""
        favs = self.config.data.get("favorites", [])
        group = self._fav_group(favs[i])
        return [x for x, f in enumerate(favs) if self._fav_group(f) == group]

    def move_favorite_order(self, i, step):
        """Monter (-1) ou descendre (+1) un favori parmi ceux de son dossier."""
        favs = self.config.data.get("favorites", [])
        if not 0 <= i < len(favs):
            return
        sib = self._fav_siblings(i)
        pos = sib.index(i) + step
        if 0 <= pos < len(sib):
            self._reorder_favorite(i, sib[pos])

    def _reorder_favorite(self, i, t):
        """Le favori i prend la place du favori t (même dossier)."""
        favs = self.config.data.get("favorites", [])
        if i == t or not (0 <= i < len(favs) and 0 <= t < len(favs)):
            return
        favs.insert(t, favs.pop(i))
        self._save()
        self._render_favorites(open_folder=self._fav_group(favs[t]) or None)
        self._select_nav(f"FAV{SEP}{t}")
        if self.loc.get("view") == "folder":
            self.load_view()

    def _drop_fav_order(self, src_iid, tgt_iid):
        """Glisser un favori sur un autre favori du même dossier : (i, t) pour qu'il prenne sa place ; sur son propre
        dossier (ou sur « Favoris » pour un favori hors dossier) : il passe en premier. Sinon None."""
        src, tgt = str(src_iid).split(SEP), str(tgt_iid or "").split(SEP)
        favs = self.config.data.get("favorites", [])
        if src[0] != "FAV" or tgt[0] not in ("FAV", "FOLD", "FAVS"):
            return None
        i = int(src[1])
        if not 0 <= i < len(favs):
            return None
        group = self._fav_group(favs[i])
        if tgt[0] == "FAV":
            t = int(tgt[1])
            if not 0 <= t < len(favs) or self._fav_group(favs[t]) != group:
                return None
        else:
            target_group = (self._loc_from_iid(tgt_iid) or {}).get("folder", "") if tgt[0] == "FOLD" else ""
            if target_group != group:
                return None
            t = self._fav_siblings(i)[0]
        return None if t == i else (i, t)

    def _render_favorites(self, open_folder=None):
        """Nœud « Favoris ». Au lancement, les dossiers sont repliés ; ensuite chacun garde son état (un dossier
        créé, ou dans lequel on vient de ranger quelque chose, s'ouvre)."""
        self._ensure_fav_order()
        first = "FAVS" not in self.nav_items
        expanded = True if first else self.nav_items["FAVS"].isExpanded()
        folders = self.config.data.setdefault("folders", [])
        closed = {it.data(0, FOLDER_ROLE) for iid, it in self.nav_items.items()
                  if str(iid).startswith("FOLD" + SEP) and not it.isExpanded()}
        fav_open = {}                                   # favoris dépliés -> vues dépliées dans leur arbre
        for iid, it in self.nav_items.items():
            if str(iid).startswith("FAV" + SEP) and it.data(0, FAVKEY_ROLE) and it.isExpanded():
                fav_open[it.data(0, FAVKEY_ROLE)] = {self._base_iid(x) for x in self._descendants(it)
                                                     if x in self.nav_items and self.nav_items[x].isExpanded()}
        cur = self.nav.currentItem() if hasattr(self, "nav") else None
        cur_fx = None                                   # vue sélectionnée dans l'arbre d'un favori
        if cur is not None and str(cur.data(0, Qt.ItemDataRole.UserRole) or "").startswith("FX" + SEP):
            par = cur
            while par is not None and not str(par.data(0, Qt.ItemDataRole.UserRole) or "").startswith("FAV" + SEP):
                par = par.parent()
            if par is not None:
                cur_fx = (par.data(0, FAVKEY_ROLE), self._base_iid(cur.data(0, Qt.ItemDataRole.UserRole)))
        self._nav_remove("FAVS")
        favs = self.config.data.get("favorites", [])
        root = self._nav_add(None, "FAVS", "Favoris", "fav", index=0)
        root.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsDropEnabled)
        root.setFont(0, ui_font(13, True))
        if not favs and not folders:
            hint = self._nav_add("FAVS", f"FAVS{SEP}aide", "Clic droit sur un namespace › Ajouter aux favoris")
            hint.setFlags(Qt.ItemFlag.ItemIsEnabled)
            hint.setForeground(0, QBrush(QColor(C["text2"])))
        names = [d["name"] for d in folders]
        for k, d in enumerate(folders):
            fiid = f"FOLD{SEP}{k}"
            fit = self._nav_add("FAVS", fiid, folder_text(d), "folder")
            fit.setData(0, FOLDER_ROLE, d["name"])
            fit.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsDropEnabled
                         | Qt.ItemFlag.ItemIsDragEnabled)
            members = self._fav_members(d["name"])
            fit.setToolTip(0, "Dossier d'application" + (f" · AUID {d['code']}" if d.get("code") else "") +
                           f" · {len(members)} favori{'s' if len(members) > 1 else ''}\n"
                           f"Glisser sur un autre dossier (ou {KEY_ALT}↑ / {KEY_ALT}↓) pour changer l'ordre")
            for i in members:
                self._fav_item(fiid, i, favs[i])
            for j, ln in enumerate(d.get("links", [])):
                kind = link_type(ln)
                lit = self._nav_add(fiid, f"LNK{SEP}{k}{SEP}{j}", ln.get("name") or LINK_TYPE[kind][0],
                                    LINK_TYPE[kind][1])
                lit.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsDragEnabled)
                lit.setToolTip(0, f"{LINK_TYPE[kind][0]} · {ln.get('url', '')}\n"
                                  f"Glisser sur un autre lien du dossier (ou {KEY_ALT}↑ / {KEY_ALT}↓) pour changer l'ordre")
            fit.setExpanded(d["name"] == open_folder or (not first and d["name"] not in closed))
        for i, f in enumerate(favs):
            if f.get("folder", "") not in names:
                self._fav_item("FAVS", i, f)
        for i, f in enumerate(favs):
            key = self._fav_id(f)
            if key in fav_open and f"FAV{SEP}{i}" in self.nav_items:
                self._fill_fav(i)
                self.nav_items[f"FAV{SEP}{i}"].setExpanded(True)
                for base in fav_open[key]:
                    sub = self.nav_items.get(f"FX{SEP}{i}{SEP}{base}")
                    if sub is not None:
                        sub.setExpanded(True)
            if cur_fx and cur_fx[0] == key:
                self._select_nav(f"FX{SEP}{i}{SEP}{cur_fx[1]}")
        root.setExpanded(expanded)
        if self.nav_search.text() if hasattr(self, "nav_search") else "":
            self._filter_nav(self.nav_search.text())

    @staticmethod
    def _fav_id(f):
        """Identité stable d'un favori (son n° change quand on change l'ordre)."""
        return SEP.join(str(f.get(k) or "") for k in ("acc", "cid", "ns", "view", "res"))

    def _fav_item(self, parent, i, f):
        icon = {"topology": "topology", "helm": "helm", "all": "all", "cluster": "openshift", "review": "review",
                "changes": "history", "greenops": "green"}.get(f.get("view"),
                                                               "folder" if not f.get("folder") else "overview")
        if f.get("view") == "list":
            icon = (CATALOG_BY_KEY.get(f.get("res", "")) or {}).get("icon", "doc")
        it = self._nav_add(parent, f"FAV{SEP}{i}", self._fav_text(f), icon,
                           placeholder="" if f.get("ns") else None)
        it.setData(0, FAVKEY_ROLE, self._fav_id(f))
        it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsDragEnabled)
        cl = self.clusters.get((f.get("acc"), f.get("cid")), {})
        it.setToolTip(0, " › ".join(x for x in (f.get("acc"), cl.get("name") if cl.get("name") != f.get("acc")
                                                else "", f.get("ns")) if x) +
                      f"\nGlisser sur un autre favori du dossier (ou {KEY_ALT}↑ / {KEY_ALT}↓) pour changer l'ordre")
        return it

    # ------------------------------------------------------------------ dossiers d'application
    # ---- liens d'un dossier (GitLab CI, ArgoCD, Vault, Dynatrace, Jira, Espace DevOps…)
    def _link_from_iid(self, iid):
        try:
            k, j = (int(x) for x in str(iid).split(SEP)[1:3])
            return self.config.data["folders"][k]["links"][j]
        except (ValueError, IndexError, KeyError):
            return None

    def _folder_of_loc(self, loc):
        """Dossier d'application lié à ce que l'on regarde : le dossier lui-même, ou celui d'un favori du namespace."""
        folders = self.config.data.get("folders", [])
        if loc.get("view") == "folder":
            return next((d for d in folders if d["name"] == loc.get("folder")), None)
        if loc.get("ns"):
            for f in self.config.data.get("favorites", []):
                if (f.get("acc"), f.get("cid"), f.get("ns")) == (loc.get("acc"), loc.get("cid"), loc.get("ns")) \
                        and f.get("folder"):
                    return next((d for d in folders if d["name"] == f["folder"]), None)
        return None

    def _update_links_bar(self):
        d = self._folder_of_loc(self.loc)
        self.links_bar.show_links(d["name"] if d else "", (d or {}).get("links", []))

    def open_user_link(self, ln):
        url = (ln or {}).get("url", "")
        err = check_link(url)
        if err:
            QMessageBox.warning(self, APP_NAME, f"Lien non ouvert :\n\n{err}")
            return
        now = time.monotonic()
        if getattr(self, "_last_link", (None, 0))[0] == url and now - self._last_link[1] < 1.5:
            return                                     # double-clic : une seule ouverture
        self._last_link = (url, now)
        QDesktopServices.openUrl(QUrl(url))
        self.flash(f"Ouvert dans le navigateur : {url}", 5000)

    def add_link(self, k, link=None, kind=""):
        folders = self.config.data.get("folders", [])
        if not 0 <= k < len(folders):
            return
        title = f"{'Ajouter les pipelines GitLab CI' if kind == 'gitlabci' else 'Ajouter un lien'} à « {folders[k]['name']} »"
        link = link or LinkDialog.ask(self, title, {"type": kind} if kind else None)
        if not link:
            return
        folders[k].setdefault("links", []).append(link)
        self._save()
        self._render_favorites()
        self._update_links_bar()

    def edit_link(self, k, j, link=None):
        try:
            old = self.config.data["folders"][k]["links"][j]
        except (IndexError, KeyError):
            return
        link = link or LinkDialog.ask(self, "Modifier le lien", old)
        if not link:
            return
        self.config.data["folders"][k]["links"][j] = link
        self._save()
        self._render_favorites()
        self._update_links_bar()

    def move_link(self, k, j, j2):
        """Change la place d'un lien dans son dossier (ordre de l'arbre et de la barre des liens)."""
        try:
            links = self.config.data["folders"][k]["links"]
        except (IndexError, KeyError):
            return
        if not (0 <= j < len(links) and 0 <= j2 < len(links)) or j == j2:
            return
        links.insert(j2, links.pop(j))
        self._save()
        self._render_favorites(open_folder=self.config.data["folders"][k]["name"])
        self._update_links_bar()
        self._select_nav(f"LNK{SEP}{k}{SEP}{j2}")

    def _select_nav(self, iid):
        """Sélectionne un élément de l'arbre sans ouvrir sa vue (après un changement d'ordre : ⌥↑ / ⌥↓ enchaînés)."""
        item = self.nav_items.get(iid)
        if item is None:
            return
        self._syncing = True
        try:
            self.nav.setCurrentItem(item)
        finally:
            self._syncing = False

    def _move_current_item(self, step):
        """⌥↑ / ⌥↓ sur un dossier, un lien ou un favori sélectionné dans l'arbre."""
        item = self.nav.currentItem()
        iid = str(item.data(0, Qt.ItemDataRole.UserRole) or "") if item is not None else ""
        if iid.startswith("LNK" + SEP):
            k, j = (int(x) for x in iid.split(SEP)[1:3])
            self.move_link(k, j, j + step)
        elif iid.startswith("FAV" + SEP):
            self.move_favorite_order(int(iid.split(SEP)[1]), step)
        elif iid.startswith("FOLD" + SEP):
            k = int(iid.split(SEP)[1])
            self.move_folder(k, k + step)

    def _drop_link(self, src_iid, tgt_iid):
        """Glisser un lien : (dossier, place actuelle, nouvelle place) si on le dépose sur un lien du même dossier
        (il prend sa place) ou sur son dossier (il passe en premier) ; sinon None."""
        src, tgt = str(src_iid).split(SEP), str(tgt_iid or "").split(SEP)
        if src[0] != "LNK" or tgt[0] not in ("LNK", "FOLD") or tgt[1:2] != src[1:2]:
            return None
        k, j = int(src[1]), int(src[2])
        j2 = int(tgt[2]) if tgt[0] == "LNK" else 0
        return None if j2 == j else (k, j, j2)

    def remove_link(self, k, j):
        try:
            ln = self.config.data["folders"][k]["links"][j]
        except (IndexError, KeyError):
            return
        if not confirm(self, "Retirer le lien", f"Retirer le lien « {ln.get('name') or ln.get('url')} » du dossier "
                       f"« {self.config.data['folders'][k]['name']} » ?", "Retirer"):
            return
        self.config.data["folders"][k]["links"].pop(j)
        self._save()
        self._render_favorites()
        self._update_links_bar()

    def _folder_index(self, name):
        names = [d["name"] for d in self.config.data.get("folders", [])]
        return names.index(name) if name in names else None

    def new_folder(self, fav_index=None, loc=None):
        name, ok = QInputDialog.getText(self, "Nouveau dossier d'application",
                                        "Nom de l'application (le dossier regroupe ses namespaces) :",
                                        QLineEdit.EchoMode.Normal, "")
        name = " ".join((name or "").split())[:60]
        if not ok or not name:
            return None
        folders = self.config.data.setdefault("folders", [])
        if self._folder_index(name) is None:
            folders.append({"name": name, "code": ""})
        if fav_index is not None:
            self.move_favorite(fav_index, name)
        elif loc is not None:
            self.add_to_folder(loc, name)
        else:
            self._save()
            self._render_favorites()
        return name

    def rename_folder(self, k):
        folders = self.config.data.get("folders", [])
        if not 0 <= k < len(folders):
            return
        old = folders[k]["name"]
        name, ok = QInputDialog.getText(self, "Renommer le dossier", "Nom de l'application :",
                                        QLineEdit.EchoMode.Normal, old)
        name = " ".join((name or "").split())[:60]
        if not ok or not name or name == old or self._folder_index(name) is not None:
            return
        folders[k]["name"] = name
        item = self.nav_items.get(f"FOLD{SEP}{k}")
        if item is not None:                           # garde son état ouvert / fermé sous son nouveau nom
            item.setData(0, FOLDER_ROLE, name)
        for f in self.config.data.get("favorites", []):
            if f.get("folder") == old:
                f["folder"] = name
        if self.loc.get("view") == "folder" and self.loc.get("folder") == old:
            self.loc = {"view": "folder", "folder": name}
        self._save()
        self._render_favorites()

    def set_folder_code(self, k):
        folders = self.config.data.get("folders", [])
        if not 0 <= k < len(folders):
            return
        code, ok = QInputDialog.getText(self, "AUID", f"AUID de « {folders[k]['name']} » (facultatif) :",
                                        QLineEdit.EchoMode.Normal, folders[k].get("code", ""))
        if ok:
            folders[k]["code"] = " ".join((code or "").split())[:30]
            self._save()
            self._render_favorites()

    def move_folder(self, k, k2):
        """Change la place d'un dossier sous « Favoris »."""
        folders = self.config.data.get("folders", [])
        if not (0 <= k < len(folders) and 0 <= k2 < len(folders)) or k == k2:
            return
        folders.insert(k2, folders.pop(k))
        self._save()
        self._render_favorites()
        self._select_nav(f"FOLD{SEP}{k2}")

    @staticmethod
    def _drop_folder_order(src_iid, tgt_iid):
        """Glisser un dossier sur un autre dossier : (place actuelle, nouvelle place) ; il prend sa place."""
        src, tgt = str(src_iid).split(SEP), str(tgt_iid or "").split(SEP)
        if src[0] != "FOLD" or tgt[0] != "FOLD" or src[1] == tgt[1]:
            return None
        return int(src[1]), int(tgt[1])

    def delete_folder(self, k):
        folders = self.config.data.get("folders", [])
        if not 0 <= k < len(folders):
            return
        name = folders[k]["name"]
        if not confirm(self, "Supprimer le dossier", f"Supprimer le dossier « {name} » ?\n\nSes favoris sont gardés : "
                       "ils repassent hors dossier.", "Supprimer le dossier"):
            return
        for f in self.config.data.get("favorites", []):
            if f.get("folder") == name:
                f["folder"] = ""
        folders.pop(k)
        self._save()
        self._render_favorites()
        if self.loc.get("view") == "folder" and self.loc.get("folder") == name:
            self.navigate({"view": "home"})

    def move_favorite(self, i, folder):
        favs = self.config.data.get("favorites", [])
        if not 0 <= i < len(favs):
            return
        fav = favs[i]
        if fav.get("folder", "") != (folder or ""):
            favs.append(favs.pop(i))                   # arrive en dernier dans son nouveau dossier
        fav["folder"] = folder or ""
        self._save()
        self._render_favorites(open_folder=folder or None)
        self.flash(f"« {fav.get('label')} » rangé dans « {folder} »." if folder else
                   f"« {fav.get('label')} » sorti de son dossier.")
        if self.loc.get("view") == "folder":
            self.load_view()

    def set_favorite_env(self, i, env):
        favs = self.config.data.get("favorites", [])
        if 0 <= i < len(favs):
            favs[i]["env"] = env if env in ENVS else ""
            self._save()
            self._render_favorites()
            if self.loc.get("view") in ("folder", "review"):
                self.load_view()

    def add_to_folder(self, loc, folder):
        """Met un namespace (ou une vue) dans un dossier : le favori est créé s'il n'existe pas."""
        if self._fav_index(self._fav_key(loc)) is None:
            self.toggle_favorite(loc)
        i = self._fav_index(self._fav_key(loc))
        if i is not None:
            self.move_favorite(i, folder)

    def env_for(self, acc, cid, ns):
        """Environnement indiqué sur un favori de ce namespace (dev, hors-prod, prod), ou « »."""
        for f in self.config.data.get("favorites", []):
            if (f.get("acc"), f.get("cid"), f.get("ns")) == (acc, cid, ns) and f.get("env"):
                return f["env"]
        return ""

    def _folder_menu(self, m, on_pick, current=None, new=None):
        sub = m.addMenu(Icons.get("folder"), "Ranger dans le dossier")
        for d in self.config.data.get("folders", []):
            a = sub.addAction(folder_text(d),
                              lambda n=d["name"]: on_pick(n))
            a.setCheckable(True)
            a.setChecked(d["name"] == current)
        if self.config.data.get("folders"):
            sub.addSeparator()
        sub.addAction("Nouveau dossier…", new)
        if current:
            sub.addAction("Sortir du dossier", lambda: on_pick(""))
        style_menu(sub)

    def _drop_folder(self, src_iid, tgt_iid):
        """Glisser src sur tgt : dossier de destination (« » = hors dossier), ou None si ce dépôt n'a pas de sens.
        On glisse un favori (FAV) ou un namespace (N) ; on dépose sur un dossier, sur « Favoris » ou sur un favori."""
        skind, tkind = str(src_iid).split(SEP)[0], str(tgt_iid or "").split(SEP)[0]
        if skind not in ("FAV", "N"):
            return None
        folder = None
        if tkind == "FOLD":
            folder = (self._loc_from_iid(tgt_iid) or {}).get("folder")
        elif tkind == "FAVS":
            folder = ""
        elif tkind == "FAV":
            folder = self.config.data["favorites"][int(str(tgt_iid).split(SEP)[1])].get("folder", "")
        if folder is None or (skind == "N" and not folder):
            return None
        return folder

    def _drop(self, src_iid, folder):
        if str(src_iid).startswith("FAV" + SEP):
            self.move_favorite(int(str(src_iid).split(SEP)[1]), folder)
        else:
            self.add_to_folder(self._loc_from_iid(src_iid), folder)

    def _drop_action(self, siid, tiid):
        """Ce que fait le dépôt de l'élément siid sur l'élément tiid (fonction à appeler), ou None s'il est refusé :
        dossier sur dossier = ordre des dossiers ; lien sur lien du même dossier = ordre des liens ; favori sur
        favori du même dossier (ou sur son dossier) = ordre des favoris ; favori ou namespace sur un dossier =
        rangement."""
        siid, tiid = str(siid or ""), str(tiid or "")
        if siid.startswith("FOLD" + SEP):
            order = self._drop_folder_order(siid, tiid)
            return (lambda: self.move_folder(*order)) if order else None
        if siid.startswith("LNK" + SEP):
            move = self._drop_link(siid, tiid)
            return (lambda: self.move_link(*move)) if move else None
        if siid.startswith("FAV" + SEP):
            order = self._drop_fav_order(siid, tiid)
            if order is not None:
                return lambda: self._reorder_favorite(*order)
        folder = self._drop_folder(siid, tiid)
        return None if folder is None else (lambda: self._drop(siid, folder))

    def _nav_drop_filter(self, ev):
        """Glisser-déposer dans l'arbre (voir _drop_action). L'élément glissé est celui sur lequel on a appuyé :
        appuyer sur un favori ouvre sa vue et peut changer la sélection de l'arbre, on ne s'y fie donc pas."""
        if ev.type() == QEvent.Type.MouseButtonPress and ev.button() == Qt.MouseButton.LeftButton:
            it = self.nav.itemAt(ev.position().toPoint())
            self._press_iid = str(it.data(0, Qt.ItemDataRole.UserRole) or "") if it is not None else ""
            return False
        if ev.type() not in (QEvent.Type.DragEnter, QEvent.Type.DragMove, QEvent.Type.Drop):
            return False
        siid = getattr(self, "_press_iid", "")
        if not siid and self.nav.currentItem() is not None:
            siid = str(self.nav.currentItem().data(0, Qt.ItemDataRole.UserRole) or "")
        if not siid or ev.source() is not self.nav:
            ev.ignore()
            return True
        if ev.type() == QEvent.Type.DragEnter:
            if siid.split(SEP)[0] in ("FAV", "N", "LNK", "FOLD"):
                ev.acceptProposedAction()
            else:
                ev.ignore()
            return True
        tgt = self.nav.itemAt(ev.position().toPoint())
        act = self._drop_action(siid, tgt.data(0, Qt.ItemDataRole.UserRole) if tgt is not None else "")
        if act is None:
            ev.ignore()
            return True
        ev.acceptProposedAction()
        if ev.type() == QEvent.Type.Drop:
            self._press_iid = ""
            QTimer.singleShot(0, act)
        return True

    def _load_folder(self, seq, loc):
        k = self._folder_index(loc.get("folder"))
        if k is None:
            self._show_message("Dossier introuvable", "Il a peut-être été renommé ou supprimé.", "folder")
            return
        folder = self.config.data["folders"][k]
        favs = self.config.data.get("favorites", [])
        self._shown_loc = loc
        rows, todo, demo_pending = [], [], set()
        for i in self._fav_members(folder["name"]):
            f = favs[i]
            floc = self._fav_loc(f)
            cl = self.clusters.get((f.get("acc"), f.get("cid")), {})
            kube = self.kubes.get((f.get("acc"), f.get("cid")))
            state = ("vérification…" if kube is not None else "connexion à ouvrir (double-clic)") if f.get("ns") \
                else "—"
            row = {"id": f"fav{i}", "loc": floc, "icon": "off", "level": "off", "kind_label": "Favori",
                   "values": [f.get("env") or "—", f.get("label", ""), f.get("ns", ""), cl.get("name", f.get("acc", "")),
                              state, "", ""],
                   "props": [("Connexion", f.get("acc", "")), ("Namespace", f.get("ns", "") or "—"),
                             ("Environnement", f.get("env") or "non indiqué")]}
            rows.append(row)
            if kube is not None and f.get("ns"):
                todo.append((row, kube, f["ns"], cl.get("type") == "openshift"))
            elif f.get("acc") == DEMO_NAME and DEMO_NAME in self.accounts and f.get("ns"):
                demo_pending.add((f["acc"], f["cid"]))     # démo : connexion sans code, on la fait tout de suite
        self.listview.configure_columns([("Environnement", 110, "w"), ("Favori", 180, "w"), ("Namespace", 130, "w"),
                                         ("Cluster", 140, "w"), ("État", 230, "w"), ("Certificats", 300, "w"),
                                         ("Versions déployées", 380, "w")])
        self.listview.set_rows(rows, f"Le dossier « {folder['name']} » est vide : glisse un namespace ou un favori "
                                     "dessus, ou clic droit › Ranger dans le dossier.")
        self._show(self.listview)
        for acc, cid in demo_pending:
            if (acc, cid) in self.clusters:
                self._connect(acc, cid, lambda kube: self.loc == loc and self.load_view())
        if not todo:
            return
        relay = _Relay()
        self._relays = [r for r in self._relays if r is not None][-3:] + [relay]
        relay.done.connect(lambda row, res: self._folder_row_done(seq, row, res), Qt.ConnectionType.QueuedConnection)
        lock = threading.Lock()

        def worker():                    # 3 requêtes par namespace connecté (pods, deployments, routes)
            while True:
                with lock:
                    if not todo or seq != self._load_seq:
                        return
                    row, kube, ns, ocp = todo.pop(0)
                try:
                    res = quick_state(kube.list(CATALOG_BY_KEY["pods"], ns), kube.list(CATALOG_BY_KEY["deployments"], ns))
                except KubeError as exc:
                    res = ("warn", f"illisible : {exc}", "")
                certs = ("ok", "—", [])                # les certificats ne sont lisibles que dans les routes OpenShift
                if ocp:
                    try:
                        certs = certs_state(kube.list(CATALOG_BY_KEY["routes"], ns))
                    except KubeError as exc:
                        certs = ("warn", f"illisibles : {_clip(str(exc), 60)}", [])
                relay.done.emit(row, res + (certs,))
        for _ in range(min(2, len(todo))):
            threading.Thread(target=worker, daemon=True).start()

    def _folder_row_done(self, seq, row, res):
        if seq != self._load_seq:
            return
        level, text, versions = res[:3]
        clevel, ctext, cdetails = res[3] if len(res) > 3 else ("ok", "—", [])
        if clevel != "ok" and not ctext.startswith("illisible"):   # la couleur de la ligne s'explique sans défiler
            text = ("" if text == "OK" else text + " · ") + "certificat " + \
                ("expiré" if clevel == "err" else "à renouveler")
        row["values"][4], row["values"][5], row["values"][6] = text, ctext, versions
        order = ("ok", "warn", "err")
        row["level"] = row["icon"] = max(level, clevel, key=lambda x: order.index(x) if x in order else 0)
        row["props"] = [p for p in row["props"] if p[0] != "Certificat"] + [("Certificat", d) for d in cdetails]
        self.listview.update_row(row)

    # ------------------------------------------------------------------ recherche dans l'arbre
    def focus_nav_search(self):
        self.nav_search.setFocus()
        self.nav_search.selectAll()

    def _filter_nav(self, text):
        """Filtre l'arbre : namespaces, favoris, clusters et comptes dont le nom contient le texte."""
        q = (text or "").strip().lower()

        def kind(it):
            return str(it.data(0, Qt.ItemDataRole.UserRole) or "").split(SEP)[0]

        def walk(it, inherited=False):
            k = kind(it)
            own = bool(q) and k in ("N", "FAV", "C", "A", "FOLD", "LNK") and (q in it.text(0).lower() or
                                                                       q in (it.toolTip(0) or "").lower())
            any_child = False
            for i in range(it.childCount()):
                any_child = walk(it.child(i), inherited or (own and k == "FOLD")) or any_child
            visible = not q or own or any_child or inherited
            it.setHidden(not visible)
            if q and any_child:
                it.setExpanded(True)
            return visible and bool(q)

        self._syncing = True
        try:
            for i in range(self.nav.topLevelItemCount()):
                walk(self.nav.topLevelItem(i))
        finally:
            self._syncing = False

    def _nav_search_go(self):
        """Entrée dans la recherche : ouvre le premier favori ou namespace trouvé."""
        found = []

        def walk(it):
            if not it.isHidden():
                if str(it.data(0, Qt.ItemDataRole.UserRole) or "").split(SEP)[0] in ("FAV", "N", "FOLD"):
                    found.append(it)
                for i in range(it.childCount()):
                    walk(it.child(i))
        for i in range(self.nav.topLevelItemCount()):
            walk(self.nav.topLevelItem(i))
        if found and self.nav_search.text().strip():
            loc = self._loc_from_iid(found[0].data(0, Qt.ItemDataRole.UserRole))
            if loc:
                self.navigate(loc)
                self.nav.setFocus()

    # ------------------------------------------------------------------ paramètres, aide
    def open_settings(self):
        d = SettingsDialog(self, self.config.settings)
        if d.exec() != QDialog.DialogCode.Accepted:
            return
        before = self.config.settings.get("language", "en")
        self.config.settings.update(d.s)
        self._save()
        NET.configure(self.config.settings)
        self.flash("Paramètres enregistrés.")
        if d.s.get("language", "en") != before:     # dans les deux langues : celle d'avant et la nouvelle
            QMessageBox.information(self, APP_NAME, f"Restart {APP_NAME} to apply the new language.\n"
                                                    f"Relance {APP_NAME} pour appliquer la nouvelle langue.")

    def show_shortcuts(self):
        k = (lambda s: QKeySequence(s).toString(QKeySequence.SequenceFormat.NativeText))
        lines = [(k("F5"), "Actualiser"),
                 (k("Ctrl+L"), "Logs du pod, ou de tous les pods d'un deployment (5 au plus)"),
                 (k("Ctrl+Y"), "YAML de l'objet"), (k("Ctrl+Shift+C"), "Copier la commande oc de cette vue"),
                 (k("Ctrl+Shift+O"), "Ouvrir dans la console OpenShift (pour modifier)"),
                 (k("Ctrl+T"), "Terminal du pod (console OpenShift)"),
                 (k("Ctrl+D"), "Ajouter / retirer des favoris"),
                 (f"{k('Ctrl+P')} / {k('Ctrl+K')}", "Rechercher un namespace, un favori, un dossier ou un lien"),
                 (k("Ctrl+F"), "Rechercher dans la vue (liste, revue, changements, logs)"), (f"{k('Ctrl+[')} / {k('Ctrl+]')}", "Précédent / Suivant"),
                 (f"{k('Ctrl+Up')} / {k('Backspace')}", "Dossier parent"), (k("Ctrl+W"), "Fermer l'onglet"),
                 (k("Meta+Tab") if IS_MAC else k("Ctrl+Tab"), "Onglet suivant"),
                 (k("Ctrl+Alt+P"), "Volet des détails")]
        QMessageBox.information(self, "Raccourcis clavier", "\n".join(f"{a}\t{b}" for a, b in lines))

    def show_lock(self):
        opened = hotes_autorises()
        text = ("Verrou anti-exfiltration : " + ("actif" if _VERROU["actif"] else "INACTIF") + "\n"
                "Aucun autre programme ne peut être lancé.\n\n"
                "Destinations permises :\n  " + "\n  ".join("*." + d for d in NET.domains()) +
                ("\n  " + "\n  ".join(sorted(NET.declared)) if NET.declared else "") +
                "\n\nAdresses contactées depuis le lancement :\n  " +
                ("\n  ".join(opened) if opened else "(aucune)") +
                "\n\nCertificats : " + ("ceux du Mac et ceux de Python" if NET.use_mac and NET.mac_pem
                                        else "ceux de Windows et ceux de Python" if IS_WIN else "ceux de Python") +
                (f" + {short_path(os.path.expanduser(NET.ca_file))}" if NET.ca_file else "") +
                "\nProxy : " + {"auto": "automatique", "none": "aucun"}.get(NET.proxy, NET.proxy))
        QMessageBox.information(self, "Verrou réseau", text)

    def about(self):
        QMessageBox.about(self, f"À propos de {APP_NAME}",
                          f"<b>{APP_NAME} {VERSION}</b> du {VERSION_DATE}<br><br>"
                          "Explorateur de clusters IBM Cloud Kubernetes Service et Red Hat OpenShift on IBM Cloud, "
                          "d'après le PaaSExplorer d'origine.<br><br>"
                          f"{version_details()}<br>"
                          "Lecture seule : les modifications se font dans la console OpenShift.<br>"
                          "Codes à usage unique, jetons et clés : en mémoire seulement, jamais "
                          "enregistrés.<br>"
                          f"Réglages : {short_path(self.config.path)}<br>"
                          f"Script : {short_path(os.path.abspath(__file__))}")

    # ------------------------------------------------------------------ fermeture
    def closeEvent(self, ev):
        st = self.config.settings
        try:
            st["windowGeometry"] = bytes(self.saveGeometry().toBase64()).decode()
            sizes = self.split.sizes()
            if sizes and sizes[0] > 0:
                st["navWidth"] = sizes[0]
        except Exception:  # noqa: BLE001
            pass
        self._save()
        for i in reversed(range(1, self.tabs.count())):
            self.close_tab(i)
        super().closeEvent(ev)


# ======================================================================================
# Lancement
# ======================================================================================

def verifier_pyside():
    """PySide6 6.12 plante avec Python 3.9 à 3.11 (« deallocating None ») : message clair au lieu d'un plantage."""
    import PySide6
    try:
        ver = tuple(int(x) for x in PySide6.__version__.split(".")[:2])
    except ValueError:
        return
    if sys.version_info < (3, 12) and ver >= (6, 12):
        raise SystemExit(f"PySide6 {PySide6.__version__} plante avec Python {sys.version.split()[0]}.\n"
                         "Corrige le venv avec :  pip install \"PySide6-Essentials<6.12\"\n"
                         "(ou recrée-le avec Python 3.12 ou plus récent).")


def main():
    if "--version" in sys.argv[1:]:
        print(f"{APP_NAME} {VERSION} du {VERSION_DATE}")
        return 0
    verifier_pyside()
    os.environ.setdefault("QT_MAC_WANTS_LAYER", "1")
    mac_pem = certificats_du_mac()           # avant le verrou : ensuite, plus aucun programme ne peut être lancé
    installer_verrou()
    config = Config()
    NET.configure(config.settings, mac_pem)
    set_language(config.settings.get("language", "en"))
    installer_traduction()
    app = QApplication(sys.argv[:1])
    from PySide6.QtCore import QLibraryInfo, QTranslator
    qt_tr = QTranslator(app)                  # boutons et menus standard de Qt dans la même langue
    if language() == "fr" and qt_tr.load("qtbase_fr", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
        app.installTranslator(qt_tr)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(VERSION)
    app.setOrganizationName(ORG_NAME)
    apply_theme(app)
    app.setWindowIcon(icone_outil("paas"))
    win = PaaSWindow(config)
    win.show()
    problems = controle_reseau()
    if problems:
        QMessageBox.critical(win, APP_NAME, "Le verrou a détecté un module interdit :\n" + "\n".join(problems))
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
