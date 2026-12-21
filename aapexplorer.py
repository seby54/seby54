#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AAP Explorer — client Ansible Automation Platform (automation controller) pour le Mac du travail,
au look Windows 11, comme les autres outils maison.

* Même environnement que les autres outils : PySide6-Essentials + bibliothèque standard.
* Consultation des jobs bien plus lisible que l'interface web :
  - log en couleurs, lignes cliquables (détail de l'hôte à droite : résultat en arbre, facts, avant/après) ;
  - pastilles d'état pour masquer ou remettre les skips (et les autres états), log « Par VM » ;
  - échecs regroupés par cause (aussi sur tout un workflow), F7 / Maj+F7 d'un échec à l'autre ;
  - « Copier pour le ticket », « Enregistrer la log », « Ouvrir dans AAP ».
* Recherche de jobs par variables d'entrée (extra_vars), que l'interface web ne sait pas faire :
  templates choisis par nom, critères « contient », coût annoncé avant toute lecture.
* Lancement : questionnaire en vrai formulaire (avec autocomplétion), à blanc d'abord si le template le permet,
  relance sur les hôtes en échec ou sur des VM choisies, notification à la fin.
* Verrou anti-exfiltration (« audit hook » Python, impossible à retirer une fois posé) :
  - le programme ne lance aucun autre programme ;
  - il ne se connecte qu'à l'adresse AAP saisie au démarrage (et au proxy éventuel) ;
  - certificats toujours vérifiés (ceux du Mac, plus le certificat de l'entreprise si besoin) ;
  - le mot de passe (ou le jeton) reste en mémoire : il n'est jamais enregistré.
* Sobre avec AAP (partagé par toutes les équipes) : au plus 5 requêtes par seconde (pointes à 10) et 3 à la fois,
  listes gardées 30 s, rien en tâche de fond (sauf le suivi d'un job en cours, toutes les 3 s, arrêté à la fin).
  Un mot de passe refusé (401) arrête aussitôt toutes les requêtes : jamais de nouvel essai automatique,
  pour ne pas verrouiller le compte.
* Seules requêtes qui modifient quelque chose : lancer, relancer, annuler un job (toujours après confirmation).

Lancement :  ~/mac/explorer/venv/bin/python ~/mac/explorer/aapexplorer.py
"""

import base64
import datetime as _dt
import difflib
import hashlib
import json
import math
import os
import random
import re
import shutil
import socket
import ssl
import sys
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from contextlib import contextmanager
from urllib.parse import parse_qs, urlencode, urlsplit

APP_NAME = "AAP Explorer"
ORG_NAME = "explorateur-maison"
VERSION = "1.4"           # à augmenter à chaque modification
VERSION_DATE = "21/12/2026"
IS_MAC = sys.platform == "darwin"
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
# Verrou anti-exfiltration (aucun programme lancé, réseau limité à l'adresse AAP saisie)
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
    """Ouvre une adresse précise (hôte, port). Appelé uniquement par NET, après contrôle de la destination."""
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
    else:
        base = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "aap-explorer")
    path = os.path.join(base, *parts)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


TICKET_PARTS = [("context", "Contexte (inventaire, limite, commit)", True),
                ("vars", "Variables d'entrée", True),
                ("result", "Résultat par hôte", True),
                ("failures", "Échecs regroupés", True),
                ("launcher", "Lancé par", False)]

DEFAULT_SETTINGS = {
    "windowGeometry": "", "useMacCerts": True, "caFile": "", "proxy": "auto",
    "url": "", "urls": [], "login": "", "authMode": "basic",
    "hiddenStates": [], "byVm": False, "searchDays": 7, "lastTemplates": [],
    "ticket": {k: v for k, _label, v in TICKET_PARTS}, "logFontSize": 12, "detailWidth": 420,
}


class Config:
    """Réglages : ~/Library/Application Support/AAP Explorer/config.json (chmod 600), 10 copies avant écriture.
    Jamais de mot de passe ni de jeton : seulement l'adresse, l'identifiant et les préférences d'affichage."""

    def __init__(self, folder=None):
        self.dir = folder or data_dir()
        self.path = os.path.join(self.dir, "config.json")
        self.data = {"version": 1, "settings": json.loads(json.dumps(DEFAULT_SETTINGS))}
        if os.path.isfile(self.path):
            self.load()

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
        st = loaded.get("settings") if isinstance(loaded, dict) else None
        if isinstance(st, dict):
            for k, v in st.items():
                if k in DEFAULT_SETTINGS and k not in SECRET_SETTING_KEYS:
                    self.data["settings"][k] = v

    def save(self):
        if os.path.isfile(self.path):          # copie de sécurité avant d'écraser
            folder = os.path.join(self.dir, "copies")
            os.makedirs(folder, mode=0o700, exist_ok=True)
            stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            try:
                shutil.copy2(self.path, os.path.join(folder, f"config-{stamp}.json"))
                for old in sorted(f for f in os.listdir(folder) if f.startswith("config-"))[:-10]:
                    os.remove(os.path.join(folder, old))
            except OSError:
                pass
        data = {"version": 1, "settings": {k: v for k, v in self.data["settings"].items()
                                           if k in DEFAULT_SETTINGS and k not in SECRET_SETTING_KEYS}}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    @property
    def settings(self):
        return self.data["settings"]


SECRET_SETTING_KEYS = frozenset({"password", "token", "secret"})     # jamais écrits sur le disque


# ======================================================================================
# Réseau : une seule destination (l'adresse AAP saisie), certificats toujours vérifiés, sans urllib.request
# ======================================================================================

class NetError(Exception):
    pass


class AapError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class AuthError(AapError):
    """Mot de passe ou jeton refusé : toutes les requêtes s'arrêtent jusqu'à une nouvelle saisie."""


class Network:
    """Toutes les connexions du programme passent par ici."""

    def __init__(self):
        self.declared = set()          # hôtes déclarés (l'adresse AAP saisie au démarrage)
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
        with self._lock:
            self._ctx.clear()

    def declare(self, url):
        u = urlsplit(url or "")
        if u.scheme == "https" and u.hostname:
            self.declared.add(_norm_host(u.hostname))

    def permitted(self, host):
        return _norm_host(host) in self.declared

    def refusal(self, host):
        return (f"{host} n'est pas une destination autorisée : le programme ne contacte que l'adresse AAP "
                "saisie dans la fenêtre de connexion.")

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
            if not os.path.isfile(os.path.expanduser(self.ca_file)):     # un tube nommé bloquerait la lecture
                raise NetError(f"certificat de l'entreprise introuvable ({self.ca_file}) : indique un fichier .pem "
                               "dans Paramètres › Réseau.")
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
            raise NetError(f"certificat de {host} refusé ({exc.verify_message}). Si le certificat vient de "
                           "l'autorité de l'entreprise, indique son certificat racine (.pem) dans "
                           "Paramètres › Réseau.") from None
        except (ssl.SSLError, OSError) as exc:
            sock.close()
            raise NetError(f"échec TLS avec {host} : {exc}") from None

    def request(self, method, url, headers=None, body=None, ctx=None, timeout=30):
        """(statut, en-têtes en minuscules, corps)."""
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

        if isinstance(body, str):
            body = body.encode("utf-8")
        conn = _Https(host, port, context=context, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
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


# ======================================================================================
# Sobriété envers AAP : débit limité, peu de requêtes simultanées, pause quand AAP demande de ralentir
# ======================================================================================

RATE_PER_S = 5           # requêtes par seconde en moyenne
RATE_BURST = 10          # pointe autorisée
MAX_PARALLEL = 3         # requêtes en même temps
CACHE_TTL = 30           # secondes pendant lesquelles une réponse sert à toutes les vues
MAX_TRIES = 3            # essais quand AAP demande de ralentir (429) ou est indisponible (502/503/504)
PAGE_SIZE = 200          # éléments par page (maximum accepté par AAP)
FOLLOW_EVERY_MS = 3000   # suivi d'un job en cours : nouveaux événements toutes les 3 s, état toutes les 6 s
MAX_EVENTS_AUTO = 3000   # log chargée d'office jusqu'à ce nombre d'événements (15 requêtes) ; ensuite, à la demande
MAX_SEARCH_REQUESTS = 100  # recherche : au-delà, il faut réduire la période
MAX_TEAMS_READ = 50       # droits d'un utilisateur : une requête par équipe, au plus ce nombre d'équipes lues
MAX_USERS_FOUND = 50      # recherche d'utilisateurs : premiers résultats affichés


class Throttle:
    """Limiteur : RATE_PER_S requêtes par seconde en moyenne (pointes à RATE_BURST), MAX_PARALLEL à la fois,
    et pause générale quand AAP demande de ralentir. Compte les requêtes envoyées."""

    def __init__(self, rate=RATE_PER_S, burst=RATE_BURST, parallel=MAX_PARALLEL):
        self.rate, self.burst = float(rate), float(burst)
        self.tokens = float(burst)
        self.stamp = time.monotonic()
        self.pause_until = 0.0
        self.cond = threading.Condition()
        self.slots = threading.BoundedSemaphore(parallel)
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
        """Une requête : une place parmi MAX_PARALLEL, et un jeton de débit."""
        self.slots.acquire()
        try:
            self._take()
            yield
        finally:
            self.slots.release()

    def pause(self, seconds):
        with self.cond:
            self.pause_until = max(self.pause_until, time.monotonic() + seconds)
            self.cond.notify_all()

    def recent(self, window=60):
        cut = time.time() - window
        return sum(1 for s in list(self.sent) if s >= cut)


def _retry_delay(headers, fallback):
    try:
        return max(0.5, min(float((headers or {}).get("retry-after", "")), 30.0))
    except ValueError:
        return fallback


# ======================================================================================
# Petits outils (dates, durées, adresses)
# ======================================================================================

def normalize_base_url(text):
    """Adresse de base d'AAP à partir de ce que l'utilisateur colle : (adresse, erreur).
    « aap.exemple.fr », « https://aap.exemple.fr/#/home » ou « …/api/v2/ » donnent « https://aap.exemple.fr »."""
    raw = (text or "").strip()
    if not raw:
        return "", "Saisis l'adresse d'AAP (exemple : https://aap.exemple.fr)."
    if "://" not in raw:
        raw = "https://" + raw
    try:
        u = urlsplit(raw)
        port = u.port
    except ValueError:
        return "", "Adresse illisible."
    if u.scheme.lower() != "https":
        return "", "L'adresse doit commencer par https:// (connexion chiffrée obligatoire)."
    if u.username or u.password or "@" in (u.netloc or ""):
        return "", "Pas d'identifiant ni de mot de passe dans l'adresse : ils se saisissent dans les champs prévus."
    host = _norm_host(u.hostname)
    if not host or not re.match(r"^[a-z0-9.-]+$|^[0-9a-f:]+$", host):
        return "", "Nom de serveur illisible dans l'adresse."
    return "https://" + host + (f":{port}" if port and port != 443 else ""), ""


def parse_ts(ts):
    """« 2026-11-30T14:02:11.123456Z » -> datetime (UTC) ; None si vide ou illisible."""
    if not ts:
        return None
    s = str(ts).strip().replace("Z", "+00:00")
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?([+-]\d\d:\d\d)?$", s)
    if not m:
        return None
    try:
        d = _dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    if m.group(2):
        d = d.replace(microsecond=int((m.group(2)[1:] + "000000")[:6]))
    tz = m.group(3) or "+00:00"
    off = _dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6])) * (1 if tz[0] == "+" else -1)
    return d.replace(tzinfo=_dt.timezone(off)).astimezone(_dt.timezone.utc)


def iso_utc(d):
    return d.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc():
    return _dt.datetime.now(_dt.timezone.utc)


def fmt_time(ts, with_year=False):
    d = parse_ts(ts) if not isinstance(ts, _dt.datetime) else ts
    if d is None:
        return ""
    loc = d.astimezone()
    return loc.strftime("%d/%m/%Y %H:%M" if with_year else "%d/%m %H:%M")


def fmt_duration(seconds):
    try:
        s = int(round(float(seconds or 0)))
    except (TypeError, ValueError):
        return ""
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    return f"{s // 3600} h {(s % 3600) // 60:02d} min"


def plural(n, word, words=None):
    return f"{n} {word if n == 1 else (words or word + 's')}"


def fr_int(n):
    """1240 -> « 1 240 » (espace ordinaire, pas d'espace insécable)."""
    return f"{int(n):,}".replace(",", " ")


# ======================================================================================
# Variables d'entrée (extra_vars) : lecture, masquage des secrets, recherche « contient »
# ======================================================================================

SECRET_KEY_RE = re.compile(r"(passw|passwd|pwd|secret|token|apikey|api_key|access_key|private_key|privatekey|"
                           r"passphrase|vault_pass|client_key)", re.I)
MASK = "********"


def _yaml_scalar(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [_yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    low = v.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", ""):
        return None
    if re.match(r"^-?\d+$", v):
        return int(v)
    return v


def parse_vars(value):
    """extra_vars d'un job (texte JSON, parfois YAML simple) -> dict. {} si illisible."""
    if isinstance(value, dict):
        return value
    text = str(value or "").strip()
    if not text:
        return {}
    try:
        js = json.loads(text)
        return js if isinstance(js, dict) else {}
    except ValueError:
        pass
    out, key, items = {}, None, None
    for line in text.splitlines():           # YAML à plat : « clé: valeur » et listes « - élément »
        if not line.strip() or line.strip().startswith("#") or line.strip() == "---":
            continue
        m = re.match(r"^([A-Za-z_][\w.-]*)\s*:\s*(.*)$", line)
        if m and not line[0].isspace():
            key = m.group(1)
            if m.group(2).strip():
                out[key], items = _yaml_scalar(m.group(2)), None
            else:
                items = []
                out[key] = items
        elif key is not None and items is not None and re.match(r"^\s+-\s+", line):
            items.append(_yaml_scalar(line.split("-", 1)[1]))
    return out


def mask_vars(obj):
    """Copie sans les valeurs des clés qui ressemblent à des secrets (mot de passe, jeton, clé…)."""
    if isinstance(obj, dict):
        return {k: (MASK if SECRET_KEY_RE.search(str(k)) and v not in (None, "") else mask_vars(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_vars(v) for v in obj]
    if obj == "$encrypted$":
        return MASK
    return obj


def var_text(v):
    """Valeur d'une variable telle qu'affichée dans une colonne."""
    if isinstance(v, (dict, list)):
        if isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v):
            return ", ".join("" if x is None else str(x) for x in v)
        return json.dumps(v, ensure_ascii=False)
    if v is None:
        return ""
    if v is True:
        return "true"
    if v is False:
        return "false"
    return str(v)


def var_lookup(d, name):
    """Valeur d'une variable : nom exact, sinon sans tenir compte des majuscules ; « a.b.0 » pour descendre."""
    if not isinstance(d, dict) or not name:
        return False, None
    if name in d:
        return True, d[name]
    low = {str(k).lower(): k for k in d}
    if name.lower() in low:
        return True, d[low[name.lower()]]
    cur, ok = d, True
    for part in name.split("."):
        if isinstance(cur, dict):
            keys = {str(k).lower(): k for k in cur}
            if part.lower() not in keys:
                ok = False
                break
            cur = cur[keys[part.lower()]]
        elif isinstance(cur, list) and re.match(r"^\d+$", part) and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            ok = False
            break
    return (ok, cur) if ok and "." in name else (False, None)


def _leaf_texts(v):
    if isinstance(v, list):
        out = []
        for x in v:
            out += _leaf_texts(x)
        return out
    if isinstance(v, dict):
        out = []
        for x in v.values():
            out += _leaf_texts(x)
        return out
    return [var_text(v)]


def value_contains(v, needle):
    """« contient », sans tenir compte des majuscules ; une liste correspond si un de ses éléments correspond."""
    n = needle.casefold()
    return any(n in t.casefold() for t in _leaf_texts(v))


def value_equals(v, needle):
    """« égal », sans tenir compte des majuscules ; une liste correspond si un de ses éléments est égal."""
    n = needle.strip().casefold()
    return any(t.strip().casefold() == n for t in _leaf_texts(v))


def match_vars(variables, criteria):
    """Toutes les conditions doivent être vraies : (nom, texte) = « contient », (nom, texte, "eq") = « égal ».
    Nom vide : n'importe quelle variable. Les variables qui ressemblent à des secrets ne sont jamais fouillées."""
    safe = mask_vars(variables or {})
    for crit in criteria:
        name, needle = (crit[0] or "").strip(), (crit[1] or "").strip()
        test = value_equals if len(crit) > 2 and crit[2] == "eq" else value_contains
        if not needle and not name:
            continue
        if not name:
            if not test({k: v for k, v in safe.items() if v != MASK}, needle):
                return False
            continue
        ok, v = var_lookup(safe, name)
        if not ok or v == MASK:
            return False
        if needle and not test(v, needle):
            return False
    return True


def var_names_stats(var_dicts):
    """{nom: nombre de jobs} : variables de premier niveau, et « a.b » pour les clés d'un dictionnaire.
    Les variables qui ressemblent à des secrets sont ignorées."""
    counts = {}
    for d in var_dicts:
        for k, v in mask_vars(d or {}).items():
            if v == MASK:
                continue
            counts[k] = counts.get(k, 0) + 1
            if isinstance(v, dict):
                for k2, v2 in v.items():
                    if v2 != MASK and not isinstance(v2, (dict, list)):
                        name = f"{k}.{k2}"
                        counts[name] = counts.get(name, 0) + 1
    return counts


def var_values_stats(var_dicts, name):
    """{valeur: nombre de jobs} pour une variable ; une liste compte chacun de ses éléments, un job compte une fois."""
    counts = {}
    for d in var_dicts:
        ok, v = var_lookup(mask_vars(d or {}), name)
        if not ok or v == MASK or isinstance(v, dict):
            continue
        for t in {t for t in _leaf_texts(v) if t != "" and len(t) <= 200}:
            counts[t] = counts.get(t, 0) + 1
    return counts


def top_values(counts, n=50):
    """Les n valeurs les plus fréquentes (puis par ordre alphabétique)."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].casefold()))[:n]


_SEP_RE = re.compile(r"[\s_\-]+")


def fold_name(text):
    """Forme de comparaison d'un nom : sans majuscules ni accents ; espaces, « _ » et « - » se valent."""
    t = unicodedata.normalize("NFKD", str(text or "")).casefold()
    t = "".join(ch for ch in t if not unicodedata.combining(ch))
    return _SEP_RE.sub(" ", t).strip()


def name_matches(name, terms):
    """Recherche par étiquettes (comme dans AAP) : le nom doit contenir chaque mot ou groupe de mots.
    « role ansible » trouve « Role_Ansible-deploy » mais pas « ansible role »."""
    n = fold_name(name)
    return all(fold_name(t) in n for t in terms if fold_name(t))


def yaml_dump(obj, indent=0):
    """YAML simple (pour copier des variables) : dictionnaires, listes, textes, nombres."""
    pad = "  " * indent

    def scalar(v):
        if v is None:
            return "null"
        if v is True or v is False:
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        s = str(v)
        risky = (s == "" or s != s.strip() or re.search(r"[:#\[\]{},&*!|>'\"%@`]|^[-?]|\n", s)
                 or s.lower() in ("yes", "no", "true", "false", "null", "on", "off", "~") or re.match(r"^[-+.\d]", s))
        if risky:
            return json.dumps(s, ensure_ascii=False)
        return s
    if isinstance(obj, dict):
        if not obj:
            return pad + "{}"
        out = []
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{scalar(k)}:")
                out.append(yaml_dump(v, indent + 1))
            else:
                out.append(f"{pad}{scalar(k)}: {scalar(v) if not isinstance(v, (dict, list)) else ('{}' if isinstance(v, dict) else '[]')}")
        return "\n".join(out)
    if isinstance(obj, list):
        if not obj:
            return pad + "[]"
        out = []
        for v in obj:
            if isinstance(v, (dict, list)) and v:
                sub = yaml_dump(v, indent + 1).split("\n")
                out.append(f"{pad}- {sub[0].strip()}")
                out += sub[1:]
            else:
                out.append(f"{pad}- {scalar(v) if not isinstance(v, (dict, list)) else ('{}' if isinstance(v, dict) else '[]')}")
        return "\n".join(out)
    return pad + scalar(obj)


def job_launcher(job):
    """Qui a lancé le job (personne, planification ou workflow)."""
    sf = job.get("summary_fields") or {}
    lb = sf.get("launched_by") or {}
    if lb.get("name"):
        return str(lb["name"])
    if (sf.get("created_by") or {}).get("username"):
        return str(sf["created_by"]["username"])
    if (sf.get("schedule") or {}).get("name"):
        return "planification : " + str(sf["schedule"]["name"])
    return ""


def job_schedule(job):
    return str(((job.get("summary_fields") or {}).get("schedule") or {}).get("name") or "")


def job_template_name(job):
    sf = job.get("summary_fields") or {}
    for k in ("job_template", "workflow_job_template", "unified_job_template"):
        if (sf.get(k) or {}).get("name"):
            return str(sf[k]["name"])
    return str(job.get("name") or "")


def job_kind(job):
    t = str(job.get("type") or "job")
    return "workflow" if t.startswith("workflow") else ("job" if t == "job" else t)


STATUS_LABEL = {"successful": "Réussi", "failed": "En échec", "error": "Erreur", "canceled": "Annulé",
                "running": "En cours", "pending": "En attente", "waiting": "En attente", "new": "Nouveau"}
RUNNING = ("running", "pending", "waiting", "new")


# ======================================================================================
# Client AAP (API REST du controller) — 2.4 : /api/v2/ ; 2.5 et au-delà : /api/controller/v2/ (détecté)
# ======================================================================================

ALLOWED_POST = (re.compile(r"^/(job_templates|workflow_job_templates)/\d+/launch/$"),
                re.compile(r"^/(jobs|workflow_jobs)/\d+/(relaunch|cancel)/$"))


def _error_message(raw, status):
    txt = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    try:
        js = json.loads(txt)
    except ValueError:
        js = None
    if isinstance(js, dict):
        if js.get("detail"):
            return str(js["detail"])[:400]
        parts = []
        for k, v in js.items():
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            parts.append(f"{k} : {v}")
        if parts:
            return " ; ".join(parts)[:400]
    if isinstance(js, list) and js:
        return " ; ".join(str(x) for x in js)[:400]
    txt = re.sub(r"<[^>]+>", " ", txt)
    return (" ".join(txt.split()) or f"HTTP {status}")[:300]


class AapClient:
    """Toutes les requêtes vers AAP. Passent par le limiteur ; GET partout, POST seulement pour lancer,
    relancer et annuler un job. Un 401 bloque tout jusqu'à une nouvelle saisie du mot de passe."""

    demo = False

    def __init__(self, base, transport=None):
        self.base = base.rstrip("/")
        self.transport = transport          # mode démo : faux AAP en mémoire (même API)
        self.prefix = "/api/v2"
        self.gateway = False
        self.version = ""
        self.auth = None                    # ("basic", identifiant, mot de passe) | ("token", jeton) : en mémoire
        self.locked = False
        self.lock_reason = ""
        self.me = {}
        self.throttle = Throttle()
        self.sent = 0                       # requêtes envoyées depuis la connexion (affichage seulement)
        self._lock = threading.Lock()
        self._cache = {}
        self._key_locks = {}
        self._templates = None

    # ---- détection (sans identifiants)
    def probe(self):
        """Interroge /ping/ (page publique d'AAP) : vérifie l'adresse et trouve la version. Aucun identifiant envoyé."""
        if not self.transport:
            NET.declare(self.base)
        last = None
        for prefix, gateway in (("/api/controller/v2", True), ("/api/v2", False)):
            try:
                status, _h, raw = self._send("GET", self.base + prefix + "/ping/",
                                             {"Accept": "application/json"}, None, timeout=15)
            except NetError as exc:
                raise AapError(str(exc)) from None
            if status == 200:
                try:
                    js = json.loads(raw)
                except ValueError:
                    js = None
                if isinstance(js, dict) and js.get("version") and ("instances" in js or "ha" in js
                                                                     or "active_node" in js):
                    self.prefix, self.gateway, self.version = prefix, gateway, str(js["version"])
                    return {"version": self.version, "gateway": gateway, "prefix": prefix,
                            "label": self.platform_label()}
                last = "réponse inattendue : ce serveur ne ressemble pas à AAP"
            elif status not in (404, 401, 403):
                last = f"HTTP {status} sur {prefix}/ping/"
        raise AapError(f"{self.base} ne répond pas comme AAP ({last or 'pas de page /api/v2/ping/'}).")

    def platform_label(self):
        v = self.version
        m = re.match(r"^(\d+)\.(\d+)", v or "")
        if self.gateway:
            return f"AAP 2.5 ou plus récent (controller {v})"
        if m and (int(m.group(1)), int(m.group(2))) in ((4, 4), (4, 5)):
            return f"AAP 2.4 (controller {v})"
        return f"AAP (controller {v})" if v else "AAP"

    # ---- authentification
    def set_auth(self, auth):
        self.auth = auth
        self.locked, self.lock_reason = False, ""

    def login(self, auth):
        """Une seule requête (/me/) pour vérifier l'identifiant : en cas de refus, tout s'arrête aussitôt."""
        self.set_auth(auth)
        js = self.request("GET", "/me/", timeout=20)
        res = js.get("results") or []
        self.me = res[0] if res else {}
        return self.me

    def _headers(self, extra=None):
        h = {"Accept": "application/json"}
        if self.auth and self.auth[0] == "basic":
            cred = base64.b64encode(f"{self.auth[1]}:{self.auth[2]}".encode("utf-8")).decode()
            h["Authorization"] = "Basic " + cred
        elif self.auth and self.auth[0] == "token":
            h["Authorization"] = "Bearer " + self.auth[1]
        h.update(extra or {})
        return h

    def _send(self, method, url, headers, body, timeout=30):
        if self.transport is not None:
            return self.transport(method, url, headers, body)
        return NET.request(method, url, headers, body, ctx=NET.context(), timeout=timeout)

    def _url(self, path, params=None):
        if path.startswith("/api/"):
            url = self.base + path
        else:
            url = self.base + self.prefix + path
        if params:
            url += ("&" if "?" in url else "?") + urlencode({k: v for k, v in params.items() if v is not None},
                                                              doseq=True)
        return url

    def _raw(self, method, path, params=None, body=None, timeout=30):
        if self.locked:
            raise AuthError(self.lock_reason or "Connexion refusée : ressaisis ton mot de passe.", 401)
        if self.auth is None:
            raise AuthError("Pas encore connecté.", 401)
        rel = path.split("?", 1)[0]
        if rel.startswith(self.prefix):
            rel = rel[len(self.prefix):]
        if method == "POST":
            if not any(r.match(rel) for r in ALLOWED_POST):
                raise AapError("Requête refusée par l'outil : seuls lancer, relancer et annuler sont permis.", 405)
        elif method != "GET":
            raise AapError("Requête refusée par l'outil : seuls lancer, relancer et annuler sont permis.", 405)
        url = self._url(path, params)
        data = json.dumps(body).encode("utf-8") if body is not None else (b"{}" if method == "POST" else None)
        headers = self._headers({"Content-Type": "application/json"} if method == "POST" else None)
        fails = 0
        while True:
            try:
                with self.throttle.slot():               # débit et nombre de requêtes simultanées limités
                    with self._lock:
                        self.sent += 1
                    status, hdrs, raw = self._send(method, url, headers, data, timeout=timeout)
            except NetError as exc:
                raise AapError(f"AAP injoignable : {exc}") from None
            if status in (429, 502, 503, 504) and method == "GET":
                fails += 1
                if fails < MAX_TRIES:                    # AAP demande de ralentir : tout le monde attend
                    self.throttle.pause(_retry_delay(hdrs, 2.0 ** fails))
                    continue
            break
        if status == 401:
            with self._lock:
                self.locked = True
                self.lock_reason = ("AAP a refusé l'identifiant ou le mot de passe (ou le jeton). Toutes les requêtes "
                                    "sont arrêtées pour ne pas verrouiller ton compte : reconnecte-toi.")
            raise AuthError(self.lock_reason, 401)
        if status >= 400:
            msg = _error_message(raw, status)
            if status == 403:
                msg = f"accès refusé par AAP ({msg})"
            elif status == 404:
                msg = f"introuvable ({msg})"
            elif status == 429:
                msg = f"AAP demande de ralentir ; abandon après {MAX_TRIES} essais. Réessaie dans une minute."
            raise AapError(f"HTTP {status} : {msg}", status)
        return raw

    def request(self, method, path, params=None, body=None, timeout=30):
        raw = self._raw(method, path, params, body, timeout)
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            raise AapError(f"réponse illisible : {raw[:200]!r}") from None

    def requests_last_minute(self):
        return self.throttle.recent(60)

    # ---- cache partagé
    def _cached(self, key, fetch, ttl=CACHE_TTL):
        with self._lock:
            klock = self._key_locks.setdefault(key, threading.Lock())
        with klock:                                     # deux demandes identiques : une seule requête
            with self._lock:
                hit = self._cache.get(key)
            if hit is not None and time.monotonic() - hit[0] < ttl:
                return json.loads(hit[1])
            val = fetch()
            with self._lock:
                self._cache[key] = (time.monotonic(), json.dumps(val))
            return val

    def forget(self):
        with self._lock:
            self._cache.clear()

    # ---- listes paginées
    def pages(self, path, params=None, limit=None, progress=None):
        """Tous les éléments d'une liste (pages de PAGE_SIZE, en suivant « next ») ; s'arrête à limit."""
        params = dict(params or {})
        params.setdefault("page_size", PAGE_SIZE)
        js = self.request("GET", path, params)
        out = list(js.get("results") or [])
        total = js.get("count")
        if progress:
            progress(len(out), total)
        nxt = js.get("next")
        while nxt and (limit is None or len(out) < limit):
            js = self.request("GET", nxt)
            out += js.get("results") or []
            nxt = js.get("next")
            if progress:
                progress(len(out), total)
        return out[:limit] if limit is not None else out

    def count(self, path, params=None):
        p = dict(params or {})
        p["page_size"] = 1
        return int(self.request("GET", path, p).get("count") or 0)

    # ---- templates (chargés une fois par session)
    def templates(self, force=False):
        if self._templates is not None and not force:
            return self._templates
        out = []
        for kind, path in (("job", "/job_templates/"), ("workflow", "/workflow_job_templates/")):
            try:
                items = self.pages(path, {"order_by": "name"})
            except AapError as exc:
                if exc.status in (403, 404) and kind == "workflow":
                    items = []
                else:
                    raise
            for t in items:
                sf = t.get("summary_fields") or {}
                out.append({"kind": kind, "id": t.get("id"), "name": t.get("name") or "",
                            "description": t.get("description") or "",
                            "survey": bool(t.get("survey_enabled")),
                            "inventory": (sf.get("inventory") or {}).get("name") or "",
                            "inventory_id": t.get("inventory"),
                            "organization": (sf.get("organization") or {}).get("name") or "",
                            "ask_limit": bool(t.get("ask_limit_on_launch")),
                            "ask_job_type": bool(t.get("ask_job_type_on_launch")),
                            "ask_diff": bool(t.get("ask_diff_mode_on_launch")),
                            "ask_vars": bool(t.get("ask_variables_on_launch"))})
        out.sort(key=lambda t: t["name"].casefold())
        self._templates = out
        return out

    @staticmethod
    def tpath(kind):
        return "/workflow_job_templates/" if kind == "workflow" else "/job_templates/"

    @staticmethod
    def jpath(kind):
        return "/workflow_jobs/" if kind == "workflow" else "/jobs/"

    def survey(self, kind, tid):
        return self._cached(("survey", kind, tid),
                            lambda: self.request("GET", f"{self.tpath(kind)}{tid}/survey_spec/")).get("spec") or []

    def launch_info(self, kind, tid):
        return self.request("GET", f"{self.tpath(kind)}{tid}/launch/")

    def launch(self, kind, tid, payload):
        js = self.request("POST", f"{self.tpath(kind)}{tid}/launch/", body=payload)
        jid = js.get("workflow_job") if kind == "workflow" else js.get("job")
        return int(jid or js.get("id"))

    # ---- recherche de jobs
    def _search_params(self, kind, ids, since, until=None):
        key = "workflow_job_template__in" if kind == "workflow" else "job_template__in"
        p = {key: ",".join(str(i) for i in ids), "created__gte": iso_utc(since), "order_by": "-id"}
        if until is not None:
            p["created__lt"] = iso_utc(until)
        return p

    def search_count(self, kind, ids, since, until=None):
        if not ids:
            return 0
        return self.count(self.jpath(kind), self._search_params(kind, ids, since, until))

    def search_fetch(self, kind, ids, since, until=None, progress=None):
        if not ids:
            return []
        return self.pages(self.jpath(kind), self._search_params(kind, ids, since, until), progress=progress)

    def my_jobs(self, limit=50):
        uid = self.me.get("id")
        params = {"order_by": "-id", "page_size": limit, "type__in": "job,workflow_job"}
        if uid is not None:
            params["created_by"] = uid
        return self.request("GET", "/unified_jobs/", params).get("results") or []

    def recent_jobs_of(self, kind, tid, limit=PAGE_SIZE):
        key = "workflow_job_template" if kind == "workflow" else "job_template"
        return self._cached(("recent", kind, tid), lambda: self.request(
            "GET", self.jpath(kind), {key: tid, "order_by": "-id", "page_size": limit}).get("results") or [])

    # ---- un job
    def job(self, kind, jid):
        return self.request("GET", f"{self.jpath(kind)}{jid}/")

    def events_count(self, jid):
        return self.count(f"/jobs/{jid}/job_events/", {"order_by": "counter"})

    def events(self, jid, after=0, limit=None, host=None, failed=None, progress=None, upto=None):
        p = {"order_by": "counter"}
        if after:
            p["counter__gt"] = after
        if upto:
            p["counter__lte"] = upto
        if host is not None:
            p["host_name"] = host
        if failed is not None:
            p["failed"] = "true" if failed else "false"
        return self.pages(f"/jobs/{jid}/job_events/", p, limit=limit, progress=progress)

    def host_summaries(self, jid):
        return self.pages(f"/jobs/{jid}/job_host_summaries/", {"order_by": "host_name"})

    def workflow_nodes(self, wid):
        return self.pages(f"/workflow_jobs/{wid}/workflow_nodes/", {"order_by": "id"})

    def relaunch_info(self, kind, jid):
        return self.request("GET", f"{self.jpath(kind)}{jid}/relaunch/")

    def relaunch(self, kind, jid, hosts="all"):
        body = {} if kind == "workflow" else {"hosts": hosts}
        js = self.request("POST", f"{self.jpath(kind)}{jid}/relaunch/", body=body)
        return int(js.get("id") or js.get("job") or js.get("workflow_job"))

    def cancel(self, kind, jid):
        self.request("POST", f"{self.jpath(kind)}{jid}/cancel/")

    def inventory_names(self, inv_id):
        """Noms d'hôtes et de groupes d'un inventaire (première page de chaque : 2 requêtes, gardées)."""
        if not inv_id:
            return []

        def fetch():
            names = []
            for what in ("hosts", "groups"):
                try:
                    js = self.request("GET", f"/inventories/{inv_id}/{what}/", {"page_size": PAGE_SIZE,
                                                                               "order_by": "name"})
                    names += [str(x.get("name")) for x in js.get("results") or [] if x.get("name")]
                except AapError:
                    pass
            return names
        return self._cached(("inv", inv_id), fetch, ttl=600)

    # ---- utilisateurs et droits (1.4) : lecture seule
    def find_users(self, text, limit=MAX_USERS_FOUND):
        """Utilisateurs dont l'identifiant, le nom ou l'e-mail contient le texte (une requête)."""
        js = self.request("GET", "/users/", {"search": text, "order_by": "username", "page_size": limit})
        return list(js.get("results") or []), int(js.get("count") or 0)

    def user(self, uid):
        return self.request("GET", f"/users/{int(uid)}/")

    def user_access(self, uid):
        """Équipes et rôles d'un utilisateur, et rôles de chacune de ses équipes : 2 requêtes + 1 par équipe
        (au plus MAX_TEAMS_READ équipes). Une équipe dont AAP refuse les rôles est notée None, sans tout arrêter."""
        uid = int(uid)

        def fetch():
            teams = self.pages(f"/users/{uid}/teams/", {"order_by": "name"})
            roles = self.pages(f"/users/{uid}/roles/", {"order_by": "id"})
            team_roles = {}
            for t in teams[:MAX_TEAMS_READ]:
                try:
                    team_roles[str(t.get("id"))] = self.pages(f"/teams/{int(t.get('id'))}/roles/", {"order_by": "id"})
                except AuthError:
                    raise
                except AapError:
                    team_roles[str(t.get("id"))] = None
            return {"teams": teams, "roles": roles, "team_roles": team_roles}
        return self._cached(("access", uid), fetch)

    def access_list(self, rtype, rid):
        """Qui a accès à une ressource (template, workflow, inventaire) : une requête (plus les pages)."""
        path = RES_PATH.get(rtype)
        if not path:
            raise AapError(f"Type de ressource non pris en charge : {rtype}")
        return self._cached(("acl", rtype, int(rid)), lambda: self.pages(f"/{path}/{int(rid)}/access_list/",
                                                                       {"order_by": "username"}))

    def org_resources(self, org_id, rtype, limit=1000):
        """Ressources d'un type dans une organisation (« Détailler » une ligne d'organisation)."""
        path = RES_PATH.get(rtype)
        if not path:
            raise AapError(f"Type de ressource non pris en charge : {rtype}")
        return self._cached(("orgres", int(org_id), rtype), lambda: self.pages(
            f"/organizations/{int(org_id)}/{path}/", {"order_by": "name"}, limit=limit))

    def ui_url(self, rtype, rid):
        """Page d'un objet dans l'interface web d'AAP (2.4 : /#/… ; 2.5+ : chemins de la passerelle)."""
        if rid is None:
            return ""
        rid = int(rid)
        if self.gateway:
            paths = {"job_template": f"/execution/templates/job-template/{rid}/details",
                     "workflow_job_template": f"/execution/templates/workflow-job-template/{rid}/details",
                     "inventory": f"/execution/infrastructure/inventories/inventory/{rid}/details",
                     "project": f"/execution/projects/{rid}/details",
                     "credential": f"/execution/infrastructure/credentials/{rid}/details",
                     "user": f"/access/users/{rid}/details", "team": f"/access/teams/{rid}/details",
                     "organization": f"/access/organizations/{rid}/details"}
        else:
            paths = {"job_template": f"/#/templates/job_template/{rid}/details",
                     "workflow_job_template": f"/#/templates/workflow_job_template/{rid}/details",
                     "inventory": f"/#/inventories/inventory/{rid}/details",
                     "project": f"/#/projects/{rid}/details", "credential": f"/#/credentials/{rid}/details",
                     "user": f"/#/users/{rid}/details", "team": f"/#/teams/{rid}/details",
                     "organization": f"/#/organizations/{rid}/details"}
        p = paths.get(rtype)
        return self.base + p if p else ""

    def ui_job_url(self, kind, jid):
        sub = "workflow" if kind == "workflow" else "playbook"
        if self.gateway:
            return f"{self.base}/execution/jobs/{sub}/{jid}/output"
        return f"{self.base}/#/jobs/{sub}/{jid}/output"


# ======================================================================================
# Droits d'un utilisateur (1.4) : calcul sur le Mac à partir des rôles lus dans AAP (sans Qt)
# ======================================================================================
# Un droit vient de quatre endroits : directement sur la ressource, d'une équipe, d'un rôle sur toute une
# organisation (« Exécution » = tous les job templates et workflows de l'organisation), ou du compte lui-même
# (superutilisateur, auditeur système). AAP 2.4 n'affiche que le premier sur la page d'un utilisateur.

RES_TYPES = ("inventory", "job_template", "workflow_job_template")      # types montrés d'office
RES_LABEL = {"job_template": "Job template", "workflow_job_template": "Workflow", "inventory": "Inventaire",
             "project": "Projet", "credential": "Identifiant", "execution_environment": "Environnement d'exécution",
             "notification_template": "Notification", "instance_group": "Groupe d'instances",
             "credential_type": "Type d'identifiant", "organization": "Organisation", "team": "Équipe"}
RES_PATH = {"job_template": "job_templates", "workflow_job_template": "workflow_job_templates",
            "inventory": "inventories", "project": "projects", "credential": "credentials",
            "execution_environment": "execution_environments", "notification_template": "notification_templates"}
RIGHT_LABEL = {"admin": "Admin", "execute": "Exécution", "read": "Lecture", "use": "Utilisation",
               "update": "Mise à jour", "adhoc": "Ad hoc", "approve": "Approbation", "member": "Membre",
               "auditor": "Auditeur", "jobtemplateadmin": "Admin des job templates",
               "workflowadmin": "Admin des workflows", "inventoryadmin": "Admin des inventaires",
               "projectadmin": "Admin des projets", "credentialadmin": "Admin des identifiants",
               "notificationadmin": "Admin des notifications",
               "executionenvironmentadmin": "Admin des environnements d'exécution",
               "systemadministrator": "Superutilisateur", "systemauditor": "Auditeur système"}
RIGHT_ORDER = ("admin", "execute", "update", "adhoc", "use", "approve", "read")
_IMPLIES_DEFAULT = {"admin": {"admin", "use", "update", "read"}, "use": {"use", "read"},
                    "update": {"update", "read"}, "read": {"read"}}
IMPLIES = {      # ce qu'un rôle sur une ressource donne aussi (comme les rôles parents d'AAP)
    "job_template": {"admin": {"admin", "execute", "read"}, "execute": {"execute", "read"}, "read": {"read"}},
    "workflow_job_template": {"admin": {"admin", "execute", "approve", "read"}, "execute": {"execute", "read"},
                              "approve": {"approve", "read"}, "read": {"read"}},
    "inventory": {"admin": {"admin", "update", "adhoc", "use", "read"}, "update": {"update", "read"},
                  "adhoc": {"adhoc", "use", "read"}, "use": {"use", "read"}, "read": {"read"}},
}
ORG_GRANTS = {   # rôle sur une organisation -> droit sur toutes ses ressources de chaque type
    "admin": {"job_template": "admin", "workflow_job_template": "admin", "inventory": "admin", "project": "admin",
              "credential": "admin", "notification_template": "admin", "execution_environment": "admin"},
    "execute": {"job_template": "execute", "workflow_job_template": "execute"},
    "jobtemplateadmin": {"job_template": "admin"},
    "workflowadmin": {"workflow_job_template": "admin"},
    "inventoryadmin": {"inventory": "admin"},
    "projectadmin": {"project": "admin"},
    "credentialadmin": {"credential": "admin"},
    "notificationadmin": {"notification_template": "admin"},
    "executionenvironmentadmin": {"execution_environment": "admin"},
    "auditor": {"job_template": "read", "workflow_job_template": "read", "inventory": "read", "project": "read",
                "credential": "read"},
    "approve": {"workflow_job_template": "approve"},
}


def role_key(name):
    """« Ad Hoc » -> « adhoc », « Job Template Admin » -> « jobtemplateadmin »."""
    return re.sub(r"[^a-z]", "", str(name or "").lower())


def field_key(field):
    """Champ de rôle d'AAP (descendant_roles) -> clé : « approval_role » -> « approve »."""
    k = re.sub(r"_role$", "", str(field or "")).replace("_", "")
    return {"approval": "approve"}.get(k, k)


def implied(rtype, right):
    return set((IMPLIES.get(rtype) or _IMPLIES_DEFAULT).get(right) or {right})


def type_label(rtype, display=""):
    return RES_LABEL.get(rtype) or display or rtype or "?"


def right_label(key):
    return RIGHT_LABEL.get(key) or key


def rights_text(rtype, rights):
    """Le droit le plus fort, sans répéter ce qu'il donne déjà : {admin, execute, read} -> « Admin »."""
    keep = [r for r in rights if not any(o != r and r in implied(rtype, o) for o in rights)]
    keep.sort(key=lambda r: RIGHT_ORDER.index(r) if r in RIGHT_ORDER else len(RIGHT_ORDER))
    text = ", ".join(right_label(r) for r in keep)
    return text[:1] + text[1:].lower() if text else ""


def user_full_name(u):
    return " ".join(x for x in (str(u.get("first_name") or "").strip(), str(u.get("last_name") or "").strip()) if x)


def user_source(u):
    if u.get("ldap_dn"):
        return "annuaire LDAP"
    if u.get("external_account"):
        return "compte externe (SSO)"
    return "compte local"


def user_rights(user, access):
    """Équipes, organisations et droits effectifs d'un utilisateur, avec leur origine.
    access : {"teams": [...], "roles": [...], "team_roles": {id: [...] | None}} (AapClient.user_access)."""
    teams = access.get("teams") or []
    team_info = OrderedDict()
    for t in teams:
        sf = t.get("summary_fields") or {}
        team_info[t.get("id")] = {"id": t.get("id"), "name": str(t.get("name") or ""), "role": "membre",
                                  "org": str((sf.get("organization") or {}).get("name") or ""),
                                  "visible": True}
    orgs = OrderedDict()
    rows = OrderedDict()

    def add(rtype, rid, name, right, origin, display="", org=None):
        key = (rtype, "org", org[0]) if org else (rtype, rid)
        row = rows.get(key)
        if row is None:
            row = rows[key] = {"type": rtype, "type_label": type_label(rtype, display), "id": None if org else rid,
                               "name": f"Tous ceux de l'organisation « {org[1]} »" if org else name,
                               "org": org, "wildcard": bool(org), "rights": set(), "origins": []}
        row["rights"] |= implied(rtype, right)
        item = (origin, right_label(right))
        if item not in row["origins"]:
            row["origins"].append(item)

    def take(role, team=None):
        sf = role.get("summary_fields") or {}
        rtype, rid = sf.get("resource_type") or "", sf.get("resource_id")
        rname = str(sf.get("resource_name") or "")
        k = role_key(role.get("name"))
        if not rtype:                                    # rôle système : vu par is_superuser / is_system_auditor
            return
        if rtype == "team":
            if team is None and k in ("member", "admin"):
                info = team_info.get(rid)
                if info is None:
                    info = team_info[rid] = {"id": rid, "name": rname, "role": "membre", "org": "", "visible": True}
                if k == "admin":
                    info["role"] = "admin"
            return
        if rtype == "organization":
            if team is None:
                o = orgs.setdefault(rid, {"id": rid, "name": rname, "roles": []})
                if k not in o["roles"]:
                    o["roles"].append(k)
            what = right_label(k).lower()
            origin = (f"Organisation « {rname} » ({what})" if team is None
                      else f"Équipe « {team} » ({what} sur l'organisation)")
            for t, right in ORG_GRANTS.get(k, {}).items():
                add(t, None, "", right, origin, org=(rid, rname))
            return
        add(rtype, rid, rname, k, "Direct" if team is None else f"Équipe « {team} »",
            sf.get("resource_type_display_name") or "")

    for r in access.get("roles") or []:
        take(r)
    hidden = []
    for tid, info in team_info.items():
        troles = (access.get("team_roles") or {}).get(str(tid), "absent")
        if troles is None:
            info["visible"] = False
            hidden.append(info["name"])
        elif troles != "absent":
            for r in troles:
                take(r, team=info["name"])
    unread = [info["name"] for tid, info in team_info.items()
              if str(tid) not in (access.get("team_roles") or {})]
    order = {t: i for i, t in enumerate(RES_TYPES)}
    out = sorted(rows.values(), key=lambda r: (order.get(r["type"], 9), r["type_label"], not r["wildcard"],
                                               r["name"].casefold()))
    for r in out:
        r["right"] = rights_text(r["type"], r["rights"])
        r["from"] = " + ".join(o for o, _r in r["origins"])
    return {"user": user, "teams": list(team_info.values()), "orgs": list(orgs.values()), "rows": out,
            "hidden_teams": hidden, "unread_teams": unread,
            "superuser": bool(user.get("is_superuser")), "auditor": bool(user.get("is_system_auditor"))}


def org_roles_text(o):
    return ", ".join(right_label(k).lower() for k in o.get("roles") or []) or "membre"


def access_rows(rtype, items):
    """Lignes de « Qui a accès ? » à partir d'access_list : utilisateur, droit effectif, origines."""
    valid = set().union(*(IMPLIES.get(rtype) or _IMPLIES_DEFAULT).values())
    out = []
    for u in items or []:
        sf = u.get("summary_fields") or {}
        rights, origins = set(), []
        for kind in ("direct_access", "indirect_access"):
            for e in sf.get(kind) or []:
                role = e.get("role") or {}
                k = role_key(role.get("name"))
                desc = {field_key(d) for d in e.get("descendant_roles") or []} & valid
                if k == "systemadministrator" or (u.get("is_superuser") and not role.get("resource_type")
                                                   and not role.get("team_name")):
                    label, eff = "Superutilisateur", implied(rtype, "admin")
                elif k == "systemauditor":
                    label, eff = "Auditeur système", implied(rtype, "read")
                elif role.get("team_name"):
                    label = f"Équipe « {role.get('team_name')} »"
                    if role.get("resource_type") == "organization":
                        label += f" ({right_label(k).lower()} sur l'organisation)"
                    eff = desc or implied(rtype, ORG_GRANTS.get(k, {}).get(rtype, k)
                                          if role.get("resource_type") == "organization" else k)
                elif role.get("resource_type") == "organization":
                    label = f"Organisation « {role.get('resource_name') or ''} » ({right_label(k).lower()})"
                    eff = desc or implied(rtype, ORG_GRANTS.get(k, {}).get(rtype, k))
                else:
                    label = "Direct" if kind == "direct_access" else "Indirect"
                    eff = desc or implied(rtype, k)
                eff &= valid
                if not eff:
                    continue
                rights |= eff
                if label not in origins:
                    origins.append(label)
        if rights:
            out.append({"user": u, "id": u.get("id"), "username": str(u.get("username") or ""),
                        "name": user_full_name(u), "rights": rights, "right": rights_text(rtype, rights),
                        "from": " + ".join(origins)})
    out.sort(key=lambda r: r["username"].casefold())
    return out


def user_rights_text(res, types=None, now=None):
    """Fiche texte (« Copier ») : identité, organisations, équipes, droits filtrés. Rien de secret."""
    u = res["user"]
    lines = [f"Droits AAP de {u.get('username')}" + (f" ({user_full_name(u)})" if user_full_name(u) else ""),
             f"Relevé du {fmt_time(iso_utc(now or now_utc()), with_year=True)} (AAP Explorer {VERSION})"]
    if res["superuser"]:
        lines.append("Superutilisateur : tous les droits sur tout AAP.")
    elif res["auditor"]:
        lines.append("Auditeur système : lecture de tout AAP.")
    if res["orgs"]:
        lines.append("Organisations : " + " ; ".join(f"{o['name']} ({org_roles_text(o)})" for o in res["orgs"]))
    if res["teams"]:
        lines.append("Équipes : " + " ; ".join(f"{t['name']} ({t['role']})" for t in res["teams"]))
    lines.append("")
    lines.append("Type\tNom\tDroit\tVient de")
    for r in res["rows"]:
        if types is None or r["type"] in types:
            lines.append(f"{r['type_label']}\t{r['name']}\t{r['right']}\t{r['from']}")
    return "\n".join(lines) + "\n"


# ======================================================================================
# Log d'un job : couleurs ANSI, états, regroupement des échecs, détail d'un événement
# ======================================================================================

_ANSI_RE = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])")
ANSI_BASE = {30: "black", 31: "red", 32: "green", 33: "yellow", 34: "blue", 35: "magenta", 36: "cyan", 37: "white",
             90: "gray", 91: "red", 92: "green", 93: "yellow", 94: "blue", 95: "magenta", 96: "cyan", 97: "white"}


def ansi_line(text):
    """Une ligne avec codes ANSI -> (texte sans codes, [(début, longueur, couleur, gras)])."""
    out, spans = [], []
    pos, color, bold, n = 0, None, False, 0
    for m in _ANSI_RE.finditer(text):
        chunk = _clean_chunk(text[pos:m.start()])
        if chunk:
            out.append(chunk)
            if color or bold:
                spans.append((n, len(chunk), color, bold))
            n += len(chunk)
        pos = m.end()
        if m.group(2) != "m":
            continue
        codes = [int(c) for c in m.group(1).split(";") if c.isdigit()] or [0]
        for c in codes:
            if c == 0:
                color, bold = None, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c == 39:
                color = None
            elif c in ANSI_BASE:
                color = ANSI_BASE[c]
                if c >= 90:
                    bold = bold or c != 90
    chunk = _clean_chunk(text[pos:])
    if chunk:
        out.append(chunk)
        if color or bold:
            spans.append((n, len(chunk), color, bold))
    return "".join(out), spans


def _clean_chunk(s):
    """Tabulations en espaces, autres caractères de contrôle retirés (avant de compter les positions)."""
    s = s.replace("\t", "    ")
    return "".join(ch for ch in s if ch >= " " and ch != "\x7f")


def strip_ansi(text):
    return _ANSI_RE.sub("", text or "")


HOST_STATES = ("ok", "changed", "skipped", "failed", "unreachable", "ignored")
STATE_LABEL = {"ok": "ok", "changed": "changed", "skipped": "skipped", "failed": "failed",
               "unreachable": "unreachable", "ignored": "ignored"}
_OK_EVENTS = {"runner_on_ok", "runner_item_on_ok", "runner_on_async_ok"}
_FAIL_EVENTS = {"runner_on_failed", "runner_item_on_failed", "runner_on_async_failed"}
_SKIP_EVENTS = {"runner_on_skipped", "runner_item_on_skipped"}
_TASK_EVENTS = {"playbook_on_task_start", "playbook_on_handler_task_start", "playbook_on_cleanup_task_start"}
_WARN_EVENTS = {"warning", "deprecated", "system_warning"}


def event_state(ev):
    """État d'un événement : ok, changed, skipped, failed, unreachable, ignored ; ou play, task, recap, warning, other."""
    e = ev.get("event") or ""
    data = ev.get("event_data") or {}
    if e in _OK_EVENTS:
        return "changed" if ev.get("changed") or (data.get("res") or {}).get("changed") is True else "ok"
    if e in _FAIL_EVENTS:
        return "ignored" if data.get("ignore_errors") else "failed"
    if e in _SKIP_EVENTS:
        return "skipped"
    if e == "runner_on_unreachable":
        return "unreachable"
    if e == "playbook_on_play_start":
        return "play"
    if e in _TASK_EVENTS:
        return "task"
    if e == "playbook_on_stats":
        return "recap"
    if e in _WARN_EVENTS:
        return "warning"
    return "other"


def event_lines(ev):
    """Lignes affichées d'un événement : [(texte, spans)]. Les lignes vides du début (séparateurs) sont gardées."""
    raw = (ev.get("stdout") or "").replace("\r\n", "\n").replace("\r", "\n")
    if not raw:
        return []
    return [ansi_line(line) for line in raw.split("\n")]


class JobLog:
    """Événements d'un job, rangés pour l'affichage (filtres d'état, VM, repli des tâches)."""

    def __init__(self):
        self.events = []             # dans l'ordre des compteurs
        self.by_counter = {}
        self.last_counter = 0

    def add(self, events):
        added = 0
        for ev in events:
            c = int(ev.get("counter") or 0)
            if c in self.by_counter:
                continue
            ev = dict(ev)
            ev["_state"] = event_state(ev)
            ev["_lines"] = event_lines(ev)
            self.by_counter[c] = ev
            added += 1
        if added:
            self.events = [self.by_counter[c] for c in sorted(self.by_counter)]
            self.last_counter = max(self.by_counter)
            tc = 0
            for ev in self.events:                       # tâche de chaque ligne (pour passer d'une VM à l'autre)
                if ev["_state"] in ("task", "play"):
                    tc = ev["counter"]
                ev["_tc"] = tc
        return added

    def siblings(self, ev):
        """Une ligne par VM pour la même tâche (la ligne finale d'une boucle plutôt que ses éléments)."""
        tc = ev.get("_tc")
        same = [e for e in self.events if e.get("_tc") == tc and e.get("host_name") and e["_state"] in HOST_STATES]
        out = OrderedDict()
        for e in same:
            h = e["host_name"]
            item = str(e.get("event", "")).startswith("runner_item")
            if h not in out or (not item and str(out[h].get("event", "")).startswith("runner_item")):
                out[h] = e
        return list(out.values())

    def hosts(self):
        seen = OrderedDict()
        for ev in self.events:
            h = ev.get("host_name")
            if h:
                seen[h] = True
        return list(seen)

    def state_counts(self, host=None):
        counts = {s: 0 for s in HOST_STATES}
        for ev in self.events:
            s = ev["_state"]
            if s in counts and ev["_lines"] and (host is None or ev.get("host_name") == host):
                counts[s] += 1
        return counts

    def warnings(self):
        return [ev for ev in self.events if ev["_state"] == "warning" and ev["_lines"]]

    def render(self, hidden=(), host=None, folded=()):
        """Texte à afficher et, pour chaque ligne, ce qu'elle représente :
        ("ev", compteur) ligne d'un hôte (cliquable), ("task", compteur) titre de tâche (repliable),
        ("play", compteur), ("other", compteur). host : une VM (« » = ce qui n'appartient à aucune VM)."""
        hidden = set(hidden)
        filtering = bool(hidden) or host is not None
        blocks, cur = [], None
        for ev in self.events:
            st = ev["_state"]
            if st in ("play", "task"):
                cur = {"head": ev, "items": []}
                blocks.append(cur)
                continue
            if cur is None or st == "recap":           # le récapitulatif n'appartient à aucune tâche
                cur = {"head": None, "items": []}
                blocks.append(cur)
            cur["items"].append(ev)

        def visible(ev):
            st = ev["_state"]
            if not ev["_lines"]:
                return False
            if host is not None:
                if st == "recap":
                    return host != ""
                if (ev.get("host_name") or "") != host:
                    return False
            if st in HOST_STATES:
                return st not in hidden
            return True

        lines, meta = [], []
        pending_play = None
        for b in blocks:
            head = b["head"]
            items = [ev for ev in b["items"] if visible(ev)]
            if head is not None and head["_state"] == "play":
                pending_play = head                    # filtré : le titre du play n'apparaît qu'avec du contenu
                if not filtering or items:
                    self._emit(head, "play", lines, meta, host)
                    pending_play = None
                for ev in items:
                    self._emit(ev, "ev" if ev["_state"] in HOST_STATES else "other", lines, meta, host)
                continue
            show_head = head is not None and (bool(items) or not filtering)
            if not show_head and not items:
                continue
            if pending_play is not None:
                self._emit(pending_play, "play", lines, meta, host)
                pending_play = None
            if show_head:
                self._emit(head, "task", lines, meta, host)
                if head["counter"] in folded:
                    if items:
                        n = sum(len(ev["_lines"]) for ev in items)
                        lines.append(f"    … {plural(n, 'ligne')} repliée(s) : clic sur le titre pour déplier")
                        meta.append(("task", head["counter"], [(4, 1, "gray", False)]))
                    continue
            for ev in items:
                self._emit(ev, "ev" if ev["_state"] in HOST_STATES else "other", lines, meta, host)
        return lines, meta

    @staticmethod
    def _emit(ev, kind, lines, meta, host):
        evl = ev["_lines"]
        if ev["_state"] == "recap" and host:
            keep = []
            for text, spans in evl:
                t = text.strip()
                if not t or t.startswith("PLAY RECAP") or t.split(" ")[0] == host:
                    keep.append((text, spans))
            evl = keep
        for text, spans in evl:
            lines.append(text)
            meta.append((kind, ev["counter"], spans))


def _first_line(v):
    if isinstance(v, list):
        v = "\n".join(str(x) for x in v)
    for line in str(v or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def failure_reason(ev):
    """Message court d'un échec (pour le regroupement et le ticket)."""
    res = (ev.get("event_data") or {}).get("res") or {}
    if not isinstance(res, dict):
        res = {"msg": str(res)}
    prefix = "Injoignable : " if ev.get("event") == "runner_on_unreachable" else ""
    items = [r for r in (res.get("results") or []) if isinstance(r, dict) and r.get("failed")]
    for src in ([items[0]] if items else []) + [res]:
        for key in ("msg", "stderr", "module_stderr", "reason", "exception", "stdout"):
            line = _first_line(src.get(key))
            if line and not (key == "msg" and line.startswith("One or more items failed") and items):
                if len(line) > 200:
                    line = line[:197] + "…"
                return prefix + line
    return prefix + (strip_ansi(_first_line(ev.get("stdout"))) or "échec sans message")[:200]


def failure_groups(events):
    """Échecs regroupés par (tâche, message) : [{"task", "reason", "hosts", "counters", "state", "job"}]."""
    groups = OrderedDict()
    for ev in events:
        e = ev.get("event")
        data = ev.get("event_data") or {}
        if e not in ("runner_on_failed", "runner_on_unreachable", "runner_on_async_failed"):
            continue
        if data.get("ignore_errors"):
            continue
        reason = failure_reason(ev)
        task = ev.get("task") or data.get("task") or ""
        key = (ev.get("_job"), task, reason)
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"task": task, "reason": reason, "hosts": [], "counters": [],
                               "state": "unreachable" if e == "runner_on_unreachable" else "failed",
                               "job": ev.get("_job"), "job_name": ev.get("_job_name", "")}
        h = ev.get("host_name") or data.get("host") or ""
        if h and h not in g["hosts"]:
            g["hosts"].append(h)
        g["counters"].append(int(ev.get("counter") or 0))
    return sorted(groups.values(), key=lambda g: (-len(g["hosts"]), g["counters"][0] if g["counters"] else 0))


def diff_text(diff):
    """Avant / après d'une tâche (mode diff) en texte unifié."""
    if not diff:
        return ""
    items = diff if isinstance(diff, list) else [diff]
    out = []
    for d in items:
        if not isinstance(d, dict):
            continue
        if d.get("prepared"):
            out.append(strip_ansi(str(d["prepared"])).rstrip("\n"))
            continue
        before, after = d.get("before"), d.get("after")
        if before is None and after is None:
            continue
        if not isinstance(before, str):
            before = json.dumps(before, indent=2, ensure_ascii=False, sort_keys=True) if before is not None else ""
        if not isinstance(after, str):
            after = json.dumps(after, indent=2, ensure_ascii=False, sort_keys=True) if after is not None else ""
        lines = list(difflib.unified_diff(before.splitlines(), after.splitlines(),
                                          fromfile=str(d.get("before_header") or "avant"),
                                          tofile=str(d.get("after_header") or "après"), lineterm=""))
        out.append("\n".join(lines) if lines else "(aucune différence)")
    return "\n".join(x for x in out if x)


def event_detail(ev):
    """Ce que montre le panneau de droite pour une ligne cliquée."""
    data = ev.get("event_data") or {}
    res = data.get("res")
    if not isinstance(res, dict):
        res = {} if res is None else {"résultat": res}
    out = OrderedDict()
    out["Hôte"] = ev.get("host_name") or data.get("host") or ""
    out["Tâche"] = ev.get("task") or data.get("task") or ""
    if ev.get("role") or data.get("role"):
        out["Rôle"] = ev.get("role") or data.get("role")
    out["Play"] = ev.get("play") or data.get("play") or ""
    out["Module"] = data.get("resolved_action") or data.get("task_action") or ""
    out["État"] = STATE_LABEL.get(ev.get("_state") or event_state(ev), ev.get("event") or "")
    if data.get("duration") is not None:
        try:
            out["Durée"] = f"{float(data['duration']):.1f} s"
        except (TypeError, ValueError):
            pass
    if data.get("item") is not None:
        out["Élément (boucle)"] = var_text(data.get("item"))
    if "rc" in res:
        out["Code retour (rc)"] = str(res.get("rc"))
    if res.get("msg"):
        out["Message"] = var_text(res.get("msg"))
    if res.get("cmd"):
        out["Commande"] = var_text(res.get("cmd"))
    if "changed" in res:
        out["changed"] = "oui" if res.get("changed") else "non"
    if data.get("task_path"):
        out["Fichier"] = data.get("task_path")
    stdout = res.get("stdout") if res.get("stdout") else "\n".join(str(x) for x in res.get("stdout_lines") or [])
    stderr = res.get("stderr") if res.get("stderr") else "\n".join(str(x) for x in res.get("stderr_lines") or [])
    if not stderr and res.get("module_stderr"):
        stderr = str(res.get("module_stderr"))
    items = []
    for r in res.get("results") or []:
        if not isinstance(r, dict):
            continue
        st = ("failed" if r.get("failed") else "skipped" if r.get("skipped") else
              "changed" if r.get("changed") else "ok")
        items.append({"item": var_text(r.get("item", r.get("_ansible_item_label", ""))), "state": st,
                      "msg": _first_line(r.get("msg") or r.get("stderr") or ""), "res": r})
    facts = res.get("ansible_facts") if isinstance(res.get("ansible_facts"), dict) else None
    return {"summary": out, "res": res, "stdout": str(stdout or ""), "stderr": str(stderr or ""),
            "diff": diff_text(res.get("diff")), "items": items, "facts": facts}


def fmt_size(n):
    """Octets -> « 12,5 Go » (virgule à la française)."""
    try:
        n = float(n)
    except (TypeError, ValueError):
        return ""
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or unit == "To":
            if unit in ("o", "Ko"):
                return f"{n:.0f} {unit}"
            txt = f"{n:.1f}".replace(".", ",")
            return (txt[:-2] if txt.endswith(",0") else txt) + " " + unit
        n /= 1024.0
    return ""


def fmt_uptime(seconds):
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return ""
    d, h, m = s // 86400, (s % 86400) // 3600, (s % 3600) // 60
    if d:
        return f"{d} j {h} h"
    if h:
        return f"{h} h {m:02d} min"
    return f"{m} min"


_SYSTEM_FACTS = ("hostname", "fqdn", "distribution", "kernel", "default_ipv4", "memtotal_mb", "processor_vcpus",
                 "mounts", "os_family", "architecture", "python_version", "machine", "uptime_seconds")


def plain_facts(facts):
    """Facts sans le préfixe « ansible_ » (le module setup renvoie « ansible_hostname », etc.)."""
    out = OrderedDict()
    for k, v in (facts or {}).items():
        out[k[8:] if isinstance(k, str) and k.startswith("ansible_") else k] = v
    return out


def is_system_facts(facts):
    f = plain_facts(facts)
    return sum(1 for k in _SYSTEM_FACTS if k in f) >= 3


def facts_card(facts):
    """Fiche serveur lisible à partir des facts : ([(libellé, valeur)], [(point de montage, taille, libre, % occupé)])."""
    f = plain_facts(facts)
    rows = []

    def add(label, val):
        if val not in (None, "", [], {}):
            rows.append((label, str(val)))
    add("Nom", f.get("hostname"))
    add("Nom complet", f.get("fqdn") if f.get("fqdn") != f.get("hostname") else None)
    add("Système", " ".join(str(x) for x in (f.get("distribution"), f.get("distribution_version")) if x))
    add("Noyau", f.get("kernel"))
    ip = f.get("default_ipv4") if isinstance(f.get("default_ipv4"), dict) else {}
    if ip.get("address"):
        add("Adresse IP", f"{ip.get('address')}" + (f"  ({ip.get('interface')})" if ip.get("interface") else ""))
    add("Passerelle", ip.get("gateway"))
    cpu = f.get("processor_vcpus") or f.get("processor_count")
    add("Processeurs", f"{cpu} vCPU" if cpu else None)
    mem = f.get("memtotal_mb")
    if isinstance(mem, (int, float)):
        add("Mémoire", f"{mem / 1024:.1f} Go".replace(".", ","))
    add("Démarré depuis", fmt_uptime(f.get("uptime_seconds")) if f.get("uptime_seconds") else None)
    add("Python", f.get("python_version"))
    disks = []
    for mnt in f.get("mounts") or []:
        if not isinstance(mnt, dict):
            continue
        total, free = mnt.get("size_total"), mnt.get("size_available")
        try:
            pct = int(round(100.0 * (1 - float(free) / float(total)))) if total else None
        except (TypeError, ValueError, ZeroDivisionError):
            pct = None
        disks.append((str(mnt.get("mount") or "?"), fmt_size(total), fmt_size(free), pct))
    return rows, disks


_NOISE_KEYS = {"changed", "failed", "skipped", "skip_reason", "item", "ansible_loop_var", "_ansible_no_log",
               "_ansible_verbose_always", "_ansible_item_label", "_ansible_item_result", "_ansible_ignore_errors",
               "invocation", "warnings", "deprecations", "ansible_index_var", "ansible_loop"}


def event_views(ev):
    """Ce qu'il faut montrer en premier pour une ligne cliquée, selon la tâche : liste de vues
    ("error"|"facts"|"setfact"|"debug"|"command"|"diff"|"loop"|"uri"|"message")."""
    data = ev.get("event_data") or {}
    res = data.get("res") if isinstance(data.get("res"), dict) else {}
    action = str(data.get("resolved_action") or data.get("task_action") or "")
    short = action.rsplit(".", 1)[-1]
    st = ev.get("_state") or event_state(ev)
    views = []
    if st in ("failed", "unreachable", "ignored"):
        views.append("error")
    facts = res.get("ansible_facts") if isinstance(res.get("ansible_facts"), dict) else None
    if facts:
        views.append("facts" if short in ("gather_facts", "setup") or is_system_facts(facts) else "setfact")
    if short == "debug" or (not facts and set(k for k in res if not str(k).startswith("_")) - _NOISE_KEYS
                            <= {"msg"} and "msg" in res and st not in ("failed", "unreachable", "ignored")):
        views.append("debug")
    if any(k in res for k in ("cmd", "stdout", "stderr", "stdout_lines")) and short != "debug":
        views.append("command")
    if res.get("diff"):
        views.append("diff")
    if isinstance(res.get("results"), list) and res.get("results"):
        views.append("loop")
    if short == "uri" or ("status" in res and "url" in res):
        views.append("uri")
    if not views and res.get("msg"):
        views.append("message")
    return views


def debug_values(res):
    """Ce qu'affiche un « debug » : [(nom, valeur)] ; « msg » pour debug: msg=…, sinon le nom de la variable
    (souvent un register) et sa valeur."""
    out = []
    for k, v in (res or {}).items():
        if str(k).startswith("_") or k in _NOISE_KEYS:
            continue
        out.append((str(k), v))
    return out


SUMMARY_KEYS = ("ok", "changed", "failures", "dark", "skipped", "ignored", "rescued")


def summary_state(s):
    if s.get("dark"):
        return "unreachable"
    if s.get("failures"):
        return "failed"
    if s.get("changed"):
        return "changed"
    if s.get("ok"):
        return "ok"
    return "skipped"


def recap_counts(summaries):
    """Résumé par hôte : {"hosts": n, "ok": hôtes sans échec, "failed": n, "unreachable": n}."""
    out = {"hosts": len(summaries), "ok": 0, "failed": 0, "unreachable": 0}
    for s in summaries:
        st = summary_state(s)
        if st == "unreachable":
            out["unreachable"] += 1
        elif st == "failed":
            out["failed"] += 1
        else:
            out["ok"] += 1
    return out


def _clip_lines(text, n=5, width=100):
    lines = [ln.rstrip() for ln in str(text or "").splitlines() if ln.strip()]
    out = []
    for ln in lines[:n]:
        out.append(ln if len(ln) <= width else ln[:width - 1] + "…")
    if len(lines) > n:
        out.append("…")
    return out


def hosts_text(hosts, n=10):
    shown = ", ".join(hosts[:n])
    return shown + (f", … +{len(hosts) - n} autres" if len(hosts) > n else "")


def ticket_text(job, kind, variables, summaries, groups, parts, url="", me_name="", compare=None):
    """Texte propre pour un ticket (ServiceNow, Jira, mail, Teams) : brut, lisible partout."""
    status = str(job.get("status") or "")
    tag = {"successful": "RÉUSSI", "failed": "ÉCHEC", "error": "ERREUR", "canceled": "ANNULÉ"}.get(
        status, STATUS_LABEL.get(status, status).upper())
    sf = job.get("summary_fields") or {}
    lines = [f"[{tag}] {job_template_name(job)}"]
    start, end = fmt_time(job.get("started")), fmt_time(job.get("finished"))
    when = f"{start} → {end[-5:]}" if start and end else (start or fmt_time(job.get("created")))
    head = f"{'Workflow' if kind == 'workflow' else 'Job'} {job.get('id')} - {when}"
    if job.get("elapsed"):
        head += f" ({fmt_duration(job.get('elapsed'))})"
    if job.get("job_type") == "check":
        head += " - à blanc (check)"
    lines.append(head)
    if url:
        lines.append(url)
    if parts.get("launcher"):
        who = job_launcher(job)
        if who:
            lines.append(f"Lancé par : {'moi' if me_name and who == me_name else who}")
    if parts.get("context"):
        ctx = []
        if (sf.get("inventory") or {}).get("name"):
            ctx.append(("Inventaire", sf["inventory"]["name"]))
        if job.get("limit"):
            ctx.append(("Limite", job["limit"]))
        if job.get("scm_revision"):
            ctx.append(("Commit", str(job["scm_revision"])[:8] + (f" ({job['scm_branch']})" if job.get("scm_branch")
                                                                    else "")))
        if ctx:
            w = max(len(k) for k, _v in ctx)
            lines += ["", "Contexte"] + [f"  {k.ljust(w)} : {v}" for k, v in ctx]
    if parts.get("vars") and variables:
        safe = mask_vars(variables)
        w = min(24, max(len(str(k)) for k in safe))
        lines += ["", "Variables d'entrée"]
        for k, v in safe.items():
            t = var_text(v)
            lines.append(f"  {str(k).ljust(w)} = {t if len(t) <= 80 else t[:79] + '…'}")
    if parts.get("result") and summaries:
        r = recap_counts(summaries)
        bits = [f"{r['ok']} ok"]
        if r["failed"]:
            bits.append(f"{r['failed']} en échec")
        if r["unreachable"]:
            bits.append(f"{r['unreachable']} injoignable(s)")
        lines += ["", f"Résultat : {plural(r['hosts'], 'hôte')}, " + ", ".join(bits)]
    if parts.get("failures") and groups:
        lines += ["", f"Échecs ({plural(len(groups), 'cause')})"]
        for i, g in enumerate(groups, 1):
            where = f" ({g['job_name']})" if g.get("job_name") else ""
            lines.append(f"{i}. « {g['task']} »{where} - {plural(len(g['hosts']), 'hôte')}")
            if g["hosts"]:
                lines.append("   " + hosts_text(g["hosts"]))
            for ln in _clip_lines(g["reason"], 5, 96):
                lines.append("   " + ln)
    if compare:
        lines += ["", f"Depuis le dernier succès ({compare['id']}, {compare['when']})"]
        for k, a, b in compare["changes"]:
            lines.append(f"  {k} : {a} → {b}")
    return "\n".join(lines) + "\n"


def survey_defaults_text(q):
    d = q.get("default")
    if isinstance(d, list):
        return "\n".join(str(x) for x in d)
    return "" if d is None else str(d)


def survey_choices(q):
    ch = q.get("choices")
    if isinstance(ch, list):
        return [str(x) for x in ch]
    return [c for c in str(ch or "").split("\n") if c.strip()]


def survey_check(q, value):
    """Contrôle d'une réponse au questionnaire ; renvoie un message d'erreur ou ""."""
    t = q.get("type") or "text"
    name = q.get("question_name") or q.get("variable")
    required = bool(q.get("required"))
    empty = value is None or value == "" or value == []
    if empty:
        return f"« {name} » est obligatoire." if required and t != "password" else ""
    if t in ("text", "textarea", "password"):
        mn, mx = q.get("min"), q.get("max")
        n = len(str(value))
        if isinstance(mn, int) and n < mn:
            return f"« {name} » : au moins {mn} caractères."
        if isinstance(mx, int) and mx > 0 and n > mx:
            return f"« {name} » : au plus {mx} caractères."
    elif t in ("integer", "float"):
        try:
            x = int(value) if t == "integer" else float(value)
        except (TypeError, ValueError):
            return f"« {name} » : nombre attendu."
        mn, mx = q.get("min"), q.get("max")
        if isinstance(mn, (int, float)) and x < mn:
            return f"« {name} » : au moins {mn}."
        if isinstance(mx, (int, float)) and x > mx:
            return f"« {name} » : au plus {mx}."
    elif t == "multiplechoice":
        if str(value) not in survey_choices(q):
            return f"« {name} » : choix inconnu."
    elif t == "multiselect":
        bad = [v for v in value if v not in survey_choices(q)]
        if bad:
            return f"« {name} » : choix inconnu ({', '.join(bad)})."
    return ""


def survey_value(q, text_or_list):
    t = q.get("type") or "text"
    if t == "integer":
        return int(text_or_list)
    if t == "float":
        return float(text_or_list)
    return text_or_list


# ======================================================================================
# Faux AAP en mémoire : mode démonstration (Aide › Mode démonstration) et tests hors ligne.
# Mêmes adresses et mêmes réponses que l'API du controller : le vrai client est utilisé tel quel.
# ======================================================================================

_G, _Y, _R, _RB, _CY, _MG, _E = ("\x1b[0;32m", "\x1b[0;33m", "\x1b[0;31m", "\x1b[1;31m", "\x1b[0;36m",
                                 "\x1b[1;35m", "\x1b[0m")
DEMO_LOGIN = "demo"
DEMO_USERS = ["a.martin", "b.durand", "c.petit", DEMO_LOGIN]
DEMO_CODES = ["AP12345", "AP20871", "AP31002", "AP40977", "AP55120"]
DEMO_VERSIONS = ["2.3.9", "2.4.0", "2.4.1", "3.0.0", "3.0.2"]


def _stars(title):
    return title + " " + "*" * max(3, 78 - len(title))


def _color_lines(color, text):
    return "\r\n".join(color + ln + _E for ln in text.split("\n"))


def _pretty(obj):
    return json.dumps(obj, indent=4, ensure_ascii=False)


class FakeAap:
    """Faux AAP 2.4 (ou 2.5+ avec prefix="/api/controller/v2"). users=None : tout identifiant est accepté."""

    def __init__(self, seed=7, version="4.5.35", gateway=False, users=None, days=30, now=None):
        self.version = version
        self.gateway = gateway
        self.prefix = "/api/controller/v2" if gateway else "/api/v2"
        self.users = users
        self.lock = threading.Lock()
        self.log = []                  # (instant, méthode, chemin) : pour les tests de sobriété
        self.inflight = 0
        self.max_inflight = 0
        self.now = now or now_utc()
        self.rng = random.Random(seed)
        self.me = {"id": 7, "username": DEMO_LOGIN, "first_name": "", "last_name": ""}
        self.user_ids = {u: i + 3 for i, u in enumerate(DEMO_USERS)}
        self.user_ids[DEMO_LOGIN] = 7
        self.inventories = {1: {"id": 1, "name": "PROD-Linux"}, 2: {"id": 2, "name": "HPROD-Linux"}}
        self.templates = OrderedDict()
        self.wtemplates = OrderedDict()
        self.jobs = OrderedDict()
        self.wjobs = OrderedDict()
        self.nodes = {}                # id workflow job -> nœuds
        self._events = {}
        self._next_id = 48000
        self._build(days)
        self._build_rbac()

    # ---------------------------------------------------------------- données
    def _survey(self, tid):
        code = {"question_name": "Code AP", "variable": "code_ap", "type": "text", "required": True,
                "min": 7, "max": 7, "default": "", "question_description": "Code de l'application (AP + 5 chiffres)"}
        env = {"question_name": "Environnement", "variable": "env", "type": "multiplechoice", "required": True,
               "choices": ["dev", "hors-prod", "prod"], "default": "hors-prod"}
        return {
            11: [code, env, {"question_name": "Version", "variable": "version", "type": "text", "required": True,
                             "min": 1, "max": 20, "default": ""},
                 {"question_name": "Mot de passe de la base", "variable": "db_pwd", "type": "password",
                  "required": False, "default": ""},
                 {"question_name": "Prévenir", "variable": "notifier", "type": "multiselect", "required": False,
                  "choices": ["mail", "teams"], "default": ["mail"]}],
            12: [{"question_name": "Périmètre", "variable": "perimetre", "type": "text", "required": True,
                  "default": "", "min": 1, "max": 80},
                 {"question_name": "Redémarrer", "variable": "reboot", "type": "multiplechoice", "required": True,
                  "choices": ["oui", "non"], "default": "non"}],
            13: [code, {"question_name": "Service", "variable": "service", "type": "text", "required": True,
                        "default": "app", "min": 1, "max": 40}],
            14: [{"question_name": "Adresse à vérifier", "variable": "url", "type": "text", "required": True,
                  "default": "https://", "min": 9, "max": 200}],
            15: [code, {"question_name": "Rétention (jours)", "variable": "retention_jours", "type": "integer",
                        "required": True, "min": 1, "max": 90, "default": 30}],
            21: [code, env, {"question_name": "Version", "variable": "version", "type": "text", "required": True,
                             "default": ""}],
        }.get(tid, [])

    def _build(self, days):
        for tid, name, inv, asks in ((11, "Prod - Déploiement appli", 1, (True, True, True)),
                                     (12, "Patch OS mensuel", 1, (True, False, False)),
                                     (13, "Redémarrage service", 1, (True, True, False)),
                                     (14, "Vérification URL", 2, (False, False, False)),
                                     (15, "Purge des logs applicatifs", 1, (True, False, True))):
            self.templates[tid] = {"id": tid, "type": "job_template", "name": name, "description": "",
                                   "inventory": inv, "survey_enabled": True, "ask_limit_on_launch": asks[0],
                                   "ask_job_type_on_launch": asks[1], "ask_diff_mode_on_launch": asks[2],
                                   "ask_variables_on_launch": False,
                                   "summary_fields": {"inventory": self.inventories[inv],
                                                      "organization": {"id": 1, "name": "APS"}}}
        self.wtemplates[21] = {"id": 21, "type": "workflow_job_template", "name": "Livraison complète",
                               "description": "Déploiement puis vérification", "survey_enabled": True,
                               "inventory": None, "ask_limit_on_launch": False, "ask_variables_on_launch": False,
                               "summary_fields": {"organization": {"id": 1, "name": "APS"}}}
        rng = self.rng
        start = self.now - _dt.timedelta(days=days)
        t = start
        while t < self.now - _dt.timedelta(hours=1):
            t += _dt.timedelta(minutes=rng.randint(40, 420))
            if t.weekday() >= 5 and rng.random() < 0.7:
                continue
            tid = rng.choice([11, 11, 11, 12, 13, 13, 14, 15])
            if rng.random() < 0.08:
                self._make_workflow(t, rng.choice(DEMO_USERS))
                continue
            sched = "Patch du mardi" if tid == 12 and t.weekday() == 1 else ""
            self._make_job(tid, self._random_vars(tid), t, user=None if sched else rng.choice(DEMO_USERS),
                           schedule=sched)

    # ---------------------------------------------------------------- utilisateurs, équipes, rôles (1.4)
    ROLE_NAMES = {"admin_role": "Admin", "execute_role": "Execute", "read_role": "Read", "use_role": "Use",
                  "update_role": "Update", "adhoc_role": "Ad Hoc", "approval_role": "Approve",
                  "member_role": "Member", "auditor_role": "Auditor", "job_template_admin_role": "Job Template Admin",
                  "inventory_admin_role": "Inventory Admin", "workflow_admin_role": "Workflow Admin",
                  "project_admin_role": "Project Admin"}

    def _build_rbac(self):
        """De quoi montrer chaque origine d'un droit : direct, équipe, organisation, superutilisateur, auditeur."""
        names = {"a.martin": ("Alice", "Martin"), "b.durand": ("Bruno", "Durand"), "c.petit": ("Claire", "Petit"),
                 DEMO_LOGIN: ("Compte", "de démonstration"), "d.leroy": ("David", "Leroy"),
                 "e.roux": ("Emma", "Roux"), "f.admin": ("Franck", "Admin")}
        self.user_ids.update({"d.leroy": 10, "e.roux": 11, "f.admin": 12})
        self.people = {}
        for login, uid in self.user_ids.items():
            first, last = names.get(login, ("", ""))
            self.people[uid] = {
                "id": uid, "type": "user", "username": login, "first_name": first, "last_name": last,
                "email": f"{login}@exemple.fr", "is_superuser": login == "f.admin",
                "is_system_auditor": login == DEMO_LOGIN,
                "ldap_dn": "" if login in (DEMO_LOGIN, "f.admin") else f"uid={login},ou=people,dc=exemple,dc=fr",
                "external_account": None, "created": iso_utc(self.now - _dt.timedelta(days=400 + uid)),
                "last_login": iso_utc(self.now - _dt.timedelta(days=uid % 6, hours=uid))}
        self.me = dict(self.people[7])
        self.orgs = {1: "APS", 2: "Réseau"}
        self.teams = {31: ("APS Run", 1), 32: ("APS Release", 1), 33: ("Supervision", 2)}
        self.inventories[3] = {"id": 3, "name": "RESEAU-Equipements"}
        self.res = {("inventory", 1): ("PROD-Linux", 1), ("inventory", 2): ("HPROD-Linux", 1),
                    ("inventory", 3): ("RESEAU-Equipements", 2), ("project", 41): ("Playbooks APS", 1),
                    ("credential", 51): ("Compte Linux APS", 1)}
        for tid, t in self.templates.items():
            self.res[("job_template", tid)] = (t["name"], 1)
        for tid, t in self.wtemplates.items():
            self.res[("workflow_job_template", tid)] = (t["name"], 1)
        for oid, name in self.orgs.items():
            self.res[("organization", oid)] = (name, oid)
        for tid, (name, oid) in self.teams.items():
            self.res[("team", tid)] = (name, oid)
        self.roles = {}
        self._role_ids = {}
        R = self._role
        self.user_grants = {
            3: [R("organization", 1, "member_role"), R("team", 31, "member_role"), R("team", 32, "admin_role"),
                R("job_template", 13, "admin_role"), R("inventory", 2, "admin_role"),
                R("credential", 51, "use_role")],
            4: [R("organization", 1, "member_role"), R("organization", 1, "auditor_role"),
                R("team", 31, "member_role")],
            5: [R("organization", 2, "member_role"), R("organization", 2, "inventory_admin_role"),
                R("team", 33, "member_role"), R("job_template", 14, "execute_role")],
            7: [R("organization", 1, "member_role"), R("team", 31, "member_role"), R("job_template", 15, "read_role")],
            10: [R("organization", 1, "member_role"), R("organization", 1, "execute_role"),
                 R("team", 32, "member_role")],
            11: [R("organization", 1, "admin_role")],
            12: [],
        }
        self.team_grants = {
            31: [R("job_template", 11, "execute_role"), R("job_template", 12, "execute_role"),
                 R("inventory", 1, "use_role"), R("workflow_job_template", 21, "execute_role")],
            32: [R("workflow_job_template", 21, "approval_role"), R("inventory", 2, "adhoc_role"),
                 R("project", 41, "use_role")],
            33: [R("inventory", 1, "read_role"), R("job_template", 14, "execute_role")],
        }

    def _role(self, rtype, rid, field):
        key = (rtype, rid, field)
        if key not in self._role_ids:
            n = 900 + len(self._role_ids)
            self._role_ids[key] = n
            name, _org = self.res[(rtype, rid)]
            self.roles[n] = {"id": n, "type": "role", "url": f"{self.prefix}/roles/{n}/",
                             "name": self.ROLE_NAMES[field], "description": "", "_field": field,
                             "summary_fields": {"resource_name": name, "resource_type": rtype,
                                                "resource_type_display_name": RES_LABEL.get(rtype, rtype),
                                                "resource_id": rid}}
        return self._role_ids[key]

    def _role_view(self, n):
        return {k: v for k, v in self.roles[n].items() if not k.startswith("_")}

    def _user_teams(self, uid):
        out = []
        for n in self.user_grants.get(uid, []):
            sf = self.roles[n]["summary_fields"]
            if sf["resource_type"] == "team" and self.roles[n]["_field"] in ("member_role", "admin_role"):
                out.append(sf["resource_id"])
        return sorted(set(out))

    def _team_view(self, tid):
        name, oid = self.teams[tid]
        return {"id": tid, "type": "team", "name": name, "organization": oid,
                "summary_fields": {"organization": {"id": oid, "name": self.orgs[oid]}}}

    def _descendants(self, rtype, right):
        return sorted("approval_role" if r == "approve" else f"{r}_role" for r in implied(rtype, right))

    def _access_list(self, rtype, rid):
        """Comme /<ressource>/<id>/access_list/ d'AAP : accès direct et indirect de chaque utilisateur."""
        _name, org = self.res[(rtype, rid)]
        out = []
        for uid, u in sorted(self.people.items()):
            direct, indirect = [], []
            if u["is_superuser"]:
                indirect.append({"role": {"id": 1, "name": "System Administrator", "description": ""},
                                 "descendant_roles": self._descendants(rtype, "admin")})
            if u["is_system_auditor"]:
                indirect.append({"role": {"id": 2, "name": "System Auditor", "description": ""},
                                 "descendant_roles": self._descendants(rtype, "read")})
            sources = [(n, None) for n in self.user_grants.get(uid, [])]
            for tid in self._user_teams(uid):
                sources += [(n, tid) for n in self.team_grants.get(tid, [])]
            for n, tid in sources:
                role = self.roles[n]
                sf = role["summary_fields"]
                right = field_key(role["_field"])
                if (sf["resource_type"], sf["resource_id"]) == (rtype, rid):
                    eff = right
                elif sf["resource_type"] == "organization" and sf["resource_id"] == org:
                    eff = ORG_GRANTS.get(role_key(role["name"]), {}).get(rtype)
                    if not eff:
                        continue
                else:
                    continue
                entry = {"id": n, "name": role["name"], "description": "", "resource_name": sf["resource_name"],
                         "resource_type": sf["resource_type"]}
                if tid is not None:
                    entry.update({"team_id": tid, "team_name": self.teams[tid][0],
                                  "team_organization_name": self.orgs[self.teams[tid][1]]})
                item = {"role": entry, "descendant_roles": self._descendants(rtype, eff)}
                (direct if tid is None and sf["resource_type"] == rtype else indirect).append(item)
            if direct or indirect:
                v = {k: u[k] for k in ("id", "type", "username", "first_name", "last_name", "is_superuser",
                                       "is_system_auditor")}
                v["summary_fields"] = {"direct_access": direct, "indirect_access": indirect}
                out.append(v)
        return out

    def _rbac_get(self, path, coll, oid, sub, q):
        """Routes /users/, /teams/, /organizations/…/<ressources>/ et access_list ; None si ce n'en est pas une."""
        if coll == "users":
            if oid is None:
                term = ((q.get("search") or [""])[0] or "").casefold()
                found = [u for u in self.people.values()
                         if not term or any(term in str(u[k]).casefold()
                                            for k in ("username", "first_name", "last_name", "email"))]
                return self._page(path, q, sorted(found, key=lambda u: u["username"]))
            u = self.people.get(oid)
            if u is None:
                return self._json(404, {"detail": "Introuvable."})
            if sub is None:
                return self._json(200, u)
            if sub == "teams":
                return self._page(path, q, [self._team_view(t) for t in self._user_teams(oid)])
            if sub == "roles":
                return self._page(path, q, [self._role_view(n) for n in self.user_grants.get(oid, [])])
        if coll == "teams":
            if oid is None:
                return self._page(path, q, [self._team_view(t) for t in sorted(self.teams)])
            if oid not in self.teams:
                return self._json(404, {"detail": "Introuvable."})
            if sub == "roles":
                return self._page(path, q, [self._role_view(n) for n in self.team_grants.get(oid, [])])
        if coll == "organizations" and oid in self.orgs and sub:
            rtype = {v: k for k, v in RES_PATH.items()}.get(sub)
            if rtype:
                items = [{"id": rid, "type": rtype, "name": name, "organization": org}
                         for (t, rid), (name, org) in sorted(self.res.items(), key=lambda x: x[1][0])
                         if t == rtype and org == oid]
                return self._page(path, q, items)
        if sub == "access_list" and coll in ("job_templates", "workflow_job_templates", "inventories"):
            rtype = {v: k for k, v in RES_PATH.items()}[coll]
            if (rtype, oid) not in self.res:
                return self._json(404, {"detail": "Introuvable."})
            return self._page(path, q, self._access_list(rtype, oid))
        return None

    def _random_vars(self, tid, code=None):
        rng = self.rng
        code = code or rng.choice(DEMO_CODES)
        if tid == 11:
            return {"code_ap": code, "env": rng.choice(["dev", "hors-prod", "prod", "prod"]),
                    "version": rng.choice(DEMO_VERSIONS), "db_pwd": "$encrypted$",
                    "notifier": rng.choice([["mail"], ["mail", "teams"], []])}
        if tid == 12:
            return {"perimetre": rng.choice(["grp_linux_prod", "grp_" + code.lower(), "grp_web"]),
                    "reboot": rng.choice(["oui", "non"])}
        if tid == 13:
            return {"code_ap": code, "service": rng.choice(["app", "nginx", "httpd", "app-batch"])}
        if tid == 14:
            return {"url": f"https://{code.lower()}.exemple.local/health"}
        return {"code_ap": code, "retention_jours": rng.choice([7, 15, 30, 60])}

    def _new_id(self):
        self._next_id += self.rng.randint(1, 4)
        return self._next_id

    def _make_job(self, tid, variables, created, user=None, schedule="", limit="", job_type="run", diff=False,
                  launch_type=None, live=False, outcome=None):
        rng = self.rng
        jid = self._new_id()
        tpl = self.templates[tid]
        n = {11: rng.randint(3, 8), 12: rng.randint(6, 14), 13: rng.randint(2, 5), 14: 1, 15: rng.randint(2, 4)}[tid]
        code = str(variables.get("code_ap") or variables.get("perimetre") or "grp").lower().replace("grp_", "")
        hosts = ["localhost"] if tid == 14 else [f"{code[:12]}-vm{i:02d}" for i in range(1, n + 1)]
        if limit:
            hosts = [h for h in re.split(r"[,:\s]+", limit) if h] or hosts
        if outcome is None:
            outcome = rng.choices(["successful", "failed", "error", "canceled"], [80, 16, 2, 2])[0]
        elapsed = round(rng.uniform(25, 600), 1)
        started = created + _dt.timedelta(seconds=rng.randint(2, 20))
        job = {"id": jid, "type": "job", "name": tpl["name"], "job_template": tid, "status": outcome,
               "failed": outcome in ("failed", "error"), "created": iso_utc(created), "started": iso_utc(started),
               "finished": iso_utc(started + _dt.timedelta(seconds=elapsed)), "elapsed": elapsed,
               "job_type": job_type, "launch_type": launch_type or ("scheduled" if schedule else "manual"),
               "limit": limit, "diff_mode": diff, "extra_vars": json.dumps(variables, ensure_ascii=False),
               "inventory": tpl["inventory"], "scm_branch": "main",
               "scm_revision": "%040x" % rng.getrandbits(160), "_hosts": hosts, "_seed": rng.getrandbits(32),
               "summary_fields": {
                   "job_template": {"id": tid, "name": tpl["name"]},
                   "unified_job_template": {"id": tid, "name": tpl["name"], "unified_job_type": "job"},
                   "inventory": self.inventories[tpl["inventory"]],
                   "project": {"id": 5, "name": "aps-playbooks"},
                   "execution_environment": {"id": 2, "name": "ee-supported-rhel8"}}}
        if user:
            job["summary_fields"]["created_by"] = {"id": self.user_ids.get(user, 99), "username": user}
            job["summary_fields"]["launched_by"] = {"id": self.user_ids.get(user, 99), "name": user, "type": "user"}
            job["_created_by"] = self.user_ids.get(user, 99)
        if schedule:
            job["summary_fields"]["schedule"] = {"id": 3, "name": schedule}
            job["summary_fields"]["launched_by"] = {"id": 3, "name": schedule, "type": "schedule"}
        if live:
            job.update(status="pending", failed=False, started=None, finished=None, elapsed=0)
            job["_live"] = time.monotonic()
        self.jobs[jid] = job
        return job

    def _make_workflow(self, created, user, variables=None, live=False):
        variables = variables or self._random_vars(11)
        wid = self._new_id()
        wt = self.wtemplates[21]
        a = self._make_job(11, dict(variables), created + _dt.timedelta(seconds=3), user=None,
                           launch_type="workflow", live=live)
        a["summary_fields"]["launched_by"] = {"id": wid, "name": wt["name"], "type": "workflow_job"}
        wj = {"id": wid, "type": "workflow_job", "name": wt["name"], "workflow_job_template": 21,
              "status": a["status"], "failed": a["failed"], "created": iso_utc(created), "started": a["started"],
              "finished": a["finished"], "elapsed": a["elapsed"], "launch_type": "manual", "limit": "",
              "extra_vars": json.dumps(variables, ensure_ascii=False),
              "summary_fields": {"workflow_job_template": {"id": 21, "name": wt["name"]},
                                 "unified_job_template": {"id": 21, "name": wt["name"],
                                                          "unified_job_type": "workflow_job"},
                                 "created_by": {"id": self.user_ids.get(user, 99), "username": user},
                                 "launched_by": {"id": self.user_ids.get(user, 99), "name": user, "type": "user"}},
              "_created_by": self.user_ids.get(user, 99)}
        if live:
            wj.update(status="running", started=iso_utc(now_utc()), finished=None, elapsed=0)
            wj["_live"] = time.monotonic()
        self.wjobs[wid] = wj
        self.nodes[wid] = [{"id": wid * 10 + 1, "job": a["id"], "tpl": 11, "success": [wid * 10 + 2], "failure": [],
                            "do_not_run": False},
                           {"id": wid * 10 + 2, "job": None, "tpl": 14, "success": [], "failure": [],
                            "do_not_run": False}]
        if not live:
            self._workflow_second(wid)
        return wj

    def _workflow_second(self, wid):
        """Deuxième étape d'un workflow : vérification de l'URL si le déploiement a réussi."""
        n1, n2 = self.nodes[wid]
        a = self.jobs[n1["job"]]
        if n2["job"] is not None or n2["do_not_run"]:
            return
        if a["status"] in RUNNING:
            return
        wj = self.wjobs[wid]
        if a["status"] != "successful":
            n2["do_not_run"] = True
            if wj.get("_live"):
                wj.update(status="failed", failed=True, finished=iso_utc(now_utc()))
            return
        variables = parse_vars(wj["extra_vars"])
        b = self._make_job(14, {"url": f"https://{str(variables.get('code_ap', 'app')).lower()}.exemple.local/health"},
                           parse_ts(a["finished"]) or now_utc(), launch_type="workflow", live=bool(wj.get("_live")),
                           outcome=None if not wj.get("_live") else "successful")
        b["summary_fields"]["launched_by"] = {"id": wid, "name": wj["name"], "type": "workflow_job"}
        n2["job"] = b["id"]
        if not wj.get("_live"):
            wj.update(status=b["status"], failed=b["failed"], finished=b["finished"],
                      elapsed=round(a["elapsed"] + b["elapsed"] + 4, 1))

    # ---------------------------------------------------------------- événements d'un job
    def _events_of(self, job):
        jid = job["id"]
        if jid in self._events:
            return self._events[jid]
        rng = random.Random(job["_seed"])
        variables = parse_vars(job["extra_vars"])
        tid = job["job_template"]
        hosts = list(job["_hosts"])
        outcome = job["status"] if job["status"] not in RUNNING else job.get("_outcome", "successful")
        if job.get("_live"):
            outcome = job.setdefault("_outcome", rng.choices(["successful", "failed"], [70, 30])[0])
        evs = []
        t0 = parse_ts(job.get("started")) or now_utc()

        def add(event, stdout="", host=None, task="", play="", role="", res=None, changed=False, failed=False,
                **data):
            c = len(evs) + 1
            ed = {"play": play, "task": task, "role": role, "host": host or "", "res": res}
            ed.update(data)
            if res is None:
                ed.pop("res")
            evs.append({"id": jid * 1000 + c, "counter": c, "event": event, "event_data": ed, "failed": failed,
                        "changed": changed, "uuid": "%032x" % rng.getrandbits(128), "host_name": host or "",
                        "play": play, "task": task, "role": role, "stdout": stdout,
                        "created": iso_utc(t0 + _dt.timedelta(seconds=c * 0.4)), "verbosity": 0})

        play = {11: f"Déploiement de l'application {variables.get('code_ap', '')}",
                12: "Mise à jour mensuelle des serveurs", 13: f"Redémarrage de {variables.get('service', 'app')}",
                14: "Vérification de l'adresse", 15: "Purge des logs"}[tid]
        add("playbook_on_start")
        if tid != 14 and rng.random() < 0.4:
            add("warning", _color_lines(_MG, "[WARNING]: Found variable using reserved name: environment"))
        add("playbook_on_play_start", "\r\n" + _stars(f"PLAY [{play}]"), play=play)
        failing = outcome in ("failed", "error")
        alive = list(hosts)
        stats = {h: {"ok": 0, "changed": 0, "failures": 0, "dark": 0, "skipped": 0, "ignored": 0, "rescued": 0}
                 for h in hosts}

        def task(name, role=""):
            title = f"{role} : {name}" if role else name
            add("playbook_on_task_start", "\r\n" + _stars(f"TASK [{title}]"), task=title, play=play, role=role)
            return title

        def ok(h, title, res, changed=False, show=None, item=None, ev="runner_on_ok", **data):
            word = "changed" if changed else "ok"
            col = _Y if changed else _G
            line = f"{word}: [{h}]" + (f" => (item={item})" if item is not None else "")
            if show is not None:
                line += " => " + _pretty(show)
            res = dict(res, changed=changed)
            add(ev, _color_lines(col, line), host=h, task=title, play=play, res=res, changed=changed, **data)
            if ev == "runner_on_ok":
                stats[h]["changed" if changed else "ok"] += 1
                if changed:
                    stats[h]["ok"] += 1

        def fail(h, title, res, ignore=False):
            res = dict(res, failed=True, changed=False)
            out = _color_lines(_R, f"fatal: [{h}]: FAILED! => " + json.dumps(res, ensure_ascii=False))
            if ignore:
                out += "\r\n" + _CY + "...ignoring" + _E
            add("runner_on_failed", out, host=h, task=title, play=play, res=res, failed=True, ignore_errors=ignore)
            stats[h]["ignored" if ignore else "failures"] += 1

        def skip(h, title):
            add("runner_on_skipped", _color_lines(_CY, f"skipping: [{h}]"), host=h, task=title, play=play,
                res={"changed": False, "skip_reason": "Conditional result was False", "skipped": True})
            stats[h]["skipped"] += 1

        if tid != 14:
            title = task("Gathering Facts")
            for i, h in enumerate(list(alive)):
                if failing and i == len(hosts) - 1 and len(hosts) > 2 and rng.random() < 0.35:
                    msg = f"Failed to connect to the host via ssh: ssh: connect to host {h} port 22: Connection timed out"
                    res = {"changed": False, "msg": msg, "unreachable": True}
                    add("runner_on_unreachable", _color_lines(_RB, f"fatal: [{h}]: UNREACHABLE! => "
                                                              + json.dumps(res, ensure_ascii=False)),
                        host=h, task=title, play=play, res=res, failed=True)
                    stats[h]["dark"] += 1
                    alive.remove(h)
                    continue
                facts = {"ansible_hostname": h, "ansible_fqdn": h + ".exemple.local",
                         "ansible_distribution": "RedHat", "ansible_distribution_version": rng.choice(["8.8", "8.9"]),
                         "ansible_kernel": "4.18.0-513.24.1.el8_9.x86_64",
                         "ansible_default_ipv4": {"address": f"10.20.{rng.randint(1, 250)}.{rng.randint(2, 250)}",
                                                  "interface": "ens192", "gateway": "10.20.0.1", "netmask": "255.255.0.0"},
                         "ansible_memtotal_mb": rng.choice([7820, 15884, 31950]),
                         "ansible_processor_vcpus": rng.choice([2, 4, 8]),
                         "ansible_uptime_seconds": rng.randint(3600, 9000000),
                         "ansible_mounts": [{"mount": "/", "fstype": "xfs", "size_total": 21464350720,
                                             "size_available": rng.randint(2, 15) * 1073741824},
                                            {"mount": "/var/log", "fstype": "xfs", "size_total": 10726932480,
                                             "size_available": rng.randint(1, 8) * 1073741824}],
                         "ansible_python_version": "3.9.18"}
                ok(h, title, {"ansible_facts": facts, "_ansible_no_log": False}, task_action="gather_facts",
                   resolved_action="ansible.builtin.gather_facts", duration=round(rng.uniform(1.5, 4.0), 2))

        if tid in (11, 13):
            role = "app"
            title = task("Vérifier les prérequis", role)
            for h in alive:
                ok(h, title, {"msg": "All assertions passed"}, show={"changed": False, "msg": "All assertions passed"},
                   task_action="assert", resolved_action="ansible.builtin.assert", duration=0.05)
            title = task("Vérifier le fichier de verrou", role)
            for i, h in enumerate(alive):
                if i == 0 and rng.random() < 0.5:
                    fail(h, title, {"msg": "Fichier /var/run/app.lock introuvable", "rc": 1}, ignore=True)
                else:
                    ok(h, title, {"stat": {"exists": True, "path": "/var/run/app.lock"}}, task_action="stat",
                       resolved_action="ansible.builtin.stat", duration=0.3)
        if tid == 11:
            ver = str(variables.get("version") or "2.4.1")
            prev = (DEMO_VERSIONS[DEMO_VERSIONS.index(ver) - 1] if ver in DEMO_VERSIONS[1:] else "2.3.8")
            before = f"# géré par Ansible\napp.name={variables.get('code_ap', '')}\nversion={prev}\nport=8443\nlog.level=INFO\n"
            after = before.replace(f"version={prev}", f"version={ver}")
            title = task("Copier la configuration", "app")
            for h in alive:
                diff = [{"before": before, "after": after, "before_header": "/etc/app/app.conf",
                         "after_header": "/etc/app/app.conf"}]
                txt = "\r\n".join([_R + "--- before: /etc/app/app.conf" + _E, _G + "+++ after: /etc/app/app.conf" + _E,
                                   _CY + "@@ -1,5 +1,5 @@" + _E, " # géré par Ansible",
                                   f" app.name={variables.get('code_ap', '')}", _R + f"-version={prev}" + _E,
                                   _G + f"+version={ver}" + _E, " port=8443", " log.level=INFO", ""])
                res = {"dest": "/etc/app/app.conf", "checksum": "%040x" % rng.getrandbits(160), "mode": "0644",
                       "owner": "app", "diff": diff}
                c = len(evs) + 1
                ok(h, title, res, changed=True, task_action="template", resolved_action="ansible.builtin.template",
                   duration=round(rng.uniform(0.4, 1.2), 2))
                if job.get("diff_mode") or rng.random() < 0.6:
                    evs[c - 1]["stdout"] = txt + evs[c - 1]["stdout"]
            title = task("Installer les paquets", "app")
            pkgs = ["app-core", "app-web", "app-cli"]
            for h in alive:
                results = []
                for p in pkgs:
                    ch = rng.random() < 0.5
                    results.append({"item": p, "changed": ch, "msg": "" if not ch else f"Installed: {p}-{ver}",
                                    "rc": 0, "results": [f"Installed: {p}-{ver}"] if ch else []})
                    ok(h, title, {"item": p, "rc": 0, "msg": results[-1]["msg"]}, changed=ch, item=p,
                       ev="runner_item_on_ok", item_label=p, task_action="dnf", resolved_action="ansible.builtin.dnf")
                anych = any(r["changed"] for r in results)
                ok(h, title, {"results": results, "msg": "All items completed"}, changed=anych, show=None,
                   task_action="dnf", resolved_action="ansible.builtin.dnf", duration=round(rng.uniform(4, 30), 1))
                evs[-1]["stdout"] = ""
            title = task("Purger l'ancien cache", "app")
            for h in alive:
                skip(h, title)
        if tid in (11, 13):
            svc = str(variables.get("service") or "app")
            title = task("Redémarrer le service", "app") if tid == 11 else task(f"Redémarrer {svc}")
            bad = set()
            if failing:
                k = 1 if len(alive) < 4 else rng.randint(1, 2)
                bad = set(rng.sample(alive, min(k, len(alive)))) if alive else set()
            for h in list(alive):
                if h in bad:
                    fail(h, title, {"msg": f"Unable to start service {svc}: Job for {svc}.service failed because the "
                                           f"control process exited with error code.\nSee \"systemctl status "
                                           f"{svc}.service\" and \"journalctl -xe\" for details.\n",
                                    "name": svc, "state": "restarted"})
                    alive.remove(h)
                else:
                    ok(h, title, {"name": svc, "state": "started", "status": {"ActiveState": "active"}}, changed=True,
                       task_action="service", resolved_action="ansible.builtin.service",
                       duration=round(rng.uniform(1, 6), 1))
        if tid == 11:
            title = task("Vérifier l'URL", "app")
            bad = alive[-1] if failing and alive and rng.random() < 0.6 else None
            for h in list(alive):
                url = f"https://{h}.exemple.local:8443/health"
                if h == bad:
                    fail(h, title, {"msg": "Status code was 503 and not [200]: HTTP Error 503: Service Unavailable",
                                    "status": 503, "url": url, "redirected": False, "elapsed": 0})
                    alive.remove(h)
                else:
                    ok(h, title, {"status": 200, "url": url, "msg": "OK (unknown bytes)", "elapsed": 0},
                       task_action="uri", resolved_action="ansible.builtin.uri", duration=0.2)
            title = task("Afficher la version déployée")
            for h in alive:
                msg = f"Version {variables.get('version', '?')} en place sur {h}"
                ok(h, title, {"msg": msg}, show={"msg": msg}, task_action="debug",
                   resolved_action="ansible.builtin.debug")
        if tid == 12:
            title = task("Mettre à jour les paquets")
            bad = alive[0] if failing and alive else None
            for h in list(alive):
                if h == bad:
                    fail(h, title, {"msg": "Failed to download metadata for repo 'rhel-8-for-x86_64-baseos-rpms': "
                                           "Cannot download repomd.xml", "rc": 1, "results": []})
                    alive.remove(h)
                else:
                    n = rng.randint(3, 40)
                    ok(h, title, {"msg": "", "rc": 0, "results": [f"Installed: paquet-{i}" for i in range(n)]},
                       changed=True, task_action="dnf", resolved_action="ansible.builtin.dnf",
                       duration=round(rng.uniform(30, 200), 1))
            title = task("Redémarrer si nécessaire")
            for h in alive:
                if variables.get("reboot") == "oui":
                    ok(h, title, {"elapsed": rng.randint(40, 120), "rebooted": True}, changed=True,
                       task_action="reboot", resolved_action="ansible.builtin.reboot")
                else:
                    skip(h, title)
            title = task("Vérifier l'uptime")
            for h in alive:
                up = f" 10:{rng.randint(10, 59)}:02 up {rng.randint(2, 50)} min,  1 user,  load average: 0.21, 0.18, 0.09"
                ok(h, title, {"cmd": ["uptime"], "rc": 0, "stdout": up, "stdout_lines": [up], "stderr": "",
                              "start": iso_utc(t0), "end": iso_utc(t0), "delta": "0:00:00.004"},
                   task_action="command", resolved_action="ansible.builtin.command", duration=0.4)
        if tid == 14:
            title = task("Appeler l'adresse")
            url = str(variables.get("url") or "https://exemple.local/health")
            if failing:
                fail("localhost", title, {"msg": "Status code was 503 and not [200]: HTTP Error 503: Service "
                                                 "Unavailable", "status": 503, "url": url})
            else:
                ok("localhost", title, {"status": 200, "url": url, "msg": "OK (unknown bytes)"}, task_action="uri",
                   resolved_action="ansible.builtin.uri", duration=0.3)
        if tid == 15:
            days = variables.get("retention_jours", 30)
            title = task("Lister les fichiers anciens")
            found = {h: [f"/var/log/app/app-{i:02d}.log.gz" for i in range(rng.randint(0, 6))] for h in alive}
            for h in alive:
                ok(h, title, {"files": [{"path": p} for p in found[h]], "matched": len(found[h]),
                              "msg": f"{len(found[h])} fichier(s) de plus de {days} jours"},
                   task_action="find", resolved_action="ansible.builtin.find")
            title = task("Supprimer les fichiers")
            bad = alive[0] if failing and alive else None
            for h in alive:
                if h == bad:
                    fail(h, title, {"msg": "rmtree failed: [Errno 13] Permission denied: '/var/log/app/archive'",
                                    "path": "/var/log/app/archive"})
                    continue
                if not found[h]:
                    skip(h, title)
                    continue
                for p in found[h]:
                    ok(h, title, {"path": p, "state": "absent"}, changed=True, item=p, ev="runner_item_on_ok",
                       task_action="file", resolved_action="ansible.builtin.file")
                ok(h, title, {"results": [{"item": p, "changed": True} for p in found[h]],
                              "msg": "All items completed"}, changed=True, task_action="file")
                evs[-1]["stdout"] = ""
        recap = ["", _stars("PLAY RECAP")]
        for h in hosts:
            s = stats[h]
            col = _R if s["failures"] or s["dark"] else (_Y if s["changed"] else _G)
            recap.append(f"{col}{h}{_E}" + " " * max(1, 26 - len(h)) + f": {_G}ok={s['ok']:<4}{_E} "
                         f"{(_Y if s['changed'] else '')}changed={s['changed']:<4}{_E if s['changed'] else ''} "
                         f"{(_RB if s['dark'] else '')}unreachable={s['dark']:<4}{_E if s['dark'] else ''} "
                         f"{(_R if s['failures'] else '')}failed={s['failures']:<4}{_E if s['failures'] else ''} "
                         f"{(_CY if s['skipped'] else '')}skipped={s['skipped']:<4}{_E if s['skipped'] else ''} "
                         f"rescued={s['rescued']:<4} {(_MG if s['ignored'] else '')}ignored={s['ignored']:<4}"
                         f"{_E if s['ignored'] else ''}")
        add("playbook_on_stats", "\r\n".join(recap), play=play, changed={h: stats[h]["changed"] for h in hosts},
            failures={h: stats[h]["failures"] for h in hosts})
        job["_stats"] = stats
        if job["status"] == "canceled" and not job.get("_live"):
            evs = evs[:max(3, len(evs) // 2)]
        elif not job.get("_live"):
            if not failing and any(s["failures"] or s["dark"] for s in stats.values()):
                job.update(status="failed", failed=True)
            if failing and not any(s["failures"] or s["dark"] for s in stats.values()):
                job.update(status="successful", failed=False)
        self._events[jid] = evs
        return evs

    def _released(self, job):
        """Pour un job lancé en démo : événements déjà « arrivés » (4 par seconde après 2 s d'attente)."""
        evs = self._events_of(job)
        if not job.get("_live"):
            return evs
        el = time.monotonic() - job["_live"]
        if job["status"] == "canceled":
            return evs[:job.get("_cut", 0)]
        if el < 2:
            job["status"] = "pending"
            return []
        n = min(len(evs), int((el - 2) * 4) + 1)
        if job["status"] in ("pending", "waiting", "new"):
            job.update(status="running", started=iso_utc(now_utc()))
        if n >= len(evs) and job["status"] == "running":
            bad = any(s["failures"] or s["dark"] for s in job.get("_stats", {}).values())
            job.update(status="failed" if bad else "successful", failed=bad, finished=iso_utc(now_utc()),
                       elapsed=round(el - 2, 1))
        elif job["status"] == "running":
            job["elapsed"] = round(el - 2, 1)
        return evs[:n]

    def _summaries(self, job):
        self._released(job)
        stats = job.get("_stats") or {}
        out = []
        for i, h in enumerate(job["_hosts"]):
            s = stats.get(h, {})
            out.append({"id": job["id"] * 100 + i, "host_name": h, "ok": s.get("ok", 0), "changed": s.get("changed", 0),
                        "failures": s.get("failures", 0), "dark": s.get("dark", 0), "skipped": s.get("skipped", 0),
                        "ignored": s.get("ignored", 0), "rescued": 0, "processed": 1,
                        "failed": bool(s.get("failures") or s.get("dark")),
                        "summary_fields": {"host": {"name": h}}})
        if job["status"] in RUNNING:
            return []
        return out

    def _view(self, job):
        """Job tel que l'API le renvoie (sans les champs internes)."""
        if job.get("_live"):
            self._released(job)
        if job.get("type") == "workflow_job" and job.get("_live"):
            self._advance_workflow(job)
        return {k: v for k, v in job.items() if not k.startswith("_")}

    def _advance_workflow(self, wj):
        wid = wj["id"]
        n1, n2 = self.nodes[wid]
        a = self.jobs[n1["job"]]
        self._released(a)
        if a["status"] in RUNNING:
            return
        self._workflow_second(wid)
        if n2["job"] is not None:
            b = self.jobs[n2["job"]]
            self._released(b)
            if b["status"] not in RUNNING and wj["status"] in RUNNING:
                wj.update(status=b["status"], failed=b["failed"], finished=iso_utc(now_utc()),
                          elapsed=round(time.monotonic() - wj["_live"], 1))

    # ---------------------------------------------------------------- HTTP
    def handle(self, method, url, headers, body):
        """(statut, en-têtes, corps) comme un vrai serveur."""
        with self.lock:
            self.inflight += 1
            self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            u = urlsplit(url)
            with self.lock:
                self.log.append((time.time(), method, u.path + ("?" + u.query if u.query else "")))
                return self._route(method, u.path, parse_qs(u.query), headers or {}, body)
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"detail": f"erreur du faux serveur : {exc}"})
        finally:
            with self.lock:
                self.inflight -= 1

    @staticmethod
    def _json(status, obj):
        return status, {"content-type": "application/json"}, json.dumps(obj, ensure_ascii=False).encode("utf-8")

    def _auth_ok(self, headers):
        h = {k.lower(): v for k, v in headers.items()}.get("authorization", "")
        if self.users is None:
            return bool(h)
        if h.startswith("Basic "):
            try:
                login, pwd = base64.b64decode(h[6:]).decode("utf-8").split(":", 1)
            except (ValueError, UnicodeDecodeError):
                return False
            return self.users.get(login) == pwd
        if h.startswith("Bearer "):
            return h[7:] in self.users.values()
        return False

    def _page(self, path, q, items):
        size = max(1, min(PAGE_SIZE, int((q.get("page_size") or [25])[0])))
        page = max(1, int((q.get("page") or [1])[0]))
        chunk = items[(page - 1) * size: page * size]
        nxt = None
        if page * size < len(items):
            qq = {k: v[0] for k, v in q.items()}
            qq["page"] = page + 1
            nxt = path + "?" + urlencode(qq)
        return self._json(200, {"count": len(items), "next": nxt, "previous": None, "results": chunk})

    def _filter_jobs(self, jobs, q, tkey):
        def first(k):
            return (q.get(k) or [None])[0]
        ids = first(tkey + "__in")
        if ids:
            want = {int(x) for x in ids.split(",") if x}
            jobs = [j for j in jobs if j.get(tkey) in want]
        if first(tkey):
            jobs = [j for j in jobs if j.get(tkey) == int(first(tkey))]
        if first("created__gte"):
            lim = parse_ts(first("created__gte"))
            jobs = [j for j in jobs if parse_ts(j["created"]) >= lim]
        if first("created__lt"):
            lim = parse_ts(first("created__lt"))
            jobs = [j for j in jobs if parse_ts(j["created"]) < lim]
        if first("created_by"):
            jobs = [j for j in jobs if j.get("_created_by") == int(first("created_by"))]
        if first("type__in"):
            types = set(first("type__in").split(","))
            jobs = [j for j in jobs if j.get("type") in types]
        reverse = (first("order_by") or "id").startswith("-")
        return sorted(jobs, key=lambda j: j["id"], reverse=reverse)

    def _route(self, method, path, q, headers, body):
        p = self.prefix
        if path.startswith("/api/v2/") and self.gateway:
            path = p + path[len("/api/v2"):]          # ancienne adresse encore acceptée en 2.5 / 2.6
        if not path.startswith(p + "/"):
            return self._json(404, {"detail": "Introuvable."})
        rel = path[len(p):]
        if rel == "/ping/" and method == "GET":
            return self._json(200, {"ha": False, "version": self.version, "active_node": "aap-ctrl-1",
                                    "install_uuid": "00000000-demo", "instances": [{"node": "aap-ctrl-1"}],
                                    "instance_groups": [{"name": "default"}]})
        if not self._auth_ok(headers):
            return self._json(401, {"detail": "Authentication credentials were not provided."})
        if method not in ("GET", "POST"):
            return self._json(405, {"detail": f"Méthode « {method} » non autorisée."})
        m = re.match(r"^/(\w+)/(?:(\d+)/(?:(\w+)/)?)?$", rel)
        if not m:
            return self._json(404, {"detail": "Introuvable."})
        coll, oid, sub = m.group(1), int(m.group(2)) if m.group(2) else None, m.group(3)
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except ValueError:
            return self._json(400, {"detail": "JSON illisible."})
        if method == "POST":
            return self._post(coll, oid, sub, payload)
        if coll == "me":
            return self._json(200, {"count": 1, "next": None, "previous": None, "results": [self.me]})
        hit = self._rbac_get(path, coll, oid, sub, q)
        if hit is not None:
            return hit
        if coll in ("job_templates", "workflow_job_templates"):
            src = self.templates if coll == "job_templates" else self.wtemplates
            if oid is None:
                return self._page(path, q, list(src.values()))
            t = src.get(oid)
            if t is None:
                return self._json(404, {"detail": "Introuvable."})
            if sub == "survey_spec":
                return self._json(200, {"name": "", "description": "", "spec": self._survey(oid)})
            if sub == "launch":
                return self._json(200, {"ask_limit_on_launch": t.get("ask_limit_on_launch", False),
                                        "ask_job_type_on_launch": t.get("ask_job_type_on_launch", False),
                                        "ask_diff_mode_on_launch": t.get("ask_diff_mode_on_launch", False),
                                        "ask_variables_on_launch": False, "survey_enabled": True,
                                        "variables_needed_to_start": [q["variable"] for q in self._survey(oid)
                                                                      if q.get("required")],
                                        "passwords_needed_to_start": [], "credential_needed_to_start": False,
                                        "defaults": {"limit": "", "job_type": "run", "diff_mode": False,
                                                     "extra_vars": "", "inventory": self.inventories.get(
                                                         t.get("inventory")) or {}}})
            if sub is None:
                return self._json(200, t)
        if coll in ("jobs", "workflow_jobs", "unified_jobs"):
            if coll == "unified_jobs":
                src = list(self.jobs.values()) + list(self.wjobs.values())
                tkey = "job_template"
            else:
                src = list((self.jobs if coll == "jobs" else self.wjobs).values())
                tkey = "job_template" if coll == "jobs" else "workflow_job_template"
            if oid is None:
                items = [self._view(j) for j in self._filter_jobs(src, q, tkey)]
                return self._page(path, q, items)
            job = (self.jobs if coll == "jobs" else self.wjobs).get(oid)
            if job is None:
                return self._json(404, {"detail": "Introuvable."})
            if sub is None:
                return self._json(200, self._view(job))
            if sub == "job_events" and coll == "jobs":
                evs = list(self._released(job))

                def first(k):
                    return (q.get(k) or [None])[0]
                if first("counter__gt"):
                    evs = [e for e in evs if e["counter"] > int(first("counter__gt"))]
                if first("counter__gte"):
                    evs = [e for e in evs if e["counter"] >= int(first("counter__gte"))]
                if first("counter__lte"):
                    evs = [e for e in evs if e["counter"] <= int(first("counter__lte"))]
                if first("host_name") is not None:
                    evs = [e for e in evs if e["host_name"] == first("host_name")]
                if first("failed"):
                    want = first("failed") == "true"
                    evs = [e for e in evs if bool(e["failed"]) == want]
                return self._page(path, q, evs)
            if sub == "job_host_summaries" and coll == "jobs":
                return self._page(path, q, self._summaries(job))
            if sub == "workflow_nodes" and coll == "workflow_jobs":
                self._view(job)
                out = []
                for n in self.nodes.get(oid, []):
                    j = self.jobs.get(n["job"]) if n["job"] else None
                    tpl = self.templates[n["tpl"]]
                    node = {"id": n["id"], "do_not_run": n["do_not_run"], "success_nodes": n["success"],
                            "failure_nodes": n["failure"], "always_nodes": [], "job": n["job"],
                            "summary_fields": {"unified_job_template": {"id": tpl["id"], "name": tpl["name"],
                                                                        "unified_job_type": "job"}}}
                    if j:
                        v = self._view(j)
                        node["summary_fields"]["job"] = {"id": v["id"], "name": v["name"], "status": v["status"],
                                                         "failed": v["failed"], "elapsed": v["elapsed"],
                                                         "type": "job"}
                    out.append(node)
                return self._page(path, q, out)
            if sub == "relaunch":
                fails = [s["host_name"] for s in self._summaries(job) if s["failed"]] if coll == "jobs" else []
                return self._json(200, {"passwords_needed_to_start": [],
                                        "retry_counts": {"all": len(job.get("_hosts", [])), "failed": len(fails)}})
            if sub == "cancel":
                return self._json(200, {"can_cancel": job["status"] in RUNNING})
        if coll == "inventories" and oid in self.inventories and sub in ("hosts", "groups"):
            if sub == "hosts":
                names = sorted({h for j in self.jobs.values() if j["inventory"] == oid for h in j["_hosts"]})
            else:
                names = sorted({"grp_" + c.lower() for c in DEMO_CODES} | {"grp_linux_prod", "grp_web"})
            return self._page(path, q, [{"id": i + 1, "name": n} for i, n in enumerate(names)])
        return self._json(404, {"detail": "Introuvable."})

    def _post(self, coll, oid, sub, payload):
        if coll == "job_templates" and sub == "launch" and oid in self.templates:
            t = self.templates[oid]
            ev = payload.get("extra_vars") or {}
            if isinstance(ev, str):
                ev = parse_vars(ev)
            missing = [q["variable"] for q in self._survey(oid) if q.get("required") and q.get("type") != "password"
                       and ev.get(q["variable"]) in (None, "")]
            if missing:
                return self._json(400, {"variables_needed_to_start": [f"'{v}' value missing" for v in missing]})
            ignored = {}
            limit = payload.get("limit") or ""
            if limit and not t.get("ask_limit_on_launch"):
                ignored["limit"] = limit
                limit = ""
            jt = payload.get("job_type") or "run"
            if jt != "run" and not t.get("ask_job_type_on_launch"):
                ignored["job_type"] = jt
                jt = "run"
            stored = {k: ("$encrypted$" if any(q["variable"] == k and q["type"] == "password" for q in self._survey(oid))
                          and v else v) for k, v in ev.items()}
            job = self._make_job(oid, stored, now_utc(), user=DEMO_LOGIN, limit=limit, job_type=jt,
                                 diff=bool(payload.get("diff_mode")), live=True)
            out = dict(self._view(job), job=job["id"])
            if ignored:
                out["ignored_fields"] = ignored
            return self._json(201, out)
        if coll == "workflow_job_templates" and sub == "launch" and oid in self.wtemplates:
            ev = payload.get("extra_vars") or {}
            if isinstance(ev, str):
                ev = parse_vars(ev)
            wj = self._make_workflow(now_utc(), DEMO_LOGIN, variables=dict(ev), live=True)
            return self._json(201, dict(self._view(wj), workflow_job=wj["id"]))
        if coll in ("jobs", "workflow_jobs") and sub in ("relaunch", "cancel"):
            src = self.jobs if coll == "jobs" else self.wjobs
            job = src.get(oid)
            if job is None:
                return self._json(404, {"detail": "Introuvable."})
            if sub == "cancel":
                if job["status"] not in RUNNING:
                    return self._json(405, {"detail": "Ce job n'est plus en cours."})
                job["_cut"] = len(self._released(job))
                job.update(status="canceled", failed=True, finished=iso_utc(now_utc()))
                return self._json(202, {})
            if coll == "workflow_jobs":
                wj = self._make_workflow(now_utc(), DEMO_LOGIN, variables=parse_vars(job["extra_vars"]), live=True)
                return self._json(201, dict(self._view(wj), workflow_job=wj["id"]))
            hosts = payload.get("hosts") or "all"
            limit = job.get("limit") or ""
            if hosts == "failed":
                fails = [s["host_name"] for s in self._summaries(job) if s["failed"]]
                if not fails:
                    return self._json(400, {"hosts": ["Aucun hôte en échec à relancer."]})
                limit = ",".join(fails)
            new = self._make_job(job["job_template"], parse_vars(job["extra_vars"]), now_utc(), user=DEMO_LOGIN,
                                 limit=limit, job_type=job.get("job_type", "run"), launch_type="relaunch", live=True)
            if not limit:
                new["_hosts"] = list(job["_hosts"])
            return self._json(201, dict(self._view(new), job=new["id"]))
        return self._json(405, {"detail": "Méthode non autorisée ici."})


# ======================================================================================
# Qt (uniquement QtCore, QtGui et QtWidgets)
# ======================================================================================

from PySide6.QtCore import (QByteArray, QEvent, QObject, QPoint, QPointF, QRect, QRectF, QSize,  # noqa: E402
                            Qt, QTimer, QUrl, Signal)
from PySide6.QtGui import (QAction, QColor, QDesktopServices, QFont, QFontDatabase, QFontMetrics,  # noqa: E402
                           QGuiApplication, QIcon, QImageReader, QKeySequence, QPainter, QPalette, QPen, QPixmap,
                           QStandardItem, QStandardItemModel,
                           QPolygonF, QShortcut, QSyntaxHighlighter, QTextCharFormat, QTextCursor,
                           QTextOption)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QCompleter,  # noqa: E402
                               QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QFrame,
                               QGridLayout, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLayout, QLineEdit, QListWidget,
                               QListWidgetItem, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QPushButton,
                               QRadioButton, QScrollArea, QSpinBox, QSplitter, QSystemTrayIcon,
                               QTabWidget, QTextEdit, QToolButton, QTreeWidget, QTreeWidgetItem,
                               QTreeView, QTreeWidgetItemIterator, QVBoxLayout, QWidget)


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
    "aap": "icone-aapexplorer.png",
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

def mono_font(family="", size=12):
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
    """Message d'erreur passé à l'interface ; garde le code HTTP (401 = refusé, 403 = interdit)."""
    status = None
    auth = False


def err_text(exc):
    e = ErrText(str(exc))
    e.status = getattr(exc, "status", None)
    e.auth = isinstance(exc, AuthError)
    return e


_JOBS = set()


class _Busy(QObject):
    """Nombre de chargements en cours (hors suivi d'un job en direct) : la barre d'état affiche une roue."""
    changed = Signal(int)

    def __init__(self):
        super().__init__()
        self.n = 0

    def add(self, delta):
        self.n = max(0, self.n + delta)
        self.changed.emit(self.n)


_BUSY = []


def busy():
    if not _BUSY:
        _BUSY.append(_Busy())
    return _BUSY[0]


def _spinners(spinner):
    if spinner is None:
        return []
    return list(spinner) if isinstance(spinner, (list, tuple)) else [spinner]


def run_async(fn, callback, spinner=None, quiet=False):
    """Exécute fn() dans un fil à part (réseau) et rappelle callback(résultat, erreur) dans l'interface.
    spinner : roue(s) à faire tourner pendant le chargement ; quiet : ne compte pas dans la barre d'état
    (relectures automatiques d'un job en cours)."""
    relay = _Relay()
    _JOBS.add(relay)
    spins = _spinners(spinner)
    for s in spins:
        s.start()
    if not quiet:
        busy().add(1)

    def finish(res, err):
        _JOBS.discard(relay)
        for s in spins:
            try:
                s.stop()
            except RuntimeError:                      # onglet fermé entre-temps
                pass
        if not quiet:
            busy().add(-1)
        callback(res, err)
    relay.done.connect(finish, Qt.ConnectionType.QueuedConnection)

    def work():
        try:
            res, err = fn(), None
        except (AapError, NetError) as exc:
            res, err = None, err_text(exc)
        except Exception as exc:  # noqa: BLE001
            res, err = None, ErrText(f"{type(exc).__name__} : {exc}")
        relay.done.emit(res, err)
    threading.Thread(target=work, daemon=True).start()


def confirm(parent, title, text, ok="Oui"):
    box = QMessageBox(QMessageBox.Icon.Question, title, text, QMessageBox.StandardButton.Cancel, parent)
    yes = box.addButton(ok, QMessageBox.ButtonRole.AcceptRole)
    box.setDefaultButton(yes)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.exec()
    return box.clickedButton() is yes


def inform(parent, text, icon=QMessageBox.Icon.Information):
    box = QMessageBox(icon, APP_NAME, text, QMessageBox.StandardButton.Ok, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.exec()


# ======================================================================================
# Thème clair façon Windows 11 (même palette que l'Explorateur et PaaS Explorer)
# ======================================================================================

C = {
    "strip": "#E9EDF2", "chrome": "#F7F9FC", "body": "#FFFFFF", "border": "#E3E3E3", "line": "#EBEBEB",
    "text": "#1A1A1A", "text2": "#616161", "disabled": "#A3A3A3", "hover": "#EEF4FB", "select": "#CCE4F7",
    "selhover": "#BDDCF5", "navsel": "#E6ECF4", "navhover": "#F1F4F8", "accent": "#005FB8", "menu": "#F9F9F9",
    "danger": "#C42B1C", "page": "#F3F3F3", "err": "#C42B1C", "warn": "#9D5D00", "off": "#8A8A8A",
}

# couleurs de la log : celles d'Ansible, foncées pour rester lisibles sur fond clair (le jaune pur est illisible)
ANSI_COLORS = {"red": "#C42B1C", "green": "#0F7B0F", "yellow": "#9D5D00", "blue": "#005FB8", "magenta": "#8764B8",
               "cyan": "#007C89", "gray": "#767676", "white": "#1A1A1A", "black": "#1A1A1A"}
STATE_COLORS = {"ok": ("#0F7B0F", "#DFF6DD"), "changed": ("#9D5D00", "#FFF4CE"), "skipped": ("#007C89", "#DDF3F5"),
                "failed": ("#C42B1C", "#FDE7E9"), "unreachable": ("#A4262C", "#FDE7E9"),
                "ignored": ("#8764B8", "#EFE9F7")}
JOB_STATUS_STYLE = {"successful": ("#0F7B0F", "#DFF6DD"), "failed": ("#A4262C", "#FDE7E9"),
                    "error": ("#A4262C", "#FDE7E9"), "canceled": ("#5D5D5D", "#EDEDED"),
                    "running": ("#005FB8", "#E6F0FA"), "pending": ("#005FB8", "#E6F0FA"),
                    "waiting": ("#005FB8", "#E6F0FA"), "new": ("#005FB8", "#E6F0FA")}

STYLESHEET = """
QWidget { color: @text; }
QMainWindow, QStackedWidget, QWidget#page { background: @body; }
QFrame#cmdbar { background: @chrome; border-bottom: 1px solid @border; }
QFrame#cmdbar QToolButton { padding: 5px 8px; }
QFrame#cmdsep { background: @border; }
QToolButton {
    background: transparent; border: 1px solid transparent; border-radius: 4px; padding: 4px; color: @text;
}
QToolButton:hover { background: rgba(0, 0, 0, 0.055); }
QToolButton:pressed { background: rgba(0, 0, 0, 0.09); }
QToolButton:checked { background: rgba(0, 0, 0, 0.07); }
QToolButton:disabled { color: @disabled; }
QToolButton::menu-indicator { image: url(@img_chevdown); subcontrol-position: right center; width: 9px; }
QLineEdit, QComboBox, QSpinBox {
    background: @body; border: 1px solid #D4D4D4; border-bottom: 1px solid #ABABAB;
    border-radius: 4px; padding: 3px 6px; selection-background-color: @accent; selection-color: white;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-bottom: 2px solid @accent; }
QSpinBox { padding-right: 20px; }
QSpinBox::up-button { subcontrol-origin: border; subcontrol-position: top right; width: 18px; border: none; }
QSpinBox::down-button { subcontrol-origin: border; subcontrol-position: bottom right; width: 18px; border: none; }
QSpinBox::up-button:hover, QSpinBox::down-button:hover { background: rgba(0, 0, 0, 0.055); }
QSpinBox::up-arrow { image: url(@img_chevup); width: 9px; height: 9px; }
QSpinBox::down-arrow { image: url(@img_chevdown); width: 9px; height: 9px; }
QComboBox::drop-down { border: none; width: 20px; }
QComboBox::down-arrow { image: url(@img_chevdown); width: 10px; height: 10px; }
QComboBox QAbstractItemView { background: @menu; border: 1px solid #D9D9D9; selection-background-color: @select; }
QTreeView, QTreeWidget, QListWidget {
    background: @body; border: none; outline: 0; selection-background-color: @select; selection-color: @text;
}
QTreeWidget#list::item { height: 26px; border: none; padding-left: 2px; }
QTreeWidget#list::item:hover, QListWidget#tpls::item:hover { background: @hover; }
QTreeWidget#list::item:selected, QListWidget#tpls::item:selected { background: @select; color: @text; }
QListWidget#tpls::item { height: 26px; padding-left: 2px; }
QTreeView::branch { background: transparent; }
QTreeView::branch:has-children:closed { image: url(@img_chevright); }
QTreeView::branch:has-children:open { image: url(@img_chevdown); }
QHeaderView { background: @body; border: none; }
QHeaderView::section {
    background: @body; color: @text2; border: none; border-right: 1px solid @line; padding: 0 8px; height: 28px;
}
QHeaderView::section:hover { background: #F5F5F5; color: @text; }
QHeaderView::down-arrow { image: url(@img_chevup); subcontrol-position: top center; width: 9px; height: 7px; top: 1px; }
QHeaderView::up-arrow { image: url(@img_chevdown); subcontrol-position: top center; width: 9px; height: 7px; top: 1px; }
QSplitter::handle { background: @line; }
QSplitter::handle:horizontal { width: 1px; }
QSplitter::handle:vertical { height: 1px; }
QTabWidget#main::pane { border: none; border-top: 1px solid @border; background: @body; }
QTabWidget#main > QTabBar { background: @strip; }
QTabWidget#main > QTabBar::tab {
    background: transparent; color: @text; border: none; margin-top: 4px; margin-right: 2px;
    padding: 0 6px 0 10px; height: 30px; min-width: 90px; max-width: 300px;
    border-top-left-radius: 8px; border-top-right-radius: 8px;
}
QTabWidget#main > QTabBar::tab:hover:!selected { background: rgba(255, 255, 255, 0.55); }
QTabWidget#main > QTabBar::tab:selected { background: @body; }
QTabBar::close-button { image: url(@img_close); subcontrol-position: right; border-radius: 4px; margin: 2px; }
QTabBar::close-button:hover { background: rgba(0, 0, 0, 0.07); }
QTabWidget#pivot::pane { border: none; border-top: 1px solid @border; }
QTabWidget#pivot > QTabBar::tab {
    background: transparent; border: none; padding: 6px 10px; margin-right: 2px; color: @text2;
    border-bottom: 2px solid transparent;
}
QTabWidget#pivot > QTabBar::tab:selected { color: @text; border-bottom: 2px solid @accent; }
QTabWidget#pivot > QTabBar::tab:hover { color: @text; }
QFrame#toolrow { background: @chrome; border-bottom: 1px solid @border; }
QPlainTextEdit#log, QPlainTextEdit#code {
    background: @body; border: none; selection-background-color: #ADD6FF; selection-color: @text;
}
QWidget#details { background: @chrome; border: none; }
QLabel#detTitle { font-size: 15px; font-weight: 600; }
QLabel#propKey, QLabel#hint, QLabel#sub { color: @text2; }
QLabel#h1 { font-size: 22px; font-weight: 600; }
QLabel#h2 { font-size: 17px; font-weight: 600; }
QLabel#jobTitle { font-size: 17px; font-weight: 600; }
QLabel#statusPill { border-radius: 3px; padding: 1px 8px; font-weight: 600; }
QLabel#ok { color: #0F7B0F; }
QLabel#bad { color: @danger; }
QFrame#jobHead { background: @chrome; border-bottom: 1px solid @border; }
QFrame#banner { background: #FFF4CE; border-bottom: 1px solid #F1DEA0; }
QFrame#bannerInfo { background: #E6ECF4; border-bottom: 1px solid #D3DDEA; }
QFrame#failBox { background: #FFFBFB; border-bottom: 1px solid #F3D6D8; }
QLabel#failTitle { color: #A4262C; font-weight: 600; }
QTreeWidget#failures { background: transparent; }
QTreeWidget#failures::item { height: 22px; }
QTreeWidget#failures::item:hover { background: #FBEDEE; }
QTreeWidget#failures::item:selected { background: #F7D9DC; color: @text; }
QFrame#chip { background: #E6ECF4; border-radius: 4px; }
QFrame#chip QToolButton { padding: 0; border-radius: 3px; }
QFrame#selChip { background: @select; border-radius: 4px; }
QFrame#selChip QToolButton { padding: 0; border-radius: 3px; }
QFrame#selBox { border-top: 1px solid @line; }
QFrame#criteria { background: @chrome; border-bottom: 1px solid @border; }
QStatusBar { background: @body; color: @text; border-top: 1px solid @line; }
QStatusBar::item { border: none; }
QStatusBar QLabel { color: @text2; padding: 0 6px; }
QLabel#badge { background: #E6ECF4; color: #34495E; border-radius: 3px; padding: 1px 8px; }
QLabel#badgeDemo { background: #FFF4CE; color: #7A4F01; border-radius: 3px; padding: 1px 8px; }
QMenu { background: @menu; border: 1px solid #D9D9D9; border-radius: 8px; padding: 4px; }
QMenu::item { padding: 6px 32px 6px 10px; border-radius: 4px; margin: 1px 0; color: @text; }
QMenu::item:selected { background: rgba(0, 0, 0, 0.055); color: @text; }
QMenu::item:disabled { color: @disabled; }
QMenu::icon { padding-left: 8px; }
QMenu::separator { height: 1px; background: #E5E5E5; margin: 4px 6px; }
QMenu::right-arrow { image: url(@img_chevright); width: 10px; height: 10px; right: 8px; }
QMenu::indicator { width: 14px; height: 14px; padding-left: 6px; }
QMenu::indicator:non-exclusive:checked { image: url(@img_check); }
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
QPushButton#link { border: none; background: transparent; color: @accent; padding: 2px 4px; min-width: 0; }
QPushButton#link:hover { text-decoration: underline; }
QPushButton#big { padding: 10px 18px; font-size: 14px; }
QCheckBox::indicator, QRadioButton::indicator { width: 15px; height: 15px; }
QWidget#inspBody { background: @chrome; }
QFrame#inspHead { background: @chrome; border-bottom: 1px solid @border; }
QFrame#card { background: @body; border: 1px solid @border; border-radius: 8px; }
QToolButton#cardTitle { font-weight: 600; padding: 2px 2px; border: none; color: @text; }
QToolButton#cardTitle:hover { background: transparent; color: @accent; }
QPlainTextEdit#block { background: #F6F8FA; border: 1px solid #E3E3E3; border-radius: 6px; }
QPlainTextEdit#blockErr { background: #FDF3F4; border: 1px solid #F3D6D8; border-radius: 6px; color: #A4262C; }
QTreeWidget#vars { border: 1px solid @line; border-radius: 6px; alternate-background-color: #FAFAFA; }
QTreeWidget#vars::item { height: 23px; }
QTreeWidget#vars::item:selected { background: @select; color: @text; }
QPushButton#chipBtn {
    background: #FDF3F4; border: 1px solid #F3D6D8; border-radius: 4px; padding: 2px 8px; min-width: 0;
}
QPushButton#chipBtn:hover { background: #FBE3E6; }
QPushButton#varChip {
    background: #E6ECF4; border: none; border-radius: 4px; padding: 2px 8px; min-width: 0; color: @text;
}
QPushButton#varChip:hover { background: #D7E1EE; }
QFrame#tip { background: #EEF4FB; border-bottom: 1px solid #D3DDEA; }
QToolButton#toggle { border: 1px solid #D4D4D4; border-radius: 4px; padding: 2px 8px; }
QToolButton#toggle:checked { background: #E6ECF4; border-color: #9FB6D3; color: #0B3D73; }
QToolButton#mode { border: 1px solid #D4D4D4; border-radius: 4px; padding: 2px 6px; min-width: 52px; }
QToolButton#mode:checked { background: #E6ECF4; border-color: #9FB6D3; color: #0B3D73; font-weight: 600; }
QPushButton#tile {
    background: @body; border: 1px solid @border; border-radius: 8px; padding: 12px 16px; text-align: left;
    min-width: 230px; font-size: 13px;
}
QPushButton#tile:hover { background: @hover; border-color: #BDD3EA; }
QLabel#section { font-size: 15px; font-weight: 600; padding-top: 6px; }
QLabel#empty { color: @text2; padding: 14px; }
QLabel#teamChip { background: #EEE9F8; color: #4B2E83; border-radius: 4px; padding: 2px 8px; }
QLabel#orgChip { background: #E6ECF4; color: #34495E; border-radius: 4px; padding: 2px 8px; }
QLabel#fieldKey { color: @text2; min-width: 92px; }
QFrame#warnTip { background: #FFF4CE; border: 1px solid #F0D58C; border-radius: 4px; }
QFrame#infoTip { background: #EEF4FB; border: 1px solid #D3DDEA; border-radius: 4px; }
QLabel#avatar { background: #E6ECF4; color: #0B3D73; border-radius: 19px; font-weight: 600; }
"""


def ui_font(px=13, bold=False):
    f = QFont(QApplication.font())
    f.setPixelSize(px)
    if bold:
        f.setWeight(QFont.Weight.DemiBold)
    return f


# ======================================================================================
# Icônes dessinées des boutons et des états (aucun fichier, aucun logo de marque)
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


@_icon("home")
def _(p, c):
    _pen(p, c, 1.2); _poly(p, (2, 7.6), (8, 2.4), (14, 7.6)); _poly(p, (3.8, 6.4), (3.8, 13.6), (12.2, 13.6), (12.2, 6.4))
    _poly(p, (6.6, 13.6), (6.6, 9.6), (9.4, 9.6), (9.4, 13.6))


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


@_icon("play")
def _(p, c):
    _pen(p, c, 1.3); p.drawPolygon(QPolygonF([QPointF(4.4, 2.6), QPointF(13.0, 8.0), QPointF(4.4, 13.4)]))


@_icon("stop")
def _(p, c):
    _pen(p, c, 1.3); p.drawRoundedRect(QRectF(3.2, 3.2, 9.6, 9.6), 1.6, 1.6)


@_icon("search")
def _(p, c):
    _pen(p, c, 1.3); p.drawEllipse(QRectF(2.2, 2.2, 8.4, 8.4)); _line(p, 9.4, 9.4, 13.8, 13.8)


@_icon("plus")
def _(p, c):
    _pen(p, c, 1.3); _line(p, 8, 2.5, 8, 13.5); _line(p, 2.5, 8, 13.5, 8)


@_icon("copy")
def _(p, c):
    _pen(p, c, 1.2)
    p.drawRoundedRect(QRectF(5.2, 5.0, 8.3, 9.2), 1.6, 1.6)
    _poly(p, (2.5, 10.8), (2.5, 3.6), (3.6, 2.4), (9.6, 2.4))


@_icon("ticket")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(2.6, 2.6, 10.8, 11.8), 1.4, 1.4)
    p.drawRoundedRect(QRectF(5.6, 1.4, 4.8, 2.6), 0.8, 0.8)
    for y in (7.0, 9.4, 11.8):
        _line(p, 5.0, y, 11.0, y)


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


@_icon("number")
def _(p, c):
    _pen(p, c, 1.2); _line(p, 6, 2.5, 4.8, 13.5); _line(p, 11.2, 2.5, 10, 13.5)
    _line(p, 2.6, 6, 13.6, 6); _line(p, 2.2, 10.2, 13.2, 10.2)


@_icon("chevdown")
def _(p, c):
    _pen(p, c, 1.3); _poly(p, (3.5, 6), (8, 10.5), (12.5, 6))


@_icon("chevup")
def _(p, c):
    _pen(p, c, 1.3); _poly(p, (3.5, 10), (8, 5.5), (12.5, 10))


@_icon("chevleft")
def _(p, c):
    _pen(p, c, 1.3); _poly(p, (10, 3.5), (5.5, 8), (10, 12.5))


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


@_icon("user")
def _(p, c):
    _pen(p, c, 1.2); p.drawEllipse(QRectF(5.1, 1.9, 5.8, 5.8)); p.drawArc(QRectF(2.4, 9.2, 11.2, 9.6), 0, 180 * 16)


@_icon("vm")
def _(p, c):
    _pen(p, c, 1.2); p.drawRoundedRect(QRectF(2.2, 2.4, 11.6, 4.6), 1.0, 1.0)
    p.drawRoundedRect(QRectF(2.2, 9.0, 11.6, 4.6), 1.0, 1.0)
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QColor(c))
    p.drawEllipse(QPointF(11.2, 4.7), 0.8, 0.8); p.drawEllipse(QPointF(11.2, 11.3), 0.8, 0.8)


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


# Formes en couleur (états, templates, VM ; jamais l'icône de l'application), coordonnées 16×16 : ('r', x0, y0, x1, y1, couleur) | ('c', cx, cy, r, couleur)
# | ('o', cx, cy, r, épaisseur, couleur) (anneau) | ('p', [points], couleur) | ('l', [points], épaisseur, couleur)
_W = "#ffffff"
SHAPES = {
    "jobtpl": [("r", 2.5, 1, 13.5, 15, "#257de0"), ("r", 3.5, 2, 12.5, 14, _W),
               ("p", [(6, 5), (11, 8), (6, 11)], "#257de0")],
    "workflow": [("l", [(4, 4), (4, 12), (12, 12)], 1.3, "#8a8a8a"), ("l", [(4, 8), (12, 8)], 1.3, "#8a8a8a"),
                 ("c", 4, 4, 2.6, "#6a4ce2"), ("c", 12, 8, 2.6, "#00b894"), ("c", 12, 12, 2.6, "#257de0")],
    "vm": [("r", 1.5, 2, 14.5, 7, "#4f5d6b"), ("r", 1.5, 9, 14.5, 14, "#4f5d6b"), ("c", 12, 4.5, 1, "#3fbf74"),
           ("c", 12, 11.5, 1, "#3fbf74"), ("r", 3.5, 4, 8, 5, "#93a3b5"), ("r", 3.5, 11, 8, 12, "#93a3b5")],
    "vm_err": [("r", 1.5, 2, 14.5, 7, "#4f5d6b"), ("r", 1.5, 9, 14.5, 14, "#4f5d6b"), ("c", 12, 4.5, 1, "#dc3c3d"),
               ("c", 12, 11.5, 1, "#dc3c3d"), ("r", 3.5, 4, 8, 5, "#93a3b5"), ("r", 3.5, 11, 8, 12, "#93a3b5")],
    "ok": [("c", 8, 8, 4.2, "#0aac23")],
    "changed": [("c", 8, 8, 4.2, "#d29200")],
    "warn": [("c", 8, 8, 4.2, "#e8a200")],
    "err": [("c", 8, 8, 4.2, "#dc3c3d")],
    "off": [("c", 8, 8, 4.2, "#a6a6a6")],
    "run": [("o", 8, 8, 4.6, 1.6, "#257de0"), ("c", 8, 8, 2.0, "#257de0")],
    "other": [("c", 8, 8, 3.0, "#c8c8c8")],
    "inventory": [("r", 2.5, 2, 13.5, 5.6, "#2e8b57"), ("r", 2.5, 6.6, 13.5, 10.2, "#2e8b57"),
                  ("r", 2.5, 11.2, 13.5, 14.8, "#2e8b57"), ("c", 4.6, 3.8, 0.8, _W), ("c", 4.6, 8.4, 0.8, _W),
                  ("c", 4.6, 13.0, 0.8, _W)],
}
JOB_ICON = {"successful": "ok", "failed": "err", "error": "err", "canceled": "off", "running": "run",
            "pending": "run", "waiting": "run", "new": "run"}


class Icons:
    """Icônes en couleur (états, templates, VM)."""
    _cache = {}

    @staticmethod
    def pixmap(name, px):
        pm = QPixmap(px, px)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(px / 16.0, px / 16.0)
        for s in SHAPES.get(name) or SHAPES["other"]:
            kind, color = s[0], s[-1]
            if kind == "o":
                p.setPen(QPen(QColor(color), s[4]))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(s[1], s[2]), s[3], s[3])
                continue
            if kind == "l":
                pen = QPen(QColor(color), s[-2])
                pen.setCapStyle(Qt.PenCapStyle.RoundCap)
                pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
                p.setPen(pen)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in s[1]]))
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
    img_dir = tempfile.mkdtemp(prefix="aap-explorer-theme-")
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
    """Rangée qui passe à la ligne quand la place manque (étiquettes, pastilles, boutons)."""

    def __init__(self, hspacing=8, vspacing=6):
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


def tool_row(name="toolrow"):
    bar = QFrame()
    bar.setObjectName(name)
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


def plain_label(text="", name=None, wrap=False):
    """QLabel qui affiche le texte tel quel (« <code> » ou un message d'AAP ne sont jamais pris pour du HTML)."""
    lab = QLabel()
    lab.setTextFormat(Qt.TextFormat.PlainText)
    lab.setText(text)
    if name:
        lab.setObjectName(name)
    lab.setWordWrap(wrap)
    return lab


def _hint(text):
    return plain_label(text, "hint", True)


CMD_KEY = "⌘" if IS_MAC else "Ctrl+"


class Spinner(QWidget):
    """Petite roue de chargement, dessinée (aucune image). start() / stop() se cumulent : la roue tourne tant
    qu'un chargement au moins est en cours. Elle n'apparaît qu'au-delà d'un court délai (pas de clignotement
    pour une réponse immédiate) et garde sa place quand elle est cachée (rien ne bouge autour)."""

    shown = Signal(bool)

    def __init__(self, size=16, delay=150, tip="Chargement en cours…"):
        super().__init__()
        self._n = 0
        self._angle = 0
        self._token = 0
        self._on = False
        self._delay = delay
        self.setFixedSize(size, size)
        self.setToolTip(tip)
        sp = self.sizePolicy()
        sp.setRetainSizeWhenHidden(True)
        self.setSizePolicy(sp)
        self._timer = QTimer(self)
        self._timer.setInterval(60)
        self._timer.timeout.connect(self._step)
        self.hide()

    def running(self):
        return self._n > 0

    def start(self):
        self._n += 1
        if self._n == 1:
            self._token += 1
            tok = self._token
            QTimer.singleShot(self._delay, lambda: self._appear(tok))

    def _appear(self, tok):
        if tok == self._token and self._n > 0:
            self._timer.start()
            self.show()
            self._on = True
            self.shown.emit(True)

    def stop(self):
        self._n = max(0, self._n - 1)
        if not self._n:
            self._token += 1
            self._timer.stop()
            self.hide()
            if self._on:
                self._on = False
                self.shown.emit(False)

    def _step(self):
        self._angle = (self._angle + 30) % 360
        self.update()

    def paintEvent(self, _ev):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = max(2.0, self.width() / 8)
        r = QRectF(w, w, self.width() - 2 * w, self.height() - 2 * w)
        pen = QPen(QColor(C["line"]), w)
        p.setPen(pen)
        p.drawEllipse(r)
        pen.setColor(QColor(C["accent"]))
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(r, int(-self._angle * 16), 110 * 16)
        p.end()


class ChipSearch(QWidget):
    """Recherche par étiquettes, comme dans AAP : on tape un mot puis Entrée, il devient une étiquette ; on peut
    en ajouter d'autres (« template », puis « role ansible »). Il faut que TOUTES correspondent. Le texte en cours
    de frappe filtre aussi, en direct. × retire une étiquette ; Retour arrière dans le champ vide retire la
    dernière ; Échap vide le champ. Entrée dans le champ vide émet empty_return (ex. : choisir le template)."""

    changed = Signal()
    empty_return = Signal()
    down = Signal()

    def __init__(self, placeholder="Mot du nom, puis Entrée", more="Ajouter un autre mot…"):
        super().__init__()
        self.terms_list = []
        self._ph, self._more = placeholder, more
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)
        self.edit = QLineEdit()
        self.edit.setClearButtonEnabled(True)
        self.edit.addAction(Glyphs.get("search", C["text2"]), QLineEdit.ActionPosition.LeadingPosition)
        self.edit.setToolTip("Tape un mot (ou un groupe de mots) du nom puis Entrée : il devient une étiquette.\n"
                             "Ajoute-en d'autres : il faut qu'elles soient toutes dans le nom.\n"
                             "Majuscules, accents, espaces, « _ » et « - » ne comptent pas.\n"
                             "Retour arrière dans le champ vide : retire la dernière étiquette.")
        self.edit.textChanged.connect(lambda _t: self.changed.emit())
        self.edit.installEventFilter(self)            # Entrée gérée ici : jamais transmise au bouton par défaut
        lay.addWidget(self.edit)
        self.box = QWidget()
        self.flow = FlowLayout(6, 4)
        self.box.setLayout(self.flow)
        self.box.hide()
        lay.addWidget(self.box)
        self._placeholder()

    # ---- état
    def terms(self):
        """Étiquettes + texte en cours de frappe (filtre en direct)."""
        cur = self.edit.text().strip()
        return self.terms_list + ([cur] if cur else [])

    def set_terms(self, terms):
        self.terms_list = []
        for t in terms or []:
            t = str(t).strip()
            if t and fold_name(t) not in [fold_name(x) for x in self.terms_list]:
                self.terms_list.append(t)
        self._refresh()

    def clear(self):
        self.edit.clear()
        self.set_terms([])
        self.changed.emit()

    def setFocus(self, *_reason):
        self.edit.setFocus()

    # ---- actions
    def _commit(self):
        t = self.edit.text().strip()
        if not t:
            self.empty_return.emit()
            return
        if fold_name(t) not in [fold_name(x) for x in self.terms_list]:
            self.terms_list.append(t)
        self.edit.blockSignals(True)
        self.edit.clear()
        self.edit.blockSignals(False)
        self._refresh()
        self.changed.emit()

    def remove(self, term):
        if term in self.terms_list:
            self.terms_list.remove(term)
            self._refresh()
            self.changed.emit()

    def eventFilter(self, obj, ev):
        if obj is self.edit and ev.type() == QEvent.Type.KeyPress:
            k = ev.key()
            if k in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._commit()
                return True
            if k == Qt.Key.Key_Backspace and not self.edit.text() and self.terms_list:
                self.remove(self.terms_list[-1])
                return True
            if k == Qt.Key.Key_Escape and self.edit.text():
                self.edit.clear()
                return True
            if k == Qt.Key.Key_Down:
                self.down.emit()
                return True
        return False

    # ---- affichage
    def _placeholder(self):
        self.edit.setPlaceholderText(self._more if self.terms_list else self._ph)

    def _refresh(self):
        drop_layout_items(self.flow)
        for t in self.terms_list:
            chip = QFrame()
            chip.setObjectName("chip")
            cl = QHBoxLayout(chip)
            cl.setContentsMargins(7, 2, 2, 2)
            cl.setSpacing(2)
            lab = plain_label(t if len(t) <= 30 else t[:29] + "…", None)
            lab.setToolTip(f"Le nom doit contenir « {t} »")
            cl.addWidget(lab)
            x = tool_button("", "close", lambda term=t: self.remove(term), "Retirer ce mot")
            x.setIconSize(QSize(10, 10))
            cl.addWidget(x)
            self.flow.addWidget(chip)
        if self.terms_list:
            clear = QPushButton("Tout effacer")
            clear.setObjectName("link")
            clear.setToolTip("Retirer tous les mots")
            clear.clicked.connect(self.clear)
            self.flow.addWidget(clear)
        self.box.setVisible(bool(self.terms_list))
        self._placeholder()


def short_path(path):
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home) else path


def save_text_dialog(parent, default_name, text):
    path, _flt = QFileDialog.getSaveFileName(parent, "Enregistrer sous", os.path.join(os.path.expanduser("~"),
                                                                                       default_name))
    if not path:
        return None
    if os.path.exists(path) and not os.path.isfile(path):    # tube nommé, périphérique… : l'écriture bloquerait
        inform(parent, f"{short_path(path)} n'est pas un fichier ordinaire : rien n'a été enregistré.",
               QMessageBox.Icon.Warning)
        return None
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        inform(parent, f"Enregistrement impossible : {exc}", QMessageBox.Icon.Warning)
        return None
    return path


def status_pill(label):
    """Pastille d'état d'un job (Réussi, En échec, En cours…)."""
    lab = plain_label("", "statusPill")
    set_status_pill(lab, "")
    return lab


def set_status_pill(lab, status):
    fg, bg = JOB_STATUS_STYLE.get(status, ("#34495E", "#E6ECF4"))
    lab.setText(STATUS_LABEL.get(status, status or "…"))
    lab.setStyleSheet(f"QLabel {{ color: {fg}; background: {bg}; border-radius: 3px; padding: 1px 8px; "
                      "font-weight: 600; }")


# ======================================================================================
# Log d'un job : texte en couleurs, lignes cliquables, recherche, échec suivant / précédent
# ======================================================================================

class LogHighlighter(QSyntaxHighlighter):
    """Couleurs d'Ansible (codes ANSI déjà décodés), titres PLAY / TASK en gras."""

    def __init__(self, view):
        super().__init__(view.document())
        self.view = view
        self.fmts = {}

    def fmt(self, color, bold):
        key = (color, bold)
        f = self.fmts.get(key)
        if f is None:
            f = QTextCharFormat()
            if color:
                f.setForeground(QColor(ANSI_COLORS.get(color, C["text"])))
            if bold:
                f.setFontWeight(QFont.Weight.DemiBold)
            self.fmts[key] = f
        return f

    def highlightBlock(self, text):
        n = self.currentBlock().blockNumber()
        meta = self.view.meta
        if n >= len(meta):
            return
        kind, _counter, spans = meta[n]
        if kind in ("task", "play"):
            t = text.lstrip()
            if t.startswith(("TASK", "PLAY", "RUNNING HANDLER")):
                end = text.find("]")
                if end > 0:
                    self.setFormat(0, end + 1, self.fmt(None, True))
                    self.setFormat(end + 1, len(text) - end - 1, self.fmt("gray", False))
        for start, length, color, bold in spans:
            self.setFormat(start, length, self.fmt(color, bold))


class LogGutter(QWidget):
    """Marge de gauche de la log : un trait de couleur par ligne d'hôte, une flèche sur chaque tâche."""

    WIDTH = 20

    def __init__(self, view):
        super().__init__(view)
        self.view = view
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Flèche : replier / déplier la tâche. Trait de couleur : état de la ligne.")

    def sizeHint(self):
        return QSize(self.WIDTH, 0)

    def paintEvent(self, event):
        self.view.paint_gutter(event)

    def mousePressEvent(self, ev):
        if ev.button() == Qt.MouseButton.LeftButton:
            self.view.gutter_click(ev.position().toPoint())


class LogView(QPlainTextEdit):
    """Log en lecture seule. Une ligne d'hôte (ok, changed, failed…) se clique : son détail s'affiche à droite.
    Un titre TASK se clique : la tâche se replie ou se déplie."""

    event_clicked = Signal(int)
    header_clicked = Signal(int)

    def __init__(self, font_size=12):
        super().__init__()
        self.setObjectName("log")
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setFont(mono_font("", font_size))
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                     Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.meta, self.states = [], {}
        self.selected = None
        self.hover = -1
        self.matches, self.match_i = [], -1
        self._press = None
        self.folded = set()
        self.highlighter = LogHighlighter(self)
        self.viewport().setMouseTracking(True)
        self.viewport().installEventFilter(self)
        self.gutter = LogGutter(self)                   # marge à gauche : couleur de l'état, flèches de repli
        self.setViewportMargins(LogGutter.WIDTH, 0, 0, 0)
        self.updateRequest.connect(self._update_gutter)

    # ---- marge de gauche
    def resizeEvent(self, ev):
        super().resizeEvent(ev)
        cr = self.contentsRect()
        self.gutter.setGeometry(QRect(cr.left(), cr.top(), LogGutter.WIDTH, cr.height()))

    def _update_gutter(self, rect, dy):
        if dy:
            self.gutter.scroll(0, dy)
        else:
            self.gutter.update(0, rect.y(), self.gutter.width(), rect.height())

    def paint_gutter(self, event):
        p = QPainter(self.gutter)
        p.fillRect(event.rect(), QColor(C["chrome"]))
        p.setPen(QColor(C["line"]))
        p.drawLine(LogGutter.WIDTH - 1, event.rect().top(), LogGutter.WIDTH - 1, event.rect().bottom())
        block = self.firstVisibleBlock()
        n = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
        bottom = top + round(self.blockBoundingRect(block).height())
        while block.isValid() and top <= event.rect().bottom():
            if bottom >= event.rect().top() and n < len(self.meta):
                kind, counter, _s = self.meta[n]
                if kind == "ev":
                    fg = STATE_COLORS.get(self.states.get(counter), (C["border"],))[0]
                    p.fillRect(QRect(LogGutter.WIDTH - 7, top, 4, bottom - top), QColor(fg))
                elif kind == "task" and block.text().lstrip().startswith(("TASK", "RUNNING HANDLER")):
                    name = "chevright" if counter in self.folded else "chevdown"
                    size = 12
                    p.drawPixmap(3, top + (bottom - top - size) // 2, Glyphs.pixmap(name, size, C["text2"]))
            block = block.next()
            top = bottom
            bottom = top + round(self.blockBoundingRect(block).height()) if block.isValid() else top
            n += 1
        p.end()

    def gutter_click(self, pos):
        n = self.cursorForPosition(QPoint(2, pos.y())).blockNumber()
        if 0 <= n < len(self.meta):
            kind, counter, _s = self.meta[n]
            if kind == "task":
                self.header_clicked.emit(counter)
            elif kind == "ev":
                self.event_clicked.emit(counter)

    # ---- contenu
    def set_lines(self, lines, meta, states, keep_anchor=True, follow=False, folded=None):
        sb = self.verticalScrollBar()
        at_bottom = sb.value() >= sb.maximum() - 2
        anchor = self._anchor() if keep_anchor else None
        hpos = self.horizontalScrollBar().value()
        self.meta, self.states = meta, states
        self.folded = set(folded or ())
        self.hover = -1
        self.setPlainText("\n".join(lines))
        if follow and at_bottom:
            sb.setValue(sb.maximum())
        elif anchor is not None:
            self._restore(anchor)
        self.horizontalScrollBar().setValue(hpos)
        self.matches, self.match_i = [], -1
        self.refresh_selections()

    def _anchor(self):
        v = self.verticalScrollBar().value()
        if not self.meta or v >= len(self.meta):
            return None
        counter = self.meta[v][1]
        first = v
        while first > 0 and self.meta[first - 1][1] == counter:
            first -= 1
        return counter, v - first

    def _restore(self, anchor):
        counter, offset = anchor
        idx = next((i for i, m in enumerate(self.meta) if m[1] >= counter), None)
        if idx is None:
            idx = max(0, len(self.meta) - 1)
        elif self.meta[idx][1] == counter:
            idx += offset
        self.verticalScrollBar().setValue(idx)

    def lines_of(self, counter):
        return [i for i, m in enumerate(self.meta) if m[1] == counter and m[0] == "ev"]

    def line_of_header(self, counter):
        return next((i for i, m in enumerate(self.meta) if m[1] == counter and m[0] == "task"), None)

    # ---- surbrillances : ligne survolée, événement choisi, résultats de recherche
    def _sel(self, block_no, color, full=True, cursor=None):
        sel = QTextEdit.ExtraSelection()
        if cursor is None:
            block = self.document().findBlockByNumber(block_no)
            cursor = QTextCursor(block)
        sel.cursor = cursor
        fmt = QTextCharFormat()
        fmt.setBackground(QColor(color))
        if full:
            fmt.setProperty(QTextCharFormat.Property.FullWidthSelection, True)
        sel.format = fmt
        return sel

    def refresh_selections(self):
        sels = []
        if 0 <= self.hover < len(self.meta) and self.meta[self.hover][1] != self.selected:
            sels.append(self._sel(self.hover, C["hover"]))
        if self.selected is not None:
            for i in self.lines_of(self.selected):
                sels.append(self._sel(i, C["select"]))
        for k, cur in enumerate(self.matches[:5000]):
            sels.append(self._sel(0, "#F7B955" if k == self.match_i else "#FFE08A", full=False, cursor=cur))
        self.setExtraSelections(sels)

    def select_event(self, counter):
        self.selected = counter
        self.refresh_selections()

    def goto_line(self, i, center=True):
        block = self.document().findBlockByNumber(max(0, i))
        cur = QTextCursor(block)
        self.setTextCursor(cur)
        if center:
            self.centerCursor()

    def goto_event(self, counter):
        lines = self.lines_of(counter)
        if not lines:
            return False
        self.goto_line(lines[0])
        self.select_event(counter)
        return True

    def failed_lines(self):
        out, last = [], None
        for i, (kind, counter, _s) in enumerate(self.meta):
            if kind == "ev" and counter != last and self.states.get(counter) in ("failed", "unreachable"):
                out.append(i)
            last = counter
        return out

    def next_failure(self, backward=False):
        lines = self.failed_lines()
        if not lines:
            return None
        cur = self.textCursor().blockNumber()
        if backward:
            prev = [i for i in lines if i < cur]
            target = prev[-1] if prev else lines[-1]
        else:
            nxt = [i for i in lines if i > cur]
            target = nxt[0] if nxt else lines[0]
        self.goto_line(target)
        counter = self.meta[target][1]
        self.select_event(counter)
        return counter

    # ---- recherche
    def search(self, text):
        self.matches, self.match_i = [], -1
        if text:
            doc = self.document()
            cur = doc.find(text, 0)
            while not cur.isNull() and len(self.matches) < 5000:
                self.matches.append(QTextCursor(cur))
                cur = doc.find(text, cur)
        self.refresh_selections()
        return len(self.matches)

    def search_step(self, backward=False):
        if not self.matches:
            return -1
        if self.match_i < 0:
            pos = self.textCursor().position()
            after = [k for k, c in enumerate(self.matches) if c.selectionStart() >= pos]
            self.match_i = (after[0] if after else 0) if not backward else (len(self.matches) - 1)
        else:
            self.match_i = (self.match_i + (-1 if backward else 1)) % len(self.matches)
        cur = QTextCursor(self.matches[self.match_i])
        self.setTextCursor(cur)
        self.centerCursor()
        self.refresh_selections()
        return self.match_i

    # ---- souris
    def eventFilter(self, obj, ev):
        if obj is self.viewport():
            t = ev.type()
            if t == QEvent.Type.MouseMove:
                n = self.cursorForPosition(ev.position().toPoint()).blockNumber()
                kind = self.meta[n][0] if 0 <= n < len(self.meta) else ""
                clickable = kind in ("ev", "task")
                self.viewport().setCursor(Qt.CursorShape.PointingHandCursor if clickable
                                          else Qt.CursorShape.IBeamCursor)
                new = n if kind == "ev" else -1
                if new != self.hover:
                    self.hover = new
                    self.refresh_selections()
            elif t == QEvent.Type.Leave:
                if self.hover != -1:
                    self.hover = -1
                    self.refresh_selections()
            elif t == QEvent.Type.MouseButtonPress and ev.button() == Qt.MouseButton.LeftButton:
                self._press = ev.position().toPoint()
            elif t == QEvent.Type.MouseButtonRelease and ev.button() == Qt.MouseButton.LeftButton:
                p = ev.position().toPoint()
                press, self._press = self._press, None
                if press is not None and (p - press).manhattanLength() < 5:
                    n = self.cursorForPosition(p).blockNumber()
                    if 0 <= n < len(self.meta):
                        kind, counter, _s = self.meta[n]
                        if kind == "ev":
                            QTimer.singleShot(0, lambda c=counter: self.event_clicked.emit(c))
                        elif kind == "task":
                            QTimer.singleShot(0, lambda c=counter: self.header_clicked.emit(c))
        return super().eventFilter(obj, ev)


class DiffHighlighter(QSyntaxHighlighter):
    def __init__(self, doc):
        super().__init__(doc)
        self.f = {}
        for k, fg, bg in (("+", "#0F7B0F", "#E6F6E6"), ("-", "#A4262C", "#FDECEE"), ("@", "#007C89", None),
                          ("h", "#616161", None)):
            f = QTextCharFormat()
            f.setForeground(QColor(fg))
            if bg:
                f.setBackground(QColor(bg))
            self.f[k] = f

    def highlightBlock(self, line):
        if line.startswith(("+++", "---")):
            self.setFormat(0, len(line), self.f["h"])
        elif line.startswith("+"):
            self.setFormat(0, len(line), self.f["+"])
        elif line.startswith("-"):
            self.setFormat(0, len(line), self.f["-"])
        elif line.startswith("@@"):
            self.setFormat(0, len(line), self.f["@"])


def code_view(font_size=12):
    t = QPlainTextEdit()
    t.setObjectName("code")
    t.setReadOnly(True)
    t.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    t.setFont(mono_font("", font_size))
    return t


# ======================================================================================
# Arbre JSON (résultat d'une tâche, facts) : recherche, copier la valeur ou le chemin
# ======================================================================================

PATH_ROLE = Qt.ItemDataRole.UserRole + 1
VALUE_ROLE = Qt.ItemDataRole.UserRole + 2


def json_path(parent, key):
    if isinstance(key, int):
        return f"{parent}[{key}]"
    k = str(key)
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
        return f"{parent}.{k}" if parent else k
    return f"{parent}[{json.dumps(k, ensure_ascii=False)}]"


class JsonTree(QWidget):
    MAX_CHILDREN = 1000

    def __init__(self, placeholder="Rechercher dans le résultat", root="res"):
        super().__init__()
        self.root = root
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        bar, bl = tool_row()
        self.search = QLineEdit()
        self.search.setPlaceholderText(placeholder)
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._filter)
        self.count = plain_label("", "sub")
        bl.addWidget(self.search, 1)
        bl.addWidget(self.count)
        lay.addWidget(bar)
        self.tree = QTreeWidget()
        self.tree.setObjectName("list")
        self.tree.setHeaderLabels(["Clé", "Valeur"])
        self.tree.setUniformRowHeights(True)
        self.tree.setFont(mono_font("", 11))
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.tree.header().setStretchLastSection(True)
        self.tree.setColumnWidth(0, 190)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemDoubleClicked.connect(lambda it, _c: copy_text(self._value_text(it)))
        lay.addWidget(self.tree, 1)
        self.data = None

    def set_data(self, obj):
        self.data = obj
        self.tree.clear()
        n = self._fill(self.tree.invisibleRootItem(), obj, self.root)
        if n < 300:
            self.tree.expandAll()
        else:
            for i in range(self.tree.topLevelItemCount()):
                self.tree.topLevelItem(i).setExpanded(True)
        if self.search.text():
            self._filter(self.search.text())

    def _fill(self, parent, obj, path):
        count = 0
        if isinstance(obj, dict):
            items = list(obj.items())
        elif isinstance(obj, list):
            items = list(enumerate(obj))
        else:
            return 0
        for key, val in items[:self.MAX_CHILDREN]:
            p = json_path(path, key)
            it = QTreeWidgetItem([f"[{key}]" if isinstance(key, int) else str(key), self._short(val)])
            it.setData(0, PATH_ROLE, p)
            it.setData(0, VALUE_ROLE, val if not isinstance(val, (dict, list)) else None)
            if isinstance(val, str) and ("\n" in val or len(val) > 120):
                it.setToolTip(1, val[:3000])
            parent.addChild(it)
            count += 1
            if isinstance(val, (dict, list)):
                it.setData(1, VALUE_ROLE, json.dumps(val, ensure_ascii=False, indent=2)[:200000])
                it.setForeground(1, QColor(C["text2"]))
                count += self._fill(it, val, p)
        if len(items) > self.MAX_CHILDREN:
            parent.addChild(QTreeWidgetItem(["…", f"{len(items) - self.MAX_CHILDREN} élément(s) de plus non affichés"]))
        return count

    @staticmethod
    def _short(val):
        if isinstance(val, dict):
            return "{ " + plural(len(val), "clé") + " }"
        if isinstance(val, list):
            return "[ " + plural(len(val), "élément") + " ]"
        if isinstance(val, str):
            first = val.split("\n", 1)[0]
            more = " …" if "\n" in val or len(first) > 300 else ""
            return json.dumps(first[:300], ensure_ascii=False) + more
        return json.dumps(val, ensure_ascii=False)

    def _value_text(self, it):
        v = it.data(0, VALUE_ROLE)
        if v is None:
            raw = it.data(1, VALUE_ROLE)
            if raw:
                return raw
            return "null" if it.text(1) == "null" else it.text(1)
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)

    def _menu(self, pos):
        it = self.tree.itemAt(pos)
        if it is None or it.data(0, PATH_ROLE) is None:
            return
        m = QMenu(self)
        m.addAction(Glyphs.get("copy"), "Copier la valeur", lambda: copy_text(self._value_text(it)))
        m.addAction("Copier le chemin", lambda: copy_text(it.data(0, PATH_ROLE)))
        m.addAction("Copier « chemin = valeur »",
                    lambda: copy_text(f"{it.data(0, PATH_ROLE)} = {self._value_text(it)}"))
        popup(m, self.tree.viewport().mapToGlobal(pos))

    def _filter(self, text):
        q = (text or "").strip().casefold()
        hits = 0

        def walk(item):
            nonlocal hits
            any_child = False
            for i in range(item.childCount()):
                if walk(item.child(i)):
                    any_child = True
            if item is self.tree.invisibleRootItem():
                return any_child
            me = bool(q) and (q in item.text(0).casefold() or q in item.text(1).casefold()
                              or q in str(item.data(0, PATH_ROLE) or "").casefold())
            if me:
                hits += 1
            show = not q or me or any_child
            item.setHidden(not show)
            if q and any_child:
                item.setExpanded(True)
            f = item.font(0)
            f.setBold(me)
            item.setFont(0, f)
            item.setFont(1, f)
            return me or any_child
        walk(self.tree.invisibleRootItem())
        self.count.setText(plural(hits, "trouvé") if q else "")


# ======================================================================================
# Pastilles d'état, liste des VM, échecs regroupés
# ======================================================================================

class StatePills(QWidget):
    """Une pastille par état, avec son compteur : un clic masque ou réaffiche ces lignes."""

    changed = Signal()

    def __init__(self, hidden):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        self.buttons = {}
        for st in HOST_STATES:
            b = QToolButton()
            b.setCheckable(True)
            b.setChecked(st not in hidden)
            b.setToolTip(f"Afficher ou masquer les lignes « {STATE_LABEL[st]} »")
            b.toggled.connect(lambda _on, s=st: (self._style(s), self.changed.emit()))
            self.buttons[st] = b
            lay.addWidget(b)
        self.set_counts({s: 0 for s in HOST_STATES})

    def _style(self, st):
        b = self.buttons[st]
        fg, bg = STATE_COLORS[st]
        f = b.font()
        f.setStrikeOut(not b.isChecked())
        b.setFont(f)
        if b.isChecked():
            b.setStyleSheet(f"QToolButton {{ color: {fg}; background: {bg}; border: 1px solid {bg}; "
                            "border-radius: 10px; padding: 1px 9px; }"
                            f"QToolButton:hover {{ border: 1px solid {fg}; }}")
        else:
            b.setStyleSheet("QToolButton { color: #A3A3A3; background: #FFFFFF; border: 1px dashed #D4D4D4; "
                            "border-radius: 10px; padding: 1px 9px; } QToolButton:hover { color: #616161; }")

    def set_counts(self, counts):
        for st, b in self.buttons.items():
            b.setText(f"{STATE_LABEL[st]} {fr_int(counts.get(st, 0))}")
            self._style(st)

    def hidden(self):
        return {st for st, b in self.buttons.items() if not b.isChecked()}

    def show_state(self, st):
        b = self.buttons.get(st)
        if b is not None and not b.isChecked():
            b.setChecked(True)


ALL_VMS = "\x00toutes"


class VmList(QWidget):
    """Liste des VM du job (case « Par VM ») : les VM en échec en tête ; cases à cocher pour relancer."""

    host_selected = Signal(object)
    relaunch_requested = Signal(list)

    def __init__(self):
        super().__init__()
        self.setMinimumWidth(200)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        bar, bl = tool_row()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filtrer les VM")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self._apply_filter)
        bl.addWidget(self.filter, 1)
        lay.addWidget(bar)
        self.tree = QTreeWidget()
        self.tree.setObjectName("list")
        self.tree.setRootIsDecorated(False)
        self.tree.setHeaderLabels(["VM", "Résultat"])
        self.tree.setUniformRowHeights(True)
        hdr = self.tree.header()
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.currentItemChanged.connect(self._current)
        self.tree.itemChanged.connect(lambda _it, _c: self._update_button())
        lay.addWidget(self.tree, 1)
        foot, fl = tool_row()
        self.relaunch = QPushButton("Relancer sur les VM cochées…")
        self.relaunch.setObjectName("small")
        self.relaunch.setEnabled(False)
        self.relaunch.clicked.connect(lambda: self.relaunch_requested.emit(self.checked()))
        fl.addWidget(self.relaunch)
        fl.addStretch(1)
        lay.addWidget(foot)
        self._muted = False

    def set_hosts(self, rows, has_orphans, current):
        """rows : [(vm, {ok, changed, failures, dark, skipped}, état)]."""
        checked = set(self.checked())
        self._muted = True
        self.tree.clear()
        first = QTreeWidgetItem(["Toutes les VM", ""])
        first.setData(0, Qt.ItemDataRole.UserRole, ALL_VMS)
        f = first.font(0)
        f.setItalic(True)
        first.setFont(0, f)
        self.tree.addTopLevelItem(first)
        sel = first
        order = {"unreachable": 0, "failed": 1, "changed": 2, "ok": 3, "skipped": 4}
        for vm, c, st in sorted(rows, key=lambda r: (order.get(r[2], 5), r[0])):
            bits = []
            if c.get("dark"):
                bits.append("injoignable")
            if c.get("failures"):
                bits.append(f"échec {c['failures']}")
            if c.get("changed"):
                bits.append(f"chg {c['changed']}")
            if not bits:
                bits.append(f"ok {c.get('ok', 0)}")
            it = QTreeWidgetItem([vm, " · ".join(bits)])
            it.setToolTip(1, f"ok {c.get('ok', 0)} · changed {c.get('changed', 0)} · failed {c.get('failures', 0)} · "
                             f"unreachable {c.get('dark', 0)} · skipped {c.get('skipped', 0)}")
            it.setIcon(0, Icons.get("vm_err" if st in ("failed", "unreachable") else "vm"))
            it.setData(0, Qt.ItemDataRole.UserRole, vm)
            it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            it.setCheckState(0, Qt.CheckState.Checked if vm in checked else Qt.CheckState.Unchecked)
            if c.get("failures") or c.get("dark"):
                it.setForeground(1, QColor(STATE_COLORS["failed"][0]))
            elif c.get("changed"):
                it.setForeground(1, QColor(STATE_COLORS["changed"][0]))
            self.tree.addTopLevelItem(it)
            if vm == current:
                sel = it
        if has_orphans:
            it = QTreeWidgetItem(["Sans VM (avertissements…)", ""])
            it.setData(0, Qt.ItemDataRole.UserRole, "")
            it.setForeground(0, QColor(C["text2"]))
            self.tree.addTopLevelItem(it)
            if current == "":
                sel = it
        self.tree.setCurrentItem(sel)
        self._muted = False
        self._apply_filter(self.filter.text())
        self._update_button()

    def _current(self, cur, _prev):
        if self._muted or cur is None:
            return
        v = cur.data(0, Qt.ItemDataRole.UserRole)
        self.host_selected.emit(None if v == ALL_VMS else v)

    def select(self, vm):
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            v = it.data(0, Qt.ItemDataRole.UserRole)
            if v == (ALL_VMS if vm is None else vm):
                self.tree.setCurrentItem(it)
                return

    def checked(self):
        out = []
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            v = it.data(0, Qt.ItemDataRole.UserRole)
            if v not in (ALL_VMS, "") and it.checkState(0) == Qt.CheckState.Checked:
                out.append(v)
        return out

    def _update_button(self):
        n = len(self.checked())
        self.relaunch.setEnabled(n > 0)
        self.relaunch.setText(f"Relancer sur {plural(n, 'VM cochée', 'VM cochées')}…" if n
                              else "Relancer sur les VM cochées…")

    def _apply_filter(self, text):
        q = (text or "").strip().casefold()
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            v = it.data(0, Qt.ItemDataRole.UserRole)
            it.setHidden(bool(q) and v not in (ALL_VMS,) and q not in it.text(0).casefold())


class FailuresBox(QFrame):
    """Échecs regroupés par cause : un clic va à l'échec dans la log (clics suivants : hôte suivant)."""

    group_clicked = Signal(object)

    def __init__(self, title="Échecs", hint="clic : aller à l'échec ; F7 / Maj+F7 : échec suivant / précédent"):
        super().__init__()
        self.setObjectName("failBox")
        self.base_title = title
        self.hint = hint
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 6, 10, 6)
        lay.setSpacing(4)
        row = QHBoxLayout()
        self.title = plain_label("", "failTitle")
        row.addWidget(self.title)
        row.addStretch(1)
        self.extra = QHBoxLayout()
        row.addLayout(self.extra)
        lay.addLayout(row)
        self.tree = QTreeWidget()
        self.tree.setObjectName("failures")
        self.tree.setRootIsDecorated(False)
        self.tree.setHeaderHidden(True)
        self.tree.setColumnCount(3)
        self.tree.setUniformRowHeights(True)
        self.tree.setFrameShape(QFrame.Shape.NoFrame)
        hdr = self.tree.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        self.tree.setColumnWidth(0, 280)
        self.tree.setColumnWidth(1, 260)
        self.tree.itemClicked.connect(lambda it, _c: self.group_clicked.emit(it.data(0, Qt.ItemDataRole.UserRole)))
        lay.addWidget(self.tree)
        self.groups = []
        self.set_groups([])

    def set_groups(self, groups):
        self.groups = groups
        self.tree.clear()
        for g in groups:
            where = f"{g['job_name']} › " if g.get("job_name") else ""
            it = QTreeWidgetItem([f"{where}{g['task']}", f"{plural(len(g['hosts']), 'hôte')} : "
                                  f"{hosts_text(g['hosts'], 4)}", g["reason"]])
            it.setIcon(0, Icons.get("err"))
            it.setToolTip(1, "\n".join(g["hosts"][:60]))
            it.setToolTip(2, g["reason"])
            it.setData(0, Qt.ItemDataRole.UserRole, g)
            self.tree.addTopLevelItem(it)
        n = len(groups)
        nb_hosts = len({h for g in groups for h in g["hosts"]})
        self.title.setText(f"{self.base_title} : {plural(n, 'cause')}, {plural(nb_hosts, 'hôte')}"
                           + (f" — {self.hint}" if self.hint and n else ""))
        self.tree.setFixedHeight(min(n, 5) * 23 + 4)
        self.setVisible(n > 0 or self.extra.count() > 0)


# ======================================================================================
# Panneau de droite (« inspecteur ») : infos du job par défaut, ou ce qu'a renvoyé la ligne cliquée,
# présenté selon la tâche (fiche serveur pour les facts, valeur d'un register, sortie d'une commande…)
# ======================================================================================

class Card(QFrame):
    """Carte repliable : un titre (clic = replier / déplier), des actions à droite, un contenu."""

    def __init__(self, title, open_=True, accent=None):
        super().__init__()
        self.setObjectName("card")
        if accent:
            self.setStyleSheet(f"QFrame#card {{ border-left: 3px solid {accent}; }}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 6, 10, 10)
        lay.setSpacing(6)
        head = QHBoxLayout()
        head.setSpacing(4)
        self.toggle = QToolButton()
        self.toggle.setObjectName("cardTitle")
        self.toggle.setText(title)
        self.toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.toggle.setIconSize(QSize(12, 12))
        self.toggle.clicked.connect(lambda: self.set_open(not self._open))
        head.addWidget(self.toggle)
        head.addStretch(1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(2)
        head.addLayout(self.actions)
        lay.addLayout(head)
        self.body = QWidget()
        self.body_lay = QVBoxLayout(self.body)
        self.body_lay.setContentsMargins(4, 0, 0, 0)
        self.body_lay.setSpacing(6)
        lay.addWidget(self.body)
        self.set_open(open_)

    def add(self, w):
        self.body_lay.addWidget(w)
        return w

    def action(self, text, slot, tip=""):
        b = QPushButton(text)
        b.setObjectName("link")
        if tip:
            b.setToolTip(tip)
        b.clicked.connect(lambda _c=False: slot())
        self.actions.addWidget(b)
        return b

    def set_open(self, on):
        self._open = bool(on)
        self.body.setVisible(self._open)
        self.toggle.setIcon(Glyphs.get("chevdown" if self._open else "chevright", C["text2"]))
        for i in range(self.actions.count()):
            w = self.actions.itemAt(i).widget()
            if w is not None:
                w.setVisible(self._open)


def kv_grid(rows, selectable=True):
    """Tableau « libellé : valeur » (valeurs sélectionnables pour copier)."""
    w = QWidget()
    g = QFormLayout(w)
    g.setContentsMargins(0, 0, 0, 0)
    g.setHorizontalSpacing(14)
    g.setVerticalSpacing(4)
    g.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    for label, value in rows:
        if isinstance(value, QWidget):
            val = value
        else:
            val = plain_label(str(value), None, True)
            if selectable:
                val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        g.addRow(plain_label(label, "propKey"), val)
    return w


class AutoText(QTextEdit):
    """Bloc de texte à chasse fixe (sortie, message, erreur) : retour à la ligne, hauteur ajustée au contenu
    (au plus max_lines lignes, puis défilement)."""

    def __init__(self, text, kind="out", max_lines=18, font_size=11):
        super().__init__()
        self.setObjectName("blockErr" if kind == "err" else "block")
        self.setReadOnly(True)
        self.setAcceptRichText(False)
        self.setFont(mono_font("", font_size))
        self.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setPlainText(text)
        lh = self.fontMetrics().lineSpacing()
        self.min_h, self.max_h = lh + 14, max_lines * lh + 14
        self.setFixedHeight(min(self.max_h, (text.count("\n") + 1) * lh + 14))

    def resizeEvent(self, ev):
        super().resizeEvent(ev)
        self.document().setTextWidth(self.viewport().width())
        h = int(self.document().size().height()) + 8
        self.setFixedHeight(max(self.min_h, min(self.max_h, h)))


def text_block(text, kind="out", max_lines=18, font_size=11):
    return AutoText(text, kind, max_lines, font_size)


def row_height(tree, px=24):
    """Hauteur des lignes d'un petit tableau du panneau (aérée, comme les listes)."""
    it = QTreeWidgetItemIterator(tree)
    while it.value():
        it.value().setSizeHint(0, QSize(0, px))
        it += 1


def small_button(text, slot, icon=None, tip=""):
    b = QPushButton(text)
    b.setObjectName("small")
    if icon:
        b.setIcon(Glyphs.get(icon))
    if tip:
        b.setToolTip(tip)
    b.clicked.connect(lambda _c=False: slot())
    return b


class VarsTable(QTreeWidget):
    """Variables : nom, valeur, question du questionnaire. Double-clic : copier la valeur ; clic droit : plus."""

    copied = Signal(str)

    def __init__(self, max_height=360):
        super().__init__()
        self.setObjectName("vars")
        self.setHeaderLabels(["Variable", "Valeur"])
        self.setUniformRowHeights(True)
        self.setAlternatingRowColors(True)
        self.max_height = max_height
        hdr = self.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        self.setColumnWidth(0, 160)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        self.itemDoubleClicked.connect(lambda it, _c: self._copy(self._value(it)))

    def fill(self, variables, labels=None):
        labels = labels or {}
        self.clear()
        n = 0
        for k, v in variables.items():
            it = QTreeWidgetItem([str(k), self._short(v)])
            it.setData(0, VALUE_ROLE, v)
            it.setData(0, PATH_ROLE, str(k))
            f = it.font(0)
            f.setWeight(QFont.Weight.DemiBold)
            it.setFont(0, f)
            if isinstance(v, str) and (len(v) > 40 or "\n" in v):
                it.setToolTip(1, v[:3000])
            if labels.get(k):
                it.setToolTip(0, f"Question : {labels[k]}")
            self.addTopLevelItem(it)
            n += 1 + self._children(it, v, str(k))
        self.expandToDepth(0)
        row_height(self)
        self.setFixedHeight(min(self.max_height, 32 + 24 * max(1, n)))

    def _children(self, parent, v, path):
        n = 0
        if isinstance(v, dict):
            items = list(v.items())
        elif isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v):
            items = list(enumerate(v))
        else:
            return 0
        for k, x in items[:200]:
            p = json_path(path, k)
            it = QTreeWidgetItem([f"[{k}]" if isinstance(k, int) else str(k), self._short(x)])
            it.setData(0, VALUE_ROLE, x)
            it.setData(0, PATH_ROLE, p)
            parent.addChild(it)
            n += 1 + self._children(it, x, p)
        return n

    @staticmethod
    def _short(v):
        if isinstance(v, dict):
            return "{ " + plural(len(v), "clé") + " }"
        if isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v):
            return "[ " + plural(len(v), "élément") + " ]"
        t = var_text(v)
        first = t.split("\n", 1)[0]
        return first + (" …" if "\n" in t else "")

    @staticmethod
    def _value(it):
        v = it.data(0, VALUE_ROLE)
        if isinstance(v, (dict, list)):
            return json.dumps(v, ensure_ascii=False, indent=2)
        return var_text(v)

    def _copy(self, text):
        copy_text(text)
        self.copied.emit(text)

    def _menu(self, pos):
        it = self.itemAt(pos)
        if it is None:
            return
        name = it.data(0, PATH_ROLE)
        m = QMenu(self)
        m.addAction(Glyphs.get("copy"), "Copier la valeur", lambda: self._copy(self._value(it)))
        m.addAction("Copier le nom", lambda: self._copy(name))
        m.addAction("Copier « nom: valeur » (YAML)",
                    lambda: self._copy(yaml_dump({name: it.data(0, VALUE_ROLE)})))
        popup(m, self.viewport().mapToGlobal(pos))


class Inspector(QWidget):
    """Panneau de droite d'un job."""

    back_requested = Signal()
    step_requested = Signal(int)
    detach_requested = Signal()
    relaunch_requested = Signal()
    vm_requested = Signal(str)
    flash = Signal(str)

    def __init__(self, font_size=12, standalone=False):
        super().__init__()
        self.setObjectName("details")
        self.font_size = font_size
        self.standalone = standalone
        self.mode = "job"
        self.ev = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        head = QFrame()
        head.setObjectName("inspHead")
        hl = QVBoxLayout(head)
        hl.setContentsMargins(12, 8, 10, 8)
        hl.setSpacing(2)
        nav = QHBoxLayout()
        nav.setSpacing(2)
        self.back = QPushButton("‹  Infos du job")
        self.back.setObjectName("link")
        self.back.setToolTip("Revenir aux infos du job (Échap)")
        self.back.clicked.connect(self.back_requested.emit)
        nav.addWidget(self.back)
        nav.addStretch(1)
        self.prev = tool_button("", "chevleft", lambda: self.step_requested.emit(-1), "VM précédente, même tâche")
        self.pos = plain_label("", "sub")
        self.next = tool_button("", "chevright", lambda: self.step_requested.emit(1), "VM suivante, même tâche")
        self.detach = tool_button("", "external", self.detach_requested.emit,
                                  "Ouvrir ce détail dans une fenêtre (pour comparer deux VM)")
        for w in (self.prev, self.pos, self.next, self.detach):
            nav.addWidget(w)
        hl.addLayout(nav)
        row = QHBoxLayout()
        self.title = plain_label("", "detTitle")
        self.title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.state = plain_label("", "statusPill")
        row.addWidget(self.title, 1)
        row.addWidget(self.state)
        hl.addLayout(row)
        self.sub = plain_label("", None, True)
        self.sub.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hl.addWidget(self.sub)
        self.meta = plain_label("", "sub", True)
        hl.addWidget(self.meta)
        lay.addWidget(head)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.content = QWidget()
        self.content.setObjectName("inspBody")
        self.cl = QVBoxLayout(self.content)
        self.cl.setContentsMargins(8, 8, 8, 8)
        self.cl.setSpacing(8)
        self.scroll.setWidget(self.content)
        lay.addWidget(self.scroll, 1)
        self.vars_card = None
        if standalone:
            for w in (self.back, self.prev, self.pos, self.next, self.detach):
                w.hide()

    # ---- outils
    def _reset(self):
        drop_layout_items(self.cl)
        self.vars_card = None

    def _end(self):
        self.cl.addStretch(1)
        self.scroll.verticalScrollBar().setValue(0)

    def _pill(self, text, fg, bg):
        self.state.setText(text)
        self.state.setStyleSheet(f"QLabel {{ color: {fg}; background: {bg}; border-radius: 3px; padding: 1px 8px; "
                                 "font-weight: 600; }")
        self.state.setVisible(bool(text))

    def _copy(self, text, what="Copié"):
        copy_text(text)
        self.flash.emit(f"{what} dans le presse-papiers.")

    def _tree(self, obj, root, height=320, placeholder="Rechercher"):
        t = JsonTree(placeholder, root)
        t.set_data(obj)
        t.setFixedHeight(height)
        return t

    # ---- infos du job
    def show_job(self, job, kind, info):
        self.mode, self.ev = "job", None
        for w in (self.back, self.prev, self.pos, self.next, self.detach):
            w.setVisible(False)
        st = job.get("status", "")
        fg, bg = JOB_STATUS_STYLE.get(st, ("#34495E", "#E6ECF4"))
        self.title.setText(job_template_name(job) or "Job")
        self._pill(STATUS_LABEL.get(st, st), fg, bg)
        self.sub.setText(f"{'Workflow' if kind == 'workflow' else 'Job'} {job.get('id', '')}")
        self.meta.setText("")
        self._reset()
        sf = job.get("summary_fields") or {}
        rows = [("Lancé par", info.get("who") or "—")]
        if job.get("started") or job.get("created"):
            rows.append(("Début", fmt_time(job.get("started") or job.get("created"), True)))
        if job.get("finished"):
            rows.append(("Fin", fmt_time(job.get("finished"), True)))
        if job.get("elapsed"):
            rows.append(("Durée", fmt_duration(job.get("elapsed"))))
        if kind != "workflow":
            mode = "à blanc (check)" if job.get("job_type") == "check" else "pour de vrai"
            rows.append(("Mode", mode + (", avec diff" if job.get("diff_mode") else "")))
        if (sf.get("inventory") or {}).get("name"):
            rows.append(("Inventaire", sf["inventory"]["name"]))
        rows.append(("Limite", job.get("limit") or "aucune (tout l'inventaire)"))
        if (sf.get("project") or {}).get("name"):
            rows.append(("Projet", sf["project"]["name"]))
        if job.get("scm_revision"):
            rows.append(("Commit", str(job["scm_revision"])[:10] + (f"  ({job['scm_branch']})"
                                                                     if job.get("scm_branch") else "")))
        if (sf.get("execution_environment") or {}).get("name"):
            rows.append(("Environnement", sf["execution_environment"]["name"]))
        c = Card("Résumé")
        c.add(kv_grid(rows))
        self.cl.addWidget(c)
        variables = mask_vars(info.get("variables") or {})
        c = Card(f"Variables d'entrée ({len(variables)})" if variables else "Variables d'entrée")
        if variables:
            c.action("Copier JSON", lambda: self._copy(json.dumps(variables, indent=2, ensure_ascii=False),
                                                       "Variables copiées (JSON)"))
            c.action("Copier YAML", lambda: self._copy(yaml_dump(variables) + "\n", "Variables copiées (YAML)"))
            t = VarsTable()
            t.copied.connect(lambda _t: self.flash.emit("Valeur copiée dans le presse-papiers."))
            t.fill(variables, info.get("labels") or {})
            c.add(t)
            c.add(_hint("Double-clic sur une valeur pour la copier ; clic droit pour copier le nom ou la ligne YAML. "
                        "Les secrets sont masqués."))
        else:
            c.add(_hint("Ce job n'a reçu aucune variable d'entrée."))
        if not self.standalone:
            row = QHBoxLayout()
            row.addWidget(small_button("Relancer avec ces variables…", self.relaunch_requested.emit, "play"))
            row.addStretch(1)
            box = QWidget()
            box.setLayout(row)
            c.add(box)
        self.vars_card = c
        self.cl.addWidget(c)
        sums = info.get("summaries") or []
        if sums:
            r = recap_counts(sums)
            bits = [f"{r['ok']} ok"]
            if r["failed"]:
                bits.append(f"{r['failed']} en échec")
            if r["unreachable"]:
                bits.append(f"{r['unreachable']} injoignable(s)")
            c = Card(f"VM ({r['hosts']})")
            c.add(plain_label(" · ".join(bits), None))
            bad = [s for s in sums if summary_state(s) in ("failed", "unreachable")]
            if bad:
                flow_box = QWidget()
                flow = FlowLayout(6, 4)
                flow_box.setLayout(flow)
                for s in bad[:30]:
                    h = s.get("host_name") or ""
                    b = QPushButton(Icons.get("vm_err"), h)
                    b.setObjectName("chipBtn")
                    b.setToolTip(f"{h} : voir son premier échec dans la log")
                    b.clicked.connect(lambda _c=False, x=h: self.vm_requested.emit(x))
                    flow.addWidget(b)
                c.add(flow_box)
            self.cl.addWidget(c)
        warns = info.get("warnings") or []
        if warns:
            c = Card(f"Avertissements ({len(warns)})", open_=False, accent=ANSI_COLORS["magenta"])
            c.add(text_block("\n".join(warns), "msg", 12))
            self.cl.addWidget(c)
        tip = _hint("Clique sur une ligne verte, jaune ou rouge de la log : ce panneau montre ce que la tâche a "
                    "renvoyé (fiche du serveur pour les facts, variable affichée par debug ou register, sortie d'une "
                    "commande, avant / après…).")
        tip.setContentsMargins(6, 4, 6, 4)
        self.cl.addWidget(tip)
        self._end()

    def scroll_to_vars(self):
        if self.vars_card is not None:
            QTimer.singleShot(0, lambda: self.scroll.ensureWidgetVisible(self.vars_card, 0, 0))

    # ---- une ligne cliquée
    def show_event(self, ev, pos=None):
        self.mode, self.ev = "event", ev
        data = ev.get("event_data") or {}
        res = data.get("res") if isinstance(data.get("res"), dict) else ({} if data.get("res") is None
                                                                          else {"résultat": data.get("res")})
        st = ev.get("_state") or event_state(ev)
        if not self.standalone:
            self.back.setVisible(True)
            self.detach.setVisible(True)
            many = bool(pos and pos[1] > 1)
            for w in (self.prev, self.pos, self.next):
                w.setVisible(many)
            if many:
                self.pos.setText(f"VM {pos[0] + 1} / {pos[1]}")
        fg, bg = STATE_COLORS.get(st, ("#34495E", "#E6ECF4"))
        self.title.setText(ev.get("host_name") or data.get("host") or "—")
        self._pill(STATE_LABEL.get(st, st), fg, bg)
        self.sub.setText(ev.get("task") or data.get("task") or "")
        bits = []
        action = data.get("resolved_action") or data.get("task_action")
        if action:
            bits.append(str(action))
        if data.get("duration") is not None:
            try:
                bits.append(f"{float(data['duration']):.1f} s".replace(".", ","))
            except (TypeError, ValueError):
                pass
        if ev.get("role") or data.get("role"):
            bits.append("rôle " + str(ev.get("role") or data.get("role")))
        item = data.get("item", res.get("item"))
        if item is not None and str(ev.get("event", "")).startswith("runner_item"):
            bits.append("élément : " + var_text(item)[:60])
        self.meta.setText("  ·  ".join(bits))
        self._reset()
        views = event_views(ev)
        for v in views:
            getattr(self, "_v_" + v)(ev, res)
        c = Card("Résultat complet (JSON)", open_=not views)
        c.action("Copier", lambda: self._copy(json.dumps(res, indent=2, ensure_ascii=False), "Résultat copié"))
        c.add(self._tree(res, "res", 360, "Rechercher dans le résultat"))
        self.cl.addWidget(c)
        rows = [("Événement", f"{ev.get('event', '')} (n° {ev.get('counter', '')})")]
        if data.get("task_path"):
            rows.append(("Fichier", data["task_path"]))
        if ev.get("play"):
            rows.append(("Play", ev["play"]))
        if data.get("start"):
            rows.append(("Début", fmt_time(data["start"], True)))
        if data.get("end"):
            rows.append(("Fin", fmt_time(data["end"], True)))
        c = Card("Infos techniques", open_=False)
        c.add(kv_grid(rows))
        self.cl.addWidget(c)
        self._end()

    def _v_error(self, ev, res):
        st = ev.get("_state") or event_state(ev)
        title = {"unreachable": "VM injoignable", "ignored": "Erreur ignorée (ignore_errors)"}.get(st, "Erreur")
        c = Card(title, accent=ANSI_COLORS["red"] if st != "ignored" else ANSI_COLORS["magenta"])
        msg = failure_reason(ev)
        full = var_text(res.get("msg")) if res.get("msg") else msg
        lab = plain_label(full or msg, "bad", True)
        lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        f = lab.font()
        f.setPixelSize(14)
        lab.setFont(f)
        c.add(lab)
        if "rc" in res:
            c.add(kv_grid([("Code retour", str(res.get("rc")))]))
        err = res.get("stderr") or "\n".join(str(x) for x in res.get("stderr_lines") or []) or res.get("module_stderr")
        if err:
            c.add(plain_label("Erreurs (stderr)", "propKey"))
            c.add(text_block(str(err), "err"))
        if st == "unreachable":
            c.add(_hint("La VM n'a pas répondu en SSH (éteinte, réseau, clé ou compte refusés). Les tâches suivantes "
                        "n'ont pas été jouées sur elle."))
        c.action("Copier", lambda: self._copy(full or msg, "Message copié"))
        self.cl.addWidget(c)

    def _v_facts(self, ev, res):
        facts = res.get("ansible_facts") or {}
        rows, disks = facts_card(facts)
        c = Card("Fiche du serveur")
        c.add(kv_grid(rows))
        if disks:
            t = QTreeWidget()
            t.setObjectName("vars")
            t.setRootIsDecorated(False)
            t.setHeaderLabels(["Disque", "Taille", "Libre", "Occupé"])
            for mnt, total, free, pct in disks:
                it = QTreeWidgetItem([mnt, total, free, "" if pct is None else f"{pct} %"])
                if pct is not None and pct >= 90:
                    it.setForeground(3, QColor(ANSI_COLORS["red"]))
                elif pct is not None and pct >= 80:
                    it.setForeground(3, QColor(ANSI_COLORS["yellow"]))
                t.addTopLevelItem(it)
            t.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            row_height(t)
            t.setFixedHeight(32 + 24 * len(disks))
            c.add(t)
        self.cl.addWidget(c)
        pf = plain_facts(facts)
        c = Card(f"Tous les facts ({len(pf)})")
        c.action("Copier JSON", lambda: self._copy(json.dumps(facts, indent=2, ensure_ascii=False), "Facts copiés"))
        tree = JsonTree("Chercher un fact (ex. : ipv4, memory, mounts)", "ansible_facts")
        tree.set_data(facts)
        tree.tree.collapseAll()
        tree.setFixedHeight(420)
        c.add(tree)
        c.add(_hint("Clic droit sur une valeur : copier la valeur ou son chemin (à utiliser dans un playbook)."))
        self.cl.addWidget(c)

    def _v_setfact(self, ev, res):
        facts = res.get("ansible_facts") or {}
        c = Card(f"Variables définies ({len(facts)})")
        t = VarsTable()
        t.copied.connect(lambda _t: self.flash.emit("Valeur copiée dans le presse-papiers."))
        t.fill(facts)
        c.add(t)
        self.cl.addWidget(c)

    def _v_debug(self, ev, res):
        for name, value in debug_values(res):
            if name == "msg":
                c = Card("Message affiché (debug)")
            else:
                c = Card(f"Variable « {name} »")
                c.add(_hint("Valeur affichée par debug : souvent le contenu d'un register."))
            c.action("Copier", lambda v=value: self._copy(v if isinstance(v, str) else
                                                          json.dumps(v, indent=2, ensure_ascii=False), "Valeur copiée"))
            if isinstance(value, dict) and ("stdout" in value or "stdout_lines" in value or "rc" in value):
                rows = []
                if value.get("cmd"):
                    rows.append(("Commande", var_text(value.get("cmd"))))
                if "rc" in value:
                    rows.append(("Code retour", str(value.get("rc"))))
                if rows:
                    c.add(kv_grid(rows))
                out = value.get("stdout") or "\n".join(str(x) for x in value.get("stdout_lines") or [])
                if out:
                    c.add(plain_label("Sortie", "propKey"))
                    c.add(text_block(str(out)))
                err = value.get("stderr") or "\n".join(str(x) for x in value.get("stderr_lines") or [])
                if err:
                    c.add(plain_label("Erreurs (stderr)", "propKey"))
                    c.add(text_block(str(err), "err"))
                c.add(self._tree(value, json_path("", name), 240, "Rechercher dans la variable"))
            elif isinstance(value, (dict, list)):
                t = VarsTable(420)
                t.copied.connect(lambda _t: self.flash.emit("Valeur copiée dans le presse-papiers."))
                t.fill(value if isinstance(value, dict) else {f"[{i}]": x for i, x in enumerate(value)})
                c.add(t)
            else:
                c.add(text_block(var_text(value), "msg", 14, 12))
            self.cl.addWidget(c)

    def _v_command(self, ev, res):
        c = Card("Commande")
        rows = []
        if res.get("cmd"):
            rows.append(("Commande", var_text(res["cmd"])))
        if "rc" in res:
            rows.append(("Code retour", str(res.get("rc"))))
        if res.get("delta"):
            rows.append(("Durée", str(res["delta"])))
        if rows:
            c.add(kv_grid(rows))
        out = res.get("stdout") or "\n".join(str(x) for x in res.get("stdout_lines") or [])
        if out:
            c.add(plain_label("Sortie (stdout)", "propKey"))
            c.add(text_block(str(out)))
            c.action("Copier la sortie", lambda: self._copy(str(out), "Sortie copiée"))
        err = res.get("stderr") or "\n".join(str(x) for x in res.get("stderr_lines") or [])
        if err and "error" not in event_views(ev):
            c.add(plain_label("Erreurs (stderr)", "propKey"))
            c.add(text_block(str(err), "err"))
        if not rows and not out and not err:
            return
        self.cl.addWidget(c)

    def _v_diff(self, ev, res):
        text = diff_text(res.get("diff"))
        if not text:
            return
        c = Card("Avant / après")
        v = code_view(11)
        DiffHighlighter(v.document()).setParent(v)
        v.setPlainText(text)
        v.setFixedHeight(min(26, text.count("\n") + 2) * v.fontMetrics().lineSpacing() + 18)
        c.add(v)
        c.action("Copier", lambda: self._copy(text, "Différences copiées"))
        self.cl.addWidget(c)

    def _v_loop(self, ev, res):
        items = event_detail(ev)["items"]
        c = Card(f"Boucle ({plural(len(items), 'élément')})")
        t = QTreeWidget()
        t.setObjectName("vars")
        t.setRootIsDecorated(False)
        t.setHeaderLabels(["Élément", "État", "Message"])
        for it in items:
            row = QTreeWidgetItem([it["item"], it["state"], it["msg"]])
            row.setForeground(1, QColor(STATE_COLORS.get(it["state"], (C["text"],))[0]))
            row.setData(0, Qt.ItemDataRole.UserRole, it["res"])
            t.addTopLevelItem(row)
        t.resizeColumnToContents(0)
        row_height(t)
        t.setFixedHeight(min(260, 32 + 24 * len(items)))
        c.add(t)
        detail = self._tree({}, "res.results[n]", 220, "Rechercher dans cet élément")
        detail.hide()
        c.add(detail)

        def pick(cur, _prev):
            if cur is not None:
                detail.set_data(cur.data(0, Qt.ItemDataRole.UserRole) or {})
                detail.show()
        t.currentItemChanged.connect(pick)
        c.add(_hint("Clic sur un élément pour voir son résultat."))
        self.cl.addWidget(c)

    def _v_uri(self, ev, res):
        rows = []
        if res.get("url"):
            rows.append(("Adresse", str(res["url"])))
        if res.get("status") is not None:
            rows.append(("Statut HTTP", str(res["status"])))
        if res.get("msg"):
            rows.append(("Message", var_text(res["msg"])))
        if rows:
            c = Card("Appel HTTP")
            c.add(kv_grid(rows))
            self.cl.addWidget(c)

    def _v_message(self, ev, res):
        c = Card("Message")
        c.add(text_block(var_text(res.get("msg")), "msg", 10, 12))
        self.cl.addWidget(c)


class DetachedInspector(QDialog):
    """Détail d'une ligne dans sa propre fenêtre : pour garder une VM sous les yeux et en comparer une autre."""

    def __init__(self, parent, ev, title, font_size=12):
        super().__init__(parent)
        self.setWindowFlag(Qt.WindowType.Window, True)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.setWindowTitle(title)
        self.resize(560, 760)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.insp = Inspector(font_size, standalone=True)
        lay.addWidget(self.insp)
        self.insp.show_event(ev)


# ======================================================================================
# Onglet d'un job : en-tête, échecs, pastilles, Par VM, log cliquable, détail ; suivi en direct
# ======================================================================================

def vars_line(variables, n=6):
    safe = mask_vars(variables or {})
    parts = [f"{k}={var_text(v)}" for k, v in safe.items()]
    text = " · ".join(parts[:n]) + (f" · … (+{len(parts) - n})" if len(parts) > n else "")
    return text, "\n".join(parts)


class JobHeader(QFrame):
    """En-tête commun aux onglets job et workflow : état, nom, contexte, variables en étiquettes, actions."""

    vars_clicked = Signal()

    def __init__(self):
        super().__init__()
        self.setObjectName("jobHead")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 10, 8)
        lay.setSpacing(4)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.pill = plain_label("", "statusPill")
        set_status_pill(self.pill, "")
        self.title = plain_label("Chargement…", "jobTitle")
        self.title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.num = plain_label("", "sub")
        self.num.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        row.addWidget(self.pill)
        row.addWidget(self.title)
        row.addWidget(self.num)
        self.spin = Spinner(16, tip="Chargement du job…")
        row.addWidget(self.spin)
        row.addStretch(1)
        self.buttons = QHBoxLayout()
        self.buttons.setSpacing(2)
        row.addLayout(self.buttons)
        lay.addLayout(row)
        self.sub = plain_label("", "sub")
        self.sub.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(self.sub)
        self.chips_box = QWidget()
        self.chips = FlowLayout(6, 4)
        self.chips_box.setLayout(self.chips)
        lay.addWidget(self.chips_box)
        self._vars_key = None

    def add(self, widget):
        self.buttons.addWidget(widget)
        return widget

    def set_job(self, job, kind, win):
        set_status_pill(self.pill, job.get("status", ""))
        self.title.setText(job_template_name(job) or "")
        self.num.setText(f"{'Workflow' if kind == 'workflow' else 'Job'} {job.get('id')}")
        bits = []
        who = job_launcher(job)
        if who:
            bits.append("Lancé par " + win.who(who))
        if job.get("started") or job.get("created"):
            bits.append("le " + fmt_time(job.get("started") or job.get("created"), True))
        if job.get("elapsed"):
            bits.append("durée " + fmt_duration(job.get("elapsed")))
        sf = job.get("summary_fields") or {}
        if (sf.get("inventory") or {}).get("name"):
            bits.append("inventaire " + sf["inventory"]["name"])
        if job.get("limit"):
            lim = str(job["limit"])
            bits.append("limite " + (lim if len(lim) <= 60 else lim[:59] + "…"))
        if job.get("job_type") == "check":
            bits.append("À BLANC (check)")
        if job.get("diff_mode"):
            bits.append("avec diff")
        self.sub.setText("   ·   ".join(bits))
        key = job.get("extra_vars")
        if key == self._vars_key:
            return
        self._vars_key = key
        drop_layout_items(self.chips)
        variables = mask_vars(parse_vars(key))
        self.chips.addWidget(plain_label("Variables :", "sub"))
        if not variables:
            self.chips.addWidget(plain_label("aucune", "sub"))
        for k, v in list(variables.items())[:6]:
            t = var_text(v)
            t = t.split("\n", 1)[0]
            b = QPushButton(f"{k} = {t if len(t) <= 36 else t[:35] + '…'}")
            b.setObjectName("varChip")
            b.setToolTip(f"{k} = {var_text(v)[:1500]}\nClic : voir toutes les variables à droite")
            b.clicked.connect(self.vars_clicked.emit)
            self.chips.addWidget(b)
        if variables:
            more = QPushButton(f"Toutes les variables ({len(variables)}) ›")
            more.setObjectName("link")
            more.clicked.connect(self.vars_clicked.emit)
            self.chips.addWidget(more)


class JobTab(QWidget):
    kind = "job"

    def __init__(self, win, jid, follow=False, notify=False, goto=None):
        super().__init__()
        self.win = win
        self.client = win.client
        self.jid = int(jid)
        self.job = {}
        self.log = JobLog()
        self.summaries = []
        self.failed_events = None
        self.total_events = None
        self.host = None
        self.folded = set()
        self.notify = notify
        self.pending_goto = goto
        self.group_pos = {}
        self._busy = False
        self._ticks = 0
        st = win.config.settings
        self.hidden = set(st.get("hiddenStates") or []) & set(HOST_STATES)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.head = JobHeader()
        self._build_buttons()
        lay.addWidget(self.head)
        self.banner = QFrame()
        self.banner.setObjectName("banner")
        bl = QHBoxLayout(self.banner)
        bl.setContentsMargins(12, 6, 10, 6)
        bl.addWidget(plain_label("Exécution à blanc (check) : rien n'a été modifié sur les serveurs.", None), 1)
        real = QPushButton("Lancer pour de vrai avec les mêmes variables…")
        real.setObjectName("small")
        real.clicked.connect(lambda: self.win.launch_like(self, job_type="run"))
        bl.addWidget(real)
        self.banner.hide()
        lay.addWidget(self.banner)
        self.more = QFrame()
        self.more.setObjectName("bannerInfo")
        ml = QHBoxLayout(self.more)
        ml.setContentsMargins(12, 5, 10, 5)
        self.more_label = plain_label("", None)
        ml.addWidget(self.more_label, 1)
        self.more_btn = QPushButton("Charger la suite")
        self.more_btn.setObjectName("small")
        self.more_btn.clicked.connect(self.load_more)
        ml.addWidget(self.more_btn)
        self.more.hide()
        lay.addWidget(self.more)
        self.fails = FailuresBox("Échecs")
        self.fails.group_clicked.connect(self.goto_group)
        lay.addWidget(self.fails)
        self.tip = QFrame()
        self.tip.setObjectName("tip")
        tipl = QHBoxLayout(self.tip)
        tipl.setContentsMargins(12, 5, 10, 5)
        tipl.addWidget(plain_label("Astuce : clique sur une ligne verte, jaune ou rouge pour voir à droite ce que la "
                                   "tâche a renvoyé (facts, register, sortie…). La flèche à gauche d'une tâche la "
                                   "replie. F7 : échec suivant.", None, True), 1)
        ok_tip = QPushButton("Compris")
        ok_tip.setObjectName("small")
        ok_tip.clicked.connect(self._tip_seen)
        tipl.addWidget(ok_tip)
        self.tip.setVisible(bool(st.get("tipLog", True)))
        lay.addWidget(self.tip)
        bar, tl = tool_row()
        tl.addWidget(plain_label("Afficher :", "sub"))
        self.pills = StatePills(self.hidden)
        self.pills.changed.connect(self._pills_changed)
        tl.addWidget(self.pills)
        tl.addSpacing(10)
        self.byvm = QToolButton()
        self.byvm.setObjectName("toggle")
        self.byvm.setText("Par VM")
        self.byvm.setIcon(Glyphs.get("vm"))
        self.byvm.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.byvm.setCheckable(True)
        self.byvm.setToolTip("Découper la log par VM : liste des VM à gauche, log de la VM choisie seulement")
        self.byvm.setChecked(bool(st.get("byVm")))
        self.byvm.toggled.connect(self._byvm_toggled)
        tl.addWidget(self.byvm)
        tl.addStretch(1)
        self.find = QLineEdit()
        self.find.setPlaceholderText("Rechercher dans la log (⌘F)" if IS_MAC else "Rechercher dans la log (Ctrl+F)")
        self.find.setClearButtonEnabled(True)
        self.find.setMinimumWidth(140)
        self.find.setMaximumWidth(260)
        self.find.textChanged.connect(self._find_changed)
        self.find.returnPressed.connect(lambda: self._find_step(False))
        tl.addWidget(self.find, 1)
        self.find_count = plain_label("", "sub")
        tl.addWidget(self.find_count)
        tl.addWidget(tool_button("", "chevup", lambda: self._find_step(True), "Occurrence précédente (Maj+Entrée)"))
        tl.addWidget(tool_button("", "chevdown", lambda: self._find_step(False), "Occurrence suivante (Entrée)"))
        lay.addWidget(bar)
        self.split = QSplitter(Qt.Orientation.Horizontal)
        self.split.setChildrenCollapsible(False)
        self.vms = VmList()
        self.vms.host_selected.connect(self._host_selected)
        self.vms.relaunch_requested.connect(lambda vms: self.win.launch_like(self, limit=",".join(vms)))
        self.view = LogView(int(st.get("logFontSize") or 12))
        self.view.event_clicked.connect(self.show_event)
        self.view.header_clicked.connect(self.toggle_fold)
        self.detail = Inspector(int(st.get("logFontSize") or 12))
        self.detail.back_requested.connect(self.show_job_info)
        self.detail.step_requested.connect(self.step_vm)
        self.detail.detach_requested.connect(self.detach)
        self.detail.relaunch_requested.connect(lambda: self.win.launch_like(self))
        self.detail.vm_requested.connect(self.goto_vm_failure)
        self.detail.flash.connect(lambda t: self.win.flash(t, 4000))
        self.head.vars_clicked.connect(self.show_vars)
        self.labels = {}
        self.current_ev = None
        self.windows = []
        self.split.addWidget(self.vms)
        self.split.addWidget(self.view)
        self.split.addWidget(self.detail)
        self.split.setStretchFactor(1, 1)
        self.split.setSizes([300, 680, int(st.get("detailWidth") or 460)])
        self.split.splitterMoved.connect(lambda _p, _i: self._save_width())
        self.vms.setVisible(self.byvm.isChecked())
        lay.addWidget(self.split, 1)
        self.loading = plain_label("", "sub")
        for keys, slot in (("F7", lambda: self.next_failure(False)), ("Shift+F7", lambda: self.next_failure(True)),
                           ("Ctrl+F", lambda: (self.find.setFocus(), self.find.selectAll())),
                           ("Shift+Return", lambda: self._find_step(True)), ("Escape", self.show_job_info)):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            sc.activated.connect(slot)
        self.timer = QTimer(self)
        self.timer.setInterval(FOLLOW_EVERY_MS)
        self.timer.timeout.connect(self._tick)
        self.reload()

    # ---- boutons de l'en-tête
    def _build_buttons(self):
        h = self.head
        self.btn_relaunch = h.add(tool_button("Relancer", "restart", None, "Relancer ce job"))
        self.btn_relaunch.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        m = QMenu(self.btn_relaunch)
        self.act_all = m.addAction("Tout relancer…", lambda: self.win.relaunch(self, "all"))
        self.act_failed = m.addAction("Relancer sur les hôtes en échec…", lambda: self.win.relaunch(self, "failed"))
        m.addSeparator()
        self.act_vms = m.addAction("Relancer sur les VM cochées…",
                                   lambda: self.win.launch_like(self, limit=",".join(self.vms.checked())))
        m.addAction("Relancer avec ces variables, modifiées…", lambda: self.win.launch_like(self))
        m.aboutToShow.connect(self._relaunch_menu)
        style_menu(m)
        self.btn_relaunch.setMenu(m)
        self.btn_cancel = h.add(tool_button("Annuler", "stop", lambda: self.win.cancel_job(self),
                                            "Annuler ce job en cours"))
        self.btn_cancel.hide()
        h.add(tool_button("Ticket", "ticket", lambda: self.win.ticket(self), "Copier un résumé propre pour un ticket"))
        h.add(tool_button("Enregistrer", "save", self.save_log, "Enregistrer la log affichée (fichier .log)"))
        h.add(tool_button("Dans AAP", "external", lambda: self.win.open_url(self.client.ui_job_url(self.kind, self.jid)),
                          "Ouvrir ce job dans AAP (navigateur)"))
        h.add(tool_button("Actualiser", "refresh", self.reload, "Relire le job"))

    def _relaunch_menu(self):
        failed = any(s.get("failed") for s in self.summaries) or self.job.get("status") == "failed"
        self.act_failed.setEnabled(bool(failed) and self.job.get("status") not in RUNNING)
        n = len(self.vms.checked()) if self.byvm.isChecked() else 0
        self.act_vms.setEnabled(n > 0)
        self.act_vms.setText(f"Relancer sur {plural(n, 'VM cochée', 'VM cochées')}…" if n
                             else "Relancer sur les VM cochées… (case « Par VM »)")

    def tab_title(self):
        name = job_template_name(self.job) if self.job else ""
        return f"{self.jid} · {name}" if name else f"Job {self.jid}"

    # ---- chargement
    def reload(self):
        if self._busy:
            return
        self._busy = True
        self.win.flash(f"Chargement du job {self.jid}…", 30000)
        c, jid = self.client, self.jid

        def fetch():
            job = c.job("job", jid)
            total = {"n": None}

            def prog(_got, tot):
                total["n"] = tot
            evs = c.events(jid, limit=MAX_EVENTS_AUTO, progress=prog)
            sums = c.host_summaries(jid) if job.get("status") not in RUNNING else []
            failed = None
            if total["n"] and total["n"] > len(evs):
                failed = c.events(jid, failed=True)         # échecs au-delà de la partie chargée
            return job, evs, total["n"], sums, failed
        run_async(fetch, self._loaded, spinner=self.head.spin)

    def _loaded(self, res, err):
        self._busy = False
        if err:
            self.win.flash("")
            self.head.title.setText(f"Job {self.jid} : {err}")
            self.win.handle_error(err)
            return
        job, evs, total, sums, failed = res
        self.job, self.summaries, self.failed_events = job, sums, failed
        self.total_events = total
        self.log = JobLog()
        self.log.add(evs)
        self.head.set_job(job, self.kind, self.win)
        self.banner.setVisible(job.get("job_type") == "check")
        self.btn_cancel.setVisible(job.get("status") in RUNNING)
        self.win.retitle(self)
        self.render(keep=False)
        self._update_more()
        if self.detail.mode == "job" or self.current_ev is None:
            self.show_job_info()
        self._load_labels()
        self.win.flash(f"Job {self.jid} : {plural(len(evs), 'événement')} chargé(s).", 4000)
        if job.get("status") in RUNNING:
            self.timer.start()
            sb = self.view.verticalScrollBar()
            sb.setValue(sb.maximum())
        else:
            self.timer.stop()
        if self.pending_goto:
            counter, self.pending_goto = self.pending_goto, None
            QTimer.singleShot(0, lambda: self.goto_counter(counter))

    def _update_more(self):
        n = len(self.log.events)
        if self.total_events and self.total_events > n and self.job.get("status") not in RUNNING:
            rest = self.total_events - n
            self.more_label.setText(f"Log partielle : {fr_int(n)} événements sur {fr_int(self.total_events)} "
                                    "chargés. Les échecs ci-dessus portent sur tout le job.")
            self.more_btn.setText(f"Charger la suite ({plural(math.ceil(rest / PAGE_SIZE), 'requête')})")
            self.more.show()
        else:
            self.more.hide()

    def load_more(self, upto=None, then=None):
        if self._busy:
            return
        self._busy = True
        c, jid, after = self.client, self.jid, self.log.last_counter
        self.win.flash("Chargement de la suite de la log…", 30000)
        run_async(lambda: c.events(jid, after=after, upto=upto), lambda r, e: self._more_loaded(r, e, then),
                  spinner=self.head.spin)

    def _more_loaded(self, evs, err, then):
        self._busy = False
        if err:
            self.win.handle_error(err)
            return
        self.log.add(evs)
        self.render()
        self._update_more()
        self.win.flash(f"{plural(len(evs), 'événement')} de plus.", 4000)
        if then:
            then()

    # ---- suivi en direct : nouveaux événements toutes les 3 s, état du job toutes les 6 s, arrêt à la fin
    def _tick(self):
        if self._busy:
            return
        self._busy = True
        self._ticks += 1
        with_job = self._ticks % 2 == 0
        c, jid, after = self.client, self.jid, self.log.last_counter

        def fetch():
            evs = c.events(jid, after=after, limit=MAX_EVENTS_AUTO)
            job = c.job("job", jid) if with_job else None
            sums = None
            if job is not None and job.get("status") not in RUNNING:
                last = max([after] + [int(e.get("counter") or 0) for e in evs])
                evs += c.events(jid, after=last)
                sums = c.host_summaries(jid)
            return evs, job, sums
        run_async(fetch, self._ticked, quiet=True)          # suivi en direct : la pastille « En cours » suffit

    def _ticked(self, res, err):
        self._busy = False
        if err:
            self.timer.stop()
            self.win.handle_error(err)
            return
        evs, job, sums = res
        added = self.log.add(evs)
        if added and job is None and self.job.get("status") in ("pending", "waiting", "new"):
            self.job["status"] = "running"            # des événements arrivent : le job tourne
            set_status_pill(self.head.pill, "running")
        finished = False
        if job is not None:
            was = self.job.get("status")
            self.job = job
            self.head.set_job(job, self.kind, self.win)
            self.btn_cancel.setVisible(job.get("status") in RUNNING)
            if job.get("status") not in RUNNING:
                finished = True
                self.summaries = sums or []
                self.timer.stop()
                if was in RUNNING and self.notify:
                    self.win.notify_done(self.kind, self.job)
        if added or finished:
            self.render(follow=True)
            self.win.retitle(self)
            if self.detail.mode == "job" and (finished or job is not None):
                self.show_job_info()

    # ---- affichage
    def render(self, keep=True, follow=False):
        host = self.host if self.byvm.isChecked() else None
        lines, meta = self.log.render(self.hidden, host, self.folded)
        states = {ev["counter"]: ev["_state"] for ev in self.log.events}
        self.view.set_lines(lines, meta, states, keep_anchor=keep, follow=follow or self.job.get("status") in RUNNING,
                            folded=self.folded)
        self.pills.set_counts(self.log.state_counts(host if host else None))
        partial = bool(self.total_events) and self.total_events > len(self.log.events)
        src = self.failed_events if (self.failed_events is not None and partial) else self.log.events
        self.fails.set_groups(failure_groups(src))
        if self.byvm.isChecked():
            self._fill_vms()
        if self.find.text():
            self._find_changed(self.find.text())

    def _fill_vms(self):
        rows = []
        if self.summaries:
            for s in self.summaries:
                rows.append((s.get("host_name") or "", {k: s.get(k, 0) for k in SUMMARY_KEYS}, summary_state(s)))
        else:
            for h in self.log.hosts():
                c = self.log.state_counts(h)
                cc = {"ok": c["ok"], "changed": c["changed"], "failures": c["failed"], "dark": c["unreachable"],
                      "skipped": c["skipped"]}
                st = "unreachable" if cc["dark"] else "failed" if cc["failures"] else "changed" if cc["changed"] else "ok"
                rows.append((h, cc, st))
        orphans = any(not ev.get("host_name") and ev["_lines"] and ev["_state"] in ("warning", "other")
                      for ev in self.log.events)
        self.vms.set_hosts(rows, orphans, self.host)

    def _pills_changed(self):
        self.hidden = self.pills.hidden()
        self.win.config.settings["hiddenStates"] = sorted(self.hidden)
        self.win.save_settings()
        self.render()

    def _byvm_toggled(self, on):
        self.vms.setVisible(on)
        self.win.config.settings["byVm"] = bool(on)
        self.win.save_settings()
        self.render()

    def _host_selected(self, host):
        if host == self.host:
            return
        self.host = host
        self.render(keep=False)
        self.view.verticalScrollBar().setValue(0)

    def _save_width(self):
        sizes = self.split.sizes()
        if len(sizes) == 3 and sizes[2] > 0:
            self.win.config.settings["detailWidth"] = sizes[2]

    def show_event(self, counter):
        ev = self.log.by_counter.get(counter)
        if ev is None or ev["_state"] not in HOST_STATES:
            return
        self.view.select_event(counter)
        self.current_ev = ev
        sibs = self.log.siblings(ev)
        hosts = [e.get("host_name") for e in sibs]
        pos = (hosts.index(ev.get("host_name")), len(hosts)) if ev.get("host_name") in hosts else None
        self.detail.show_event(ev, pos)

    def show_job_info(self):
        if not self.job:
            return
        self.current_ev = None
        self.view.select_event(None)
        warns = [" ".join(t for t, _s in ev["_lines"]).strip() for ev in self.log.warnings()]
        self.detail.show_job(self.job, self.kind, {
            "who": self.win.who(job_launcher(self.job)), "variables": parse_vars(self.job.get("extra_vars")),
            "labels": self.labels, "summaries": self.summaries, "warnings": [w for w in warns if w]})

    def show_vars(self):
        self.show_job_info()
        self.detail.scroll_to_vars()

    def _load_labels(self):
        """Libellés des questions du questionnaire (une requête, gardée) pour présenter les variables."""
        tid = self.job.get("job_template")
        if self.labels or not tid:
            return

        def done(spec, err):
            if err or not spec:
                return
            self.labels = {q.get("variable"): q.get("question_name") or "" for q in spec if q.get("variable")}
            if self.detail.mode == "job":
                self.show_job_info()
        run_async(lambda: self.client.survey("job", tid), done)

    def step_vm(self, d):
        """VM précédente / suivante pour la même tâche."""
        ev = self.current_ev
        if ev is None:
            return
        sibs = self.log.siblings(ev)
        hosts = [e.get("host_name") for e in sibs]
        if ev.get("host_name") not in hosts or len(sibs) < 2:
            return
        new = sibs[(hosts.index(ev.get("host_name")) + d) % len(sibs)]
        target = new
        if not new["_lines"]:                      # fin de boucle sans texte : on montre la VM dans la log
            target = next((e for e in self.log.events if e.get("_tc") == new.get("_tc")
                           and e.get("host_name") == new.get("host_name") and e["_lines"]), new)
        if target["_state"] in self.hidden:
            self.pills.show_state(target["_state"])
        if self.byvm.isChecked() and self.host is not None and self.host != new.get("host_name"):
            self.host = new.get("host_name")
            self.render(keep=False)
            self.vms.select(self.host)
        self.view.goto_event(target["counter"])
        self.show_event(new["counter"])

    def detach(self):
        ev = self.current_ev
        if ev is None:
            return
        title = f"{ev.get('host_name') or ''} — {ev.get('task') or ''} — job {self.jid}"
        w = DetachedInspector(self.win, ev, title, int(self.win.config.settings.get("logFontSize") or 12))
        self.windows = [x for x in self.windows if x.isVisible()] + [w]
        w.show()

    def goto_vm_failure(self, host):
        ev = next((e for e in self.log.events if e.get("host_name") == host
                   and e["_state"] in ("failed", "unreachable")), None)
        if ev is None:
            for g in self.all_groups():
                if host in g["hosts"]:
                    idx = g["hosts"].index(host)
                    if idx < len(g["counters"]):
                        self.goto_counter(g["counters"][idx])
                        return
            self.win.flash(f"Aucun échec chargé pour {host}.", 4000)
            return
        self.goto_counter(ev["counter"])

    def _tip_seen(self):
        self.tip.hide()
        self.win.config.settings["tipLog"] = False
        self.win.save_settings()

    def toggle_fold(self, counter):
        if counter in self.folded:
            self.folded.discard(counter)
        else:
            self.folded.add(counter)
        self.render()
        i = self.view.line_of_header(counter)
        if i is not None:
            sb = self.view.verticalScrollBar()
            if not (sb.value() <= i < sb.value() + max(1, self.view.viewport().height() // max(1, self.view.fontMetrics().height()))):
                self.view.goto_line(i, center=False)

    def next_failure(self, backward=False):
        counter = self.view.next_failure(backward)
        if counter is None:
            self.win.flash("Aucun échec dans la log affichée.", 4000)
            return
        self.show_event(counter)

    def goto_counter(self, counter):
        """Affiche l'événement (en levant ce qui le cache : pastille, VM, repli), sinon le charge."""
        ev = self.log.by_counter.get(counter)
        if ev is None:
            if self.total_events and counter > self.log.last_counter:
                pages = math.ceil((counter - self.log.last_counter) / PAGE_SIZE)
                if confirm(self, APP_NAME, f"Cet échec est plus loin que la partie chargée de la log.\n\n"
                                           f"Charger la log jusqu'à lui ? (environ {plural(pages, 'requête')})",
                           ok="Charger"):
                    self.load_more(upto=counter, then=lambda: self.goto_counter(counter))
            return
        st = ev["_state"]
        if st in self.hidden:
            self.pills.show_state(st)
        if self.byvm.isChecked() and self.host is not None and (ev.get("host_name") or "") != self.host:
            self.host = ev.get("host_name") or None
            self.render(keep=False)
            self.vms.select(self.host)
        for f in list(self.folded):
            if f < counter:
                self.folded.discard(f)
                self.render()
        if self.view.goto_event(counter):
            self.show_event(counter)

    def goto_group(self, g):
        if not g or not g.get("counters"):
            return
        k = self.group_pos.get(id(g), -1) + 1
        k %= len(g["counters"])
        self.group_pos = {id(g): k}
        self.goto_counter(g["counters"][k])

    # ---- recherche dans la log
    def _find_changed(self, text):
        n = self.view.search(text)
        self.find_count.setText("" if not text else (f"{fr_int(n)}" if n < 5000 else "5 000+"))

    def _find_step(self, backward):
        if not self.view.matches and self.find.text():
            self._find_changed(self.find.text())
        i = self.view.search_step(backward)
        if i >= 0:
            self.find_count.setText(f"{i + 1} / {fr_int(len(self.view.matches))}")

    # ---- sorties
    def displayed_text(self):
        return self.view.toPlainText() + "\n"

    def save_log(self):
        path = save_text_dialog(self, f"job-{self.jid}.log", self.displayed_text())
        if path:
            self.win.flash(f"Enregistré : {short_path(path)}", 6000)

    def all_groups(self):
        src = self.failed_events if self.failed_events is not None else self.log.events
        return failure_groups(src)

    def closeEvent(self, ev):
        self.timer.stop()
        super().closeEvent(ev)


# ======================================================================================
# Onglet d'un workflow : étapes, échecs de tout le workflow
# ======================================================================================

class WorkflowTab(QWidget):
    kind = "workflow"

    def __init__(self, win, wid, follow=False, notify=False):
        super().__init__()
        self.win = win
        self.client = win.client
        self.jid = int(wid)
        self.job = {}
        self.nodes = []
        self.groups = []
        self.summaries = []
        self.notify = notify
        self._busy = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.head = JobHeader()
        h = self.head
        h.add(tool_button("Relancer", "restart", lambda: self.win.relaunch(self, "all"), "Relancer tout le workflow"))
        self.btn_cancel = h.add(tool_button("Annuler", "stop", lambda: self.win.cancel_job(self), "Annuler"))
        self.btn_cancel.hide()
        h.add(tool_button("Ticket", "ticket", lambda: self.win.ticket(self), "Copier pour le ticket"))
        h.add(tool_button("", "external", lambda: self.win.open_url(self.client.ui_job_url("workflow", self.jid)),
                          "Ouvrir ce workflow dans AAP (navigateur)"))
        h.add(tool_button("", "refresh", self.reload, "Actualiser"))
        lay.addWidget(h)
        self.fails = FailuresBox("Échecs de tout le workflow", "clic : ouvrir le job, à l'échec")
        self.fails.group_clicked.connect(self._goto_group)
        self.find_btn = QPushButton("Chercher les échecs des étapes")
        self.find_btn.setObjectName("small")
        self.find_btn.clicked.connect(self.find_failures)
        self.fails.extra.addWidget(self.find_btn)
        lay.addWidget(self.fails)
        bar, tl = tool_row()
        tl.addWidget(plain_label("Étapes du workflow : double-clic pour ouvrir le job", "sub"))
        tl.addStretch(1)
        lay.addWidget(bar)
        self.tree = QTreeWidget()
        self.tree.setObjectName("list")
        self.tree.setHeaderLabels(["Étape", "État", "Durée", "Job"])
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.itemDoubleClicked.connect(self._open_node)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        split.addWidget(self.tree)
        self.detail = Inspector(int(win.config.settings.get("logFontSize") or 12))
        self.detail.relaunch_requested.connect(lambda: self.win.launch_like(self))
        self.detail.flash.connect(lambda t: self.win.flash(t, 4000))
        split.addWidget(self.detail)
        split.setStretchFactor(0, 1)
        split.setSizes([800, 460])
        self.head.vars_clicked.connect(lambda: (self._info(), self.detail.scroll_to_vars()))
        self.labels = {}
        lay.addWidget(split, 1)
        self.timer = QTimer(self)
        self.timer.setInterval(FOLLOW_EVERY_MS * 2)
        self.timer.timeout.connect(lambda: self.reload(quiet=True))
        self.reload()

    def tab_title(self):
        name = job_template_name(self.job) if self.job else ""
        return f"{self.jid} · {name}" if name else f"Workflow {self.jid}"

    def reload(self, quiet=False):
        if self._busy:
            return
        self._busy = True
        c, wid = self.client, self.jid
        run_async(lambda: (c.job("workflow", wid), c.workflow_nodes(wid)), self._loaded,
                  spinner=None if quiet else self.head.spin, quiet=quiet)

    def _loaded(self, res, err):
        self._busy = False
        if err:
            self.timer.stop()
            self.head.title.setText(f"Workflow {self.jid} : {err}")
            self.win.handle_error(err)
            return
        was = self.job.get("status")
        self.job, self.nodes = res
        self.head.set_job(self.job, "workflow", self.win)
        self.btn_cancel.setVisible(self.job.get("status") in RUNNING)
        self.win.retitle(self)
        self._fill()
        self._info()
        if not self.labels and self.job.get("workflow_job_template"):
            def done(spec, err):
                if not err and spec:
                    self.labels = {q.get("variable"): q.get("question_name") or "" for q in spec if q.get("variable")}
                    self._info()
            wt = self.job["workflow_job_template"]
            run_async(lambda: self.client.survey("workflow", wt), done)
        failed_nodes = self._failed_nodes()
        self.find_btn.setVisible(bool(failed_nodes))
        self.find_btn.setText(f"Chercher les échecs des étapes ({plural(len(failed_nodes), 'requête')})")
        self.fails.set_groups(self.groups)
        if self.job.get("status") in RUNNING:
            if not self.timer.isActive():
                self.timer.start()
        else:
            self.timer.stop()
            if was in RUNNING and self.notify:
                self.win.notify_done("workflow", self.job)

    def _info(self):
        if self.job:
            self.detail.show_job(self.job, "workflow", {"who": self.win.who(job_launcher(self.job)),
                                                        "variables": parse_vars(self.job.get("extra_vars")),
                                                        "labels": self.labels})

    def _failed_nodes(self):
        out = []
        for n in self.nodes:
            j = (n.get("summary_fields") or {}).get("job") or {}
            if j.get("status") in ("failed", "error") and j.get("type", "job") == "job":
                out.append(j)
        return out

    def _fill(self):
        self.tree.clear()
        by_id = {n["id"]: n for n in self.nodes}
        children = set()
        for n in self.nodes:
            for k in ("success_nodes", "failure_nodes", "always_nodes"):
                children.update(n.get(k) or [])
        roots = [n for n in self.nodes if n["id"] not in children] or self.nodes[:1]
        seen = set()

        def add(parent, n, how):
            if n["id"] in seen:
                return
            seen.add(n["id"])
            sf = n.get("summary_fields") or {}
            tpl = (sf.get("unified_job_template") or {}).get("name") or "?"
            j = sf.get("job") or {}
            status = j.get("status") or ("non exécutée" if n.get("do_not_run") else "en attente")
            it = QTreeWidgetItem([f"{how}{tpl}", STATUS_LABEL.get(status, status),
                                  fmt_duration(j.get("elapsed")) if j.get("elapsed") else "",
                                  str(j.get("id") or "")])
            it.setIcon(0, Icons.get(JOB_ICON.get(status, "off")))
            it.setData(0, Qt.ItemDataRole.UserRole, j)
            (parent.addChild if isinstance(parent, QTreeWidgetItem) else self.tree.addTopLevelItem)(it)
            for k, label in (("success_nodes", "si réussi → "), ("failure_nodes", "si échec → "),
                             ("always_nodes", "toujours → ")):
                for cid in n.get(k) or []:
                    if cid in by_id:
                        add(it, by_id[cid], label)
        for r in roots:
            add(None, r, "")
        self.tree.expandAll()
        self.tree.resizeColumnToContents(1)

    def _open_node(self, item, _col):
        j = item.data(0, Qt.ItemDataRole.UserRole) or {}
        if j.get("id"):
            self.win.open_job("workflow" if str(j.get("type", "job")).startswith("workflow") else "job", j["id"])

    def find_failures(self):
        nodes = self._failed_nodes()
        if not nodes:
            return
        c = self.client
        self.win.flash("Recherche des échecs dans les étapes…", 30000)

        def fetch():
            evs = []
            for j in nodes:
                for ev in c.events(j["id"], failed=True):
                    ev = dict(ev, _job=j["id"], _job_name=j.get("name") or "")
                    evs.append(ev)
            return evs
        run_async(fetch, self._failures_loaded, spinner=self.head.spin)

    def _failures_loaded(self, evs, err):
        if err:
            self.win.handle_error(err)
            return
        self.groups = failure_groups(evs)
        self.fails.set_groups(self.groups)
        self.find_btn.hide()
        self.win.flash(f"{plural(len(self.groups), 'cause')} d'échec trouvée(s).", 5000)

    def _goto_group(self, g):
        if g and g.get("job"):
            self.win.open_job("job", g["job"], goto=g["counters"][0] if g.get("counters") else None)

    def all_groups(self):
        return self.groups

    def closeEvent(self, ev):
        self.timer.stop()
        super().closeEvent(ev)


# ======================================================================================
# Listes de jobs (accueil, résultats de recherche)
# ======================================================================================

SORT_ROLE = Qt.ItemDataRole.UserRole + 5
JOBREF_ROLE = Qt.ItemDataRole.UserRole + 6


class SortItem(QTreeWidgetItem):
    """Ligne triable : la colonne se trie sur SORT_ROLE s'il est donné (numéros, dates, durées)."""

    def __lt__(self, other):
        tw = self.treeWidget()
        col = tw.sortColumn() if tw is not None else 0
        a, b = self.data(col, SORT_ROLE), other.data(col, SORT_ROLE)
        if a is not None and b is not None:
            try:
                return a < b
            except TypeError:
                pass
        return self.text(col).casefold() < other.text(col).casefold()


def job_row(job, win, extra_cols=()):
    """Ligne d'une liste de jobs : état, n°, template, lancé par, début, durée, puis colonnes demandées."""
    st = job.get("status") or ""
    kind = job_kind(job)
    variables = parse_vars(job.get("extra_vars"))
    start = job.get("started") or job.get("created")
    cols = [STATUS_LABEL.get(st, st), str(job.get("id")), job_template_name(job), win.who(job_launcher(job)),
            fmt_time(start), fmt_duration(job.get("elapsed")) if job.get("elapsed") else ""]
    safe = mask_vars(variables)
    for name in extra_cols:
        ok, v = var_lookup(safe, name)
        cols.append(var_text(v) if ok else "")
    it = SortItem(cols)
    it.setIcon(0, Icons.get(JOB_ICON.get(st, "off")))
    it.setData(1, SORT_ROLE, int(job.get("id") or 0))
    it.setData(4, SORT_ROLE, (parse_ts(start) or now_utc()).timestamp())
    it.setData(5, SORT_ROLE, float(job.get("elapsed") or 0))
    it.setData(0, JOBREF_ROLE, (kind, int(job.get("id") or 0)))
    if kind == "workflow":
        it.setIcon(2, Icons.get("workflow"))
    short, full = vars_line(variables, 4)
    it.setToolTip(2, full or "Aucune variable d'entrée")
    return it


class JobList(QTreeWidget):
    def __init__(self, win, extra_cols=()):
        super().__init__()
        self.win = win
        self.setObjectName("list")
        self.setRootIsDecorated(False)
        self.setUniformRowHeights(True)
        self.setSortingEnabled(True)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.set_columns(extra_cols)
        self.itemDoubleClicked.connect(lambda it, _c: self._open(it))
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        sc = QShortcut(QKeySequence(Qt.Key.Key_Return), self)
        sc.setContext(Qt.ShortcutContext.WidgetShortcut)
        sc.activated.connect(lambda: self.currentItem() and self._open(self.currentItem()))

    def set_columns(self, extra_cols, extra_label="Variables d'entrée"):
        self.extra_cols = list(extra_cols)
        labels = ["État", "N°", "Template", "Lancé par", "Début", "Durée"] + (self.extra_cols or [extra_label])
        self.setColumnCount(len(labels))
        self.setHeaderLabels(labels)
        hdr = self.header()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        for i, w in enumerate((120, 70, 260, 140, 110, 90)):
            self.setColumnWidth(i, w)

    def fill(self, jobs):
        self.setSortingEnabled(False)
        self.clear()
        for j in jobs:
            it = job_row(j, self.win, self.extra_cols)
            if not self.extra_cols:
                short, _full = vars_line(parse_vars(j.get("extra_vars")), 5)
                it.setText(6, short)
            else:
                for k in range(len(self.extra_cols)):
                    it.setForeground(6 + k, QColor(C["accent"]))
            self.addTopLevelItem(it)
        self.setSortingEnabled(True)
        self.sortItems(1, Qt.SortOrder.DescendingOrder)

    def _open(self, it):
        ref = it.data(0, JOBREF_ROLE)
        if ref:
            self.win.open_job(ref[0], ref[1])

    def _menu(self, pos):
        it = self.itemAt(pos)
        if it is None:
            return
        ref = it.data(0, JOBREF_ROLE)
        m = QMenu(self)
        m.addAction("Ouvrir", lambda: self._open(it))
        m.addAction(Glyphs.get("play"), "Relancer avec ces variables…",
                    lambda: self.win.launch_from_job(ref[0], ref[1]))
        m.addAction(Glyphs.get("copy"), "Copier les variables (JSON)",
                    lambda: self.win.copy_job_vars(ref[0], ref[1]))
        m.addAction(Glyphs.get("external"), "Ouvrir dans AAP",
                    lambda: self.win.open_url(self.win.client.ui_job_url(ref[0], ref[1])))
        popup(m, self.viewport().mapToGlobal(pos))


class HomeView(QWidget):
    """Accueil : actions principales, jobs en cours, mes derniers jobs (une seule requête)."""

    def __init__(self, win):
        super().__init__()
        self.win = win
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        top = QWidget()
        tl = QVBoxLayout(top)
        tl.setContentsMargins(20, 16, 20, 8)
        tl.setSpacing(10)
        row = QHBoxLayout()
        row.addWidget(plain_label("Accueil", "h1"))
        row.addSpacing(6)
        self.spin = Spinner(18, tip="Chargement de tes jobs…")
        row.addWidget(self.spin)
        row.addStretch(1)
        row.addWidget(tool_button("Actualiser", "refresh", self.load, "Relire mes jobs (1 requête)"))
        tl.addLayout(row)
        tiles = QHBoxLayout()
        tiles.setSpacing(10)
        for title, desc, icon, slot in (
                ("Rechercher des jobs", "par template et par variables d'entrée", "search", win.show_search),
                ("Lancer un template", "questionnaire en formulaire, à blanc d'abord", "play", win.pick_and_launch),
                ("Ouvrir un job", "par son numéro", "number", win.ask_job_number),
                ("Droits d'un utilisateur", "équipes, inventaires, templates", "user", win.show_users)):
            b = QPushButton(Glyphs.get(icon, C["accent"]), f"  {title}\n  {desc}")
            b.setObjectName("tile")
            b.setIconSize(QSize(22, 22))
            b.clicked.connect(lambda _c=False, s=slot: s())
            tiles.addWidget(b)
        tiles.addStretch(1)
        tl.addLayout(tiles)
        self.offline = QFrame()
        self.offline.setObjectName("tip")
        ol = QHBoxLayout(self.offline)
        ol.setContentsMargins(12, 8, 12, 8)
        ol.addWidget(plain_label("Tu n'es pas connecté à AAP. Connecte-toi, ou essaie l'outil en mode démonstration "
                                 "(données simulées).", None, True), 1)
        demo = QPushButton("Mode démonstration")
        demo.clicked.connect(win.start_demo)
        ol.addWidget(demo)
        b = QPushButton("Se connecter…")
        b.setDefault(True)
        b.clicked.connect(lambda: win.ask_login())
        ol.addWidget(b)
        tl.addWidget(self.offline)
        lay.addWidget(top)
        run_box = QWidget()
        rl = QVBoxLayout(run_box)
        rl.setContentsMargins(20, 4, 0, 0)
        rl.setSpacing(4)
        self.run_title = plain_label("En cours", "section")
        rl.addWidget(self.run_title)
        self.running = JobList(win)
        rl.addWidget(self.running)
        lay.addWidget(run_box)
        last_box = QWidget()
        ll = QVBoxLayout(last_box)
        ll.setContentsMargins(20, 4, 0, 0)
        ll.setSpacing(4)
        self.last_title = plain_label("Mes derniers jobs", "section")
        ll.addWidget(self.last_title)
        self.sub = plain_label("", "sub")
        ll.addWidget(self.sub)
        self.list = JobList(win)
        ll.addWidget(self.list, 1)
        lay.addWidget(last_box, 1)
        self.run_box = run_box
        for lst in (self.running, self.list):
            lst.setColumnHidden(3, True)            # « Lancé par » : c'est toujours toi ici

    def load(self):
        if not self.win.connected():
            self.offline.show()
            self.list.clear()
            self.running.clear()
            self.run_box.hide()
            self.sub.setText("")
            return
        self.offline.hide()
        self.sub.setText("Chargement…")
        run_async(lambda: self.win.client.my_jobs(50), self._loaded, spinner=self.spin)

    def _loaded(self, jobs, err):
        if err:
            self.sub.setText(f"Liste non chargée : {err}")
            self.win.handle_error(err)
            return
        running = [j for j in jobs if j.get("status") in RUNNING]
        done = [j for j in jobs if j.get("status") not in RUNNING]
        self.running.fill(running)
        self.run_box.setVisible(bool(running))
        self.run_title.setText(f"En cours ({len(running)})")
        self.running.setFixedHeight(min(5, max(1, len(running))) * 27 + 32)
        self.list.fill(done)
        failed = sum(1 for j in done if j.get("status") in ("failed", "error"))
        self.last_title.setText(f"Mes derniers jobs ({len(done)})")
        if not jobs:
            self.sub.setText("Aucun job lancé par toi pour l'instant. Lance un template ou cherche des jobs ci-dessus.")
        else:
            self.sub.setText("Les plus récents d'abord"
                             + (f" · {plural(failed, 'job en échec', 'jobs en échec')}" if failed else "")
                             + " · double-clic pour ouvrir · clic droit : relancer, copier les variables")


# ======================================================================================
# Recherche de jobs par variables d'entrée (filtrage sur le Mac : AAP ne sait pas le faire)
# ======================================================================================

TPL_ROLE = Qt.ItemDataRole.UserRole + 7
ANY_VAR = "(n'importe quelle variable)"


class CountCombo(QComboBox):
    """Liste modifiable à deux colonnes (valeur, nombre de jobs) : le champ ne reçoit que la valeur.
    En tapant, l'autocomplétion cherche dans toutes les valeurs connues (« contient »)."""

    picked = Signal(str)
    edited = Signal()

    def __init__(self, placeholder):
        super().__init__()
        self.setEditable(True)
        self.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.lineEdit().setPlaceholderText(placeholder)
        self.lineEdit().setClearButtonEnabled(True)
        self.items_model = QStandardItemModel(0, 2, self)
        view = QTreeView()
        view.setRootIsDecorated(False)
        view.setHeaderHidden(True)
        view.setUniformRowHeights(True)
        view.setAllColumnsShowFocus(True)
        view.setMinimumWidth(300)
        self.setModel(self.items_model)
        self.setView(view)
        self.setModelColumn(0)
        self.setMaxVisibleItems(18)
        self.activated.connect(self._activated)
        self.lineEdit().textEdited.connect(lambda _t: self.edited.emit())

    def _activated(self, i):
        if i >= 0:
            text = self.items_model.item(i, 0).text()
            QTimer.singleShot(0, lambda: (self.setEditText("" if text == ANY_VAR else text),
                                          self.picked.emit(text)))

    def set_items(self, items, all_values=None):
        """items : [(texte, nombre de jobs ou None)] ; all_values : toutes les valeurs pour l'autocomplétion."""
        cur = self.currentText()
        self.blockSignals(True)
        self.lineEdit().blockSignals(True)
        self.items_model.clear()
        self.items_model.setColumnCount(2)
        for text, n in items:
            a = QStandardItem(text)
            b = QStandardItem("" if n is None else plural(n, "job"))
            b.setForeground(QColor(C["text2"]))
            b.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if text == ANY_VAR:
                f = a.font()
                f.setItalic(True)
                a.setFont(f)
            self.items_model.appendRow([a, b])
        self.setCurrentIndex(-1)
        self.setEditText(cur)
        self.lineEdit().blockSignals(False)
        self.blockSignals(False)
        hdr = self.view().header()
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        values = [t for t in (all_values if all_values is not None else [t for t, _n in items]) if t != ANY_VAR]
        comp = QCompleter(values, self)
        comp.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        comp.setFilterMode(Qt.MatchFlag.MatchContains)
        comp.setMaxVisibleItems(16)
        try:
            comp.activated[str].connect(self.picked.emit)
        except (KeyError, TypeError, AttributeError):
            comp.activated.connect(lambda t: self.picked.emit(t) if isinstance(t, str) else None)
        self.setCompleter(comp)


class CriterionRow(QWidget):
    """Une condition : variable, « contient » ou « égal », valeur. Choisir une valeur dans la liste passe en « égal »
    (sinon « prod » trouverait aussi « preprod ») ; taper une valeur repasse en « contient »."""

    removed = Signal(object)
    submit = Signal()
    changed = Signal()

    def __init__(self, name="", value=""):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        self.name = CountCombo("variable (ex. : code_ap)")
        self.name.setMinimumWidth(210)
        self.name.setEditText(name)
        self.name.picked.connect(lambda _t: self.changed.emit())
        self.name.edited.connect(self.changed.emit)
        lay.addWidget(self.name)
        self.mode = QToolButton()
        self.mode.setObjectName("mode")
        self.mode.setCheckable(True)
        self.mode.setText("contient")
        self.mode.setToolTip("« contient » : la valeur contient le texte (prod trouve aussi preprod).\n"
                             "« égal » : la valeur est exactement ce texte (sans tenir compte des majuscules).\n"
                             "Choisir une valeur dans la liste passe en « égal ».")
        self.mode.toggled.connect(lambda on: (self.mode.setText("égal" if on else "contient"), self.changed.emit()))
        lay.addWidget(self.mode)
        self.value = CountCombo("valeur (choisis-la dans la liste ou tape un bout de texte)")
        self.value.setEditText(value)
        self.value.picked.connect(lambda _t: (self.mode.setChecked(True), self.changed.emit()))
        self.value.edited.connect(lambda: (self.mode.setChecked(False), self.changed.emit()))
        self.value.lineEdit().returnPressed.connect(self.submit.emit)
        lay.addWidget(self.value, 1)
        rm = tool_button("", "close", lambda: self.removed.emit(self), "Retirer ce critère")
        lay.addWidget(rm)

    def var_name(self):
        n = self.name.currentText().strip()
        return "" if n == ANY_VAR else n

    def criterion(self):
        return self.var_name(), self.value.currentText().strip(), "eq" if self.mode.isChecked() else "in"


class SearchView(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.cache = {}                 # (sorte, id template) -> {"since", "until", "jobs": {id: job}}
        self.checked = OrderedDict()    # (sorte, id) -> template
        self.survey_specs = {}          # (sorte, id) -> questionnaire (noms et choix proposés avant toute lecture)
        self.last = None
        self.live = QTimer(self)        # filtrage en direct sur les jobs déjà lus : aucune requête
        self.live.setSingleShot(True)
        self.live.setInterval(250)
        self.live.timeout.connect(self._live)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        lay.addWidget(split)
        # --- gauche : templates
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(10, 10, 6, 10)
        ll.setSpacing(6)
        trow = QHBoxLayout()
        trow.setSpacing(8)
        trow.addWidget(plain_label("1. Templates", "h2"))
        self.tspin = Spinner(16, tip="Chargement des templates…")
        trow.addWidget(self.tspin)
        trow.addStretch(1)
        ll.addLayout(trow)
        self.tfilter = ChipSearch("Mot du nom, puis Entrée (ex. : deploy)", "Ajouter un autre mot du nom…")
        self.tfilter.changed.connect(self._filter_templates)
        self.tfilter.down.connect(self._focus_list)
        ll.addWidget(self.tfilter)
        self.tlist = QListWidget()
        self.tlist.setObjectName("tpls")
        self.tlist.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tlist.itemSelectionChanged.connect(self._sel_changed)
        self.tlist.itemDoubleClicked.connect(lambda _it: self.search())
        self.tlist.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tlist.customContextMenuRequested.connect(self._tpl_menu)
        sc = QShortcut(QKeySequence(Qt.Key.Key_Return), self.tlist)
        sc.setContext(Qt.ShortcutContext.WidgetShortcut)
        sc.activated.connect(self.search)
        ll.addWidget(self.tlist, 1)
        self.tcount = plain_label("", "sub", True)
        ll.addWidget(self.tcount)
        self.sel_box = QFrame()
        self.sel_box.setObjectName("selBox")
        sl = QVBoxLayout(self.sel_box)
        sl.setContentsMargins(0, 6, 0, 0)
        sl.setSpacing(4)
        srow = QHBoxLayout()
        self.sel_title = plain_label("Templates choisis", "sub")
        srow.addWidget(self.sel_title, 1)
        none = QPushButton("Aucun")
        none.setObjectName("link")
        none.setToolTip("Retirer tous les templates choisis")
        none.clicked.connect(self.tlist.clearSelection)
        srow.addWidget(none)
        sl.addLayout(srow)
        self.chips_box = QWidget()
        self.chips = FlowLayout(6, 4)
        self.chips_box.setLayout(self.chips)
        sl.addWidget(self.chips_box)
        self.sel_box.hide()
        ll.addWidget(self.sel_box)
        self.sv_timer = QTimer(self)              # questionnaires lus une fois la sélection posée (flèches…)
        self.sv_timer.setSingleShot(True)
        self.sv_timer.setInterval(400)
        self.sv_timer.timeout.connect(self._load_surveys)
        left.setMinimumWidth(270)
        split.addWidget(left)
        # --- droite : critères et résultats
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)
        crit = QFrame()
        crit.setObjectName("criteria")
        cl = QVBoxLayout(crit)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(6)
        cl.addWidget(plain_label("2. Critères (tous doivent correspondre)", "h2"))
        self.rows_lay = QVBoxLayout()
        self.rows_lay.setSpacing(4)
        cl.addLayout(self.rows_lay)
        add = QPushButton("+ Ajouter une variable")
        add.setObjectName("link")
        add.clicked.connect(lambda: self.add_row())
        al = QHBoxLayout()
        al.addWidget(add)
        al.addStretch(1)
        cl.addLayout(al)
        self.sugg = plain_label("", "hint", True)
        cl.addWidget(self.sugg)
        other = QHBoxLayout()
        other.setSpacing(6)
        other.addWidget(plain_label("Lancé par contient", None))
        self.who = QLineEdit()
        self.who.setPlaceholderText("identifiant (facultatif)")
        self.who.setClearButtonEnabled(True)
        other.addWidget(self.who, 1)
        other.addSpacing(10)
        other.addWidget(plain_label("Planification contient", None))
        self.sched = QLineEdit()
        self.sched.setPlaceholderText("nom de la planification (facultatif)")
        self.sched.setClearButtonEnabled(True)
        other.addWidget(self.sched, 1)
        cl.addLayout(other)
        go = QHBoxLayout()
        go.addWidget(plain_label("Sur les", None))
        self.days = QSpinBox()
        self.days.setRange(1, 365)
        self.days.setValue(int(win.config.settings.get("searchDays") or 7))
        go.addWidget(self.days)
        go.addWidget(plain_label("derniers jours", None))
        go.addSpacing(12)
        self.go = QPushButton(Glyphs.get("search", "#FFFFFF"), "Rechercher")
        self.go.setDefault(True)
        self.go.clicked.connect(self.search)
        go.addWidget(self.go)
        go.addStretch(1)
        cl.addLayout(go)
        rl.addWidget(crit)
        res_bar, rb = tool_row()
        self.rspin = Spinner(16, tip="Recherche en cours…")
        rb.addWidget(self.rspin)
        self.summary = plain_label("Choisis un ou plusieurs templates, puis les variables et leur valeur.", "sub")
        rb.addWidget(self.summary, 1)
        self.extend = QPushButton("Étendre à 30 jours…")
        self.extend.setObjectName("small")
        self.extend.clicked.connect(self._extend)
        self.extend.hide()
        rb.addWidget(self.extend)
        rl.addWidget(res_bar)
        self.results = JobList(win)
        rl.addWidget(self.results, 1)
        split.addWidget(right)
        split.setStretchFactor(1, 1)
        split.setSizes([320, 900])
        self.rows = []
        self.add_row()
        for w in (self.who, self.sched):
            w.returnPressed.connect(self.search)
            w.textEdited.connect(lambda _t: self.live.start())
        self.days.valueChanged.connect(lambda _v: self.live.start())
        self.loaded = False

    # ---- templates
    def load_templates(self, force=False):
        if not self.win.connected():
            return
        self.tcount.setText("Chargement des templates…")
        run_async(lambda: self.win.client.templates(force), self._templates_loaded, spinner=self.tspin)

    def _templates_loaded(self, tpls, err):
        if err:
            self.tcount.setText(f"Templates non chargés : {err}")
            self.win.handle_error(err)
            return
        self.loaded = True
        want = {tuple(x) for x in self.win.config.settings.get("lastTemplates") or [] if isinstance(x, list)}
        restoring = not self.checked                  # premier chargement : on reprend la dernière sélection
        keep = list(self.checked) if not restoring else [tuple(x) for x in
                                                          self.win.config.settings.get("lastTemplates") or []
                                                          if isinstance(x, list)]
        self.tlist.blockSignals(True)
        self.tlist.clear()
        for t in tpls:
            it = QListWidgetItem(Icons.get("workflow" if t["kind"] == "workflow" else "jobtpl"), t["name"])
            key = (t["kind"], t["id"])
            it.setData(TPL_ROLE, t)
            tip = [("Workflow" if t["kind"] == "workflow" else "Job template") + f" n° {t['id']}"]
            if t.get("inventory"):
                tip.append("Inventaire : " + t["inventory"])
            if t.get("description"):
                tip.append(t["description"])
            tip.append(f"Clic : choisir ce template · {CMD_KEY}clic : l'ajouter aux autres · double-clic : rechercher")
            it.setToolTip("\n".join(tip))
            self.tlist.addItem(it)
            if key in self.checked or (restoring and key in want):
                it.setSelected(True)
        self.tlist.blockSignals(False)
        self.checked = OrderedDict()
        self._sel_changed(order=keep)
        self._filter_templates()
        self.sv_timer.stop()
        self._load_surveys()

    def _filter_templates(self):
        terms = self.tfilter.terms()
        shown, first = 0, None
        for i in range(self.tlist.count()):
            it = self.tlist.item(i)
            ok = name_matches(it.text(), terms)
            it.setHidden(not ok)
            shown += ok
            if ok and first is None:
                first = it
        n = self.tlist.count()
        if not n:
            self.tcount.setText("")
        elif terms and not shown:
            self.tcount.setText(f"Aucun nom ne contient tous ces mots (sur {n} templates). Retire un mot.")
        else:
            self.tcount.setText((f"{shown} sur {n} templates" if terms else f"{n} templates")
                                + f" · clic : choisir · {CMD_KEY}clic : ajouter")

    def _focus_list(self):
        self.tlist.setFocus()
        cur = self.tlist.currentItem()
        if cur is None or cur.isHidden():
            for i in range(self.tlist.count()):
                if not self.tlist.item(i).isHidden():
                    self.tlist.setCurrentItem(self.tlist.item(i))
                    break

    def _sel_changed(self, order=None):
        """Sélection de la liste (clic, Cmd+clic, Maj+clic, flèches) : garde l'ordre dans lequel on a choisi."""
        sel = OrderedDict()
        for it in self.tlist.selectedItems():
            t = it.data(TPL_ROLE)
            if t:
                sel[(t["kind"], t["id"])] = t
        new = OrderedDict()
        for k in list(order or []) + list(self.checked):
            if k in sel and k not in new:
                new[k] = sel[k]
        for i in range(self.tlist.count()):
            t = self.tlist.item(i).data(TPL_ROLE)
            k = (t["kind"], t["id"]) if t else None
            if k in sel and k not in new:
                new[k] = sel[k]
        changed = list(new) != list(self.checked)
        self.checked = new
        self._refresh_chips()
        if changed:
            self.win.config.settings["lastTemplates"] = [list(k) for k in self.checked]
            self._suggest()
            self.sv_timer.start()

    def _unselect(self, key):
        for i in range(self.tlist.count()):
            it = self.tlist.item(i)
            t = it.data(TPL_ROLE)
            if t and (t["kind"], t["id"]) == key:
                it.setSelected(False)
                return
        self.checked.pop(key, None)
        self._refresh_chips()

    def _refresh_chips(self):
        drop_layout_items(self.chips)
        for key, t in self.checked.items():
            chip = QFrame()
            chip.setObjectName("selChip")
            cl = QHBoxLayout(chip)
            cl.setContentsMargins(4, 2, 2, 2)
            cl.setSpacing(3)
            ic = QLabel()
            ic.setPixmap(Icons.get("workflow" if key[0] == "workflow" else "jobtpl").pixmap(14, 14))
            cl.addWidget(ic)
            name = t["name"] if len(t["name"]) <= 34 else t["name"][:33] + "…"
            lab = plain_label(name, None)
            lab.setToolTip(t["name"])
            cl.addWidget(lab)
            x = tool_button("", "close", lambda k=key: self._unselect(k), "Retirer ce template")
            x.setIconSize(QSize(10, 10))
            cl.addWidget(x)
            self.chips.addWidget(chip)
        n = len(self.checked)
        self.sel_title.setText("Template choisi" if n == 1 else f"{n} templates choisis")
        self.sel_title.setToolTip("La recherche porte sur tous les templates choisis." if n > 1 else "")
        self.sel_box.setVisible(bool(n))

    def _tpl_menu(self, pos):
        it = self.tlist.itemAt(pos)
        if it is None:
            return
        t = it.data(TPL_ROLE)
        m = QMenu(self)
        m.addAction(Glyphs.get("play"), "Lancer…", lambda: self.win.open_launch(t))
        rtype = "workflow_job_template" if t["kind"] == "workflow" else "job_template"
        m.addAction(Glyphs.get("user"), "Qui a accès ?", lambda: self.win.who_has_access(rtype, t["id"], t["name"]))
        popup(m, self.tlist.viewport().mapToGlobal(pos))

    def _load_surveys(self):
        """Questionnaires des templates choisis (une requête par template, gardée) : noms et choix proposés."""
        todo = [(k, t) for k, t in self.checked.items() if k not in self.survey_specs and t.get("survey")]
        if not todo or not self.win.connected():
            self._live()
            return
        c = self.win.client

        def fetch():
            out = {}
            for k, t in todo:
                try:
                    out[k] = c.survey(t["kind"], t["id"])
                except AapError as exc:
                    if isinstance(exc, AuthError):
                        raise
                    out[k] = []
            return out
        run_async(fetch, self._surveys_loaded, spinner=self.tspin)

    def _surveys_loaded(self, res, err):
        if err:
            self.win.handle_error(err)
            return
        self.survey_specs.update(res)
        self._live()

    # ---- critères
    def add_row(self, name="", value=""):
        r = CriterionRow(name, value)
        r.removed.connect(self._remove_row)
        r.submit.connect(self.search)
        r.changed.connect(self.live.start)
        self.rows.append(r)
        self.rows_lay.addWidget(r)
        r.name.setFocus()
        self._suggest()
        return r

    def _remove_row(self, r):
        if r in self.rows:
            self.rows.remove(r)
            r.hide()
            r.deleteLater()
        if not self.rows:
            self.add_row()
        self.live.start()

    def criteria(self):
        return [c for c in (r.criterion() for r in self.rows) if c[0] or c[1]]

    def _since(self):
        return now_utc() - _dt.timedelta(days=self.days.value())

    def _covered(self):
        """Les jobs déjà lus couvrent-ils les templates choisis sur la période choisie ?"""
        since = self._since() + _dt.timedelta(minutes=5)
        return bool(self.checked) and all(k in self.cache and self.cache[k]["since"] <= since for k in self.checked)

    def _pool(self, with_people=True):
        """Jobs déjà lus des templates choisis, sur la période (et filtrés par « lancé par » / planification)."""
        since = self._since()
        who = self.who.text().strip().casefold()
        sched = self.sched.text().strip().casefold()
        out = []
        for key in self.checked:
            e = self.cache.get(key)
            if not e:
                continue
            for j in e["jobs"].values():
                created = parse_ts(j.get("created"))
                if created is None or created < since:
                    continue
                launcher = job_launcher(j)
                if with_people and who and (who not in self.win.who(launcher).casefold()
                                            and who not in launcher.casefold()):
                    continue
                if with_people and sched and sched not in job_schedule(j).casefold():
                    continue
                if "_vars" not in j:
                    j["_vars"] = parse_vars(j.get("extra_vars"))
                out.append(j)
        return out

    def _suggest(self):
        """Listes des noms et des valeurs : tirées des jobs déjà lus (avec leur nombre), sinon des questionnaires."""
        pool = self._pool()
        names = var_names_stats([j["_vars"] for j in pool])
        choices = {}
        survey_names = []
        for k in self.checked:
            for q in self.survey_specs.get(k) or []:
                v = q.get("variable")
                if not v or SECRET_KEY_RE.search(v) or q.get("type") == "password":
                    continue
                if v not in survey_names:
                    survey_names.append(v)
                if q.get("type") in ("multiplechoice", "multiselect"):
                    choices.setdefault(v, [])
                    for ch in survey_choices(q):
                        if ch not in choices[v]:
                            choices[v].append(ch)
        items = [(ANY_VAR, None)] + top_values(names, 500)
        items += [(n, None) for n in survey_names if n not in names]
        crit_rows = [(r, r.criterion()) for r in self.rows]
        for r, (name, _val, _mode) in crit_rows:
            r.name.set_items(items)
            others = [c for rr, c in crit_rows if rr is not r and (c[0] or c[1])]
            stats = {}
            if name:
                sub = [j["_vars"] for j in pool if not others or match_vars(j["_vars"], others)]
                stats = var_values_stats(sub, name)
            if stats:
                all_vals = [t for t, _n in top_values(stats, 100000)]
                r.value.set_items(top_values(stats, 50), all_vals)
            elif name and choices.get(name):
                r.value.set_items([(c, None) for c in choices[name]])
            else:
                r.value.set_items([])
        for field, values in ((self.who, {self.win.who(job_launcher(j)) for j in pool if job_launcher(j)}),
                              (self.sched, {job_schedule(j) for j in pool if job_schedule(j)})):
            comp = QCompleter(sorted(values, key=str.casefold), field)
            comp.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
            comp.setFilterMode(Qt.MatchFlag.MatchContains)
            field.setCompleter(comp)
        if pool:
            self.sugg.setText(f"Listes tirées des {fr_int(len(pool))} jobs déjà lus (ces templates, ces jours-ci) : "
                              "une valeur absente peut exister plus tôt ou ailleurs.")
        elif self.checked:
            self.sugg.setText("Astuce : lance une première recherche sans critère ; ensuite chaque champ propose les "
                              "variables et les valeurs trouvées, avec leur nombre de jobs.")
        else:
            self.sugg.setText("")

    def _live(self):
        """Après chaque changement : listes mises à jour et, si les jobs sont déjà lus, résultats en direct."""
        self._suggest()
        if self._covered():
            self._show(self._since(), live=True)
        elif self.checked and self.cache:
            self.summary.setText("Période ou templates non encore lus : clique sur « Rechercher » (le coût est "
                                 "annoncé avant toute lecture).")

    # ---- recherche
    def _plan(self, since, now):
        """Plages encore à lire, par groupe de templates : [(sorte, [ids], début, fin ou None)]."""
        groups = OrderedDict()
        for (kind, tid) in self.checked:
            e = self.cache.get((kind, tid))
            ranges = []
            if e is None:
                ranges.append((since, None))
            else:
                if since < e["since"]:
                    ranges.append((since, e["since"]))
                if (now - e["until"]).total_seconds() > 120:
                    ranges.append((e["until"] - _dt.timedelta(minutes=1), None))
            for a, b in ranges:
                groups.setdefault((kind, a, b), []).append(tid)
        return [(k[0], ids, k[1], k[2]) for k, ids in groups.items()]

    def search(self):
        if not self.win.connected():
            self.win.ask_login()
            return
        if not self.checked:
            inform(self, "Choisis au moins un template à gauche : clic dans la liste (tape des mots du nom puis "
                         "Entrée pour la réduire).")
            return
        days = self.days.value()
        self.win.config.settings["searchDays"] = days
        self.win.save_settings()
        now = now_utc()
        since = now - _dt.timedelta(days=days)
        plan = self._plan(since, now)
        if not plan:
            self._show(since)
            return
        c = self.win.client
        self.summary.setText("Comptage des jobs à lire…")
        self.go.setEnabled(False)
        run_async(lambda: [c.search_count(kind, ids, a, b) for kind, ids, a, b in plan],
                  lambda counts, err: self._counted(plan, since, now, days, counts, err), spinner=self.rspin)

    def _counted(self, plan, since, now, days, counts, err):
        self.go.setEnabled(True)
        if err:
            self.summary.setText(f"Recherche impossible : {err}")
            self.win.handle_error(err)
            return
        total = sum(counts)
        pages = sum(math.ceil(n / PAGE_SIZE) for n in counts)
        if pages > MAX_SEARCH_REQUESTS:
            inform(self, f"Sur {plural(days, 'jour')}, il y a {fr_int(total)} jobs à lire, soit "
                         f"{plural(pages, 'requête')} : c'est trop pour AAP (limite de l'outil : "
                         f"{MAX_SEARCH_REQUESTS}).\n\nRéduis le nombre de jours ou de templates.")
            self.summary.setText("Recherche annulée : période trop large.")
            return
        if total:
            cached = sum(len(self.cache[k]["jobs"]) for k in self.cache if k in self.checked)
            extra = f"\n({fr_int(cached)} jobs déjà lus restent en mémoire.)" if cached else ""
            if not confirm(self, APP_NAME, f"Chercher sur {'le dernier jour' if days == 1 else f'les {days} derniers jours'} ?"
                                           f"\n\n{fr_int(total)} jobs à lire, {plural(pages, 'requête')}.{extra}",
                           ok="Chercher"):
                self.summary.setText("Recherche annulée.")
                return
        todo = [(p, n) for p, n in zip(plan, counts) if n]
        c = self.win.client
        self.go.setEnabled(False)

        def fetch():
            out = []
            done = [0]
            for (kind, ids, a, b), _n in todo:
                def prog(got, _tot, base=done[0]):
                    self.win.flash_async(f"Lecture des jobs : {fr_int(base + got)} / {fr_int(total)}")
                jobs = c.search_fetch(kind, ids, a, b, prog)
                done[0] += len(jobs)
                out.append((kind, jobs))
            return out
        self.summary.setText(f"Lecture de {fr_int(total)} jobs…")
        run_async(fetch, lambda res, e: self._fetched(plan, since, now, res, e), spinner=self.rspin)

    def _fetched(self, plan, since, now, res, err):
        self.go.setEnabled(True)
        if err:
            self.summary.setText(f"Recherche interrompue : {err}")
            self.win.handle_error(err)
            return
        for kind, ids, a, b in plan:
            for tid in ids:
                e = self.cache.setdefault((kind, tid), {"since": a, "until": now, "jobs": {}})
                e["since"] = min(e["since"], a)
                if b is None:
                    e["until"] = now
        key_of = {"job": "job_template", "workflow": "workflow_job_template"}
        for kind, jobs in res:
            for j in jobs:
                tid = j.get(key_of[kind])
                e = self.cache.get((kind, tid))
                if e is not None:
                    j["_vars"] = parse_vars(j.get("extra_vars"))
                    e["jobs"][j["id"]] = j
        self.win.flash("")
        self._show(since)
        self._suggest()

    def _show(self, since, live=False):
        crit = self.criteria()
        pool = self._pool()
        read = len(self._pool(with_people=False))
        jobs = [j for j in pool if match_vars(j["_vars"], crit)]
        cols = []
        for n, _v, _m in crit:
            if n and n not in cols:
                cols.append(n)
        self.results.set_columns(cols)
        self.results.fill(jobs)
        days = self.days.value()
        self.summary.setText(f"{plural(len(jobs), 'job trouvé', 'jobs trouvés')} sur {fr_int(read)} lu(s) "
                             f"({'dernier jour' if days == 1 else f'{days} derniers jours'})"
                             + (" · filtre en direct, sans requête" if live else "")
                             + (" · double-clic pour ouvrir" if jobs else ""))
        self.extend.setVisible(days < 30 and len(jobs) < 3)
        self.extend.setText("Étendre à 30 jours…")

    def _extend(self):
        self.days.setValue(30)
        self.search()


# ======================================================================================
# Lancement : questionnaire en vrai formulaire, à blanc d'abord, récapitulatif avant envoi
# ======================================================================================

class LaunchDialog(QDialog):
    def __init__(self, win, tpl, prefill=None, limit=None, job_type=None, diff=None, origin=None):
        super().__init__(win)
        self.win = win
        self.client = win.client
        self.tpl = tpl
        self.prefill = dict(prefill or {})
        self.pre_limit = limit
        self.pre_type = job_type
        self.pre_diff = diff
        self.origin = origin
        self.info = {}
        self.spec = []
        self.fields = []
        self.recent = []
        self.result_job = None
        self.setWindowTitle(f"Lancer : {tpl['name']}")
        self.setMinimumWidth(640)
        self.setMinimumHeight(460)
        self.resize(700, 640)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 12)
        t = plain_label(f"Lancer « {tpl['name']} »", "h2", True)
        lay.addWidget(t)
        sub = [("Workflow" if tpl["kind"] == "workflow" else "Job template") + f" n° {tpl['id']}"]
        if tpl.get("inventory"):
            sub.append("inventaire " + tpl["inventory"])
        if origin:
            sub.append(f"variables reprises du job {origin}")
        lay.addWidget(plain_label("  ·  ".join(sub), "sub"))
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        self.form = QFormLayout(body)
        self.form.setHorizontalSpacing(14)
        self.form.setVerticalSpacing(8)
        self.scroll.setWidget(body)
        lay.addWidget(self.scroll, 1)
        self.loading_row = QWidget()
        lr = QHBoxLayout(self.loading_row)
        lr.setContentsMargins(0, 0, 0, 0)
        lr.setSpacing(8)
        self.lspin = Spinner(16, delay=0, tip="Chargement du questionnaire…")
        lr.addWidget(self.lspin)
        self.loading = plain_label("Chargement du questionnaire…", "sub", True)
        lr.addWidget(self.loading, 1)
        self.form.addRow(self.loading_row)
        self.error = plain_label("", "bad", True)
        lay.addWidget(self.error)
        lay.addWidget(_hint("Les champs « mot de passe » restent vides : tu les tapes à chaque lancement, ils ne sont "
                            "jamais enregistrés. Rien ne part sans confirmation."))
        bb = QHBoxLayout()
        self.check_btn = QPushButton("À blanc d'abord (check + diff)…")
        self.check_btn.clicked.connect(lambda: self._go(check=True))
        self.check_btn.hide()
        bb.addWidget(self.check_btn)
        bb.addStretch(1)
        self.spin = Spinner(16, delay=0, tip="Envoi à AAP…")
        bb.addWidget(self.spin)
        cancel = QPushButton("Annuler")
        cancel.clicked.connect(self.reject)
        bb.addWidget(cancel)
        self.ok = QPushButton("Lancer…")
        self.ok.setDefault(True)
        self.ok.setEnabled(False)
        self.ok.clicked.connect(lambda: self._go(check=False))
        bb.addWidget(self.ok)
        lay.addLayout(bb)
        kind, tid = tpl["kind"], tpl["id"]
        c = self.client

        def fetch():
            info = c.launch_info(kind, tid)
            spec = c.survey(kind, tid) if info.get("survey_enabled") else []
            try:
                recent = c.recent_jobs_of(kind, tid)
            except AapError as exc:
                if isinstance(exc, AuthError):
                    raise
                recent = []
            return info, spec, recent
        run_async(fetch, self._loaded, spinner=self.lspin)

    def _loaded(self, res, err):
        if err:
            self.loading.setText(f"Questionnaire non chargé : {err}")
            self.win.handle_error(err)
            return
        self.info, self.spec, self.recent = res
        self.loading_row.hide()
        seen = {}
        for j in self.recent:
            for k, v in parse_vars(j.get("extra_vars")).items():
                if SECRET_KEY_RE.search(str(k)) or v in (None, "", "$encrypted$") or isinstance(v, (dict, list)):
                    continue
                lst = seen.setdefault(k, [])
                if str(v) not in lst:
                    lst.append(str(v))
        for q in self.spec:
            self._add_question(q, seen.get(q.get("variable"), []))
        info = self.info
        if info.get("ask_limit_on_launch"):
            self.limit = QLineEdit(self.pre_limit if self.pre_limit is not None else "")
            self.limit.setPlaceholderText("hôtes ou groupes, séparés par des virgules (vide : tout l'inventaire)")
            self.form.addRow(plain_label("Limite", None), self.limit)
            inv = (info.get("defaults") or {}).get("inventory") or {}
            if inv.get("id"):
                run_async(lambda: self.client.inventory_names(inv["id"]), self._inv_loaded)
        else:
            self.limit = None
            if self.pre_limit:
                self.error.setText("Ce template n'autorise pas de choisir la limite au lancement : impossible de le "
                                   "relancer sur des VM choisies (seulement « Tout relancer » ou « Relancer sur les "
                                   "hôtes en échec »).")
        self.mode_check = None
        if info.get("ask_job_type_on_launch"):
            box = QWidget()
            bl = QHBoxLayout(box)
            bl.setContentsMargins(0, 0, 0, 0)
            self.mode_run = QRadioButton("Pour de vrai (run)")
            self.mode_check = QRadioButton("À blanc (check)")
            (self.mode_check if self.pre_type == "check" else self.mode_run).setChecked(True)
            bl.addWidget(self.mode_run)
            bl.addWidget(self.mode_check)
            bl.addStretch(1)
            self.form.addRow(plain_label("Mode", None), box)
        self.diff = None
        if info.get("ask_diff_mode_on_launch"):
            self.diff = QCheckBox("Afficher les différences (diff) dans la log")
            self.diff.setChecked(bool(self.pre_diff))
            self.form.addRow(plain_label("", None), self.diff)
        self.more_vars = None
        if info.get("ask_variables_on_launch"):
            self.more_vars = QPlainTextEdit()
            self.more_vars.setPlaceholderText('Variables en plus, en JSON (ex. : {"debug": true})')
            self.more_vars.setFixedHeight(70)
            self.more_vars.setFont(mono_font("", 11))
            self.form.addRow(plain_label("Autres variables", None), self.more_vars)
        if not self.spec and not self.limit and self.mode_check is None:
            self.form.addRow(_hint("Ce template ne demande rien au lancement."))
        self.check_btn.setVisible(self.mode_check is not None and self.diff is not None)
        self.ok.setEnabled(True)

    def _inv_loaded(self, names, err):
        if err or not names or self.limit is None:
            return
        comp = QCompleter(names, self.limit)
        comp.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        comp.setFilterMode(Qt.MatchFlag.MatchContains)
        self.limit.setCompleter(comp)

    def _add_question(self, q, previous):
        t = q.get("type") or "text"
        var = q.get("variable") or ""
        label = (q.get("question_name") or var) + (" *" if q.get("required") else "")
        pre = self.prefill.get(var, None)
        if pre == "$encrypted$":
            pre = None
        default = q.get("default")
        if t == "textarea":
            w = QPlainTextEdit(var_text(pre) if pre is not None else survey_defaults_text(q))
            w.setFixedHeight(70)
            get = w.toPlainText
        elif t == "password":
            w = QLineEdit()
            w.setEchoMode(QLineEdit.EchoMode.Password)
            w.setPlaceholderText("à taper (jamais enregistré)")
            get = w.text
        elif t == "multiplechoice":
            w = QComboBox()
            choices = survey_choices(q)
            if not q.get("required"):
                w.addItem("")
            w.addItems(choices)
            val = str(pre) if pre is not None else str(default or "")
            if val in choices:
                w.setCurrentText(val)
            get = w.currentText
        elif t == "multiselect":
            w = QListWidget()
            w.setObjectName("tpls")
            choices = survey_choices(q)
            chosen = pre if isinstance(pre, list) else ([pre] if pre else
                                                        (default if isinstance(default, list) else
                                                         [x for x in str(default or "").split("\n") if x]))
            for ch in choices:
                it = QListWidgetItem(ch)
                it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                it.setCheckState(Qt.CheckState.Checked if ch in chosen else Qt.CheckState.Unchecked)
                w.addItem(it)
            w.setFixedHeight(min(6, max(2, len(choices))) * 26 + 4)

            def get(w=w):
                return [w.item(i).text() for i in range(w.count()) if w.item(i).checkState() == Qt.CheckState.Checked]
        else:
            w = QLineEdit(var_text(pre) if pre is not None else survey_defaults_text(q))
            if t in ("integer", "float"):
                w.setPlaceholderText(("nombre entier" if t == "integer" else "nombre")
                                     + (f" entre {q.get('min')} et {q.get('max')}" if q.get("max") else ""))
            if previous and t == "text":
                comp = QCompleter(previous[:60], w)
                comp.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
                comp.setFilterMode(Qt.MatchFlag.MatchContains)
                w.setCompleter(comp)
                w.setToolTip("Valeurs déjà utilisées proposées en tapant : " + ", ".join(previous[:12]))
            get = w.text
        lab = plain_label(label, None)
        if q.get("question_description"):
            lab.setToolTip(q["question_description"])
            w.setToolTip((w.toolTip() + "\n" if w.toolTip() else "") + q["question_description"])
        self.form.addRow(lab, w)
        self.fields.append((q, w, get))

    def _collect(self):
        variables, errors = {}, []
        for q, _w, get in self.fields:
            raw = get()
            if isinstance(raw, str):
                raw = raw.strip() if q.get("type") not in ("textarea", "password") else raw
            msg = survey_check(q, raw)
            if msg:
                errors.append(msg)
                continue
            if raw in ("", None, []):
                continue
            try:
                variables[q["variable"]] = survey_value(q, raw)
            except (TypeError, ValueError):
                errors.append(f"« {q.get('question_name') or q['variable']} » : valeur illisible.")
        if self.more_vars is not None and self.more_vars.toPlainText().strip():
            try:
                extra = json.loads(self.more_vars.toPlainText())
                if not isinstance(extra, dict):
                    raise ValueError
                for k, v in extra.items():
                    variables.setdefault(k, v)
            except ValueError:
                errors.append("« Autres variables » : JSON illisible (un objet { … } est attendu).")
        return variables, errors

    def _go(self, check=False):
        variables, errors = self._collect()
        if errors:
            self.error.setText("\n".join(errors))
            return
        self.error.setText("")
        payload = {"extra_vars": variables}
        limit = self.limit.text().strip() if self.limit is not None else ""
        if limit:
            payload["limit"] = limit
        job_type = "check" if check or (self.mode_check is not None and self.mode_check.isChecked()) else "run"
        if self.mode_check is not None:
            payload["job_type"] = job_type
        diff = check or (self.diff is not None and self.diff.isChecked())
        if self.diff is not None:
            payload["diff_mode"] = diff
        lines = [f"Lancer « {self.tpl['name']} » ?", ""]
        lines.append("Mode : " + ("à blanc (check)" if job_type == "check" else "pour de vrai")
                     + (", avec diff" if diff else ""))
        inv = ((self.info.get("defaults") or {}).get("inventory") or {}).get("name") or self.tpl.get("inventory")
        if inv:
            lines.append(f"Inventaire : {inv}")
        lines.append("Limite : " + (limit or "aucune (tout l'inventaire)"))
        if variables:
            lines += ["", "Variables :"]
            pw = {q["variable"] for q, _w, _g in self.fields if q.get("type") == "password"}
            for k, v in mask_vars(variables).items():
                lines.append(f"  {k} = {MASK if k in pw else var_text(v)}")
        if not confirm(self, APP_NAME, "\n".join(lines), ok="Lancer"):
            return
        self.ok.setEnabled(False)
        self.check_btn.setEnabled(False)
        kind, tid = self.tpl["kind"], self.tpl["id"]
        run_async(lambda: self.client.launch(kind, tid, payload), self._launched, spinner=self.spin)

    def _launched(self, jid, err):
        self.ok.setEnabled(True)
        self.check_btn.setEnabled(True)
        if err:
            self.error.setText(f"AAP a refusé le lancement : {err}")
            self.win.handle_error(err)
            return
        self.result_job = jid
        self.accept()


# ======================================================================================
# Ticket, connexion, paramètres
# ======================================================================================

class TicketDialog(QDialog):
    def __init__(self, win, tab):
        super().__init__(win)
        self.win, self.tab = win, tab
        self.setWindowTitle("Copier pour le ticket")
        self.setMinimumSize(720, 520)
        lay = QVBoxLayout(self)
        row = QHBoxLayout()
        st = win.config.settings.setdefault("ticket", {})
        self.boxes = {}
        for key, label, default in TICKET_PARTS:
            b = QCheckBox(label)
            b.setChecked(bool(st.get(key, default)))
            b.toggled.connect(self._render)
            self.boxes[key] = b
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.text = code_view(12)
        lay.addWidget(self.text, 1)
        lay.addWidget(_hint("Texte brut : il se colle tel quel dans ServiceNow, Jira, un mail ou Teams. Les secrets "
                            "sont masqués. « Lancé par » est décoché par défaut (aucun nom de compte)."))
        bb = QHBoxLayout()
        bb.addStretch(1)
        close = QPushButton("Fermer")
        close.clicked.connect(self.reject)
        copy = QPushButton(Glyphs.get("copy", "#FFFFFF"), "Copier")
        copy.setDefault(True)
        copy.clicked.connect(self._copy)
        bb.addWidget(close)
        bb.addWidget(copy)
        lay.addLayout(bb)
        self._render()

    def parts(self):
        return {k: b.isChecked() for k, b in self.boxes.items()}

    def _render(self):
        t = self.tab
        txt = ticket_text(t.job, t.kind, parse_vars(t.job.get("extra_vars")), t.summaries, t.all_groups(),
                          self.parts(), self.win.client.ui_job_url(t.kind, t.jid), self.win.login_name())
        self.text.setPlainText(txt)

    def _copy(self):
        copy_text(self.text.toPlainText())
        self.win.config.settings["ticket"] = self.parts()
        self.win.save_settings()
        self.win.flash("Texte du ticket copié dans le presse-papiers.", 5000)
        self.accept()


class LoginDialog(QDialog):
    """Connexion à AAP. L'adresse est vérifiée (page publique /ping/) avant toute saisie de mot de passe ;
    elle n'est enregistrée qu'une fois que le serveur a répondu. Le mot de passe n'est jamais enregistré."""

    def __init__(self, win, message=""):
        super().__init__(win)
        self.win = win
        self.client = None
        self.probed = None             # adresse vérifiée
        self._probing = False
        self._busy = False
        self.setWindowTitle(APP_NAME)
        self.setMinimumWidth(600)
        st = win.config.settings
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 16)
        lay.addWidget(plain_label("Connexion à Ansible Automation Platform", "h2"))
        if message:
            m = plain_label(message, "bad", True)
            lay.addWidget(m)
        form = QFormLayout()
        form.setHorizontalSpacing(14)
        self.url = QComboBox()
        self.url.setEditable(True)
        self.url.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        urls = [u for u in st.get("urls") or [] if isinstance(u, str)]
        self.url.addItems(urls)
        self.url.setEditText(st.get("url") or "")
        self.url.lineEdit().setPlaceholderText("https://aap.exemple.fr")
        self.url.lineEdit().editingFinished.connect(self.probe)
        self.url.activated.connect(lambda _i: self.probe())
        form.addRow("Adresse", self.url)
        self.state = plain_label("Colle l'adresse de ton AAP (celle du navigateur convient, même avec /#/home).",
                                 "sub", True)
        form.addRow("", self.state)
        self.mode = QComboBox()
        self.mode.addItems(["Identifiant et mot de passe", "Jeton (après la migration en 2.5 / 2.6)"])
        self.mode.setCurrentIndex(1 if st.get("authMode") == "token" else 0)
        self.mode.currentIndexChanged.connect(self._mode)
        form.addRow("Connexion par", self.mode)
        self.login = QLineEdit(st.get("login") or "")
        self.login.setPlaceholderText("ton identifiant AAP")
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("tapé à chaque lancement, jamais enregistré")
        self.token = QLineEdit()
        self.token.setEchoMode(QLineEdit.EchoMode.Password)
        self.token.setPlaceholderText("jeton personnel créé dans AAP (jamais enregistré)")
        self.login_row = plain_label("Identifiant", None)
        self.pw_row = plain_label("Mot de passe", None)
        self.tok_row = plain_label("Jeton", None)
        form.addRow(self.login_row, self.login)
        form.addRow(self.pw_row, self.password)
        form.addRow(self.tok_row, self.token)
        lay.addLayout(form)
        self.error = plain_label("", "bad", True)
        lay.addWidget(self.error)
        lay.addWidget(_hint("Une seule tentative est envoyée par clic : si AAP refuse, tout s'arrête aussitôt (pas de "
                            "nouvel essai automatique), pour ne pas verrouiller ton compte."))
        bb = QHBoxLayout()
        demo = QPushButton("Mode démonstration")
        demo.setToolTip("Essayer l'outil avec des données simulées, sans se connecter")
        demo.clicked.connect(self._demo)
        bb.addWidget(demo)
        bb.addStretch(1)
        self.spin = Spinner(16, delay=100, tip="En attente de la réponse d'AAP…")
        bb.addWidget(self.spin)
        cancel = QPushButton("Annuler")
        cancel.clicked.connect(self.reject)
        bb.addWidget(cancel)
        self.go = QPushButton("Se connecter")
        self.go.setDefault(True)
        self.go.clicked.connect(self._connect)
        bb.addWidget(self.go)
        lay.addLayout(bb)
        self.demo_requested = False
        self._mode(self.mode.currentIndex())
        if self.url.currentText().strip():
            QTimer.singleShot(0, self.probe)
            (self.password if not self.login.text() == "" else self.login).setFocus()
        else:
            self.url.setFocus()

    def _mode(self, i):
        token = i == 1
        for w in (self.login_row, self.login, self.pw_row, self.password):
            w.setVisible(not token)
        for w in (self.tok_row, self.token):
            w.setVisible(token)

    def probe(self, then=None):
        url, err = normalize_base_url(self.url.currentText())
        if err:
            if self.url.currentText().strip():
                self.state.setText(err)
                self.state.setObjectName("bad")
                self.state.setStyleSheet("color: #C42B1C;")
            return
        if url == self.probed and self.client is not None:
            if then:
                then()
            return
        if self._probing:
            return
        self._probing = True
        self.state.setStyleSheet("")
        self.state.setText(f"Vérification de {url} …")
        client = AapClient(url)
        run_async(client.probe, lambda info, e: self._probed(client, url, info, e, then), spinner=self.spin)

    def _probed(self, client, url, info, err, then):
        self._probing = False
        if err:
            self.client, self.probed = None, None
            self.state.setStyleSheet("color: #C42B1C;")
            self.state.setText(str(err))
            return
        self.client, self.probed = client, url
        self.state.setStyleSheet("color: #0F7B0F;")
        self.state.setText(f"{info['label']} : adresse vérifiée ({url}).")
        if self.url.currentText().strip() != url:
            self.url.setEditText(url)
        st = self.win.config.settings
        st["url"] = url                               # enregistrée seulement après la réponse du serveur
        urls = [url] + [u for u in st.get("urls") or [] if u != url]
        st["urls"] = urls[:8]
        self.win.save_settings()
        if then:
            then()

    def _connect(self):
        if self._busy:
            return
        token = self.mode.currentIndex() == 1
        if token:
            secret = self.token.text().strip()
            if not secret:
                self.error.setText("Colle ton jeton personnel.")
                return
            auth = ("token", secret)
        else:
            login, pw = self.login.text().strip(), self.password.text()
            if not login or not pw:
                self.error.setText("Saisis ton identifiant et ton mot de passe.")
                return
            auth = ("basic", login, pw)
        self.error.setText("")
        self.probe(then=lambda: self._login(auth))

    def _login(self, auth):
        if self.client is None:
            return
        self._busy = True
        self.go.setEnabled(False)
        client = self.client
        run_async(lambda: client.login(auth), lambda me, e: self._logged(auth, me, e), spinner=self.spin)

    def _logged(self, auth, me, err):
        self._busy = False
        self.go.setEnabled(True)
        if err:
            self.password.clear()
            self.token.clear()
            if getattr(err, "auth", False):
                self.error.setText("AAP a refusé l'identifiant ou le mot de passe (ou le jeton). Une seule tentative a "
                                   "été envoyée. Vérifie-les avant de réessayer.")
            else:
                self.error.setText(str(err))
            return
        st = self.win.config.settings
        st["authMode"] = auth[0]
        if auth[0] == "basic":
            st["login"] = auth[1]
        self.win.save_settings()
        self.accept()

    def _demo(self):
        self.demo_requested = True
        self.accept()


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
        row = QHBoxLayout()
        self.ca = QLineEdit(self.s.get("caFile", ""))
        self.ca.setPlaceholderText("Certificat racine de l'entreprise (.pem), si le trousseau ne suffit pas")
        b = QPushButton("Parcourir…")
        b.clicked.connect(self._pick_ca)
        row.addWidget(QLabel("Certificat :"))
        row.addWidget(self.ca, 1)
        row.addWidget(b)
        nl.addLayout(row)
        row = QHBoxLayout()
        self.proxy_mode = QComboBox()
        self.proxy_mode.addItems(["Automatique (réglages du Mac)", "Aucun", "Adresse :"])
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
        nl.addWidget(_hint("Le programme ne contacte que l'adresse AAP saisie à la connexion (et le proxy s'il y en "
                           "a un). Toute autre destination est refusée par le verrou."))
        opened = hotes_autorises()
        info = QPlainTextEdit("\n".join(opened) if opened else "(aucune connexion pour l'instant)")
        info.setReadOnly(True)
        info.setFixedHeight(70)
        nl.addWidget(QLabel("Adresses contactées depuis le lancement :"))
        nl.addWidget(info)
        nl.addStretch(1)
        tabs.addTab(net, "Réseau")
        disp = QWidget()
        df = QFormLayout(disp)
        self.font_size = QSpinBox()
        self.font_size.setRange(9, 20)
        self.font_size.setValue(int(self.s.get("logFontSize") or 12))
        df.addRow("Taille du texte de la log", self.font_size)
        df.addRow("", _hint("S'applique aux onglets ouverts ensuite."))
        tabs.addTab(disp, "Affichage")
        bb = QDialogButtonBox()
        ok = bb.addButton("Enregistrer", QDialogButtonBox.ButtonRole.AcceptRole)
        ok.setDefault(True)
        bb.addButton("Annuler", QDialogButtonBox.ButtonRole.RejectRole)
        bb.accepted.connect(self._ok)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def _pick_ca(self):
        path, _f = QFileDialog.getOpenFileName(self, "Certificat racine", os.path.expanduser("~"),
                                               "Certificats (*.pem *.crt *.cer);;Tous les fichiers (*)")
        if path:
            self.ca.setText(path)

    def _ok(self):
        ca = self.ca.text().strip()
        if ca:
            if not os.path.isfile(os.path.expanduser(ca)):
                inform(self, f"Ce certificat n'est pas un fichier ordinaire, ou il n'existe pas :\n{ca}",
                       QMessageBox.Icon.Warning)
                return
            try:
                ssl.create_default_context().load_verify_locations(cafile=os.path.expanduser(ca))
            except (OSError, ssl.SSLError) as exc:
                inform(self, f"Ce certificat est illisible :\n{exc}", QMessageBox.Icon.Warning)
                return
        idx = self.proxy_mode.currentIndex()
        proxy = "auto" if idx == 0 else "none" if idx == 1 else (self.proxy_url.text().strip() or "auto")
        self.s.update(useMacCerts=self.mac.isChecked(), caFile=ca, proxy=proxy, logFontSize=self.font_size.value())
        self.accept()


class TemplatePicker(QDialog):
    """Choix d'un template à lancer : recherche par étiquettes (comme dans AAP), double-clic ou Entrée."""

    def __init__(self, parent, templates):
        super().__init__(parent)
        self.setWindowTitle("Lancer un template")
        self.setMinimumSize(520, 480)
        self.choice = None
        lay = QVBoxLayout(self)
        self.filter = ChipSearch("Mot du nom, puis Entrée (ex. : deploy)", "Ajouter un autre mot du nom…")
        lay.addWidget(self.filter)
        self.list = QListWidget()
        self.list.setObjectName("tpls")
        for t in templates:
            it = QListWidgetItem(Icons.get("workflow" if t["kind"] == "workflow" else "jobtpl"), t["name"])
            it.setData(TPL_ROLE, t)
            self.list.addItem(it)
        lay.addWidget(self.list, 1)
        self.count = plain_label("", "sub", True)
        lay.addWidget(self.count)
        self.filter.changed.connect(self._filter)
        self.filter.empty_return.connect(self._first)
        self.filter.down.connect(self.list.setFocus)
        self.list.itemDoubleClicked.connect(self._pick)
        sc = QShortcut(QKeySequence(Qt.Key.Key_Return), self.list)
        sc.setContext(Qt.ShortcutContext.WidgetShortcut)
        sc.activated.connect(lambda: self._pick(self.list.currentItem()))
        bb = QDialogButtonBox()
        ok = bb.addButton("Choisir", QDialogButtonBox.ButtonRole.AcceptRole)
        ok.setAutoDefault(False)
        bb.addButton("Annuler", QDialogButtonBox.ButtonRole.RejectRole)
        bb.accepted.connect(lambda: self._pick(self.list.currentItem()))
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self._filter()
        self.filter.setFocus()

    def _filter(self):
        terms = self.filter.terms()
        first, shown = None, 0
        for i in range(self.list.count()):
            it = self.list.item(i)
            ok = name_matches(it.text(), terms)
            it.setHidden(not ok)
            shown += ok
            if ok and first is None:
                first = it
        if first is not None:
            self.list.setCurrentItem(first)
        n = self.list.count()
        if terms and not shown:
            self.count.setText("Aucun nom ne contient tous ces mots. Retire un mot (× ou Retour arrière).")
        else:
            self.count.setText((f"{shown} sur {n} templates" if terms else f"{n} templates")
                               + " · Entrée : ajouter le mot · Entrée encore, ou double-clic : choisir")

    def _first(self):
        it = self.list.currentItem()
        if it is not None and not it.isHidden():
            self._pick(it)

    def _pick(self, it):
        if it is None or it.isHidden():
            return
        self.choice = it.data(TPL_ROLE)
        self.accept()


# ======================================================================================
# Droits d'un utilisateur (1.4) : onglet « Utilisateurs », « Qui a accès ? » — lecture seule
# ======================================================================================

ROWREF_ROLE = Qt.ItemDataRole.UserRole + 9
TYPE_ICON = {"job_template": "jobtpl", "workflow_job_template": "workflow", "inventory": "inventory"}
FILTERS = (("all", "Tous"), ("inventory", "Inventaires"), ("job_template", "Job templates"),
           ("workflow_job_template", "Workflows"))


def limited_view_text(me):
    """Avertissement quand le compte connecté ne voit pas tout : AAP filtre ce qu'il renvoie."""
    if (me or {}).get("is_superuser") or (me or {}).get("is_system_auditor"):
        return ""
    return ("Vue limitée à ce que ton compte peut voir dans AAP (tu n'es ni administrateur ni auditeur système) : "
            "des droits peuvent manquer.")


def tip_frame(name="infoTip"):
    box = QFrame()
    box.setObjectName(name)
    lay = QVBoxLayout(box)
    lay.setContentsMargins(10, 6, 10, 6)
    lay.setSpacing(2)
    lab = plain_label("", None, True)
    lay.addWidget(lab)
    box.label = lab
    box.hide()
    return box


def set_tip(box, text):
    box.label.setText(text)
    box.setVisible(bool(text))


class UsersView(QWidget):
    """Recherche d'un utilisateur ; ses organisations, ses équipes et ses droits effectifs avec leur origine."""

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.current = None             # utilisateur affiché (objet AAP)
        self.res = None                 # résultat de user_rights
        self._token = 0
        self.kind = "all"
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        lay.addWidget(split)
        # --- gauche : recherche
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(10, 10, 6, 10)
        ll.setSpacing(6)
        row = QHBoxLayout()
        row.addWidget(plain_label("Utilisateurs", "h2"))
        self.spin = Spinner(16, tip="Recherche dans AAP…")
        row.addWidget(self.spin)
        row.addStretch(1)
        ll.addLayout(row)
        self.query = QLineEdit()
        self.query.setPlaceholderText("Identifiant, nom ou e-mail, puis Entrée")
        self.query.setClearButtonEnabled(True)
        self.query.returnPressed.connect(self.search)
        ll.addWidget(self.query)
        self.found = QListWidget()
        self.found.setObjectName("tpls")
        self.found.currentItemChanged.connect(lambda it, _old: it is not None and self.show_user(it.data(ROWREF_ROLE)))
        ll.addWidget(self.found, 1)
        self.found_info = plain_label("Une requête par recherche, au plus "
                                      f"{MAX_USERS_FOUND} résultats.", "sub", True)
        ll.addWidget(self.found_info)
        left.setMinimumWidth(250)
        split.addWidget(left)
        # --- droite : fiche
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(12, 10, 12, 8)
        rl.setSpacing(8)
        self.empty = plain_label("Cherche un utilisateur à gauche (une partie de son identifiant, de son nom ou de "
                                 "son e-mail), puis choisis-le dans la liste.", "empty", True)
        rl.addWidget(self.empty)
        self.sheet = QWidget()
        sl = QVBoxLayout(self.sheet)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(8)
        head = QHBoxLayout()
        head.setSpacing(10)
        self.avatar = plain_label("", "avatar")
        self.avatar.setFixedSize(38, 38)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        head.addWidget(self.avatar)
        who = QVBoxLayout()
        who.setSpacing(0)
        self.title = plain_label("", "h2")
        self.title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        who.addWidget(self.title)
        self.subtitle = plain_label("", "sub", True)
        self.subtitle.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        who.addWidget(self.subtitle)
        head.addLayout(who, 1)
        self.uspin = Spinner(16, tip="Lecture des équipes et des rôles…")
        head.addWidget(self.uspin)
        self.copy_btn = tool_button("Copier", "copy", self.copy, "Copier la fiche (texte, colonnes séparées par des "
                                                                  "tabulations) pour un ticket ou un mail")
        head.addWidget(self.copy_btn)
        head.addWidget(tool_button("Dans AAP", "external", self.open_in_aap, "Ouvrir cet utilisateur dans AAP"))
        head.addWidget(tool_button("", "refresh", self.reload, "Relire ses équipes et ses rôles"))
        sl.addLayout(head)
        self.flags = tip_frame("warnTip")
        sl.addWidget(self.flags)
        self.limits = tip_frame("infoTip")
        sl.addWidget(self.limits)
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(6)
        grid.addWidget(plain_label("Organisations", "fieldKey"), 0, 0, Qt.AlignmentFlag.AlignTop)
        self.orgs_box = QWidget()
        self.orgs = FlowLayout(6, 4)
        self.orgs_box.setLayout(self.orgs)
        grid.addWidget(self.orgs_box, 0, 1)
        grid.addWidget(plain_label("Équipes", "fieldKey"), 1, 0, Qt.AlignmentFlag.AlignTop)
        self.teams_box = QWidget()
        self.teams = FlowLayout(6, 4)
        self.teams_box.setLayout(self.teams)
        grid.addWidget(self.teams_box, 1, 1)
        grid.setColumnStretch(1, 1)
        sl.addLayout(grid)
        frow = QHBoxLayout()
        frow.setSpacing(4)
        self.kind_btns = {}
        for key, text in FILTERS:
            b = QToolButton()
            b.setObjectName("mode")
            b.setCheckable(True)
            b.setChecked(key == "all")
            b.clicked.connect(lambda _c=False, k=key: self.set_kind(k))
            frow.addWidget(b)
            self.kind_btns[key] = b
        frow.addSpacing(8)
        self.others = QCheckBox("Autres types")
        self.others.setToolTip("Projets, identifiants, environnements d'exécution, notifications…")
        self.others.toggled.connect(lambda _on: self.apply_filter())
        frow.addWidget(self.others)
        frow.addStretch(1)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filtrer (nom, équipe…)")
        self.filter.setClearButtonEnabled(True)
        self.filter.setMaximumWidth(240)
        self.filter.textChanged.connect(lambda _t: self.apply_filter())
        frow.addWidget(self.filter)
        self.filter_row = QWidget()
        self.filter_row.setLayout(frow)
        frow.setContentsMargins(0, 4, 0, 0)
        sl.addWidget(self.filter_row)
        self.table = QTreeWidget()
        self.table.setObjectName("list")
        self.table.setRootIsDecorated(False)
        self.table.setUniformRowHeights(True)
        self.table.setSortingEnabled(True)
        self.table.setColumnCount(4)
        self.table.setHeaderLabels(["Type", "Nom", "Droit", "Vient de"])
        self.table.header().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.header().setStretchLastSection(True)
        for i, w in enumerate((130, 300, 170)):
            self.table.setColumnWidth(i, w)
        self.table.currentItemChanged.connect(lambda it, _old: self._show_detail(it))
        self.table.itemDoubleClicked.connect(lambda it, _c: self._activate(it))
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        sl.addWidget(self.table, 1)
        self.filler = QWidget()                 # superutilisateur : pas de tableau, le reste garde sa taille
        sl.addWidget(self.filler, 1)
        self.filler.hide()
        self.detail = plain_label("", "sub", True)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        sl.addWidget(self.detail)
        self.foot = plain_label("", "sub", True)
        sl.addWidget(self.foot)
        rl.addWidget(self.sheet, 1)
        self.sheet.hide()
        split.addWidget(right)
        split.setStretchFactor(1, 1)
        split.setSizes([280, 1000])

    @property
    def client(self):
        return self.win.client

    @client.setter
    def client(self, _value):                   # _use_client pose « client » sur chaque onglet : on suit la fenêtre
        pass

    # ---------------------------------------------------------------- recherche
    def reset(self):
        self._token += 1
        self.current, self.res = None, None
        self.found.clear()
        self.found_info.setText(f"Une requête par recherche, au plus {MAX_USERS_FOUND} résultats.")
        self.sheet.hide()
        self.empty.show()

    def search(self):
        text = self.query.text().strip()
        if not self.win.connected():
            self.win.ask_login()
            return
        if len(text) < 2:
            self.found_info.setText("Tape au moins 2 caractères.")
            return
        self.found_info.setText("Recherche…")
        run_async(lambda: self.client.find_users(text), self._found, spinner=self.spin)

    def _found(self, res, err):
        if err:
            self.found_info.setText(f"Recherche impossible : {err}")
            self.win.handle_error(err)
            return
        users, total = res
        self.found.blockSignals(True)
        self.found.clear()
        for u in users:
            full = user_full_name(u)
            it = QListWidgetItem(Glyphs.get("user"), str(u.get("username") or "") + (f"  —  {full}" if full else ""))
            it.setData(ROWREF_ROLE, u)
            it.setToolTip(str(u.get("email") or ""))
            self.found.addItem(it)
        self.found.blockSignals(False)
        if not users:
            self.found_info.setText("Aucun utilisateur ne correspond (ou ton compte ne peut pas le voir).")
        elif total > len(users):
            self.found_info.setText(f"{len(users)} premiers sur {fr_int(total)} : précise la recherche.")
        else:
            self.found_info.setText(plural(len(users), "utilisateur") + " · clic : ses droits")
        if len(users) == 1:
            self.found.setCurrentRow(0)

    # ---------------------------------------------------------------- fiche
    def show_user(self, u):
        if not u or not self.win.connected():
            return
        self.current = u
        self.res = None
        self._token += 1
        tok = self._token
        self.empty.hide()
        self.sheet.show()
        full = user_full_name(u)
        self.title.setText(full or str(u.get("username") or ""))
        initials = "".join(w[:1] for w in (full or str(u.get("username") or "?")).replace(".", " ").split()[:2])
        self.avatar.setText(initials.upper())
        bits = [str(u.get("username") or "")]
        if u.get("email"):
            bits.append(str(u["email"]))
        bits.append(user_source(u))
        if u.get("last_login"):
            bits.append("vu le " + fmt_time(u["last_login"], with_year=True))
        self.subtitle.setText(" · ".join(bits))
        set_tip(self.flags, "")
        set_tip(self.limits, limited_view_text(self.client.me))
        drop_layout_items(self.orgs)
        drop_layout_items(self.teams)
        self.table.clear()
        self.detail.setText("")
        self.foot.setText("Lecture des équipes et des rôles…")
        c = self.client
        uid = u.get("id")

        def fetch():
            before = c.sent
            acc = c.user_access(uid)
            return acc, c.sent - before
        run_async(fetch, lambda res, err: tok == self._token and self._loaded(u, res, err), spinner=self.uspin)

    def reload(self):
        if self.current is None or not self.win.connected():
            return
        self.client.forget()
        self.show_user(self.current)

    def _loaded(self, u, res, err):
        if err:
            self.foot.setText(f"Droits non lus : {err}")
            self.win.handle_error(err)
            return
        acc, n = res
        self.res = r = user_rights(u, acc)
        if r["superuser"]:
            set_tip(self.flags, "Superutilisateur : tous les droits sur tout AAP, quelles que soient ses équipes.")
        elif r["auditor"]:
            set_tip(self.flags, "Auditeur système : peut tout voir dans AAP (lecture). Les droits ci-dessous "
                                "s'y ajoutent.")
        notes = [limited_view_text(self.client.me)]
        if r["hidden_teams"]:
            notes.append("AAP refuse de montrer les droits de " + ", ".join(f"« {t} »" for t in r["hidden_teams"])
                         + " : ils manquent ici.")
        if r["unread_teams"]:
            notes.append(f"Plus de {MAX_TEAMS_READ} équipes : les droits de "
                         + plural(len(r["unread_teams"]), "équipe") + " n'ont pas été lus.")
        set_tip(self.limits, "\n".join(x for x in notes if x))
        drop_layout_items(self.orgs)
        for o in r["orgs"]:
            lab = plain_label(f"{o['name']} · {org_roles_text(o)}", "orgChip")
            self.orgs.addWidget(lab)
        if not r["orgs"]:
            self.orgs.addWidget(plain_label("aucune", "sub"))
        drop_layout_items(self.teams)
        for t in r["teams"]:
            lab = plain_label(f"{t['name']} · {t['role']}", "teamChip")
            lab.setToolTip(f"Organisation : {t['org']}" if t["org"] else "")
            self.teams.addWidget(lab)
        if not r["teams"]:
            self.teams.addWidget(plain_label("aucune", "sub"))
        self.filter_row.setVisible(not r["superuser"])
        self.table.setVisible(not r["superuser"])
        self.filler.setVisible(r["superuser"])
        self.table.setSortingEnabled(False)
        self.table.clear()
        for i, row in enumerate(r["rows"]):
            it = SortItem([row["type_label"], row["name"], row["right"], row["from"]])
            it.setIcon(0, Icons.get(TYPE_ICON.get(row["type"], "other")))
            it.setData(0, ROWREF_ROLE, i)
            it.setData(0, SORT_ROLE, (RES_TYPES.index(row["type"]) if row["type"] in RES_TYPES else 9,
                                      row["type_label"]))
            if row["wildcard"]:
                it.setForeground(1, QColor(C["text2"]))
            self.table.addTopLevelItem(it)
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.SortOrder.AscendingOrder)
        self.apply_filter()
        self.foot.setText((plural(n, "requête") if n else "Déjà en mémoire (aucune requête)")
                          + " · lecture seule : rien n'est modifié dans AAP · double-clic : ouvrir dans AAP · "
                            "clic droit : qui a accès ?")

    def set_kind(self, key):
        self.kind = key
        for k, b in self.kind_btns.items():
            b.setChecked(k == key)
        self.apply_filter()

    def _types_shown(self):
        if self.kind != "all":
            return {self.kind}
        return None if self.others.isChecked() else set(RES_TYPES)

    def apply_filter(self):
        rows = self.res["rows"] if self.res else []
        base = [r for r in rows if r["type"] in RES_TYPES or self.others.isChecked()]
        bold = QFont(self.font())
        bold.setBold(True)
        fm = QFontMetrics(bold)
        for key, text in FILTERS:
            n = len(base) if key == "all" else sum(1 for r in rows if r["type"] == key)
            b = self.kind_btns[key]
            b.setText(f"{text} {n}")
            b.setMinimumWidth(fm.horizontalAdvance(b.text()) + 22)     # jamais « Inv…s 2 »
        types = self._types_shown()
        terms = fold_name(self.filter.text()).split()
        shown = 0
        for i in range(self.table.topLevelItemCount()):
            it = self.table.topLevelItem(i)
            row = rows[it.data(0, ROWREF_ROLE)]
            hay = fold_name(" ".join((row["name"], row["from"], row["right"])))
            ok = (types is None or row["type"] in types) and all(t in hay for t in terms)
            it.setHidden(not ok)
            shown += ok
        if self.res and not self.res["superuser"] and not rows:
            self.detail.setText("Aucun droit visible sur les inventaires, job templates ou workflows.")
        elif self.res and not self.res["superuser"] and not shown:
            self.detail.setText("Rien ne correspond au filtre.")

    def _row(self, it):
        if it is None or self.res is None:
            return None
        i = it.data(0, ROWREF_ROLE)
        return self.res["rows"][i] if i is not None and i < len(self.res["rows"]) else None

    def _show_detail(self, it):
        row = self._row(it)
        if row is None:
            return
        lines = [f"{row['type_label']} « {row['name']} » : {row['right'].lower()}"]
        lines += [f"  • {o} : {r.lower()}" for o, r in row["origins"]]
        self.detail.setText("\n".join(lines))

    def _activate(self, it):
        row = self._row(it)
        if row is None:
            return
        if row["wildcard"]:
            self.win.org_resources(row["org"][0], row["org"][1], row["type"])
        else:
            url = self.client.ui_url(row["type"], row["id"])
            if url:
                self.win.open_url(url)

    def _menu(self, pos):
        it = self.table.itemAt(pos)
        row = self._row(it)
        if row is None:
            return
        m = QMenu(self)
        if row["wildcard"]:
            if row["type"] in RES_PATH:
                m.addAction(Glyphs.get("search"), f"Voir les {row['type_label'].lower()}s de l'organisation…",
                            lambda: self.win.org_resources(row["org"][0], row["org"][1], row["type"]))
            m.addAction(Glyphs.get("external"), "Ouvrir l'organisation dans AAP",
                        lambda: self.win.open_url(self.client.ui_url("organization", row["org"][0])))
        else:
            if row["type"] in RES_TYPES:
                m.addAction(Glyphs.get("user"), "Qui a accès ?",
                            lambda: self.win.who_has_access(row["type"], row["id"], row["name"]))
            if self.client.ui_url(row["type"], row["id"]):
                m.addAction(Glyphs.get("external"), "Ouvrir dans AAP",
                            lambda: self.win.open_url(self.client.ui_url(row["type"], row["id"])))
        m.addAction(Glyphs.get("copy"), "Copier le nom", lambda: copy_text(row["name"]))
        popup(m, self.table.viewport().mapToGlobal(pos))

    def copy(self):
        if self.res is None:
            return
        copy_text(user_rights_text(self.res, self._types_shown()))
        self.win.flash("Fiche copiée (texte, colonnes séparées par des tabulations).", 5000)

    def open_in_aap(self):
        if self.current is not None and self.win.connected():
            self.win.open_url(self.client.ui_url("user", self.current.get("id")))


class AccessDialog(QDialog):
    """« Qui a accès ? » : les utilisateurs d'une ressource, leur droit le plus fort et son origine (access_list)."""

    def __init__(self, win, rtype, rid, name):
        super().__init__(win)
        self.win, self.rtype, self.rid, self.name = win, rtype, int(rid), name
        self.rows = []
        self.setWindowTitle(f"Qui a accès à « {name} » ?")
        self.resize(940, 560)
        lay = QVBoxLayout(self)
        lay.setSpacing(8)
        head = QHBoxLayout()
        title = plain_label(f"{type_label(rtype)} « {name} »", "h2")
        title.setWordWrap(True)
        head.addWidget(title, 1)
        self.spin = Spinner(16, tip="Lecture des accès…")
        head.addWidget(self.spin)
        lay.addLayout(head)
        self.limits = tip_frame("infoTip")
        set_tip(self.limits, limited_view_text(win.client.me if win.client else {}))
        lay.addWidget(self.limits)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filtrer (identifiant, nom, équipe…)")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(lambda _t: self._apply())
        lay.addWidget(self.filter)
        self.table = QTreeWidget()
        self.table.setObjectName("list")
        self.table.setRootIsDecorated(False)
        self.table.setUniformRowHeights(True)
        self.table.setSortingEnabled(True)
        self.table.setColumnCount(4)
        self.table.setHeaderLabels(["Utilisateur", "Nom", "Droit", "Vient de"])
        for i, w in enumerate((110, 190, 160)):
            self.table.setColumnWidth(i, w)
        self.table.itemDoubleClicked.connect(lambda it, _c: self._open_user(it))
        lay.addWidget(self.table, 1)
        self.info = plain_label("Lecture…", "sub", True)
        lay.addWidget(self.info)
        bb = QDialogButtonBox()
        cp = bb.addButton("Copier", QDialogButtonBox.ButtonRole.ActionRole)
        cp.setAutoDefault(False)
        cp.clicked.connect(self.copy)
        web = bb.addButton("Dans AAP", QDialogButtonBox.ButtonRole.ActionRole)
        web.setAutoDefault(False)
        web.clicked.connect(lambda: win.open_url(win.client.ui_url(rtype, self.rid)))
        close = bb.addButton("Fermer", QDialogButtonBox.ButtonRole.RejectRole)
        close.setDefault(True)
        bb.rejected.connect(self.close)
        lay.addWidget(bb)
        c = win.client
        run_async(lambda: access_rows(rtype, c.access_list(rtype, self.rid)), self._loaded, spinner=self.spin)

    def _loaded(self, rows, err):
        if err:
            self.info.setText(f"Accès non lus : {err}")
            self.win.handle_error(err)
            return
        self.rows = rows
        self.table.setSortingEnabled(False)
        for i, r in enumerate(rows):
            it = SortItem([r["username"], r["name"], r["right"], r["from"]])
            it.setIcon(0, Glyphs.get("user"))
            it.setData(0, ROWREF_ROLE, i)
            self.table.addTopLevelItem(it)
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.SortOrder.AscendingOrder)
        self._apply()

    def _apply(self):
        terms = fold_name(self.filter.text()).split()
        shown = 0
        for i in range(self.table.topLevelItemCount()):
            it = self.table.topLevelItem(i)
            r = self.rows[it.data(0, ROWREF_ROLE)]
            ok = all(t in fold_name(" ".join((r["username"], r["name"], r["from"], r["right"]))) for t in terms)
            it.setHidden(not ok)
            shown += ok
        n = len(self.rows)
        self.info.setText((f"{shown} sur {plural(n, 'utilisateur')}" if terms else plural(n, "utilisateur"))
                          + " · droit le plus fort, et d'où il vient · double-clic : tous ses droits")

    def _open_user(self, it):
        r = self.rows[it.data(0, ROWREF_ROLE)] if it is not None else None
        if r:
            self.win.show_user_rights(r["user"])

    def copy(self):
        lines = [f"Qui a accès à {type_label(self.rtype).lower()} « {self.name} » (AAP Explorer {VERSION})",
                 "Utilisateur\tNom\tDroit\tVient de"]
        lines += [f"{r['username']}\t{r['name']}\t{r['right']}\t{r['from']}" for r in self.rows]
        copy_text("\n".join(lines) + "\n")
        self.info.setText("Liste copiée (texte, colonnes séparées par des tabulations).")


class OrgResourcesDialog(QDialog):
    """« Détailler » une ligne d'organisation : les ressources de ce type dans l'organisation (une requête)."""

    def __init__(self, win, org_id, org_name, rtype):
        super().__init__(win)
        self.win, self.rtype, self.items = win, rtype, []
        label = type_label(rtype).lower() + "s"
        self.setWindowTitle(f"{label[:1].upper() + label[1:]} de l'organisation « {org_name} »")
        self.resize(520, 520)
        lay = QVBoxLayout(self)
        head = QHBoxLayout()
        head.addWidget(plain_label(f"Organisation « {org_name} » : {label}", "h2"), 1)
        self.spin = Spinner(16, tip="Lecture…")
        head.addWidget(self.spin)
        lay.addLayout(head)
        self.list = QListWidget()
        self.list.setObjectName("tpls")
        self.list.itemDoubleClicked.connect(self._open)
        lay.addWidget(self.list, 1)
        self.info = plain_label("Lecture…", "sub", True)
        lay.addWidget(self.info)
        bb = QDialogButtonBox()
        close = bb.addButton("Fermer", QDialogButtonBox.ButtonRole.RejectRole)
        close.setDefault(True)
        bb.rejected.connect(self.close)
        lay.addWidget(bb)
        c = win.client
        run_async(lambda: c.org_resources(org_id, rtype), self._loaded, spinner=self.spin)

    def _loaded(self, items, err):
        if err:
            self.info.setText(f"Liste non lue : {err}")
            self.win.handle_error(err)
            return
        self.items = items
        for i, x in enumerate(items):
            it = QListWidgetItem(Icons.get(TYPE_ICON.get(self.rtype, "other")), str(x.get("name") or ""))
            it.setData(ROWREF_ROLE, i)
            self.list.addItem(it)
        self.info.setText(plural(len(items), "élément") + (" · double-clic : qui a accès ?" if self.rtype in RES_TYPES
                                                           else " · double-clic : ouvrir dans AAP"))

    def _open(self, it):
        x = self.items[it.data(ROWREF_ROLE)]
        if self.rtype in RES_TYPES:
            self.win.who_has_access(self.rtype, x.get("id"), str(x.get("name") or ""))
        else:
            self.win.open_url(self.win.client.ui_url(self.rtype, x.get("id")))


# ======================================================================================
# Fenêtre principale
# ======================================================================================

class MainWindow(QMainWindow):
    flashed = Signal(str)

    def __init__(self, config):
        super().__init__()
        self.config = config
        self.client = None
        self._flash_token = 0
        self._asking = False
        self._tray = None
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icone_outil("aap"))
        self.flashed.connect(lambda t: self.flash(t, 30000), Qt.ConnectionType.QueuedConnection)
        self._build_actions()
        self._build_menus()
        central = QWidget()
        cl = QVBoxLayout(central)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        cl.addWidget(self._build_commandbar())
        self.tabs = QTabWidget()
        self.tabs.setObjectName("main")
        self.tabs.setDocumentMode(True)
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self._tab_changed)
        self.home = HomeView(self)
        self.search_view = SearchView(self)
        self.users_view = UsersView(self)
        self._dialogs = []                      # fenêtres « Qui a accès ? » / « Détailler » ouvertes
        self.tabs.addTab(self.home, Glyphs.get("home"), "Mes jobs")
        self.tabs.addTab(self.search_view, Glyphs.get("search"), "Recherche")
        self.tabs.addTab(self.users_view, Glyphs.get("user"), "Utilisateurs")
        for i in (0, 1, 2):
            self.tabs.tabBar().setTabButton(i, self.tabs.tabBar().ButtonPosition.RightSide, None)
            self.tabs.tabBar().setTabButton(i, self.tabs.tabBar().ButtonPosition.LeftSide, None)
        cl.addWidget(self.tabs, 1)
        self.setCentralWidget(central)
        self._build_statusbar()
        self._restore_geometry()
        self.home.load()

    # ------------------------------------------------------------------ construction
    def _act(self, text, slot, shortcut=None, icon=None, tip=""):
        a = QAction(text, self)
        if icon:
            a.setIcon(Glyphs.get(icon))
        if shortcut:
            a.setShortcut(QKeySequence(shortcut))
        if tip:
            a.setToolTip(tip)
        a.setMenuRole(QAction.MenuRole.NoRole)
        a.triggered.connect(lambda _c=False: slot())
        self.addAction(a)
        return a

    def _build_actions(self):
        self.act_login = self._act("Se connecter…", lambda: self.ask_login(), "Ctrl+Shift+L")
        self.act_settings = self._act("Paramètres…", self.open_settings, "Ctrl+,", "settings")
        self.act_close = self._act("Fermer l'onglet", lambda: self.close_tab(self.tabs.currentIndex()), "Ctrl+W")
        self.act_quit = self._act("Quitter", self.close, "Ctrl+Q")
        self.act_home = self._act("Mes jobs", lambda: self.tabs.setCurrentWidget(self.home), "Ctrl+1", "home")
        self.act_search = self._act("Rechercher des jobs", self.show_search, "Ctrl+2", "search")
        self.act_users = self._act("Droits d'un utilisateur…", self.show_users, "Ctrl+3", "user")
        self.act_launch = self._act("Lancer un template…", self.pick_and_launch, "Ctrl+L", "play")
        self.act_number = self._act("Ouvrir un job par son numéro…", self.ask_job_number, "Ctrl+O", "number")
        self.act_refresh = self._act("Actualiser", self.refresh, "Ctrl+R", "refresh")
        self.act_demo = self._act("Mode démonstration", self.start_demo)
        self.act_keys = self._act("Raccourcis clavier", self.show_keys)
        self.act_about = self._act("À propos", self.about)

    def _build_menus(self):
        mb = self.menuBar()
        for title, acts in (("Fichier", [self.act_login, self.act_settings, None, self.act_close, None, self.act_quit]),
                            ("Jobs", [self.act_home, self.act_search, None, self.act_launch, self.act_number, None,
                                      self.act_refresh]),
                            ("Droits", [self.act_users]),
                            ("Aide", [self.act_keys, self.act_demo, None, self.act_about])):
            m = mb.addMenu(title)
            for a in acts:
                if a is None:
                    m.addSeparator()
                else:
                    m.addAction(a)

    def _build_commandbar(self):
        bar = QFrame()
        bar.setObjectName("cmdbar")
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(8, 4, 8, 4)
        lay.setSpacing(2)

        def btn(text, act):
            b = QToolButton()
            b.setText(text)
            b.setIcon(act.icon())
            b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            sc = act.shortcut().toString(QKeySequence.SequenceFormat.NativeText)
            b.setToolTip(act.text() + (f" ({sc})" if sc else ""))
            b.clicked.connect(lambda _c=False: act.trigger())
            lay.addWidget(b)
            return b

        def sep():
            s = QFrame()
            s.setObjectName("cmdsep")
            s.setFixedSize(1, 22)
            lay.addSpacing(4)
            lay.addWidget(s)
            lay.addSpacing(4)
        btn("Mes jobs", self.act_home)
        btn("Rechercher", self.act_search)
        btn("Utilisateurs", self.act_users)
        sep()
        btn("Lancer…", self.act_launch)
        btn("N° de job…", self.act_number)
        sep()
        btn("Actualiser", self.act_refresh)
        lay.addStretch(1)
        self.badge = plain_label("Non connecté", "badge")
        lay.addWidget(self.badge)
        lay.addSpacing(6)
        b = QToolButton()
        b.setIcon(Glyphs.get("settings"))
        b.setToolTip("Paramètres")
        b.clicked.connect(self.open_settings)
        lay.addWidget(b)
        return bar

    def _build_statusbar(self):
        sb = self.statusBar()
        sb.setSizeGripEnabled(False)
        self.st_msg = plain_label("", None)
        sb.addWidget(self.st_msg, 1)
        self.st_req = plain_label("", None)
        self.st_req.setToolTip(f"Requêtes envoyées à AAP dans la dernière minute. Limite de l'outil : {RATE_PER_S} "
                               f"par seconde (pointes à {RATE_BURST}), {MAX_PARALLEL} à la fois ; rien en tâche de fond, "
                               "sauf le suivi d'un job en cours.")
        self.st_ver = plain_label(f"v{VERSION}", None)
        self.st_ver.setToolTip(version_details())
        self.st_spin = Spinner(14, delay=250, tip="Chargement en cours (requêtes vers AAP)…")
        self.st_busy = plain_label("Chargement…", "sub")
        self.st_busy.hide()
        self.st_spin.shown.connect(self.st_busy.setVisible)
        busy().changed.connect(self._busy_changed)
        sb.addPermanentWidget(self.st_spin)
        sb.addPermanentWidget(self.st_busy)
        sb.addPermanentWidget(self.st_req)
        sb.addPermanentWidget(self.st_ver)
        self._req_timer = QTimer(self)                 # simple relecture du compteur : aucune requête réseau
        self._req_timer.setInterval(2000)
        self._req_timer.timeout.connect(self._update_req)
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
            self.resize(1400, 860)

    # ------------------------------------------------------------------ utilitaires
    def flash(self, text, ms=5000):
        self._flash_token += 1
        tok = self._flash_token
        self.st_msg.setText(text)
        if text:
            QTimer.singleShot(ms, lambda: tok == self._flash_token and self.st_msg.setText(""))

    def flash_async(self, text):
        """Message de la barre d'état envoyé depuis un fil de travail."""
        self.flashed.emit(text)

    def save_settings(self):
        try:
            self.config.save()
        except OSError as exc:
            self.flash(f"Réglages non enregistrés : {exc}", 10000)

    def _busy_changed(self, n):
        """Roue de la barre d'état : tourne tant qu'un chargement est en cours, où qu'il soit."""
        if n and not self.st_spin.running():
            self.st_spin.start()
        elif not n and self.st_spin.running():
            self.st_spin.stop()

    def _update_req(self):
        if self.client is None:
            self.st_req.setText("")
            return
        self.st_req.setText(f"{self.client.requests_last_minute()} requêtes/min")

    def connected(self):
        return self.client is not None and self.client.auth is not None and not self.client.locked

    def login_name(self):
        if self.client is not None and self.client.me.get("username"):
            return self.client.me["username"]
        return ""

    def who(self, name):
        """Ton propre identifiant s'affiche « moi » (rien de personnel dans les captures)."""
        me = self.login_name()
        return "moi" if me and name == me else (name or "")

    def handle_error(self, err):
        if getattr(err, "auth", False):
            self.flash("AAP a refusé la connexion : toutes les requêtes sont arrêtées.", 15000)
            self._set_badge()
            if not self._asking:
                QTimer.singleShot(0, lambda: self.ask_login(message=str(err)))
            return
        self.flash(f"Erreur : {err}", 12000)

    def _set_badge(self):
        if self.client is None:
            self.badge.setObjectName("badge")
            self.badge.setText("Non connecté")
        elif self.client.demo:
            self.badge.setObjectName("badgeDemo")
            self.badge.setText("Démonstration (données simulées)")
        elif self.client.locked:
            self.badge.setObjectName("badge")
            self.badge.setText("Connexion refusée : reconnecte-toi")
        else:
            self.badge.setObjectName("badge")
            host = urlsplit(self.client.base).hostname or ""
            self.badge.setText(f"{host} · {self.client.platform_label()}")
        self.badge.setStyleSheet("")
        self.badge.style().unpolish(self.badge)
        self.badge.style().polish(self.badge)

    # ------------------------------------------------------------------ connexion
    def ask_login(self, message=""):
        if self._asking:
            return
        self._asking = True
        try:
            dlg = LoginDialog(self, message)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            if dlg.demo_requested:
                self.start_demo()
                return
            self._use_client(dlg.client)
        finally:
            self._asking = False

    def start_demo(self):
        fake = FakeAap()
        client = AapClient("https://aap.demo.exemple", transport=fake.handle)
        client.demo = True
        client.fake = fake
        client.probe()
        client.login(("basic", DEMO_LOGIN, "demo"))
        self._use_client(client)
        self.flash("Mode démonstration : données simulées, aucune connexion réseau.", 10000)

    def _use_client(self, client):
        self.client = client
        for i in range(self.tabs.count()):
            w = self.tabs.widget(i)
            if hasattr(w, "client"):
                w.client = client
        self.search_view.cache.clear()
        self.search_view.survey_specs.clear()
        self.users_view.reset()
        self.setWindowTitle(APP_NAME + (" — démonstration" if client.demo else ""))
        self._set_badge()
        self.home.load()
        self.search_view.load_templates()

    # ------------------------------------------------------------------ onglets
    def _tab_changed(self, i):
        w = self.tabs.widget(i)
        if w is self.search_view and not self.search_view.loaded:
            self.search_view.load_templates()

    def close_tab(self, i):
        if i < 3:                                 # Mes jobs, Recherche, Utilisateurs : toujours là
            return
        w = self.tabs.widget(i)
        if w is None:
            return
        if hasattr(w, "timer"):
            w.timer.stop()
        self.tabs.removeTab(i)
        w.hide()
        w.deleteLater()

    def retitle(self, tab):
        i = self.tabs.indexOf(tab)
        if i < 0:
            return
        title = tab.tab_title()
        self.tabs.setTabText(i, title if len(title) <= 34 else title[:33] + "…")
        self.tabs.setTabToolTip(i, title)
        self.tabs.setTabIcon(i, Icons.get(JOB_ICON.get(tab.job.get("status", ""), "off")))

    def open_job(self, kind, jid, follow=False, notify=False, goto=None):
        if not self.connected():
            self.ask_login()
            return
        for i in range(3, self.tabs.count()):
            w = self.tabs.widget(i)
            if getattr(w, "kind", None) == kind and getattr(w, "jid", None) == int(jid):
                self.tabs.setCurrentIndex(i)
                if goto and kind == "job":
                    w.goto_counter(goto)
                return w
        tab = WorkflowTab(self, jid, follow, notify) if kind == "workflow" else JobTab(self, jid, follow, notify, goto)
        i = self.tabs.addTab(tab, Icons.get("run"), f"{'Workflow' if kind == 'workflow' else 'Job'} {jid}")
        self.tabs.setCurrentIndex(i)
        return tab

    def show_users(self):
        self.tabs.setCurrentWidget(self.users_view)
        if not self.connected():
            self.ask_login()
            return
        self.users_view.query.setFocus()
        self.users_view.query.selectAll()

    def show_user_rights(self, user):
        """Fiche d'un utilisateur (depuis « Qui a accès ? »)."""
        if not self.connected():
            self.ask_login()
            return
        self.tabs.setCurrentWidget(self.users_view)
        uv = self.users_view
        uv.query.setText(str(user.get("username") or ""))
        uv.found.blockSignals(True)
        uv.found.clear()
        full = user_full_name(user)
        it = QListWidgetItem(Glyphs.get("user"), str(user.get("username") or "") + (f"  —  {full}" if full else ""))
        it.setData(ROWREF_ROLE, user)
        uv.found.addItem(it)
        uv.found.setCurrentItem(it)
        uv.found.blockSignals(False)
        uv.found_info.setText("Ouvert depuis « Qui a accès ? »")
        uv.show_user(user)
        self.raise_()
        self.activateWindow()

    def _keep(self, dlg):
        self._dialogs.append(dlg)
        dlg.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dlg.destroyed.connect(lambda _o=None, d=dlg: d in self._dialogs and self._dialogs.remove(d))
        dlg.show()
        dlg.raise_()
        return dlg

    def who_has_access(self, rtype, rid, name):
        if not self.connected():
            self.ask_login()
            return None
        return self._keep(AccessDialog(self, rtype, rid, name))

    def org_resources(self, org_id, org_name, rtype):
        if not self.connected():
            self.ask_login()
            return None
        if rtype not in RES_PATH:
            inform(self, f"Pas de liste pour ce type ({type_label(rtype)}) : ouvre l'organisation dans AAP.")
            return None
        return self._keep(OrgResourcesDialog(self, org_id, org_name, rtype))

    def show_search(self):
        self.tabs.setCurrentWidget(self.search_view)
        if not self.search_view.loaded:
            self.search_view.load_templates()
        self.search_view.tfilter.setFocus()

    def refresh(self):
        w = self.tabs.currentWidget()
        if w is self.home:
            self.home.load()
        elif w is self.search_view:
            if self.connected():
                self.client.forget()
            self.search_view.load_templates(force=True)
        elif w is self.users_view:
            self.users_view.reload()
        elif hasattr(w, "reload"):
            w.reload()

    def ask_job_number(self):
        if not self.connected():
            self.ask_login()
            return
        n, ok = QInputDialog.getInt(self, APP_NAME, "Numéro du job (ou du workflow) :", 1, 1, 2 ** 31 - 1)
        if not ok:
            return
        c = self.client

        def find():
            try:
                c.job("job", n)
                return "job"
            except AapError as exc:
                if exc.status != 404:
                    raise
            c.job("workflow", n)
            return "workflow"
        run_async(find, lambda kind, err: self.handle_error(err) if err else self.open_job(kind, n))

    # ------------------------------------------------------------------ lancement
    def _with_templates(self, then):
        run_async(lambda: self.client.templates(), lambda tpls, err: self.handle_error(err) if err else then(tpls))

    def pick_and_launch(self):
        if not self.connected():
            self.ask_login()
            return

        def pick(tpls):
            dlg = TemplatePicker(self, tpls)
            if dlg.exec() == QDialog.DialogCode.Accepted and dlg.choice:
                self.open_launch(dlg.choice)
        self._with_templates(pick)

    def open_launch(self, tpl, **kw):
        if not self.connected():
            self.ask_login()
            return
        dlg = LaunchDialog(self, tpl, **kw)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_job:
            self.flash(f"Lancé : {tpl['name']} ({dlg.result_job}).", 8000)
            self.open_job(tpl["kind"], dlg.result_job, follow=True, notify=True)
            self.home.load()

    def _launch_from(self, kind, job, limit=None, job_type=None):
        tid = job.get("workflow_job_template") if kind == "workflow" else job.get("job_template")

        def go(tpls):
            tpl = next((t for t in tpls if t["kind"] == kind and t["id"] == tid), None)
            if tpl is None:
                inform(self, "Le template de ce job est introuvable (supprimé, ou pas de droit dessus).")
                return
            self.open_launch(tpl, prefill=parse_vars(job.get("extra_vars")),
                             limit=job.get("limit") if limit is None else limit,
                             job_type=job_type or job.get("job_type"), diff=job.get("diff_mode"), origin=job.get("id"))
        self._with_templates(go)

    def launch_like(self, tab, limit=None, job_type=None):
        if not tab.job:
            return
        self._launch_from(tab.kind, tab.job, limit, job_type)

    def launch_from_job(self, kind, jid):
        run_async(lambda: self.client.job(kind, jid),
                  lambda job, err: self.handle_error(err) if err else self._launch_from(kind, job))

    def copy_job_vars(self, kind, jid):
        def done(job, err):
            if err:
                self.handle_error(err)
                return
            copy_text(json.dumps(mask_vars(parse_vars(job.get("extra_vars"))), indent=2, ensure_ascii=False))
            self.flash("Variables copiées (secrets masqués).", 5000)
        run_async(lambda: self.client.job(kind, jid), done)

    def relaunch(self, tab, hosts="all"):
        kind, jid = tab.kind, tab.jid
        name = job_template_name(tab.job)
        if kind == "workflow":
            if confirm(self, APP_NAME, f"Relancer tout le workflow « {name} » ({jid}) avec les mêmes variables ?",
                       ok="Relancer"):
                run_async(lambda: self.client.relaunch("workflow", jid),
                          lambda new, err: self._relaunched("workflow", new, err))
            return

        def asked(info, err):
            if err:
                self.handle_error(err)
                return
            counts = (info or {}).get("retry_counts") or {}
            if info.get("passwords_needed_to_start"):
                inform(self, "Ce job demande des mots de passe de connexion pour être relancé : relance-le depuis "
                             "AAP (bouton « Ouvrir dans AAP »).")
                return
            if hosts == "failed":
                n = counts.get("failed")
                if not n:
                    inform(self, "Aucun hôte en échec à relancer.")
                    return
                text = f"Relancer « {name} » ({jid}) sur {plural(n, 'hôte en échec', 'hôtes en échec')} seulement ?"
            else:
                n = counts.get("all")
                text = (f"Relancer « {name} » ({jid})" + (f" sur ses {plural(n, 'hôte')}" if n else "")
                        + ", avec les mêmes variables ?")
            if confirm(self, APP_NAME, text, ok="Relancer"):
                run_async(lambda: self.client.relaunch("job", jid, hosts),
                          lambda new, e: self._relaunched("job", new, e))
        run_async(lambda: self.client.relaunch_info("job", jid), asked)

    def _relaunched(self, kind, new, err):
        if err:
            self.handle_error(err)
            inform(self, f"AAP a refusé la relance : {err}", QMessageBox.Icon.Warning)
            return
        self.flash(f"Relancé : nouveau {'workflow' if kind == 'workflow' else 'job'} {new}.", 8000)
        self.open_job(kind, new, follow=True, notify=True)
        self.home.load()

    def cancel_job(self, tab):
        if not confirm(self, APP_NAME, f"Annuler le {'workflow' if tab.kind == 'workflow' else 'job'} {tab.jid} "
                                       f"(« {job_template_name(tab.job)} ») en cours ?", ok="Annuler le job"):
            return

        def done(_r, err):
            if err:
                self.handle_error(err)
                inform(self, f"Annulation refusée : {err}", QMessageBox.Icon.Warning)
                return
            self.flash(f"Annulation demandée pour {tab.jid}.", 6000)
            tab.reload()
        run_async(lambda: self.client.cancel(tab.kind, tab.jid), done)

    def ticket(self, tab):
        if not tab.job:
            return
        TicketDialog(self, tab).exec()

    def notify_done(self, kind, job):
        st = job.get("status", "")
        title = f"{STATUS_LABEL.get(st, st)} : {job_template_name(job)}"
        text = (f"{'Workflow' if kind == 'workflow' else 'Job'} {job.get('id')} terminé"
                + (f" en {fmt_duration(job.get('elapsed'))}" if job.get("elapsed") else "") + ".")
        self.flash(f"{title} — {text}", 15000)
        QApplication.alert(self, 0)
        if QSystemTrayIcon.isSystemTrayAvailable():
            icon = icone_ou_rien("aap") or Icons.get(JOB_ICON.get(st, "off"))   # sans l'image : l'état du job
            if self._tray is None:
                self._tray = QSystemTrayIcon(icon, self)
            self._tray.setIcon(icon)
            self._tray.show()
            icon = QSystemTrayIcon.MessageIcon.Information if st == "successful" else QSystemTrayIcon.MessageIcon.Warning
            self._tray.showMessage(title, text, icon, 10000)
            QTimer.singleShot(20000, lambda: self._tray is not None and self._tray.hide())

    def open_url(self, url):
        """Ouvre une page dans le navigateur : https seulement, et seulement sur l'AAP connecté."""
        if self.client is None:
            return False
        if self.client.demo:
            copy_text(url)
            inform(self, f"Mode démonstration : pas de vrai AAP à ouvrir. Adresse copiée :\n\n{url}")
            return False
        u, base = urlsplit(url or ""), urlsplit(self.client.base)
        if u.scheme != "https" or (u.hostname or "").lower() != (base.hostname or "").lower():
            inform(self, f"Adresse refusée : {url}", QMessageBox.Icon.Warning)
            return False
        if not QDesktopServices.openUrl(QUrl(url)):
            copy_text(url)
            inform(self, f"Adresse copiée : colle-la dans ton navigateur.\n\n{url}")
        else:
            self.flash(f"Ouvert dans le navigateur : {url}", 8000)
        return True

    # ------------------------------------------------------------------ divers
    def open_settings(self):
        dlg = SettingsDialog(self, self.config.settings)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.config.settings.update(dlg.s)
            NET.configure(self.config.settings)
            self.save_settings()
            self.flash("Paramètres enregistrés.", 4000)

    def show_keys(self):
        cmd = "⌘" if IS_MAC else "Ctrl+"
        inform(self, "Raccourcis clavier\n\n"
                     f"{cmd}1 : mes jobs    {cmd}2 : recherche    {cmd}3 : droits d'un utilisateur    "
                     f"{cmd}L : lancer un template\n"
                     f"{cmd}O : ouvrir un job par son numéro    {cmd}R : actualiser    {cmd}W : fermer l'onglet\n\n"
                     "Dans un job :\n"
                     "  clic sur une ligne ok / changed / failed : ce que la tâche a renvoyé, à droite\n"
                     "  ‹ › dans le panneau : même tâche, VM précédente / suivante\n"
                     "  Échap : revenir aux infos du job (variables d'entrée…)\n"
                     "  flèche à gauche d'une tâche (ou clic sur son titre) : replier / déplier\n"
                     f"  F7 / Maj+F7 : échec suivant / précédent    {cmd}F : rechercher dans la log\n"
                     "  Entrée / Maj+Entrée : occurrence suivante / précédente\n\n"
                     "Dans le détail : clic droit sur une valeur pour copier la valeur ou son chemin ;\n"
                     "le bouton ⧉ ouvre le détail dans une fenêtre, pour comparer deux VM.\n\n"
                     "Recherche : tape un mot du nom d'un template puis Entrée (il devient une étiquette), "
                     "ajoute-en d'autres : tous doivent être dans le nom ;\n"
                     "  Retour arrière dans le champ vide retire le dernier mot.\n"
                     f"  Clic : choisir un template    {cmd}clic : en ajouter un    double-clic ou Entrée : rechercher\n"
                     "  Après une première lecture, chaque champ propose les variables et les valeurs trouvées ; "
                     "le filtre s'applique en direct, sans requête.\n\n"
                     "Une petite roue tourne (en bas à droite, et à côté de ce qui se charge) tant qu'une "
                     "réponse d'AAP est attendue.")

    def about(self):
        inform(self, f"{version_details()}\n\nClient Ansible Automation Platform (controller), sans droits "
                     "administrateur.\nVerrou anti-exfiltration posé : une seule destination réseau (l'adresse AAP "
                     "saisie), aucun programme lancé, mot de passe en mémoire seulement.")

    def closeEvent(self, ev):
        st = self.config.settings
        try:
            st["windowGeometry"] = bytes(self.saveGeometry().toBase64()).decode()
        except Exception:  # noqa: BLE001
            pass
        for i in range(3, self.tabs.count()):
            w = self.tabs.widget(i)
            if hasattr(w, "timer"):
                w.timer.stop()
        for d in list(self._dialogs):
            d.close()
        self.save_settings()
        if self._tray is not None:
            self._tray.hide()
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
    app = QApplication(sys.argv[:1])
    from PySide6.QtCore import QLibraryInfo, QTranslator
    tr = QTranslator(app)
    if tr.load("qtbase_fr", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
        app.installTranslator(tr)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(VERSION)
    app.setOrganizationName(ORG_NAME)
    apply_theme(app)
    app.setWindowIcon(icone_outil("aap"))
    win = MainWindow(config)
    win.show()
    problems = controle_reseau()
    if problems:
        QMessageBox.critical(win, APP_NAME, "Le verrou a détecté un module interdit :\n" + "\n".join(problems))
    if "--demo" in sys.argv[1:]:
        QTimer.singleShot(200, win.start_demo)
    else:
        QTimer.singleShot(300, win.ask_login)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
