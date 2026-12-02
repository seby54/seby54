#!/usr/bin/env python3
"""selftest.py - essai automatique, hors écran, des outils PySide6 de script4mac.

Utilisation (avec le Python du venv des outils) :
    python selftest.py paasexplorer.py
    python selftest.py blocnotespro.py annoteur.py aapexplorer.py
    python selftest.py paasexplorer.py --ecran        # pour voir les fenêtres
    python selftest.py paasexplorer.py --sans-tampon  # ne modifie pas l'outil
    python selftest.py monoutil.py -- --demo          # arguments passés à l'outil

C'est la seule commande à lancer après une modification. Pour chaque outil :

1. Contrôles du fichier :
  - compilation (une erreur de syntaxe arrête tout) ;
  - caractères invisibles écrits tels quels (ils disparaissent au copier-coller) ;
  - lignes qui finissent par une barre oblique inverse (simple information) ;
  - pyflakes, s'il est installé dans le venv (noms inconnus = échec) ;
  - si l'outil a une EMPREINTE : mise à jour par tamponner.py (sauf avec
    --sans-tampon), puis « outil.py --version » doit répondre « fichier intact ».

2. Essai de l'interface :
  - le lance normalement (sa fonction main()), mais sans afficher les fenêtres
    et avec un dossier personnel temporaire : tes vrais réglages ne sont pas touchés ;
  - coupe le réseau : toute tentative de connexion compte comme un échec ;
  - ferme toute boîte de dialogue par « Annuler » et la note ;
  - n'ouvre ni navigateur ni application : les liens et les commandes
    open, xdg-open, osascript et security sont notés, pas exécutés ;
  - visite les onglets, puis joue le scénario propre à l'outil (voir SCENARIOS) ;
  - repère les exceptions (y compris dans les slots et les threads), les
    avertissements Qt liés aux threads, la fenêtre figée plus de 0,5 s et les
    tâches encore actives à la fermeture ;
  - enregistre à chaque étape une capture PNG et une description texte des
    fenêtres dans selftest_sortie/<outil>/ (la description texte sert aux IA
    qui ne voient pas les images). Les anciennes captures de cet outil sont
    remplacées à chaque essai.

Dernière ligne : « RÉSULTAT : OK » (code 0) ou « RÉSULTAT : n échec(s) » (code 1).
Si l'essai reste bloqué, il s'arrête seul (120 s par défaut) en montrant où.

Limites : les réglages enregistrés par QSettings au format natif du Mac ne sont
pas isolés ; les accès réseau par QtNetwork ne sont pas surveillés (les outils
ne doivent pas l'utiliser).

Dépendances : bibliothèque standard + PySide6 (QtCore, QtGui, QtWidgets).
Compatible Python 3.9.
"""

import faulthandler
import gc
import html
import io
import os
import re
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tokenize
import traceback
import unicodedata

VERSION = "1.1"
VERSION_DATE = "02/12/2026"

ICI = os.path.dirname(os.path.abspath(__file__))

# Arguments ajoutés d'office à certains outils (clé : nom du fichier sans .py).
ARGS_DEFAUT = {"aapexplorer": ["--demo"]}

# Programmes jamais lancés pendant l'essai (ils agiraient sur le vrai poste).
PROGRAMMES_BLOQUES = {"open", "xdg-open", "osascript", "security"}

# Messages Qt sans intérêt en mode hors écran.
QT_BRUIT = ("propagateSizeHints", "This plugin does not support", "QFont::",
            "Populating font family", "qt.qpa.fonts", "lcms")
# Messages Qt qui trahissent un widget touché depuis un thread de travail.
QT_THREADS = ("thread", "qpixmap: it is not safe", "qbasictimer", "starttimer",
              "killtimer", "qsocketnotifier")

AIDE_INTEGRITE = ("Le contrôle d'intégrité de l'outil a réagi : l'empreinte n'est pas à jour. "
                  "Relance selftest.py sans --sans-tampon : il lance tamponner.py.")


def trace_courte(exc_type, exc, tb, lignes_max=14):
    te = traceback.TracebackException(exc_type, exc, tb)
    utiles = [f for f in te.stack
              if not f.filename.endswith(("threading.py", "runpy.py"))]
    te.stack = traceback.StackSummary.from_list(utiles)
    lignes = [ligne for ligne in "".join(te.format()).rstrip().splitlines()
              if ligne.strip(" ~^")]
    if len(lignes) > lignes_max:
        lignes = ["(...)"] + lignes[-lignes_max:]
    return "\n".join(lignes)


def nettoyer(texte, longueur=100):
    texte = html.unescape(re.sub(r"<[^>]+>", " ", str(texte or "")))
    texte = " ".join(texte.split())
    if len(texte) > longueur:
        texte = texte[:longueur - 1] + "…"
    return texte


def nom_de_fichier(texte):
    texte = unicodedata.normalize("NFKD", texte.lower()).encode("ascii", "ignore").decode()
    texte = re.sub(r"[^0-9a-z]+", "_", texte).strip("_")
    return texte[:40] or "etape"


def normaliser(texte):
    texte = str(texte or "").replace("&", "").replace("…", "").replace("...", "")
    return " ".join(texte.split()).lower()


class Rapport:
    """Écrit le compte rendu au fil de l'eau et compte les échecs."""

    def __init__(self):
        self.echecs = 0
        self.verrou = threading.RLock()

    def _ecrire(self, prefixe, message, detail=""):
        with self.verrou:
            print(prefixe + message, flush=True)
            for ligne in str(detail or "").rstrip().splitlines():
                print("           " + ligne, flush=True)

    def ok(self, message):
        self._ecrire("OK         ", message)

    def info(self, message, detail=""):
        self._ecrire("info       ", message, detail)

    def echec(self, message, detail=""):
        with self.verrou:
            self.echecs += 1
            self._ecrire("ÉCHEC      ", message, detail)


class Banc:
    """Lance un outil hors écran, le fait tourner et note tout ce qui cloche."""

    def __init__(self, script, args, sortie, seuil, attente, tampon=True):
        self.script = os.path.abspath(script)
        self.tampon = tampon
        self.nom = os.path.splitext(os.path.basename(script))[0]
        self.args = list(args)
        self.sortie = sortie
        self.seuil = seuil
        self.attente = attente
        self.rapport = Rapport()
        self.etape_courante = "lancement"
        self.n = 0
        self.t0 = 0.0
        self.exec_atteint = False
        self.app = None
        self.module = None
        self.reseau_vu = set()
        self.programmes = []
        self.liens = []
        self.messages_qt = []
        self.mes_crochets = []

    # ------------------------------------------------------------------
    # Contrôles du fichier, avant l'essai de l'interface
    # ------------------------------------------------------------------
    def commande(self, arguments, delai):
        """Lance une commande annexe (pyflakes, tamponner, --version) et renvoie (code, sortie)."""
        try:
            r = subprocess.run([sys.executable] + arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True, timeout=delai, cwd=os.path.dirname(self.script))
            return r.returncode, (r.stdout or "").strip()
        except subprocess.TimeoutExpired:
            return None, "pas de réponse en %d s" % delai

    def raccourcir(self, texte, lignes_max=10):
        lignes = texte.replace(os.path.dirname(self.script) + os.sep, "").splitlines()
        if len(lignes) > lignes_max:
            lignes = lignes[:lignes_max] + ["(... %d ligne(s) de plus)" % (len(lignes) - lignes_max)]
        return "\n".join(lignes)

    def controler_fichier(self):
        """Renvoie False si l'essai de l'interface est impossible (fichier illisible ou syntaxe)."""
        self.etape_courante = "contrôle du fichier"
        r = self.rapport
        try:
            with open(self.script, "rb") as f:
                source = f.read().decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            r.echec("Fichier illisible : %s" % e)
            return False

        try:
            compile(source, self.script, "exec")
        except SyntaxError as e:
            r.echec("Erreur de syntaxe ligne %s : %s" % (e.lineno, e.msg), (e.text or "").rstrip())
            return False
        r.ok("Compilation")

        invisibles = []
        for n, ligne in enumerate(source.split("\n"), 1):
            for c in ligne:
                if c not in " \t\r" and unicodedata.category(c) in ("Zs", "Zl", "Zp", "Cf", "Cc", "Co", "Cn"):
                    invisibles.append("ligne %d : U+%04X" % (n, ord(c)))
        if invisibles:
            r.echec("Caractères invisibles écrits tels quels : ils disparaissent au copier-coller. "
                    "Les écrire en échappement (\\uXXXX).", self.raccourcir("\n".join(invisibles)))

        suites = lignes_continuees(source)
        if suites:
            r.info("%d ligne(s) finissent par une barre oblique inverse : une espace ajoutée par la copie "
                   "casserait le fichier, préférer des parenthèses (lignes %s)"
                   % (len(suites), ", ".join(str(n) for n in suites[:12])))

        code, sortie = self.commande(["-m", "pyflakes", self.script], 180)
        if "No module named pyflakes" in sortie:
            r.info("pyflakes absent : « pip install pyflakes » dans le venv pour repérer les noms inconnus")
        elif sortie:
            graves = [x for x in sortie.splitlines()
                      if re.search(r"undefined name|referenced before assignment|may be undefined|syntax", x, re.I)]
            autres = [x for x in sortie.splitlines() if x not in graves]
            if graves:
                r.echec("pyflakes : %d nom(s) inconnu(s) ou erreur(s)" % len(graves),
                        self.raccourcir("\n".join(graves)))
            if autres:
                r.info("pyflakes : %d remarque(s) sans gravité (imports ou variables inutiles...)" % len(autres),
                       self.raccourcir("\n".join(autres), 5))
        else:
            r.ok("pyflakes")

        if not re.search(r'^EMPREINTE\s*=\s*"[0-9a-fA-F]+"', source, re.M):
            r.info("Pas de contrôle d'intégrité dans cet outil (EMPREINTE absente ou vide)")
            return True
        if self.tampon:
            outil = None
            for dossier in (os.path.dirname(self.script), ICI):
                if os.path.isfile(os.path.join(dossier, "tamponner.py")):
                    outil = os.path.join(dossier, "tamponner.py")
                    break
            if outil is None:
                r.echec("tamponner.py introuvable à côté de l'outil : l'empreinte n'a pas été mise à jour")
            else:
                code, sortie = self.commande([outil, self.script], 120)
                if code == 0:
                    r.ok("Empreinte mise à jour (tamponner.py)")
                else:
                    r.echec("tamponner.py a refusé le fichier", self.raccourcir(sortie))
        if "--version" in source:
            code, sortie = self.commande([self.script, "--version"], 30)
            bas = sortie.lower()
            if re.search(r"modifi|ab[iî]m", bas) or code is None:
                aide = "" if self.tampon else "\n(essai lancé avec --sans-tampon : l'empreinte n'a pas été mise à jour)"
                r.echec("« --version » ne répond pas « fichier intact »", self.raccourcir(sortie) + aide)
            elif "intact" in bas:
                r.ok("Intégrité : fichier intact")
            else:
                r.info("« --version » ne parle pas d'intégrité", self.raccourcir(sortie, 4))
        return True

    # ------------------------------------------------------------------
    # Espions installés avant le lancement de l'outil
    # ------------------------------------------------------------------
    def installer_espions_python(self):
        banc = self

        def local(hote):
            if hote is None:
                return True
            hote = str(hote).lower()
            return hote in ("", "localhost", "::1") or hote.startswith("127.")

        vrai_connect = socket.socket.connect
        vrai_connect_ex = socket.socket.connect_ex
        vrai_getaddrinfo = socket.getaddrinfo

        def reseau_autorise(sock, adresse):
            # Seules les connexions hors réseau IP (fichiers sockets locaux) passent ;
            # même 127.0.0.1 est coupé, pour ne pas laisser passer un proxy local.
            return sock.family not in (socket.AF_INET, socket.AF_INET6)

        def connect(sock, adresse):
            if reseau_autorise(sock, adresse):
                return vrai_connect(sock, adresse)
            banc.signaler_reseau(adresse)
            raise ConnectionRefusedError("selftest : réseau coupé pendant l'essai")

        def connect_ex(sock, adresse):
            if reseau_autorise(sock, adresse):
                return vrai_connect_ex(sock, adresse)
            banc.signaler_reseau(adresse)
            return 111

        def getaddrinfo(hote, *a, **k):
            if local(hote):
                return vrai_getaddrinfo(hote, *a, **k)
            banc.signaler_reseau(hote)
            raise socket.gaierror(socket.EAI_NONAME, "selftest : réseau coupé pendant l'essai")

        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        socket.getaddrinfo = getaddrinfo

        vrai_popen = subprocess.Popen

        class PopenEspion(vrai_popen):
            def __init__(self, args, *a, **k):
                if isinstance(args, (str, bytes)):
                    texte = args.decode(errors="replace") if isinstance(args, bytes) else args
                else:
                    texte = " ".join(str(x) for x in args)
                premier = texte.split()[0] if texte.split() else ""
                if os.path.basename(premier) in PROGRAMMES_BLOQUES:
                    banc.rapport.info("Programme non lancé (bloqué pendant l'essai) : " + nettoyer(texte, 120))
                    args = [sys.executable, "-c", "pass"]
                    k.pop("shell", None)
                    k.pop("executable", None)
                else:
                    banc.programmes.append(nettoyer(texte, 120))
                super().__init__(args, *a, **k)

        subprocess.Popen = PopenEspion

        def crochet(exc_type, exc, tb):
            banc.rapport.echec(
                "Exception non rattrapée pendant « %s » : %s: %s"
                % (banc.etape_courante, exc_type.__name__, nettoyer(exc, 200)),
                trace_courte(exc_type, exc, tb))

        def crochet_thread(arguments):
            if arguments.exc_type is SystemExit:
                return
            nom = arguments.thread.name if arguments.thread is not None else "?"
            banc.rapport.echec(
                "Exception dans le thread « %s » pendant « %s » : %s: %s"
                % (nom, banc.etape_courante, arguments.exc_type.__name__,
                   nettoyer(arguments.exc_value, 200)),
                trace_courte(arguments.exc_type, arguments.exc_value, arguments.exc_traceback))

        self.mes_crochets = [crochet, crochet_thread]
        sys.excepthook = crochet
        threading.excepthook = crochet_thread

    def chainer_crochets(self):
        """Si l'outil a posé ses propres crochets d'erreur, on les garde mais on note quand même."""
        crochet, crochet_thread = self.mes_crochets
        if sys.excepthook is not crochet:
            le_sien = sys.excepthook

            def les_deux(t, v, tb):
                crochet(t, v, tb)
                try:
                    le_sien(t, v, tb)
                except Exception:
                    pass
            sys.excepthook = les_deux
        if threading.excepthook is not crochet_thread:
            le_sien_t = threading.excepthook

            def les_deux_t(arguments):
                crochet_thread(arguments)
                try:
                    le_sien_t(arguments)
                except Exception:
                    pass
            threading.excepthook = les_deux_t

    def installer_espions_qt(self):
        from PySide6 import QtCore, QtGui, QtWidgets
        banc = self
        W = QtWidgets
        QMB = W.QMessageBox

        QtCore.QStandardPaths.setTestModeEnabled(True)
        QtCore.QSettings.setDefaultFormat(QtCore.QSettings.Format.IniFormat)
        QtCore.QSettings.setPath(QtCore.QSettings.Format.IniFormat,
                                 QtCore.QSettings.Scope.UserScope,
                                 os.path.join(os.environ["HOME"], "qsettings"))

        def messages(mode, contexte, message):
            if any(b in message for b in QT_BRUIT):
                return
            if mode == QtCore.QtMsgType.QtDebugMsg or mode == QtCore.QtMsgType.QtInfoMsg:
                return
            if any(m in message.lower() for m in QT_THREADS):
                banc.rapport.echec("Avertissement Qt lié aux threads pendant « %s »" % banc.etape_courante,
                                   message)
            elif message not in banc.messages_qt:
                banc.messages_qt.append(message)
        QtCore.qInstallMessageHandler(messages)

        def faux_exec_app(*a, **k):
            if banc.exec_atteint:
                return 0
            banc.exec_atteint = True
            banc.derouler()
            return 0
        for classe in (W.QApplication, QtGui.QGuiApplication, QtCore.QCoreApplication):
            for attr in ("exec", "exec_"):
                if attr in classe.__dict__:
                    setattr(classe, attr, faux_exec_app)

        def faux_exec_dialogue(dialogue, *a, **k):
            banc.rapport.info("Fenêtre modale %s « %s » fermée par Annuler"
                              % (type(dialogue).__name__, nettoyer(dialogue.windowTitle())))
            return 0

        def faux_exec_boite(boite, *a, **k):
            banc.noter_boite(boite.icon(), boite.windowTitle(),
                             boite.text() + " " + boite.informativeText())
            return QMB.StandardButton.Cancel

        for nom in dir(W):
            classe = getattr(W, nom)
            if isinstance(classe, type) and issubclass(classe, W.QDialog):
                faux = faux_exec_boite if issubclass(classe, QMB) else faux_exec_dialogue
                for attr in ("exec", "exec_"):
                    if attr in classe.__dict__:
                        setattr(classe, attr, faux)

        def boite_statique(icone):
            def f(*a, **k):
                titre = a[1] if len(a) > 1 else k.get("title", "")
                texte = a[2] if len(a) > 2 else k.get("text", "")
                banc.noter_boite(icone, titre, texte)
                return QMB.StandardButton.Cancel
            return staticmethod(f)
        QMB.information = boite_statique(QMB.Icon.Information)
        QMB.question = boite_statique(QMB.Icon.Question)
        QMB.warning = boite_statique(QMB.Icon.Warning)
        QMB.critical = boite_statique(QMB.Icon.Critical)
        QMB.about = boite_statique(QMB.Icon.Information)

        def saisie(nom, retour):
            def f(*a, **k):
                banc.rapport.info("Demande de saisie (%s) annulée pendant « %s »"
                                  % (nom, banc.etape_courante))
                return retour
            return staticmethod(f)
        W.QInputDialog.getText = saisie("texte", ("", False))
        W.QInputDialog.getMultiLineText = saisie("texte", ("", False))
        W.QInputDialog.getItem = saisie("choix", ("", False))
        W.QInputDialog.getInt = saisie("nombre", (0, False))
        W.QInputDialog.getDouble = saisie("nombre", (0.0, False))
        W.QFileDialog.getOpenFileName = saisie("fichier", ("", ""))
        W.QFileDialog.getOpenFileNames = saisie("fichiers", ([], ""))
        W.QFileDialog.getSaveFileName = saisie("fichier", ("", ""))
        W.QFileDialog.getExistingDirectory = saisie("dossier", "")
        W.QFileDialog.getOpenFileUrl = saisie("fichier", (QtCore.QUrl(), ""))
        W.QFileDialog.getOpenFileUrls = saisie("fichiers", ([], ""))
        W.QFileDialog.getSaveFileUrl = saisie("fichier", (QtCore.QUrl(), ""))
        W.QFileDialog.getExistingDirectoryUrl = saisie("dossier", QtCore.QUrl())
        W.QColorDialog.getColor = saisie("couleur", QtGui.QColor())

        def faux_menu(*a, **k):
            return None
        for attr in ("exec", "exec_"):
            if attr in W.QMenu.__dict__:
                setattr(W.QMenu, attr, faux_menu)

        def ouvrir_lien(url):
            texte = url.toString() if hasattr(url, "toString") else str(url)
            banc.liens.append(nettoyer(texte, 120))
            return True
        QtGui.QDesktopServices.openUrl = staticmethod(ouvrir_lien)

    def signaler_reseau(self, adresse):
        texte = nettoyer(adresse, 120)
        if texte in self.reseau_vu:
            return
        self.reseau_vu.add(texte)
        self.rapport.echec("Connexion réseau tentée vers %s pendant « %s » (aucun réseau pendant l'essai : "
                           "le mode démo ne doit rien demander au réseau)" % (texte, self.etape_courante))

    def noter_boite(self, icone, titre, texte):
        from PySide6.QtWidgets import QMessageBox
        message = "Boîte « %s » : %s" % (nettoyer(titre, 60), nettoyer(texte, 300))
        if icone in (QMessageBox.Icon.Warning, QMessageBox.Icon.Critical):
            detail = ""
            if re.search(r"intact|ab[iî]m|modifi|empreinte", str(texte), re.I):
                detail = AIDE_INTEGRITE
            self.rapport.echec("Alerte affichée pendant « %s ». %s" % (self.etape_courante, message), detail)
        else:
            self.rapport.info("%s (fermée par Annuler, pendant « %s »)" % (message, self.etape_courante))

    # ------------------------------------------------------------------
    # Outils pour les scénarios
    # ------------------------------------------------------------------
    def fenetres(self):
        from PySide6 import QtWidgets
        if self.app is None:
            return []
        resultat = []
        for w in self.app.topLevelWidgets():
            try:
                if (w.isVisible() and w.isWindow() and not isinstance(w, QtWidgets.QMenu)
                        and type(w).__name__ != "QTipLabel"):
                    resultat.append(w)
            except RuntimeError:
                pass
        return resultat

    def fenetre_principale(self, classe=None):
        from PySide6 import QtWidgets
        fenetres = self.fenetres()
        if classe:
            for w in fenetres:
                if type(w).__name__ == classe:
                    return w
            raise LookupError("aucune fenêtre visible de classe %s (fenêtres : %s)"
                              % (classe, ", ".join(type(w).__name__ for w in fenetres) or "aucune"))
        for w in fenetres:
            if isinstance(w, QtWidgets.QMainWindow):
                return w
        if fenetres:
            return fenetres[0]
        raise LookupError("aucune fenêtre visible")

    def action(self, texte):
        """La première action (menu, barre d'outils, raccourci) dont le texte contient « texte »."""
        from PySide6 import QtGui, QtWidgets
        cherche = normaliser(texte)
        vues = []
        for w in self.app.topLevelWidgets():
            try:
                vues.extend(w.actions())
                vues.extend(w.findChildren(QtGui.QAction))
                for menu in w.findChildren(QtWidgets.QMenu):
                    vues.extend(menu.actions())
            except RuntimeError:
                pass
        for a in vues:
            try:
                if cherche in normaliser(a.text()):
                    return a
            except RuntimeError:
                pass
        raise LookupError("aucune action dont le texte contient « %s »" % texte)

    def bouton(self, texte):
        """Le premier bouton visible dont le texte contient « texte »."""
        from PySide6 import QtWidgets
        cherche = normaliser(texte)
        for w in self.fenetres():
            for b in w.findChildren(QtWidgets.QAbstractButton):
                if b.isVisible() and cherche in normaliser(b.text() or b.toolTip()):
                    return b
        raise LookupError("aucun bouton visible dont le texte contient « %s »" % texte)

    def contient(self, texte):
        """Vrai si « texte » apparaît dans une fenêtre visible (libellés, boutons, champs, listes...)."""
        from PySide6 import QtWidgets
        cherche = normaliser(texte)
        for w in self.fenetres():
            if cherche in normaliser("\n".join(decrire_fenetre(w))):
                return True
            for vue in w.findChildren(QtWidgets.QAbstractItemView):
                if not vue.isVisible() or vue.model() is None:
                    continue
                m = vue.model()
                for ligne in range(min(m.rowCount(), 500)):
                    for col in range(min(m.columnCount(), 8)):
                        if cherche in normaliser(m.index(ligne, col).data()):
                            return True
        return False

    def verifier(self, condition, message):
        """Ajoute un échec si la condition est fausse (à utiliser dans les scénarios)."""
        if not condition:
            self.rapport.echec("Vérification ratée pendant « %s » : %s" % (self.etape_courante, message))
        return bool(condition)

    def attendre(self, secondes):
        self.pomper(secondes)

    def etape(self, nom, action=None, attente=1.0, capture=True):
        """Joue une action, laisse tourner l'interface, capture, et dit OK si rien n'a cloché."""
        self.n += 1
        self.etape_courante = nom
        avant = self.rapport.echecs
        if action is not None:
            debut = time.monotonic()
            try:
                action()
            except Exception as e:
                detail = trace_courte(*sys.exc_info())
                if self.nom in SCENARIOS and isinstance(e, (AttributeError, KeyError, LookupError)):
                    detail += ("\nLe scénario utilise des noms internes de l'outil : s'ils ont changé, "
                               "adapte scenario_%s dans selftest.py." % self.nom)
                self.rapport.echec("« %s » : %s: %s" % (nom, type(e).__name__, nettoyer(e, 200)), detail)
            duree = time.monotonic() - debut
            if duree > self.seuil:
                self.rapport.echec("Fenêtre figée %.1f s pendant « %s » : l'action bloque le fil principal "
                                   "(réseau, fichier ou calcul long à passer dans un thread de travail)"
                                   % (duree, nom))
        self.pomper(attente)
        if capture:
            self.capturer(nom)
        if self.rapport.echecs == avant:
            self.rapport.ok(nom)

    # ------------------------------------------------------------------
    # Mécanique
    # ------------------------------------------------------------------
    def pomper(self, secondes):
        from PySide6.QtCore import QEvent, QEventLoop
        fin = time.monotonic() + secondes
        pire = 0.0
        while True:
            debut = time.monotonic()
            self.app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
            self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            pire = max(pire, time.monotonic() - debut)
            if time.monotonic() >= fin:
                break
            time.sleep(0.01)
        if pire > self.seuil:
            self.rapport.echec("Fenêtre figée %.1f s pendant « %s » : un traitement bloque le fil principal "
                               "(réseau, fichier ou calcul long à passer dans un thread de travail)"
                               % (pire, self.etape_courante))

    def capturer(self, nom):
        base = "%02d_%s" % (self.n, nom_de_fichier(nom))
        lignes = []
        for k, w in enumerate(self.fenetres(), 1):
            suffixe = "" if k == 1 else "_%d" % k
            try:
                w.grab().save(os.path.join(self.sortie, base + suffixe + ".png"))
            except RuntimeError:
                continue
            lignes.extend(decrire_fenetre(w))
            lignes.append("")
        with open(os.path.join(self.sortie, base + ".txt"), "w", encoding="utf-8") as f:
            f.write("Étape %d : %s\n\n" % (self.n, nom))
            f.write("\n".join(lignes) if lignes else "(aucune fenêtre visible)\n")

    def visiter_onglets(self):
        from PySide6 import QtWidgets
        avant = self.rapport.echecs
        vus = 0
        for fenetre in self.fenetres():
            for onglets in fenetre.findChildren(QtWidgets.QTabWidget):
                if not onglets.isVisible() or onglets.count() < 2:
                    continue
                depart = onglets.currentIndex()
                for i in range(onglets.count()):
                    if i == depart or vus >= 12:
                        continue
                    vus += 1
                    self.n += 1
                    self.etape_courante = "onglet %s" % nettoyer(onglets.tabText(i), 40)
                    debut = time.monotonic()
                    onglets.setCurrentIndex(i)
                    duree = time.monotonic() - debut
                    if duree > self.seuil:
                        self.rapport.echec("Fenêtre figée %.1f s en ouvrant %s" % (duree, self.etape_courante))
                    self.pomper(0.4)
                    self.capturer(self.etape_courante)
                onglets.setCurrentIndex(depart)
                self.pomper(0.2)
        if vus and self.rapport.echecs == avant:
            self.rapport.ok("Visite de %d onglet(s)" % vus)

    def fermer(self):
        for w in self.fenetres():
            w.close()

    def verifier_fermeture(self):
        from PySide6 import QtCore
        self.etape_courante = "fermeture"
        try:
            self.app.aboutToQuit.emit()
        except Exception:
            self.rapport.echec("Erreur pendant la sortie de l'application", trace_courte(*sys.exc_info()))
        self.pomper(0.5)
        if not QtCore.QThreadPool.globalInstance().waitForDone(3000):
            self.rapport.echec("Des tâches de fond (QThreadPool) tournent encore 3 s après la fermeture")
        for objet in gc.get_objects():
            try:
                if isinstance(objet, QtCore.QThread) and objet.isRunning():
                    self.rapport.echec("Le thread %s tourne encore après la fermeture : à l'arrêt réel, Qt "
                                       "plante (« QThread: Destroyed while thread is still running »)"
                                       % type(objet).__name__)
            except (RuntimeError, ReferenceError):
                pass
        restants = [t.name for t in threading.enumerate()
                    if t is not threading.main_thread() and t.is_alive() and not t.daemon]
        if restants:
            self.rapport.echec("Threads Python encore actifs après la fermeture (le programme ne se terminerait "
                               "pas) : " + ", ".join(restants))

    def derouler(self):
        from PySide6 import QtWidgets
        self.app = QtWidgets.QApplication.instance()
        self.module = sys.modules.get("__main__")
        self.chainer_crochets()
        duree = time.monotonic() - self.t0
        self.rapport.info("Démarrage jusqu'à la boucle d'événements : %.1f s" % duree)
        if duree > 10:
            self.rapport.echec("Démarrage trop lent (%.1f s avant d'afficher la fenêtre)" % duree)
        self.etape("Démarrage", None, attente=self.attente)
        if not self.fenetres():
            self.rapport.echec("Aucune fenêtre visible après le démarrage")
            return
        self.visiter_onglets()
        scenario = SCENARIOS.get(self.nom)
        if scenario is None:
            self.rapport.info("Pas de scénario propre à cet outil : seuls le démarrage, les onglets et la "
                              "fermeture sont testés (ajoute-en un dans SCENARIOS).")
        else:
            try:
                scenario(self)
            except Exception:
                self.rapport.echec("Le scénario s'est arrêté sur une erreur", trace_courte(*sys.exc_info()))
        self.etape("Fermeture des fenêtres", self.fermer, attente=0.8, capture=False)
        self.verifier_fermeture()

    def lancer(self):
        os.makedirs(self.sortie, exist_ok=True)
        for ancien in os.listdir(self.sortie):
            if re.match(r"^\d\d\d?_.*\.(png|txt)$", ancien):
                os.remove(os.path.join(self.sortie, ancien))
        if not self.controler_fichier():
            return self.rapport.echecs
        self.etape_courante = "lancement"
        self.installer_espions_python()
        self.installer_espions_qt()
        sys.argv = [self.script] + self.args
        sys.path.insert(0, os.path.dirname(self.script))
        self.t0 = time.monotonic()
        code = None
        try:
            runpy.run_path(self.script, run_name="__main__")
        except SystemExit as e:
            code = e.code
        except Exception:
            self.rapport.echec("L'outil a planté pendant « %s »" % self.etape_courante,
                               trace_courte(*sys.exc_info()))
        if not self.exec_atteint:
            self.rapport.echec("L'outil s'est arrêté sans ouvrir sa fenêtre (code de sortie %r)" % (code,))
        elif code not in (None, 0):
            self.rapport.echec("L'outil s'est terminé avec le code %r" % (code,))
        if self.programmes:
            self.rapport.info("Programmes lancés : " + " ; ".join(sorted(set(self.programmes))[:10]))
        if self.liens:
            self.rapport.info("Liens qui auraient été ouverts : " + " ; ".join(self.liens[:10]))
        if self.messages_qt:
            self.rapport.info("Autres messages Qt (%d) :" % len(self.messages_qt),
                              "\n".join(nettoyer(m, 160) for m in self.messages_qt[:8]))
        return self.rapport.echecs


def lignes_continuees(source):
    """Numéros des lignes de code qui finissent par une barre oblique inverse (hors chaînes et commentaires)."""
    dans_chaine = set()
    try:
        for jeton in tokenize.generate_tokens(io.StringIO(source).readline):
            nom = tokenize.tok_name.get(jeton.type, "")
            if (jeton.type == tokenize.STRING or nom.startswith("FSTRING")) and jeton.end[0] > jeton.start[0]:
                dans_chaine.update(range(jeton.start[0], jeton.end[0]))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return []
    resultat = []
    for n, ligne in enumerate(source.splitlines(), 1):
        if n in dans_chaine or ligne.lstrip().startswith("#"):
            continue
        if ligne.rstrip().endswith("\\"):
            resultat.append(n)
    return resultat


# ----------------------------------------------------------------------
# Description texte des fenêtres (pour une IA qui ne voit pas les captures)
# ----------------------------------------------------------------------
def texte_widget(w):
    from PySide6 import QtWidgets as W
    try:
        if isinstance(w, W.QLabel):
            texte = nettoyer(w.text())
            if not texte and w.pixmap() is not None and not w.pixmap().isNull():
                return "[image]"
            return texte
        if isinstance(w, W.QAbstractButton):
            texte = nettoyer(w.text().replace("&", "")) or nettoyer(w.toolTip())
            if not texte:
                return ""
            etat = " [coché]" if w.isCheckable() and w.isChecked() else ""
            etat += " [inactif]" if not w.isEnabled() else ""
            return "bouton « %s »%s" % (texte, etat)
        if isinstance(w, W.QLineEdit):
            if w.text():
                return "champ « %s »" % nettoyer(w.text(), 60)
            return "champ vide (%s)" % nettoyer(w.placeholderText(), 60)
        if isinstance(w, W.QComboBox):
            return "liste déroulante « %s »" % nettoyer(w.currentText(), 60)
        if isinstance(w, W.QGroupBox):
            return "cadre « %s »" % nettoyer(w.title())
        if isinstance(w, W.QTabWidget):
            noms = [nettoyer(w.tabText(i), 30) for i in range(w.count())]
            return "onglets : %s (actif : %s)" % (", ".join(noms), nettoyer(w.tabText(w.currentIndex()), 30))
        if isinstance(w, (W.QPlainTextEdit, W.QTextEdit)):
            texte = w.toPlainText()
            nb = texte.count("\n") + 1 if texte else 0
            return "texte de %d ligne(s) : « %s »" % (nb, nettoyer(texte, 80))
        if isinstance(w, W.QAbstractItemView) and w.model() is not None:
            m = w.model()
            n = m.rowCount()
            premiers = [nettoyer(m.index(i, 0).data(), 40) for i in range(min(n, 5))]
            return "liste de %d ligne(s) : %s" % (n, " | ".join(premiers))
        if isinstance(w, W.QProgressBar):
            return "progression %d/%d" % (w.value(), w.maximum())
        if isinstance(w, W.QStatusBar):
            return "barre d'état « %s »" % nettoyer(w.currentMessage())
        if isinstance(w, W.QMenuBar):
            return "menus : " + ", ".join(nettoyer(a.text().replace("&", ""), 30) for a in w.actions())
    except RuntimeError:
        return "[objet détruit]"
    return ""


def decrire_fenetre(fenetre, limite=300):
    from PySide6 import QtWidgets as W
    feuilles = (W.QAbstractItemView, W.QPlainTextEdit, W.QTextEdit, W.QComboBox, W.QLineEdit,
                W.QAbstractButton, W.QTabBar, W.QScrollBar, W.QProgressBar)
    lignes = ["Fenêtre %s « %s » %dx%d" % (type(fenetre).__name__, nettoyer(fenetre.windowTitle()),
                                          fenetre.width(), fenetre.height())]

    def parcourir(w, profondeur):
        if len(lignes) >= limite:
            return
        texte = texte_widget(w)
        if texte:
            lignes.append("  " * profondeur + texte)
            profondeur += 1
        if isinstance(w, feuilles):
            return
        for enfant in w.children():
            if isinstance(enfant, W.QWidget) and not enfant.isWindow():
                try:
                    if enfant.isVisible():
                        parcourir(enfant, profondeur)
                except RuntimeError:
                    pass

    parcourir(fenetre, 1)
    if len(lignes) >= limite:
        lignes.append("  (description coupée à %d lignes)" % limite)
    return lignes


# ----------------------------------------------------------------------
# Scénarios propres à chaque outil (clé : nom du fichier sans .py).
# Une étape = une action + ce qu'on vérifie, sur les données du mode démo.
# Outils disponibles : t.etape(nom, action, attente), t.fenetre_principale(classe),
# t.action(texte), t.bouton(texte), t.contient(texte), t.verifier(condition, message),
# t.attendre(secondes), t.module (les variables globales de l'outil).
# ----------------------------------------------------------------------
def scenario_paasexplorer(t):
    """PaaS Explorer en mode démo. Écrit d'après les noms internes connus en version 2.5 ;
    si une étape échoue sur un nom introuvable, adapte-la à la version actuelle."""
    w = t.fenetre_principale()

    def activer_demo():
        act = getattr(w, "act_demo", None) or t.action("démonstration")
        if act.isCheckable():
            act.setChecked(True)
        else:
            act.trigger()
    t.etape("Mode démonstration", activer_demo, attente=1.5)

    def vue_ensemble():
        w.navigate({"view": "overview", "acc": "Démonstration", "cid": "c0demo1prod", "ns": "paiement"})
    t.etape("Vue d'ensemble du namespace de démo paiement", vue_ensemble, attente=3.0)
    t.verifier(t.contient("paiement"), "le nom du namespace « paiement » n'apparaît pas dans la vue d'ensemble")

    def liste_pods():
        w.navigate(dict(w.loc, view="list", res=t.module.CATALOG_BY_KEY["pods"]))
    t.etape("Liste des pods", liste_pods, attente=1.5)
    lignes = getattr(getattr(w, "listview", None), "rows", None)
    if lignes is not None:
        noms = [str(r["values"][0]) for r in lignes]
        t.verifier(any(n.startswith("paiement-") for n in noms),
                   "aucun pod « paiement-... » dans la liste de démo (pods vus : %s)" % ", ".join(noms[:5]))
    else:
        t.verifier(t.contient("paiement-"), "aucun pod « paiement-... » visible dans la liste de démo")

    # Ajoute ici une étape par nouvelle vue ou fonction, par exemple :
    # t.etape("Panneau Santé", lambda: t.bouton("Santé").click(), attente=2.0)
    # t.verifier(t.contient("Rien à signaler") or t.contient("OOMKilled"), "le panneau Santé est vide")


SCENARIOS = {
    "paasexplorer": scenario_paasexplorer,
}


# ----------------------------------------------------------------------
def lire_arguments(argv):
    supplementaires = []
    if "--" in argv:
        i = argv.index("--")
        argv, supplementaires = argv[:i], argv[i + 1:]
    options = {"ecran": False, "duree": 2.0, "seuil": 0.5, "delai": 120, "sortie": None, "tampon": True}
    scripts = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            print(__doc__)
            sys.exit(0)
        elif a == "--version":
            print("selftest.py %s du %s" % (VERSION, VERSION_DATE))
            sys.exit(0)
        elif a == "--ecran":
            options["ecran"] = True
        elif a == "--sans-tampon":
            options["tampon"] = False
        elif a in ("--duree", "--seuil", "--delai", "--sortie") and i + 1 < len(argv):
            valeur = argv[i + 1]
            options[a[2:]] = valeur if a == "--sortie" else float(valeur)
            i += 1
        elif a.startswith("-"):
            print("Option inconnue : %s (python selftest.py --help)" % a)
            sys.exit(2)
        else:
            scripts.append(a)
        i += 1
    if not scripts:
        print(__doc__)
        sys.exit(2)
    return scripts, options, supplementaires


def options_en_ligne(options):
    ligne = ["--duree", str(options["duree"]), "--seuil", str(options["seuil"]),
             "--delai", str(options["delai"])]
    if options["ecran"]:
        ligne.append("--ecran")
    if not options["tampon"]:
        ligne.append("--sans-tampon")
    if options["sortie"]:
        ligne += ["--sortie", options["sortie"]]
    return ligne


def main():
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    scripts, options, supplementaires = lire_arguments(sys.argv[1:])

    if len(scripts) > 1:
        resultats = []
        for s in scripts:
            commande = [sys.executable, os.path.abspath(__file__), s] + options_en_ligne(options)
            commande += ["--"] + supplementaires
            resultats.append((s, subprocess.call(commande)))
            print("", flush=True)
        print("=" * 60)
        for s, code in resultats:
            print("%-24s %s" % (os.path.basename(s), "OK" if code == 0 else "ÉCHEC (code %d)" % code))
        nb = sum(1 for _, code in resultats if code != 0)
        print("RÉSULTAT GLOBAL : %s" % ("OK" if nb == 0 else "%d outil(s) en échec" % nb))
        return 0 if nb == 0 else 1

    script = scripts[0]
    if not os.path.isfile(script):
        print("Fichier introuvable : %s" % script)
        return 2
    nom = os.path.splitext(os.path.basename(script))[0]
    args = supplementaires or ARGS_DEFAUT.get(nom, [])
    sortie = os.path.join(options["sortie"] or os.path.join(ICI, "selftest_sortie"), nom)

    if not options["ecran"]:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
    maison = tempfile.mkdtemp(prefix="selftest_maison_")
    vraie_maison = os.path.expanduser("~")
    os.environ["HOME"] = maison
    os.environ["USERPROFILE"] = maison
    os.environ["APPDATA"] = os.path.join(maison, "AppData", "Roaming")
    os.environ["LOCALAPPDATA"] = os.path.join(maison, "AppData", "Local")
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        os.environ.pop(variable, None)
        os.environ.pop(variable.lower(), None)
    faulthandler.dump_traceback_later(options["delai"], exit=True)

    try:
        import PySide6
        version_qt = PySide6.__version__
    except ImportError:
        print("PySide6 introuvable : lance selftest.py avec le Python du venv des outils.")
        return 2
    print("selftest %s : %s | Python %s | PySide6 %s | %s | arrêt forcé (avec la pile) à %d s"
          % (VERSION, " ".join([nom + ".py"] + args), sys.version.split()[0], version_qt,
             "à l'écran" if options["ecran"] else "hors écran", options["delai"]), flush=True)

    banc = Banc(script, args, sortie, options["seuil"], options["duree"], options["tampon"])
    echecs = banc.lancer()
    chemin = sortie.replace(vraie_maison, "~", 1) if sortie.startswith(vraie_maison) else sortie
    print("Captures et descriptions : %s" % chemin)
    print("RÉSULTAT : %s" % ("OK" if echecs == 0 else "%d échec(s)" % echecs), flush=True)
    shutil.rmtree(maison, ignore_errors=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0 if echecs == 0 else 1)


if __name__ == "__main__":
    sys.exit(main())
