# Contexte : outils maison pour le Mac du travail (dépôt `script4mac`)

Ce fichier donne à une IA (ou à un humain) tout ce qu'il faut pour continuer à faire évoluer ces scripts sans
casser leurs règles. À placer à la racine du dépôt sous le nom `bob.md`. Bob ne le lit pas tout seul : `AGENTS.md`
lui demande de le lire avant toute modification. On peut aussi le coller au début d'une conversation.

État au 27/11/2026.

---

## 1. Les six scripts

| Fichier du dépôt | Outil | Version | Lignes | Rôle |
|---|---|---|---|---|
| `win_explorer.py` | Explorateur | 1.3 | 4584 | Explorateur de fichiers façon Windows 11 (remplace le Finder) |
| `annoteur.py` | Annoteur | 1.2 | 1870 | Captures d'écran annotées pour la documentation |
| `win_barre.py` | Barre des tâches | 1.4 | 3912 | Barre des tâches + menu Démarrer façon Windows 11 |
| `blocnotespro.py` | Bloc-notes Pro | 1.5 | 8109 | Éditeur de texte façon Notepad++ |
| `terminal_psm.py` | Terminal Pro | 1.5 | 5886 | Terminal à onglets façon Windows Terminal, SSH direct ou via CyberArk PSMP |
| `paasexplorer.py` | PaaS Explorer | 2.14 | 9953 | Explorateur de clusters OpenShift / IKS sur IBM Cloud, en lecture seule : Santé, dossiers d'application, changements et photos, revue avant mise en prod, logs mélangés (réécriture en PySide6 du PaaSExplorer 1.0 en Tkinter) |

Le dépôt contient aussi `README.md`, le dossier `icones/`, `tamponner.py` (voir § 4), `selftest.py` (essai
automatique hors écran, voir § 6), `AGENTS.md` et le dossier `.bob/` (règles et mode Critique de Bob).

Chaque script est **un seul fichier autonome** qui se termine par la ligne `sys.exit(main())`.

Sur le Mac, les scripts sont rangés ensemble dans `~/mac/explorer/`, avec un venv commun :

```
~/mac/explorer/venv/bin/python ~/mac/explorer/<script>.py
```

Les outils se trouvent entre eux dans ce même dossier. Ils cherchent d'abord le nom du dépôt, puis les anciens noms :

| Outil cherché | Noms essayés, dans l'ordre |
|---|---|
| Explorateur | `win_explorer.py`, `explor.py`, `explorateur.py` |
| Annoteur | `annoteur.py`, `annoter.py` |
| Bloc-notes Pro | `blocnotespro.py`, `blocnotes.py` |
| Terminal Pro | `terminal_psm.py`, `terminal.py` |
| PaaS Explorer | `paasexplorer.py` |

Ces recherches se trouvent à plusieurs endroits :
- dans l'Explorateur, `_outil_voisin(*noms)`, qui sert au menu « Ouvrir avec » ;
- dans le Bloc-notes et le Terminal, `explorer_script()` ;
- dans la Barre, le dictionnaire `SCRIPTS`.

Un nouvel outil doit être ajouté dans `SCRIPTS` (et recevoir une icône dans `icon_for`) pour apparaître dans le menu Démarrer et dans la liste des versions.

---

## 2. Contraintes impératives de l'environnement

### Le poste
- Mac d'entreprise **sans droits administrateur** : impossible d'installer une application non signée. Tout tourne en scripts Python dans un venv utilisateur.
- **Python d'Apple 3.9** (Command Line Tools). Le code doit rester **compatible Python 3.9**. À proscrire :
  - `match` ;
  - les types `X | Y` évalués à l'exécution ;
  - `zip(strict=)`, `dataclass(slots=)` ;
  - toute autre nouveauté de Python 3.10 ou plus récent.
- **PySide6-Essentials** et la **bibliothèque standard**, rien d'autre.
  - Jamais de `requests`, `urllib.request`, `QtNetwork`, `QtWebEngine`, etc.
  - Ne charger que **QtCore, QtGui et QtWidgets**.
- **PySide6 6.12 plante avec Python ≤ 3.11** (« deallocating None ») : il faut `pip install "PySide6-Essentials<6.12"`. Les scripts le vérifient au lancement (`verifier_pyside()`) et affichent un message clair.

### Le déploiement par copier-coller
- **Personne ne peut téléverser de fichier** : chaque script est recopié **en entier**, par copier-coller, dans l'éditeur web de git.
  - Toujours livrer le fichier complet, jamais un extrait.
  - Indiquer son nombre de lignes et sa dernière ligne (`sys.exit(main())`) pour qu'on puisse vérifier que la copie est complète.
- **Aucun caractère invisible écrit tel quel dans le code source** : toujours `\u00a0`, `\u2028`, `\u2029`, `\u200b`, `\ufeff`… en échappement.
  - Concerne les catégories Unicode Zs (hors espace normal), Zl, Zp, Cf, Cc, Co.
  - Ces caractères disparaissent pendant le copier-coller. Un U+2029 littéral a ainsi cassé la recherche du Bloc-notes le 26/11/2026.
  - `tamponner.py` refuse un fichier qui en contient.
- L'éditeur web de git peut changer :
  - les fins de ligne ;
  - les espaces en fin de ligne ;
  - les lignes vides en fin de fichier.

  Le contrôle d'intégrité ignore exprès ces différences (§ 4).

---

## 3. Règles de l'auteur (à respecter dans toute modification)

- **Ne jamais demander de mot de passe.** L'auteur tape toujours lui-même ses mots de passe, son PIN et son code RSA. Aucun mot de passe, code, jeton ni clé n'est enregistré sur le disque : en mémoire seulement.
- **SSH : uniquement des clés publiques** dans ce qu'on lui demande ou lui fournit.
- **Sauvegarder avant de modifier ; ne rien supprimer sans son accord.**
- **Son nom réel ne doit apparaître nulle part.**
  - Dans l'interface, les chemins s'affichent avec `~` (fonctions `short_path` / `chemin_court`).
  - Aucun nom de compte dans le code, les messages ou les captures.
- **Réponses en français**, directes, sans détours ni morale.
- À chaque livraison :
  - ne donner **que les fichiers modifiés** et dire lesquels sont indispensables ;
  - **augmenter `VERSION`** (et mettre à jour `VERSION_DATE`, au format `jj/mm/aaaa`) à **chaque** modification.

---

## 4. Conventions communes aux scripts

### En-tête et version
Chaque script définit, en tête :
- `APP_NAME` ;
- `ORG_NAME = "explorateur-maison"` ;
- `VERSION = "x.y"` ;
- `VERSION_DATE` ;
- `version_details()`, qui renvoie la version, Python et PySide6.

Où la version est visible :
- **dans l'interface** : barre d'état, panneau latéral ou boîte « À propos » ;
- **dans la Barre** : elle lit les `VERSION` des autres scripts et liste les versions dans ses paramètres et son menu ;
- **en ligne de commande** : `python script.py --version` affiche la version, puis « fichier intact » ou « FICHIER MODIFIÉ OU ABÎMÉ… » avec l'endroit de l'écart.

### Contrôle d'intégrité (EMPREINTE / REPERES)
Deux lignes en tête de chaque script :
- `EMPREINTE = "<16 hexa>"` : début du SHA-256 du texte **normalisé** ;
- `REPERES = "<nb lignes>:<8 hexa>,<8 hexa>,…"` : une empreinte par tranche de 250 lignes, pour dire *où* le fichier a été abîmé.

La normalisation, dans `_texte_compare` :
1. décodage UTF-8 ;
2. retrait du BOM ;
3. CRLF et CR remplacés par LF ;
4. forme Unicode NFC ;
5. espaces et tabulations retirés en fin de ligne ;
6. lignes vides de fin réduites à un seul saut de ligne ;
7. les lignes `EMPREINTE` et `REPERES` sont vidées avant le calcul.

Au démarrage, `avertir_si_abime()` est appelée par `QTimer.singleShot(500, …)`. Elle avertit si le fichier n'est pas tel qu'il a été livré.

**Après toute modification d'un script**, l'empreinte doit être mise à jour. `python selftest.py le_script.py`
le fait (il lance `tamponner.py`) ; à la main :

```
python3 tamponner.py le_script.py
```

Sinon le script affichera « fichier modifié » à chaque démarrage. Mettre `EMPREINTE = ""` désactive le contrôle, mais il vaut mieux ne pas le faire.

### Thème et interface
- **Thème clair Windows 11** : palette `C`, feuille de style `STYLESHEET` dont les `@clé` sont remplacées par les couleurs.
  - Toutes les icônes sont **dessinées en QPainter** (aucune image, aucune icône Microsoft).
  - `apply_theme(app)` génère les petites images (chevrons, coches) dans un dossier temporaire.
  - Terminal Pro est en thème sombre.
- **Raccourcis** : dans Qt, `"Ctrl+X"` devient Cmd+X sur Mac. Les actions de menu utilisent `setMenuRole(NoRole)` pour rester dans nos menus.
- **Bizarrerie du Mac** : souris tout en bas de l'écran, Qt donne `y = bas + 1`. C'est ce qui faisait clignoter la Barre en masquage automatique ; voir `_on_bar(pos, geo, above)`.
- **`QLabel` interprète `<…>` comme du HTML** : pour du texte qui peut en contenir (aides, messages d'erreur, valeurs venues d'un serveur), utiliser `setTextFormat(Qt.TextFormat.PlainText)`.

### Verrou anti-exfiltration
Le verrou est posé par la Barre, le Bloc-notes, le Terminal et PaaS Explorer. C'est un « audit hook » Python (`sys.addaudithook`) posé une seule fois au démarrage, **impossible à retirer** ensuite. Il bloque :
- les **modules** interdits à l'import : `urllib.request`, `requests`, `ftplib`, `smtplib`, `asyncio`, `webbrowser`, `multiprocessing`, `ctypes` (sauf pour la Barre, qui en a besoin pour macOS), `PySide6.QtNetwork`, `QtWebEngine*`, etc. ;
- les **événements** interdits : `os.system`, `os.fork`, `os.posix_spawn`, `subprocess.Popen` (sauf liste blanche), `socket.bind`, `webbrowser.open`, etc. ;
- les **programmes lancés** : uniquement une liste blanche de **chemins absolus réels** :

  | Outil | Programmes autorisés |
  |---|---|
  | Barre | quelques commandes Apple (`CMD`) |
  | Bloc-notes | l'explorateur maison |
  | Terminal | le shell et `ssh` |
  | PaaS Explorer | aucun |

- le **réseau** :
  - `socket.getaddrinfo` n'est permis que pour des couples (hôte, port) autorisés à l'avance (`_RESEAU["hotes"]`) ;
  - `socket.connect` n'est permis que vers les IP obtenues en résolvant ces hôtes (`resoudre_autorise`).

Ce qui doit se faire *avant* la pose du verrou est fait dans `main()` juste avant `installer_verrou()`. Exemple : PaaS Explorer exporte les certificats du trousseau Mac avec `/usr/bin/security`.

L'Explorateur et l'Annoteur n'ont pas de verrou, mais :
- ils ne chargent aucun module réseau ;
- ils lancent les commandes par leur chemin complet (dictionnaire `CMD`), sans shell.

### Enregistrement des réglages
- **Explorateur, Annoteur, Barre, Bloc-notes** : `QSettings(ORG_NAME, APP_NAME)`. Le Bloc-notes garde en plus sa session et ses copies dans un dossier privé.
- **Terminal Pro et PaaS Explorer** :
  - fichier `~/Library/Application Support/<APP_NAME>/config.json`, en `chmod 600` ;
  - 10 copies de sécurité dans `copies/` avant chaque écriture ;
  - écriture atomique (fichier `.tmp` puis `os.replace`).

---

## 5. Les outils un par un

### Explorateur (`win_explorer.py`)
- Gestionnaire de fichiers Windows 11 : onglets, volet de navigation, affichages, aperçu Quick Look (`qlmanage`), recherche Spotlight (`mdfind`), corbeille, archives ZIP avec détection du « zip-slip ».
- Il marche aussi sous Windows (`CMD` contient les équivalents Windows).
- « Ouvrir avec » propose Bloc-notes Pro, l'Annoteur et Terminal Pro quand ils sont à côté.
- Raccourcis Windows : la liste est dans le docstring.

### Annoteur (`annoteur.py`)
- Coller ou ouvrir une capture, puis :
  - **découper** : rogner, lasso, fond transparent ;
  - **annoter** : cadres, cercles, flèches, texte, numéros d'étape, surligneur, pixeliser, masquer.
- Copier ou enregistrer en PNG. Pas de verrou, pas de réseau.

### Barre des tâches (`win_barre.py`)
- Barre et menu Démarrer façon Windows 11 : applications épinglées, toutes les applications, recherche, calendrier, réglages rapides, masquage automatique.
- macOS est appelé via `ctypes` (classe `ObjC`, `MacBackend`). Aucune autorisation « Accessibilité » ni « Enregistrement de l'écran » n'est nécessaire.
- Elle lance les autres scripts (`SCRIPTS`, `run_script`) et reconnaît leurs fenêtres (`detect_script`, via `ps`).
- La liste des versions des outils sort de `versions_text()`.

### Bloc-notes Pro (`blocnotespro.py`)
- Équivalent de Notepad++ :
  - onglets, coloration syntaxique ;
  - recherche et remplacement (regex, dans plusieurs fichiers), filtre de lignes, mode colonne ;
  - arbre JSON, comparaison, empreintes (hash), testeur de regex ;
  - session et copies de sécurité.
- Le verrou ne permet de lancer que l'explorateur maison (« Ouvrir le dossier »).
- **Comparateur (1.5)** :
  - lancement : clic droit sur un onglet › « Comparer avec › » ; ou ⌘+clic (⇧+clic aussi) sur un 2e onglet (`compare_pick`, icône « compare » sur l'onglet, sans quitter l'onglet actif) puis clic droit › « Comparer « A » et « B » » ; aussi Outils › Comparer… et Versions précédentes › Comparer ;
  - moteur pur, testable : `compute_diff(texte_a, texte_b, opts)` → `[DiffRow]` (gauche/droite, n° d'origine, état equal/changed/added/removed/ignored, plages dans la ligne, fins de ligne) ; `pair_block` met en face les lignes qui se ressemblent (programmation dynamique, seuil `DIFF_SIMILAR`) ; `inline_spans` : différences par mot, et par caractère dans un mot retouché ; `diff_hunks`, `diff_summary` ; `align_diff` garde l'ancienne forme ;
  - options enregistrées (`cmp_ws`, `cmp_case`, `cmp_blank`, `cmp_eol`) : espaces/indentation, casse, lignes vides (remises à leur place, état « ignored »), fins de ligne (décoché : comparées et affichées en badges CR/LF) ;
  - `CompareWindow` : résumé, « Différence n sur N », F7 / ⇧F7, F5 = « Actualiser » (relit les onglets encore ouverts, sinon garde le texte et le signale), différence courante encadrée, `DiffMap` (carte cliquable le long de la barre de défilement) ;
  - `DiffEditor` : lecture seule, sans repli (les deux côtés restent alignés), sélections calculées une fois (`_static`), copie sans les lignes de remplissage (`createMimeDataFromSelection`) ;
  - au-delà de `DIFF_BACKGROUND` lignes, calcul dans un fil à part (`_DiffJob`), la fenêtre reste utilisable.

### Terminal Pro (`terminal_psm.py`)
- Terminal à onglets façon Windows Terminal, avec son propre émulateur VT :
  - classe `Screen` ;
  - pseudo-terminal `Pty` ;
  - vue `TerminalView`.
- **Connexions SSH** directes, par clé, ou **via CyberArk PSMP** : toutes les connexions de production passent obligatoirement par PSMP.
  - Chaîne PSMP : `login_personnel@compte_technique@cible[:port]@passerelle`.
  - Le « mapping PSM » (compte technique) remplace l'environnement.
  - Le login personnel se règle dans les Paramètres (`psmpUserLogin`).
  - Le code est construit par `build_plan()` / `SshPlan`.
- **L'utilisateur tape lui-même PIN + code RSA.** Le terminal se contente de le prévenir quand le code est demandé (`CODE_PATTERN`).
- **Raison PSM tapée automatiquement.** Elle doit être envoyée **exactement**, sans faute, jamais vide ni tronquée : elle remonte dans les statistiques de l'équipe sécurité.
  - Les raisons prédéfinies `PSM_REASONS` sont reproduites au caractère près.
  - `clean_reason()` et `pick_reason()` normalisent la raison et refusent d'envoyer en cas de problème.
- **Repérage de la question de la passerelle** (`REASON_PATTERN`). Il gère :
  - les lignes repliées (`prompt_text`) ;
  - la question suivie d'un retour à la ligne (`line_above_text`) ;
  - l'état du terminal lu par `termios`, via `Pty.tty_modes()` (ECHO / ICANON) ;
  - la saisie masquée : effacement de la ligne, puis raison, puis `\r` ;
  - une fenêtre de 180 s (`autoWindow`).

  Une fenêtre de diagnostic montre la trace des décisions.
- Recherche dans un **inventaire Elasticsearch** de serveurs :
  - https uniquement, vers l'adresse exacte configurée ;
  - certificat toujours vérifié, `caFile` possible ;
  - correspondance de champs configurable pour créer les connexions.
- Verrou : il ne lance que le shell et `ssh` ; une seule destination réseau, la base Elasticsearch.

### PaaS Explorer (`paasexplorer.py`)
Réécriture complète en PySide6 du PaaSExplorer Tkinter d'origine (version 1.0.0). Il reprend :
- l'arbre comptes / clusters / namespaces / types d'objets ;
- les listes triables ;
- la vue d'ensemble dessinée (tuiles, états des pods, réplicas, CPU/mémoire) ;
- la topologie, les charts Helm, le YAML ;
- les logs, y compris suivis en direct ;
- le **mode démo**, entièrement simulé.

**Lecture seule (depuis la 2.2)** : l'outil ne modifie plus rien sur les clusters. `KubeClient` n'envoie que des `GET` (toute autre méthode lève `KubeError` 405 avant envoi) ; supprimer, mettre à l'échelle, redémarrer et le terminal dans les pods (WebSocket exec) ont été retirés. À la place, des liens ouvrent la page officielle dans le navigateur :
- **Console OpenShift** (bouton « Console », menu Cluster) : adresse trouvée comme `oc whoami --show-console` (ConfigMap `openshift-config-managed/console-public`, clé `consoleURL`), sinon `https://console-openshift-console.<ingress>` pour un cluster listé par IBM, sinon `<serveur>/console` ; modifiable dans « Avancé » d'une connexion directe ;
- liens profonds (`console_link`) : `/k8s/ns/<ns>/<ressource>/<nom>[/yaml|/terminal|/logs]`, `/k8s/cluster/projects/<ns>`, `/topology/ns/<ns>`, `/helm-releases/ns/<ns>` ; ressource = pluriel connu, sinon `groupe~version~Kind` ;
- **Terminal** (bouton, Ctrl+T, et « Terminal ↗ » par conteneur) : terminal du pod dans la console (`…/pods/<nom>/terminal`) ;
- **Portail IBM Cloud** (`portal_link`) : `https://cloud.ibm.com/kubernetes/clusters/<id>/overview?platformType=openshift|kubernetes` (format non vérifié sur le vrai portail) ;
- `open_url` n'ouvre que du `https` vers un hôte autorisé, `*.appdomain.cloud` ou une console connue.

**Favoris et recherche (2.2)** :
- étoile « Favori » (Ctrl+D) sur un namespace ou une vue ; nœud « Favoris » en haut de l'arbre ; renommage (nom parlant, affiché avec le namespace) ; enregistrés dans `favorites` du fichier de réglages ;
- champ de recherche au-dessus de l'arbre (Ctrl+P / Ctrl+K) : filtre favoris et namespaces, Entrée ouvre le premier trouvé, Échap efface ;
- les namespaces de chaque connexion sont gardés dans `nsCache` : ils s'affichent (et se cherchent) au lancement suivant, avant même de saisir un code.

**Authentification** : la clé API est impossible à créer pour l'auteur (droit `iam-identity.user-apikey.create` refusé). Il y a donc trois façons de se connecter.

1. **Connexion directe à un cluster OpenShift** (cas principal, bouton « Connexion ») :
   - on indique le serveur (« Master URL »), le ou les namespaces et un **code à usage unique** ;
   - le programme fait l'équivalent de `oc login -u passcode -p <code> --server=<serveur>` : OAuth `openshift-challenging-client`, jeton lu dans le fragment de la redirection 302 ;
   - le code se prend sur `https://iam.cloud.ibm.com/identity/passcode` (bouton « Obtenir un code… ») ;
   - aucun appel à l'API IBM Cloud ;
   - si la liste complète des namespaces est refusée (403), on prend les projets accessibles (`/apis/project.openshift.io/v1/projects`, comme `oc projects`) et on y ajoute ceux saisis.
2. **Compte IBM Cloud ouvert par code** (comme `ibmcloud login --sso`) :
   - IAM `grant_type=urn:ibm:params:oauth:grant-type:passcode`, avec le client de la CLI (`Basic bx:bx`), puis renouvellement par `refresh_token` ;
   - liste les clusters si les droits le permettent ; sinon (403), message qui renvoie vers la connexion directe ;
   - chaque cluster OpenShift demande ensuite **un nouveau code** (un code ne sert qu'une fois).

3. **Collé dans le champ du code** :
   - un jeton OpenShift `sha256~…` est accepté tel quel ;
   - un texte de 30 caractères ou plus est pris pour une clé API (`is_api_key`).

**Code expiré (2.2)** : quand le cluster répond 401 (session finie) ou qu'un code est refusé, la fenêtre du code revient **toute seule** avec l'explication (au plus une fois toutes les 20 s par connexion, pour ne pas boucler). Pareil pour un compte IBM Cloud (400/401 à la liste des clusters). Les paramètres de connexion (nom, serveur, namespaces, adresse IAM, console) sont enregistrés ; les codes jamais.

**Point non couvert** : les clusters Kubernetes IKS demandent une clé API (jeton OIDC `kube`) ; avec un code, le programme affiche un message clair.

**Sécurité**
- Codes, jetons et clés restent **en mémoire uniquement**. Sur le disque, il n'y a que :
  - pour une connexion directe : `name`, `kind: "cluster"`, `server`, `namespaces`, `iamUrl`, `console` (facultatif) ;
  - pour un compte IBM : `name`, `kind: "ibm"`, `iamUrl`, `csUrl`.
- **Lecture seule** : aucune requête autre que `GET` ne part vers un cluster (testé : le journal du faux serveur ne contient ni `DELETE`, ni `PATCH`, ni `PUT`).
- **Secrets (2.3)** : jamais téléchargés avec leurs valeurs pour les lister ou les compter (format tableau `as=Table` avec `includeObject=None` : ni valeurs, ni annotations, car `last-applied-configuration` peut les recopier) ; un secret ouvert seul est masqué (`mask_secret`) avant affichage.
- **Destinations réseau** : uniquement `*.cloud.ibm.com`, plus les adresses saisies par l'utilisateur (confirmation si elles ne sont pas chez IBM), plus les domaines ajoutés dans Paramètres › Réseau.
- **Certificats toujours vérifiés** : trousseau du Mac exporté avant le verrou, plus un certificat d'entreprise optionnel (`caFile`). Jamais `CERT_NONE` : l'option « ne pas vérifier » de l'original a été supprimée.
- **Proxy** : automatique (variables d'environnement ou réglages du Mac via `_scproxy`), aucun, ou adresse explicite (tunnel CONNECT).
- **HTTP sans `urllib.request`** : classe `Network` / objet `NET`, en `http.client` sur un socket ouvert par le programme lui-même.
- Au premier lancement, reprend la liste des comptes de l'ancien `~/Library/Application Support/PaaSExplorer/config.json`, sans les secrets ni l'option « insecure ».

**Sobriété envers les clusters (2.3) — règle impérative pour toute nouvelle fonctionnalité** : ne jamais surcharger l'API des clusters (partagée par toutes les équipes). S'il faut retirer une fonctionnalité pour respecter ça, on la retire.
- Toute requête passe par `KubeClient._raw`, donc par le limiteur `Throttle` (un par serveur, `throttle_for`) : `RATE_PER_S = 10` requêtes/s en moyenne, pointes à `RATE_BURST = 20`, `MAX_PARALLEL = 4` à la fois ; les logs suivis en direct à part (`MAX_STREAMS = 6`).
- Cache partagé `CACHE_TTL = 30` s (`_cached`) : une liste lue sert à toutes les vues (vue d'ensemble, Santé, topologie…) ; deux demandes identiques simultanées = une seule requête ; refus 403/404 gardés aussi. « Actualiser » appelle `kube.forget(ns)`.
- Sur 429 / 502 / 503 / 504 : pause générale (`Retry-After`, sinon 2 s, 4 s), abandon avec message clair après `MAX_TRIES = 3` essais. Jamais de boucle de réessais.
- Rien en tâche de fond : aucune actualisation automatique. Compteur « N requêtes/min » dans la barre d'état (`requests_last_minute`).
- Découverte groupée (`/api` et `/apis` en `apidiscovery.k8s.io/v2` ou `v2beta1`) : 2 requêtes au lieu d'une par groupe d'API ; repli automatique sur l'ancienne méthode, passée au limiteur.
- « Tous les objets » : ne compte que les types visibles à l'écran (puis au fil du défilement), 2 à la fois, avec `count()` = une requête `limit=1` en métadonnées seules (le cluster donne `remainingItemCount`), sans télécharger les objets. Les listes déjà en cache sont comptées sans requête.
- Coût mesuré : ouvrir la vue d'ensemble d'un namespace ≈ 24 requêtes (4 à la fois), la topologie juste après = 0 (cache).
- Test bloquant : le faux serveur horodate chaque requête et compte celles en cours ; `test_paas.py` (banc d'essai d'origine, pas dans le dépôt) échoue si la pointe dépasse 30/s sur une seconde ou s'il y a plus de 4 requêtes simultanées.

**Panneau Santé (2.3)** : en haut de la vue d'ensemble d'un namespace. `health_findings(data)` (fonction pure, dans le noyau) analyse les listes déjà lues et renvoie des constats triés (Critique / Alerte / Risque), chacun avec ses preuves, l'objet pour le lien « Console ↗ » et, pour un plantage, de quoi ouvrir « Logs du plantage » (conteneur précédent, une requête au clic). Détecte :
- pod tué faute de mémoire (OOMKilled, avec limite et consommation), plantage en boucle, image introuvable, conteneur qui ne démarre pas, pod en attente de place (Unschedulable), pod en échec ou expulsé, redémarrage récent ;
- deployment / statefulset bloqué (`ProgressDeadlineExceeded`) ou sans pod prêt ;
- quota (commandé par Terraform) plein ou à 90 %, et **prochaine mise à jour bloquée** : place libre du quota comparée à ce que demande un pod de plus (`maxSurge`) ;
- certificat de route expiré ou qui expire sous 30 jours (`cert_not_after` : lecture DER minimale, sans bibliothèque) ;
- service sans aucun pod prêt (critique si une route pointe dessus) ;
- job en échec (24 h), événements récents : sonde en échec, volume non monté, pods non créés pour quota dépassé ;
- mémoire au-delà de 90 % de la limite (« Risque », pas une panne).
« Copier pour le ticket » met dans le presse-papiers un texte propre (`health_report`) avec preuves et liens. Le mode démo contient des cas (plantage en boucle, OOM, quota presque plein).

**Ajouts de la 2.4** (aucun ne dépend de droits supplémentaires ; tous passent par le limiteur et le cache) :
- **Dossiers d'application** dans les favoris : `folders` (nom, code AP) dans la config, chaque favori a `folder`, `env` (dev / hors-prod / prod) et `server`. Un seul niveau. Ranger par clic droit (« Ranger dans le dossier ») ou glisser-déposer. Les menus du clic droit utilisent `Glyphs` (traits) ou `Icons` (formes colorées, dont « folder ») : ne pas les confondre ; `Glyphs` dessine une icône vide pour un nom inconnu, et un test (« menus du clic droit ») ouvre le menu de chaque élément de l'arbre (corrigé en 2.9 : ces menus plantaient sur Favoris, favoris, namespaces et dossiers) (favori ou namespace sur un dossier, logique dans `_drop_folder`). Recherche par nom ou code AP. Renommer une connexion met à jour ses favoris ; une connexion recréée sous un autre nom est retrouvée par son serveur (`_fav_loc`). Page du dossier (`_load_folder`) : environnement, état rapide (`quick_state`) et versions déployées (`image_version`), 2 requêtes par namespace **déjà connecté** (jamais de demande de code en rafale), au clic seulement.
- **« Qui contacter ? »** sur la vue d'ensemble (`project_info` + `contacts_from`) : demandeur du projet, nom, description, étiquettes ou annotations qui parlent d'équipe, de responsable, de contact ou de code AP. Repris dans « Copier pour le ticket ».
- **« Changements »** (nœud de chaque namespace, `ChangesView`) : `change_timeline` à partir des listes déjà lues (révisions des ReplicaSets avec changement d'image, révisions Helm en **métadonnées seules** via `list_meta`, configmaps créés / modifiés via `managedFields`, pods créés, redémarrages, mises à l'échelle, alertes). **Photos** : `take_snapshot` enregistre dans `<dossier de config>/photos/` les objets ramenés à l'essentiel (`snapshot_object` : sans état ni champs techniques, secrets = type + nombre de clés), `compare_snapshot` relit l'état actuel et affiche les différences champ par champ (`compare_snapshots`, `compare_report`).
- **« Revue avant mise en prod »** (`ReviewView`, `review_findings`) : un seul réplica (ignoré si le favori du namespace est en dev ou hors-prod), pas de sonde de disponibilité, pas de sonde de vie, image `:latest` ou sans version, pas de limite mémoire ou de réservation, service sans pod prêt. Chaque règle se désactive (`reviewRules` dans la config).
- **Logs de tous les pods** d'un deployment / statefulset / daemonset / replicaset / job (`MergedLogsTab`) : 5 pods au plus, mélangés par horodatage, une couleur par pod, « Erreurs seulement », recherche, suivi en direct qui reprend après la dernière ligne reçue (`sinceTime`, pas de doublon).
- **« Copier la commande oc »** (Ctrl+Maj+C, `oc_command`) : la commande équivalente à la vue, à la sélection ou à l'onglet de logs.
- **GreenOps (2.7)**, nœud « GreenOps » de chaque namespace (`GreenOpsView`, `greenops_report`, `greenops_terraform`), par namespace seulement : pour chaque ligne du quota (commandé par Terraform, le plus strict si plusieurs quotas) → besoin calculé (pods au maximum = `maxReplicas` de l'autoscaling sinon réplicas, + place pour mettre à jour la plus grosse appli via `maxSurge`, + cronjobs × parallélisme, + pods seuls, volumes demandés ; jamais moins que le réservé actuel + une mise à jour, pour ne jamais proposer une baisse qui bloquerait les déploiements), avec `GREEN_MARGIN` = 20 % ; réservé = `status.used` du quota ; consommé = métriques (photo du moment, « piste » si on réserve plus de 3 fois ce qu'on consomme). Valeur proposée arrondie (0,5 cœur, 1 Gio) ; « rendable sans risque » seulement si le gain dépasse 10 % et 0,5 cœur / 1 Gio ; jamais de gain proposé sur un nombre (pods). Daemonsets et jobs ponctuels non comptés (dit à l'écran). Sans droit sur le quota, l'autoscaling ou les métriques : message clair, pas d'erreur. « Copier pour la demande Terraform » : valeurs actuelles → proposées + détail du calcul. **Graphiques (2.8)** : `GreenOpsView` est une page qui défile ; `_OverviewCanvas` dessine une carte « Commandé, nécessaire, réservé, consommé » (une ligne `bullet_row` par ressource du quota : piste grise = commandé, barre bleue = réservé, fine barre orange = consommé, trait noir = nécessaire, zone verte = rendable, zone rouge = manquant ; bulle d'aide avec toutes les valeurs au survol ; légende `green_legend`) puis deux cartes « Mémoire / CPU nécessaire par appli » (`hbar_chart`, 8 plus grosses). Couleurs `GREEN_SERIES` (bleu #257de0, orange #f47230, validées daltonisme) ; vert/rouge réservés aux états. Les tableaux de valeurs exactes restent dessous. **Section expérimentale : si elle ne marche pas sur le vrai cluster, l'auteur a décidé de la retirer simplement** (vue, nœud, fonctions `greenops_*` ; rien d'autre n'en dépend).
- **Liens d'un dossier (2.6)** : chaque dossier a `links` (nom, url, type ; type « » = reconnu d'après l'adresse par `detect_link_type`, dans l'ordre de `LINK_TYPES` : pipelines GitLab CI (2.10 : `/-/pipelines`, `/-/jobs`…), chaîne de livraison (RADEON, Jenkins, Tekton), ArgoCD, Vault, Dynatrace, Jira, ServiceNow, supervision, logs, doc, Terraform, qualité, code source, Espace DevOps (outil interne, mot « devops » dans l'adresse, reconnu en dernier), autre). Une icône dessinée par type (`lk_*`, pas les logos des marques). Liens affichés sous le dossier dans l'arbre et dans la barre `LinksBar` au-dessus des vues (page du dossier et toutes les vues d'un namespace rangé dans le dossier). `check_link` : https seulement, ni identifiant, ni jeton, ni mot de passe dans l'adresse. Ouverture par le navigateur (`open_user_link`), aucune requête de l'outil vers ces services. Clic droit sur un dossier › « Ajouter les pipelines GitLab CI… » : boîte du lien avec le type GitLab CI déjà choisi ; l'adresse du projet suffit, `pipelines_url` la complète en `…/-/pipelines` (laisse telle quelle une adresse déjà dans le projet `/-/…`). **Ordre des liens (2.11)** : `move_link(k, j, j2)` ; clic droit › Monter / Descendre, ⌥↑ / ⌥↓ sur le lien sélectionné (`QShortcut` sur l'arbre), ou glisser un lien sur un autre lien du même dossier (il prend sa place) ou sur son dossier (il passe en premier) : `_drop_link`. L'ordre vaut aussi pour la barre des liens.
- **Dossiers repliés au lancement (2.11)** : au premier rendu de « Favoris » (`_render_favorites`), le nœud « Favoris » est ouvert mais les dossiers sont repliés ; ensuite chaque dossier garde son état, et un dossier créé ou dans lequel on range un favori (`open_folder`) s'ouvre.
- **Ordre des favoris (2.12)** : ordre manuel = ordre de la liste `favorites` (`_fav_members` ne trie plus). Monter / Descendre (clic droit), ⌥↑ / ⌥↓ (`_move_current_item`, liens et favoris), glisser un favori sur un favori du même dossier (il prend sa place) ou sur son dossier / « Favoris » (il passe en premier) : `_drop_fav_order`, `_reorder_favorite`. Sur un favori d'un autre dossier, c'est toujours un rangement. Un favori rangé dans un autre dossier y arrive en dernier. Sélection après déplacement sans ouvrir la vue (`_select_nav`). Passage depuis une version d'avant : `_ensure_fav_order` reprend une fois l'ancien tri (environnement puis nom), marqueur `favOrder` dans les réglages.
- **Ordre des dossiers (2.13)** : `move_folder(k, k2)` (ordre de la liste `folders`) ; clic droit sur un dossier › Monter / Descendre, ⌥↑ / ⌥↓, ou glisser un dossier sur un autre (il prend sa place) : `_drop_folder_order`. L'état ouvert / fermé de chaque dossier est retrouvé par son nom (`FOLDER_ROLE` sur l'élément de l'arbre), pas par sa place ; un dossier renommé garde son état.
- **Glisser-déposer dans l'arbre (2.14)** : l'élément glissé est celui sur lequel on a appuyé (`_press_iid`, relevé sur l'appui dans le viewport), pas la sélection : appuyer sur un favori ouvre sa vue, ce qui déplaçait la sélection sur le namespace et faisait refuser le glisser. Décision du dépôt dans `_drop_action(source, cible)`. Un favori (ou un dossier) ouvert d'un clic reste sélectionné dans l'arbre (`_sync_nav`), pour ⌥↑ / ⌥↓.
- **Panneau de gauche (2.10)** : `GripSplitter` (poignées de 7 px, un trait de 1 px au milieu, bleu au survol ; double-clic = largeur d'origine `NAV_WIDTH` = 290). Largeur enregistrée dans `navWidth` 0,6 s après chaque déplacement (et à la fermeture), reprise au lancement (entre 180 et 900). La zone centrale a une largeur minimale fixe (`CENTER_MIN_WIDTH` = 460) : le contenu d'une vue ne doit jamais bloquer le panneau. Les rangées de cases ou de boutons passent à la ligne (`FlowLayout`, revue et changements) ; un test vérifie qu'aucune vue n'impose plus de 640 px.
- **Corrections (2.6)** : raccourcis à jour, heure réelle des données (« données lues à », `fetched_at`), suppression d'une photo avec confirmation, sous-titres des tuiles coupés proprement, recherche du haut active sur la revue et les changements, Ctrl+F dans les logs de tous les pods.
- **Mode démo discret (2.5)** : plus de bandeau « MODE DÉMO » dans la barre d'état ; on l'active seulement par Aide › Mode démonstration ; le compte « Démonstration (données simulées) » s'affiche en gris, en bas de l'arbre.

**Reste à coder** (décidé avec l'auteur) :
- **Fin de session dans la barre d'état** : attend l'essai réel de la connexion par code.
Écarté : notifications en tâche de fond, test HTTP des routes depuis le Mac, valeurs des secrets, dernière vue gardée hors connexion, voyant automatique des dossiers, tout balayage de l'ensemble des namespaces d'un cluster.

**À valider sur le vrai IBM Cloud** (seulement testé contre des faux serveurs pour l'instant) :
- le certificat du serveur OpenShift ;
- un éventuel proxy configuré par fichier PAC (non détecté : le saisir à la main) ;
- le flux OAuth par code ;
- l'adresse de la console et le format des liens du portail IBM Cloud ;
- la découverte groupée, le format tableau des secrets et `remainingItemCount` sur la version d'OpenShift utilisée ;
- les droits de lecture des quotas, endpoints et métriques.

---

## 6. Méthode de travail recommandée

`python` désigne ici le Python du venv : `~/mac/explorer/venv/bin/python`.

1. **Sauvegarder** le fichier avant de le modifier (`sauvegardes/<script>_<version>.py`).
2. Modifier en restant compatible Python 3.9, sans dépendance nouvelle, sans caractère invisible littéral, sans `\` de continuation en fin de ligne (une espace ajoutée par la copie casse le fichier : utiliser des parenthèses).
3. Augmenter `VERSION` et mettre à jour `VERSION_DATE`.
4. Vérifier avec **une seule commande**, `python selftest.py script.py`, qui doit finir par « RÉSULTAT : OK ».
   Elle fait, dans l'ordre : compilation, caractères invisibles, pyflakes, empreinte (`tamponner.py`),
   « fichier intact » (`--version`), essai de l'interface. Le lancement réel sur le Mac est fait par l'auteur.
5. Livrer le fichier **complet**, avec son nombre de lignes et sa dernière ligne.

`selftest.py` lance l'outil hors écran (`QT_QPA_PLATFORM=offscreen`), avec un `HOME` temporaire pour ne pas toucher aux vrais réglages, réseau coupé, sur les données du mode démo. Il laisse une capture et une description texte de chaque fenêtre dans `selftest_sortie/<script>/`. Les faux serveurs (passerelle PSMP simulée, faux IBM Cloud en HTTPS avec une autorité de certification de test, faux proxy CONNECT) ont servi au banc d'essai d'origine, qui n'est pas dans le dépôt.

Attention : dans un banc de test, `processEvents()` n'exécute pas les `deleteLater()`. Cacher les widgets avant de les libérer (voir `drop_layout_items`).

---

## 7. Pièges déjà rencontrés

| Problème | Cause | Solution en place |
|---|---|---|
| Recherche du Bloc-notes morte après copie | U+2029 littéral disparu au copier-coller | Échappements `\u…` ; `tamponner.py` refuse les invisibles |
| Alerte « fichier modifié » après collage dans git | Fins de ligne et espaces changés par l'éditeur web | Normalisation avant l'empreinte |
| Barre qui clignote en bas de l'écran | Souris à `y = bas + 1` sur Mac | Tolérance dans `_on_bar` |
| Raison PSM jamais tapée | Question repliée, question suivie d'un retour à la ligne, saisie masquée, délai dépassé | Voir § 5, Terminal Pro |
| « deallocating None » au lancement | PySide6 6.12 avec Python ≤ 3.11 | `PySide6-Essentials<6.12` + `verifier_pyside()` |
| Certificats refusés en Python sur Mac | Python d'Apple sans magasin de certificats | Export du trousseau avant le verrou |
| Molette sans effet dans la vue d'ensemble (original Tk) | `int(-delta/120)*3` vaut 0 sur Mac | Vue d'ensemble dans un `QScrollArea` |
| Texte « <code> » invisible dans une aide | `QLabel` lit du HTML | `setTextFormat(PlainText)` |
| Clé API impossible à créer | Droit IAM refusé | Connexion par code à usage unique (PaaS 2.1) |
| Modifications faites hors circuit officiel | Supprimer / scaler / exec depuis l'outil | Outil en lecture seule, liens vers la console OpenShift (PaaS 2.2) |
| Rafale de centaines de requêtes sur le cluster | « Tous les objets » téléchargeait chaque type pour le compter | Limiteur, cache partagé, comptage `limit=1` des seuls types visibles (PaaS 2.3) |
| Valeurs de secrets reçues malgré le masquage | Annotation `last-applied-configuration` jointe au tableau | `includeObject=None` (PaaS 2.3) |
