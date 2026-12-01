# Contexte : l'Explorateur (`win_explorer.py`)

Ce fichier donne à une IA tout ce qu'il faut pour faire évoluer ce script sans casser ses règles. À coller au début
d'une conversation, ou à placer à la racine du dépôt sous le nom `CLAUDE.md`.

État au 01/12/2026 : version **1.3 du 26/11/2026**, **4584 lignes**.

---

## 1. Ce que c'est

Un gestionnaire de fichiers au look de l'Explorateur Windows 11, écrit en Python + PySide6, pour remplacer le
Finder sur un Mac d'entreprise. **Un seul fichier autonome** qui se termine par la ligne `sys.exit(main())`.

Lancement, avec un venv utilisateur :

```
~/mac/explorer/venv/bin/python ~/mac/explorer/win_explorer.py [dossier]
python3 win_explorer.py --version     # version, puis « fichier intact » ou « FICHIER MODIFIÉ OU ABÎMÉ… »
```

Le dépôt git s'appelle `script4mac`.

### Fonctions
- **Onglets** (Ctrl+T / Ctrl+W / Ctrl+Tab), nouvelle fenêtre.
- **Volet de navigation** :
  - Accueil ;
  - Accès rapide : dossiers spéciaux à leur vrai emplacement (`special_folders`), plus les dossiers épinglés ;
  - stockage en ligne : iCloud Drive et `~/Library/CloudStorage` sur Mac, OneDrive sous Windows ;
  - Ce PC, avec les volumes (« Éjecter » sur Mac).
- **Barre d'adresse** en fil d'Ariane cliquable (`AddressBar`, `CrumbArea`), éditable (Ctrl+L, Alt+D, F4).
- **Six affichages** (`VIEW_MODES`) : très grandes, grandes, moyennes et petites icônes, liste, détails. Ctrl+Maj+1…6, et Ctrl+molette pour le zoom. Miniatures des images (`ThumbCache`, liste fixe de formats).
- **Recherche** : filtre du dossier, puis Entrée pour chercher dans les sous-dossiers (Spotlight `mdfind`, en local, sur Mac).
- **Aperçu** Quick Look (Espace, `qlmanage`).
- **Opérations sur les fichiers**, faites dans un thread (`FileJob`) :
  - copier, couper, coller ; « coller en déplaçant » ;
  - glisser-déposer ;
  - renommer (F2) ;
  - nouveau dossier ;
  - corbeille (`QFile.moveToTrash`) ;
  - suppression définitive (Maj+Suppr, avec confirmation).
- **ZIP** : compresser ; « Extraire tout… » avec détection des archives piégées (« zip-slip », `zip_is_clean`).
- **Menus contextuels** :
  - ouvrir, ouvrir dans un nouvel onglet ou une nouvelle fenêtre ;
  - ouvrir avec TextEdit, Aperçu, Visual Studio Code (`vscode_path`) ou une autre application ;
  - afficher dans le Finder ;
  - ouvrir dans le Terminal ;
  - copier le chemin ;
  - épingler / désépingler dans l'Accès rapide ;
  - afficher le contenu du paquet ;
  - propriétés (Alt+Entrée, `PropertiesDialog`).
- **Options** : fichiers cachés, extensions masquées.
- Les **raccourcis** complets sont dans le docstring en tête du fichier. Cmd et Ctrl marchent tous les deux.

### Organisation du code (dans l'ordre du fichier)

| Partie | Contenu |
|---|---|
| En-tête | Docstring (raccourcis), imports, `IS_MAC` / `IS_WIN`, `_P` (module de chemins), `APP_NAME = "Explorateur"`, `VERSION`, `VERSION_DATE`, `ORG_NAME`, `version_details()`, `EMPREINTE`, `REPERES` |
| Intégrité | `_texte_compare`, `empreinte_fichier`, `reperes_fichier`, `ecart_fichier`, `fichier_intact`, `avertir_si_abime` |
| Chemins | `chemin_court` (affiche `~`), `norm`, `pjoin`, `pdir`, `native`, `volume_root`, `volumes`, `subfolders` |
| Thème | palette, `VIEW_MODES`, `ZOOM_ORDER`, formats de miniatures |
| Utilitaires | `special_folders`, formats de taille (`fmt_*`), `type_text`, `unique_path`, `local_paths`, `settings()`, `pinned_folders()` |
| Commandes | `CMD` (chemins complets), `vscode_path`, `MAC_OPEN_WITH`, `detached` |
| Icônes | dessinées en QPainter : `@_icon("nom")`, classe `Icons`, `location_icon` |
| Style | `STYLESHEET`, `apply_theme`, `style_menu`, `make_menu`, `popup`, `menu_item`, `icon_row` |
| Fichiers | `copy_item`, `move_item`, `remove_item`, `trash_item`, `zip_items`, `zip_is_clean`, `unzip_item`, `FileJob` |
| Vues | `ThumbCache`, `FileProxy` (tri naturel, filtres), `drop_action`, `DragDropMixin`, `FileViewMixin`, `DetailsView`, `IconsView`, `RenameDelegate`, `IconDelegate` |
| Navigation | `AddressBar`, `SearchBox`, `NavDelegate`, `NavTree`, `HomePage`, `ThisPCPage`, `TileList` |
| Fenêtres | `PropertiesDialog`, `SearchDialog`, `ExplorerTab`, `TabBar`, `MainWindow` |
| Démarrage | `verifier_pyside()`, `main()` |

---

## 2. Contraintes impératives

### Le poste
- Mac d'entreprise **sans droits administrateur** : impossible d'installer une application non signée. Tout tourne en script Python dans un venv utilisateur.
- **Python d'Apple 3.9**. Le code doit rester **compatible Python 3.9**. À proscrire :
  - `match` ;
  - les types `X | Y` évalués à l'exécution ;
  - `zip(strict=)`, `dataclass(slots=)` ;
  - toute autre nouveauté de Python 3.10 ou plus récent.
- **PySide6-Essentials et la bibliothèque standard, rien d'autre.** Ne charger que **QtCore, QtGui et QtWidgets** : jamais `QtNetwork`, `QtWebEngine`, `requests`, `urllib.request`.
- **Aucun accès réseau.** Les seuls réglages enregistrés sont la fenêtre, le dernier dossier, les dossiers épinglés, l'affichage et les options.
- **Commandes système toujours par leur chemin complet** (dictionnaire `CMD`), sans shell. Un programme du même nom posé dans le dossier courant ne doit jamais pouvoir être lancé à la place du vrai.
- **PySide6 6.12 plante avec Python ≤ 3.11** (« deallocating None »). Il faut `pip install "PySide6-Essentials<6.12"`. `verifier_pyside()` le vérifie au lancement et affiche un message clair.

### Le déploiement par copier-coller
- **Personne ne peut téléverser de fichier** : le script est recopié **en entier**, par copier-coller, dans l'éditeur web de git.
  - Toujours livrer le fichier complet, jamais un extrait.
  - Indiquer son nombre de lignes et sa dernière ligne (`sys.exit(main())`), pour vérifier que la copie est complète.
- **Aucun caractère invisible écrit tel quel dans le code source.** Écrire `\u00a0`, `\u2028`, `\u2029`, `\u200b`, `\ufeff`… en échappement.
  - Concerne les catégories Unicode Zs (hors espace normal), Zl, Zp, Cf, Cc, Co.
  - Ces caractères disparaissent pendant le copier-coller et cassent le code sans bruit.
- L'éditeur web de git peut changer les fins de ligne, les espaces en fin de ligne et les lignes vides de fin. Le contrôle d'intégrité ignore exprès ces différences (§ 4).

---

## 3. Règles de l'auteur (à respecter dans toute modification)

- **Ne jamais demander de mot de passe.** L'auteur les tape toujours lui-même. Rien de secret n'est enregistré sur le disque.
- **Sauvegarder avant de modifier ; ne rien supprimer sans son accord.**
- **Son nom réel ne doit apparaître nulle part.**
  - Dans l'interface, les chemins s'affichent avec `~` (`chemin_court`).
  - Aucun nom de compte dans le code, les messages ou les captures.
- **Réponses en français**, directes, sans détours ni morale.
- À chaque livraison :
  - **augmenter `VERSION`** et mettre à jour `VERSION_DATE` (format `jj/mm/aaaa`) à **chaque** modification ;
  - livrer le fichier complet, avec son nombre de lignes et sa dernière ligne.

---

## 4. Conventions du script

### En-tête et version
- `APP_NAME = "Explorateur"`, `ORG_NAME = "explorateur-maison"`, `VERSION = "x.y"`, `VERSION_DATE = "jj/mm/aaaa"`.
- `version_details()` renvoie la version, Python et PySide6, pour comparer avec un collègue.
- `python3 win_explorer.py --version` affiche la version et l'état du fichier.

### Contrôle d'intégrité (`EMPREINTE` / `REPERES`)
Deux lignes en tête du script :
- `EMPREINTE = "<16 hexa>"` : les 16 premiers caractères du SHA-256 du texte **normalisé** ;
- `REPERES = "<nb lignes>:<8 hexa>,<8 hexa>,…"` : le nombre de lignes, puis une empreinte par tranche de 250 lignes (8 premiers caractères du SHA-256 des lignes de la tranche jointes par `\n`). Cela permet de dire *où* le fichier a été abîmé.

La normalisation, dans `_texte_compare` :
1. décodage UTF-8 ;
2. retrait du BOM ;
3. CRLF et CR remplacés par LF ;
4. forme Unicode NFC ;
5. espaces et tabulations retirés en fin de ligne ;
6. lignes vides de fin réduites à un seul saut de ligne ;
7. les lignes `EMPREINTE = "…"` et `REPERES = "…"` sont vidées avant le calcul.

Au démarrage, `avertir_si_abime()` est appelée par `QTimer.singleShot(500, …)`. Elle avertit si le fichier n'est pas tel qu'il a été livré, en indiquant l'écart.

**Après toute modification, il faut recalculer ces deux lignes**, avec l'outil `tamponner.py` du dépôt :

```
python3 tamponner.py win_explorer.py
```

Sans lui, il faut appliquer à la main l'algorithme ci-dessus. Sinon le script affichera « fichier modifié » à chaque démarrage. Mettre `EMPREINTE = ""` désactive le contrôle, mais il vaut mieux ne pas le faire.

### Thème et interface
- **Thème clair Windows 11** : palette `C`, feuille de style `STYLESHEET` dont les `@clé` sont remplacées par les couleurs.
- Toutes les icônes sont **dessinées en QPainter** : aucune image, aucune icône Microsoft.
- `apply_theme(app)` génère les petites images (chevrons, coches) dans un dossier temporaire.
- **Raccourcis** : dans Qt, `"Ctrl+X"` devient Cmd+X sur Mac. Les actions de menu utilisent `setMenuRole(NoRole)` pour rester dans nos menus.
- **`QLabel` interprète `<…>` comme du HTML** : pour du texte qui peut en contenir (noms de fichiers, messages d'erreur), utiliser `setTextFormat(Qt.TextFormat.PlainText)`, ou `safe_tip` pour les infobulles.

### Réglages
`QSettings(ORG_NAME, APP_NAME)` (fonction `settings()`). Clés :
- `geometry`, `splitter`, `header` ;
- `last_location`, `pinned`, `view_mode` ;
- `show_hidden`, `hide_ext`.

### Mac et Windows
- Le script marche aussi sous Windows :
  - `IS_WIN` ;
  - `CMD` contient `explorer.exe`, `OpenWith.exe`, PowerShell et Windows Terminal ;
  - OneDrive dans le volet ;
  - libellé « Ouvrir dans l'Explorateur Windows ».
- Tous les chemins passent par `norm` / `pjoin` / `pdir` et le module `_P`.
  - `_P` vaut `os.path`, et peut être remplacé par `ntpath` dans un test pour simuler les chemins Windows.
  - En interne, les chemins sont toujours en `/` (`C:/Users/...`).
- « Ouvrir avec » peut aussi proposer des scripts voisins rangés dans le même dossier s'ils sont présents (`_outil_voisin`). Ne pas modifier ce mécanisme sans demande.

---

## 5. Méthode de travail recommandée

1. **Sauvegarder** le fichier avant de le modifier.
2. Modifier en restant compatible Python 3.9, sans dépendance nouvelle, sans caractère invisible littéral.
3. Augmenter `VERSION` et mettre à jour `VERSION_DATE`.
4. Vérifier :
   - `python3 -m pyflakes win_explorer.py` (ou au minimum `python3 -m py_compile win_explorer.py`) ;
   - `python3 win_explorer.py --version` ;
   - lancement réel sur le Mac.
5. Recalculer `EMPREINTE` et `REPERES` (`python3 tamponner.py win_explorer.py`).
6. Livrer le fichier **complet**, avec son nombre de lignes et sa dernière ligne.

Tests hors écran possibles sous Linux :
- `QT_QPA_PLATFORM=offscreen` ;
- `HOME` pointé vers un dossier temporaire, pour ne pas toucher aux vrais réglages ;
- `_P = ntpath` et `IS_WIN = True` pour vérifier les règles de chemins Windows (`norm("C:\\Users\\x\\")` doit donner `"C:/Users/x"`, `pdir("C:/")` doit donner `"C:/"`).

Dans un banc de test, `processEvents()` n'exécute pas les `deleteLater()` : cacher les widgets avant de les libérer.

---

## 6. Pièges déjà rencontrés

| Problème | Cause | Solution en place |
|---|---|---|
| Code cassé après copie dans git, sans erreur visible | Caractère invisible littéral (U+2029…) disparu au copier-coller | Échappements `\u…` ; l'outil de tampon refuse les invisibles |
| Alerte « fichier modifié » après collage dans git | Fins de ligne et espaces changés par l'éditeur web | Normalisation avant l'empreinte |
| « deallocating None » au lancement | PySide6 6.12 avec Python ≤ 3.11 | `PySide6-Essentials<6.12` + `verifier_pyside()` |
| Texte entre `<…>` invisible dans une étiquette | `QLabel` lit du HTML | `setTextFormat(PlainText)` / `safe_tip` |
| Archive ZIP qui écrit hors du dossier choisi | Chemins `../` dans l'archive (« zip-slip ») | `zip_is_clean` avant l'extraction |
| Corbeille impossible sur un volume réseau | `moveToTrash` refusé | Message clair : Maj+Suppr pour supprimer définitivement |
