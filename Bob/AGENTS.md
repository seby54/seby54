# script4mac : contexte pour l'IA

Ce fichier est lu automatiquement par Bob au début de chaque tâche. Le détail complet
(conventions communes, fonctionnement de chaque outil, pièges déjà rencontrés) est dans
`bob.md` : lis la partie commune et la section de l'outil concerné avant de modifier
quoi que ce soit.

Réponds en français, directement, sans détours.

## Les outils

Outils de bureau en Python + PySide6 pour un Mac d'entreprise (parfois testés sous Windows).
Chaque outil est **un seul fichier autonome** qui se termine par la ligne `sys.exit(main())`.

| Fichier | Outil |
|---|---|
| `win_explorer.py` | Explorateur de fichiers façon Windows 11 (remplace le Finder) |
| `win_barre.py` | Barre des tâches et menu Démarrer façon Windows 11 |
| `blocnotespro.py` | Éditeur de texte façon Notepad++ |
| `terminal_psm.py` | Terminal à onglets, SSH direct ou via CyberArk PSMP (Mac seulement) |
| `annoteur.py` | Captures d'écran annotées pour la documentation |
| `paasexplorer.py` | Explorateur de clusters OpenShift / IKS sur IBM Cloud (lecture seule) |
| `aapexplorer.py` | Client Ansible Automation Platform (consulter, lancer, relancer, annuler des jobs) |

Aussi dans le dépôt : `selftest.py` (vérification complète d'un outil), `tamponner.py` (empreinte
d'intégrité, lancé par `selftest.py`),
`bob.md`, `README.md`, le dossier `icones/`.

Sur le Mac, tout est dans `~/mac/explorer/` avec un venv commun :
`~/mac/explorer/venv/bin/python ~/mac/explorer/<outil>.py`

Un nouvel outil doit être ajouté dans `SCRIPTS` et `icon_for` de `win_barre.py` pour apparaître
dans le menu Démarrer.

## Contraintes non négociables

**Poste**
- Mac d'entreprise sans droits administrateur : uniquement des scripts Python dans un venv.
- **Compatible Python 3.9** : pas de `match`, pas de types `X | Y` évalués à l'exécution, pas de
  `zip(strict=)` ni `dataclass(slots=)`, rien qui demande Python 3.10 ou plus.
- **PySide6-Essentials (version inférieure à 6.12) et la bibliothèque standard, rien d'autre.**
  Seulement QtCore, QtGui et QtWidgets. Jamais `requests`, `urllib.request`, `QtNetwork`, `QtWebEngine`.

**Copier-coller dans git** (personne ne peut téléverser de fichier)
- Aucun caractère invisible écrit tel quel dans le code (espaces insécables, U+2028, U+2029,
  U+200B, U+FEFF...) : toujours sous forme d'échappement (`\u00a0`). `tamponner.py` refuse
  un fichier qui en contient.
- Jamais de `\` en fin de ligne pour continuer une instruction : une espace ajoutée par la copie
  casse tout le fichier. Utilise des parenthèses.

**Sécurité**
- Ne jamais demander, enregistrer, journaliser ni afficher un mot de passe, un PIN, un code RSA,
  un jeton ou une clé : l'utilisateur les tape lui-même, ils restent en mémoire seulement.
- Chaque outil réseau a un **verrou** : seules les destinations prévues sont autorisées et les
  certificats sont **toujours** vérifiés. Ne jamais désactiver la vérification, ne jamais élargir
  le verrou sans accord explicite.
- Aucune donnée envoyée ailleurs que vers le service de l'outil. Rien qui ressemble à un logiciel
  malveillant : pas de code téléchargé, pas d'obfuscation, pas de lancement caché au démarrage.
- Le nom réel de l'utilisateur n'apparaît nulle part : chemins affichés avec `~`
  (`short_path` / `chemin_court`), aucun nom de compte dans le code, les messages ou les captures.

**PaaS Explorer**
- Lecture seule : aucune requête qui modifie le cluster. Les modifications passent par la console
  officielle (lien).
- Ne jamais surcharger IBM Cloud ni les clusters : tout passe par le limiteur unique par cluster
  (environ 10 requêtes/s, pointes à 20, 4 simultanées) et le cache partagé. Jamais de balayage de
  tous les namespaces d'un cluster. Jamais de téléchargement de la valeur des secrets.
- Si une fonction demandée ne peut pas respecter cette sobriété, dis-le au lieu de la coder.

**AAP Explorer**
- Au plus 10 requêtes/s et 3 simultanées. Seules écritures permises : lancer, relancer, annuler un job.

## Avant de modifier un outil

1. Copie la version actuelle dans `sauvegardes/<outil>_<version>.py` (crée le dossier s'il manque).
   Ne supprime jamais rien sans accord.
2. Lis la section de l'outil dans `bob.md`.
3. Repère dans le fichier les briques existantes (thème, réseau, limiteur, travail en arrière-plan,
   boîtes de dialogue, mode démo) et réutilise-les.

## Après chaque modification

1. Augmente `VERSION` et mets `VERSION_DATE` à jour (format jj/mm/aaaa).
2. Lance **une seule commande** (`python` = `~/mac/explorer/venv/bin/python`) :

   ```
   python selftest.py <outil>.py
   ```

   Elle doit finir par « RÉSULTAT : OK ». Elle fait tout, dans l'ordre : compilation, caractères
   invisibles, pyflakes, mise à jour de l'empreinte par `tamponner.py`, contrôle « fichier intact »,
   puis essai de l'interface hors écran, sans réseau, sur les données du mode démo.
   Ne lance pas `tamponner.py` à part. Si pyflakes manque : `pip install pyflakes` dans le venv.

- `selftest.py` laisse une capture et une **description texte** de chaque fenêtre dans
  `selftest_sortie/<outil>/` : lis les fichiers `.txt` pour vérifier ce qui s'affiche vraiment.
- Toute nouvelle vue ou fonction doit avoir des données dans le mode démo et une étape dans le
  scénario de l'outil dans `selftest.py` (avec au moins un `t.verifier(...)`).
- Ne teste jamais contre les vrais serveurs (IBM Cloud, clusters, AAP) : c'est l'utilisateur qui
  fait le premier essai réel.

## Fin de tâche

Termine toujours par :
- les fichiers modifiés, et lesquels sont indispensables ;
- pour chaque fichier : version, nombre de lignes, dernière ligne (pour vérifier la copie) ;
- la sortie de `selftest.py` (au moins les lignes ÉCHEC et RÉSULTAT) ;
- ce qui n'a pas pu être testé (en particulier tout ce qui dépend du vrai serveur).
