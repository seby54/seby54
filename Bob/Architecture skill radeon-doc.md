# Skill « radeon-doc » : architecture

Skill qui permet à un assistant IA (IBM Bob) de répondre aux questions sur les pipelines de déploiement CI/CD IaaS et PaaS, à partir de notre documentation Confluence (environ 300 pages, avec captures d'écran et schémas draw.io).

## 1. Objectifs

- **Réponses justes et à jour** : la documentation change souvent.
- **Peu de tokens** : environ 5 000 par question, contre plus de 300 000 si on chargeait toute la doc.
- **Rapidité** : l'assistant ne lit que les 2 ou 3 pages utiles.
- **Images et schémas compris**, pas seulement le texte.

## 2. Principes

1. **Le skill ne contient pas la documentation.** Il contient une carte (les résumés des pages) et des scripts qui vont lire les pages dans Confluence au moment de la question.
2. **Le texte des pages et les schémas draw.io sont lus en direct.** Ils sont donc toujours à jour.
3. **Les images sont décrites à l'avance, une seule fois.** Les descriptions sont stockées dans le skill et ne sont refaites que si l'image change.
4. **C'est un script qui assemble la page, pas l'assistant.** L'assistant reçoit une page markdown prête à lire, avec le texte, les images remplacées par leur description et les schémas convertis en texte.
5. **Une information manquante est signalée, jamais remplacée par une information fausse.** Une image modifiée depuis la dernière synchronisation apparaît comme « non décrite » : l'assistant ne reçoit jamais l'ancienne description.

## 3. Vue d'ensemble

```mermaid
flowchart LR
  subgraph QUESTION["À chaque question (assistant)"]
    Q["Question"] --> S["SKILL.md<br/>liste des thèmes"]
    S --> I["Index du thème<br/>résumés des pages"]
    I --> P["page.py"]
    I -. "rien trouvé" .-> SE["search.py<br/>recherche Confluence"]
    SE --> P
    P --> R["Page en markdown<br/>images décrites + schémas en texte"]
    R --> A["Réponse + URL des pages"]
  end
  subgraph NUIT["Chaque nuit (sync.py)"]
    Y["sync.py"] --> L["LLM interne<br/>résumés des pages"]
    Y --> V["Modèle d'images<br/>descriptions"]
  end
  C[("Confluence")]
  D[("descriptions.json")]
  IX[("index/*.md")]
  P -- "API, en direct" --> C
  P -- "lecture" --> D
  C -- "pages modifiées" --> Y
  L --> IX
  V --> D
```

## 4. Contenu du skill

```
radeon-doc/
├── SKILL.md                 # quand utiliser le skill, liste des thèmes, procédure
├── config.json              # URL Confluence, espaces, modèles, seuils
├── index/
│   ├── deploiement-paas.md  # une ligne par page : id | titre | résumé | mots-clés
│   ├── provisioning-iaas.md
│   └── ...                  # une vingtaine de thèmes
├── data/
│   ├── pages.json           # id → titre, thème, version (utilisé par sync.py)
│   └── descriptions.json    # descriptions d'images et notes de schémas (clé id + version)
└── scripts/
    ├── confluence.py        # accès API commun : authentification, pagination
    ├── page.py              # page en direct, assemblée et convertie en markdown
    ├── search.py            # recherche Confluence (secours)
    ├── drawio_mermaid.py    # conversion draw.io → Mermaid
    └── sync.py              # mise à jour des index et des descriptions
```

Le cache local (schémas déjà convertis) et les logs vont dans `~/.cache/radeon-doc/`, hors du skill.

### Exemple de ligne d'index

```
- 48213 | Déployer une appli PaaS | Lancer un premier déploiement : prérequis, variables du pipeline, validation. | first deploy, pipeline PaaS, erreur quota
```

Un bon résumé dit **à quelle question la page répond**. Il cite les noms de jobs, les messages d'erreur fréquents et les synonymes.

### Exemple d'entrée de `descriptions.json`

```json
"924161719-v1": {
  "page": 912685016,
  "fichier": "image-2026-3-9_11-44-22.png",
  "type": "capture",
  "statut": "valide",
  "description": "Formulaire de lancement du job : champs Code AP, Environnement (liste déroulante), bouton Lancer."
}
```

Statuts possibles : `a_valider` (générée, pas encore relue), `valide`, `ignorer` (logo, icône : retiré de la page).

## 5. Déroulé d'une question

1. L'assistant charge `SKILL.md`, qui contient la liste des thèmes (une ligne chacun).
2. Il ouvre l'index du thème concerné, une quinzaine de lignes, et choisit 1 à 3 pages.
3. Il lance `page.py <id> [<id>...]` : plusieurs pages en un seul appel.
4. Si une page est longue, `page.py` renvoie d'abord son sommaire, puis `page.py <id> --section "<titre>"` renvoie seulement la partie utile.
5. Si aucune ligne de l'index ne correspond (par exemple une page créée depuis la dernière synchro), il lance `search.py "mots-clés"`.
6. Il répond en citant l'URL des pages utilisées.

Règles écrites dans `SKILL.md` : 3 pages au maximum, répondre dès que l'information est trouvée.

### Ce que fait `page.py`

1. Récupère le corps de la page (format « storage ») et sa version.
2. Récupère la liste des pièces jointes (nom de fichier → id + version).
3. Pour chaque **image affichée** dans la page :
   - description trouvée pour cet id + version → remplacée par `> [Capture : …]` ;
   - statut `ignorer` → retirée ;
   - rien trouvé → `[Image non décrite : nom-du-fichier]`.
4. Pour chaque **schéma draw.io** : télécharge le XML source, le convertit en Mermaid et ajoute la note de disposition si elle existe pour cette version.
5. Nettoie les macros Confluence (sommaire, panneaux, « expand ») et convertit le tout en markdown.
6. Met en tête le titre, l'URL, la version et la date de modification.

Le script n'affiche que le résultat : tout ce qu'il affiche est lu par l'assistant et coûte des tokens. Les messages techniques vont dans le fichier de log.

## 6. Synchronisation (`sync.py`)

Lancée chaque nuit, ou à la demande.

1. **Pages modifiées** : une requête CQL `lastmodified > <dernière synchro>` sur les espaces concernés.
2. **Pages supprimées** : comparaison avec la liste complète des id de pages, ce qui est peu coûteux.
3. **Résumés** : refaits par le LLM interne, uniquement pour les pages modifiées, et rangés dans leur thème.
4. **Images** : chaque image affichée dont l'id + version est absent de `descriptions.json` est décrite par le modèle d'images.
   - On lui donne l'image et le paragraphe qui l'entoure.
   - 2 phrases maximum.
   - Il doit masquer les noms de serveurs, les comptes et les tokens.
   - Les petites images (logos, icônes) sont marquées `ignorer`.
   - Une image identique déjà décrite ailleurs (même empreinte) réutilise sa description.
5. **Schémas draw.io** : une note de disposition de 1 à 3 phrases, générée à partir de l'aperçu PNG et des libellés exacts du XML (voir § 7).
6. **Écriture** des fichiers `index/`, `pages.json` et `descriptions.json`.

**Où la faire tourner** : d'abord à la main sur un poste. Ensuite dans un job planifié (RADEON ou AAP) qui fait un commit dans le dépôt du skill. On a ainsi l'historique, des changements faciles à relire, et tout le monde à jour avec `git pull`.

**Première exécution** : génération des 300 résumés, puis proposition d'une vingtaine de thèmes par le LLM, à valider par l'équipe.

## 7. Traitement des contenus

### Texte

Converti en markdown. Les tableaux et les blocs de code sont conservés, les macros de mise en page sont retirées.

### Captures d'écran

- Le corps de la page cite les images par **nom de fichier** (`<ri:attachment ri:filename="…"/>`). La liste des pièces jointes donne l'**id** et la **version** de chaque fichier. Le script relie les deux par le nom.
- **On part des images affichées dans la page, pas de la liste des pièces jointes.** Coller une nouvelle capture crée un nouveau fichier, et l'ancien reste souvent attaché à la page sans être affiché.
- Cas particuliers :
  - image prise sur une autre page (`<ri:page>`) : on va chercher la pièce jointe sur cette page ;
  - image externe (`<ri:url>`) : on garde le lien.

### Schémas draw.io

Chaque schéma correspond à deux pièces jointes :

| Pièce jointe | Exemple | Type | Usage |
|---|---|---|---|
| Source | `Untitled Diagram-1796302282154` | `application/vnd.jgraph.mxfile` | lu et converti |
| Aperçu | `Untitled Diagram-1796302282154.png` | `image/png` | sert seulement à générer la note de disposition |

Conversion en Mermaid, en direct :
- **boîtes et textes exacts**, sans risque d'erreur de lecture d'image ;
- **flèches**, avec leurs libellés (y compris ceux stockés dans une cellule à part, style `edgeLabel`) ;
- **cadres** : `swimlane`, groupes, et rectangles qui en contiennent d'autres → `subgraph` ;
- **formes porteuses de sens** : losange = décision, cylindre = base de données ;
- **cas techniques** : XML compressé (anciens schémas), plusieurs onglets, libellés HTML, retours à la ligne `&#xa;`.

**Limite connue** : une partie du sens peut venir de la seule position. Par exemple, des tâches rangées sous un bandeau « rôle Ansible » sans y être rattachées dans le XML. La **note de disposition** stockée couvre ce cas. Si elle n'existe pas encore pour la version actuelle, l'assistant a quand même le Mermaid exact.

Exemple de sortie :

```mermaid
flowchart LR
  subgraph g1["Inventory 360"]
    n1["VM Search — hostname / AUID"]
    n2["Action VM — power_on / power_off"]
  end
  n3["playbook_live_action.yml — Manual Action"]
  n2 -->|"API"| n3
```

## 8. API Confluence utilisée

Confluence **Data Center 10.2.14**. Les scripts ne font que de la lecture (GET).

| Besoin | Appel |
|---|---|
| Contenu d'une page | `GET /rest/api/content/{id}?expand=body.storage,version` |
| Pièces jointes d'une page | `GET /rest/api/content/{id}/child/attachment?expand=version` (200 par appel, pagination avec `start`) |
| Télécharger un fichier | `GET /download/attachments/{idPage}/{nom}?version={n}` |
| Pages modifiées | `GET /rest/api/content/search?cql=space in (…) and type=page and lastmodified > "…"` |
| Recherche texte | `GET /rest/api/content/search?cql=space in (…) and type=page and text ~ "…"` |

**Authentification** : jeton d'accès personnel, envoyé dans l'en-tête `Authorization: Bearer …` et lu dans la variable d'environnement `CONFLUENCE_TOKEN`. Pour le job planifié : un compte de service plutôt qu'un jeton personnel.

### Constats sur une page réelle (id 912685016)

- La version d'une pièce jointe figure aussi dans son lien de téléchargement (`?version=1&modificationDate=…`).
- Les noms de fichiers ne disent rien (`Untitled Diagram-…`, `image-2026-3-9_11-44-22.png`) : les descriptions viennent uniquement du contenu.
- Le nom de l'onglet draw.io, lui, est parlant (`GreenOps 360 – Architecture`) : il sert de titre au schéma.
- Le XML draw.io de ce schéma n'est pas compressé et ses 24 flèches ont un départ et une arrivée.

## 9. Coût et rapidité

| Poste (par question) | Tokens |
|---|---|
| SKILL.md avec la liste des thèmes | ~1 000 |
| Index d'un thème | ~1 000 |
| 1 à 3 pages (sections utiles) | ~2 000 à 3 000 |
| **Total** | **~5 000** |

À titre de comparaison : un index unique de 300 lignes coûterait ~15 000 tokens à lui seul, et toute la documentation plus de 300 000.

Les scripts répondent en environ une seconde. Le temps de réponse dépend surtout de la quantité de texte que l'assistant doit lire : moins de tokens, c'est une réponse plus rapide.

## 10. Fraîcheur des informations

| Contenu | Fraîcheur |
|---|---|
| Texte des pages | temps réel |
| Schémas draw.io (boîtes, flèches, textes) | temps réel |
| Descriptions d'images, notes de disposition | dernière synchro ; une nouvelle version apparaît « non décrite » |
| Résumés des pages (index) | dernière synchro |
| Nouvelle page | trouvée par `search.py` jusqu'à la synchro suivante |

## 11. Sécurité

- Le jeton reste dans une variable d'environnement, jamais dans le skill.
- Chaque utilisateur lit Confluence avec ses propres droits : il ne voit que les pages auxquelles il a déjà accès.
- Les descriptions d'images sont stockées dans le dépôt du skill. Le modèle doit masquer les noms de serveurs, les comptes et les tokens, et la relecture humaine le vérifie.
- Les scripts ne modifient rien dans Confluence.

## 12. Modes dégradés

| Si… | Alors… |
|---|---|
| l'assistant ne peut pas lancer de scripts | `sync.py` exporte aussi toutes les pages en markdown dans `references/`, et l'assistant lit ces fichiers. On perd la lecture en direct, donc synchro toutes les heures. |
| aucun modèle d'images n'est disponible | nom du fichier et légende à la place de la description ; description manuelle des captures les plus importantes |
| la création de jetons personnels est bloquée | demande aux admins Confluence, ou compte de service |

## 13. Points ouverts

- [ ] Un modèle qui lit les images est-il disponible dans AI4DEV (Gemma 3, variante vision de Qwen ou de GLM) ?
- [ ] Bob peut-il exécuter des scripts Python et joindre l'API Confluence depuis le poste ?
- [ ] La création de jetons d'accès personnels est-elle autorisée ? Un compte de service est-il possible pour le job planifié ?
- [ ] Qui relit les descriptions marquées `a_valider` ?
- [ ] Liste des espaces Confluence à couvrir.
- [ ] Emplacement du dépôt du skill, et job planifié (RADEON ou AAP).

## 14. Ordre de réalisation

1. `drawio_mermaid.py` : convertisseur, testable seul sur un fichier.
2. `confluence.py` et `page.py` : lecture d'une page en direct.
3. `sync.py` : première génération des résumés et des descriptions, puis proposition des thèmes.
4. `SKILL.md` et index par thème.
5. Tests sur des questions réelles, réglage des résumés.
6. Job planifié.
