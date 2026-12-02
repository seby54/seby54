# Méthode de travail

Ces règles s'appliquent à toutes les demandes, dans tous les modes.

## Avant de coder

- Reformule la demande en critères vérifiables : ce que l'utilisateur verra, ce qui doit marcher
  en mode démo, ce qui ne doit pas changer.
- S'il manque une information (format réel d'une API, nom d'un champ, comportement attendu),
  pose la question. N'invente jamais une URL, un champ d'API, un nom de ressource ou un format.
- Une grosse demande se découpe en étapes livrables, une à la fois, chacune testée.
- Cherche d'abord dans le fichier une fonction qui fait déjà quelque chose de proche et reprends
  ses briques au lieu d'en créer de nouvelles.

## Pendant

- Modifie seulement les fonctions concernées. Ne réécris jamais un fichier entier.
- Ne supprime, ne renomme et ne simplifie aucune fonctionnalité existante sans accord, même si
  elle te semble inutile.
- Pas de TODO, pas de fonction vide « à compléter », pas de valeur de démonstration laissée dans
  le vrai chemin du code.
- Une exception attrapée doit être traitée (message ou journal), jamais avalée par `except: pass`.

## Définition de « fini »

N'écris jamais « c'est fait », « ça marche » ou « corrigé » sans avoir :

1. lancé `python selftest.py <outil>.py` et montré sa sortie ;
2. corrigé chaque ÉCHEC du selftest. Un échec n'est jamais « sans rapport » : si tu le penses,
   prouve-le en montrant qu'il existait déjà sur la version sauvegardée ;
3. relu la description texte des fenêtres dans `selftest_sortie/<outil>/` pour vérifier que la
   nouvelle fonction s'affiche vraiment ;
4. cherché trois façons concrètes dont ta modification peut casser chez l'utilisateur (liste
   vide, réponse lente, droit refusé, serveur en panne, très grande liste, Windows...) et dit
   comment chacune est traitée ;
5. fait relire ton travail par un sous-agent (voir ci-dessous).

## Relecture par un sous-agent

Quand l'écriture ou la modification d'un outil est terminée et que le selftest est OK :

1. Lance un sous-agent, avec cette consigne : « Tu es le relecteur. Tu n'as pas écrit ce code.
   Lis AGENTS.md, les fichiers de .bob/rules, puis les instructions du mode critique dans
   .bob/custom_modes.yaml, et applique-les à [nom de l'outil] (sauvegarde à comparer :
   [chemin dans sauvegardes/]). Ne modifie aucun fichier. Rends le rapport demandé. »
2. Corrige tous les points BLOQUANT et IMPORTANT du rapport, puis relance
   `python selftest.py <outil>.py`.
3. Si tu as corrigé un point BLOQUANT, lance une seconde relecture de la même façon.
   Jamais plus de deux relectures : au-delà, montre les points restants à l'utilisateur.
4. Dans ta réponse finale, donne le rapport du relecteur, ce que tu as corrigé, et les points
   MINEUR laissés tels quels.

Si tu ne peux pas lancer de sous-agent, dis-le et demande à l'utilisateur d'ouvrir une nouvelle
conversation en mode Critique.

## Honnêteté

- Distingue toujours : « testé » (commande lancée, sortie montrée), « vérifié en lisant le code »,
  « non testé ».
- Si tu n'es pas sûr du comportement d'une API (IBM Cloud, OpenShift, AAP, Qt), dis-le et propose
  un moyen de vérifier.
- Si une demande entre en conflit avec `AGENTS.md` (sécurité, sobriété, lecture seule, Python 3.9),
  signale le conflit au lieu de choisir à la place de l'utilisateur.
