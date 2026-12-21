# Consignes pour les agents

Osixia Atoll est décrit dans [ARCHITECTURE.md](ARCHITECTURE.md) et les [documents thématiques](ARCHITECTURE.md#sommaire) de `architecture/` ; le code et son environnement de développement dans [README.md](README.md) ; le chantier en cours et l’étape où il en est dans [AVANCEMENT.md](AVANCEMENT.md), à tenir à jour à chaque étape ; les mesures de consommation dans [PERFORMANCE.md](PERFORMANCE.md) ; l’écart aux guides de l’ANSSI dans [CONFORMITE.md](CONFORMITE.md), les guides eux-mêmes dans `references/`.

AVANCEMENT.md, PERFORMANCE.md et CONFORMITE.md tiennent l’état du moment, pas un journal : ce qui est fait sort d’AVANCEMENT.md, une mesure refaite remplace l’ancienne (sauf pour comparer une optimisation, avant et après) ; l’historique est dans Git. AVANCEMENT.md garde surtout ce qui reste à faire : les décisions à coder, ce qui est à essayer sur la machine, les questions ouvertes, rangés par sujet, sans récit de ce qui a été fait ni de quand. Une décision validée s’écrit aussitôt dans la section concernée de l’architecture. Les travaux qui en découlent et les essais à mener se suivent dans AVANCEMENT.md. Une fois terminés, ils en sortent sans ajout dans l’architecture.

Avant de parler de l’architecture ou de la modifier, lire en entier [ARCHITECTURE.md](ARCHITECTURE.md) puis chaque document thématique concerné. Le sommaire indique où trouver les sections citées dans le code et les autres documents. Suivre les renvois qui précisent la règle ou ses exceptions. Le code fait foi pour le comportement actuel.

Avant chaque modification, rechercher les passages concernés dans ARCHITECTURE.md et tout le dossier `architecture/`, y compris les résumés, les exceptions et les [critères de validation](architecture/validation.md). Lire en entier les documents concernés découverts à cette occasion. Conserver les numéros de section et mettre à jour les sommaires et les liens lors d’un déplacement.

Toute contradiction, même préexistante, se tranche en posant la question au responsable du projet. Les traiter une par une. Citer les passages en conflit, préciser ce que fait le code, présenter les choix et leurs conséquences, puis demander quelle règle retenir. Procéder de même pour une lacune ou un écart avec le code. Attendre son « go » explicite avant d’écrire la décision dans l’architecture ou de la coder. Une discussion, une question ou un accord de principe ne vaut pas validation.

Une fois la décision validée, réécrire tous les passages concernés et retirer l’ancien texte, sans paragraphe « remplace ce qui le contredit ». Consigner chaque règle à un seul endroit et y renvoyer depuis les autres sections. Après modification, vérifier dans ARCHITECTURE.md et tout le dossier `architecture/` qu’aucune contradiction n’a été introduite et qu’il n’en reste aucune sur le point tranché.

L’ensemble de ces documents d’architecture décrit le fonctionnement retenu, les principes, les responsabilités, les règles de sécurité, les limites réelles et les risques acceptés. Aucun état d’avancement ne s’y écrit, même entre parenthèses (« fait », « codé », « cible », « à faire », « à essayer »). Les critères de validation y restent, les résultats et le calendrier des essais en sont exclus. Quand une protection n’est pas garantie, formuler la règle comme une exigence et préciser sa limite et ses conséquences. Ne jamais présenter une protection absente comme acquise.

Les textes d’écran et la mise en page se lisent dans le code. Vérifier tout libellé dans le code avant de le citer.

## Public visé

L’interface s’adresse à des personnes qui ne connaissent rien à l’informatique et ne veulent rien y connaître. Chaque écran, texte et parcours se juge de leur point de vue :

- des mots de tous les jours, sans jargon technique (pas de VM, hôte, interface réseau, cgroup…) ; « cet ordinateur » pour la machine ; « îlot » désigne un environnement et « archipel » un regroupement d’îlots ; « code de déverrouillage » pour le secret qui ouvre l’espace de la personne, au démarrage comme à l’écran verrouillé, jamais « secret » ni « mot de passe » seul, et « code d’activation » pour celui de son premier démarrage ; un code garde son nom complet (code de déverrouillage, code d’activation, code de secours, code administrateur) dès qu’une phrase en évoque plusieurs ou que l’écran ne dit pas lequel, jamais « le vôtre » ; un champ ou un bouton dont l’écran le dit déjà reste court (« Code oublié ? ») ; « périphérique » pour ce qu’on branche ou jumelle (clé, caméra, casque, clavier…), jamais « appareil » ; « îlot » reste le mot générique (menu, quelques titres) mais s’emploie le moins possible : on dit son nom (« Ouvrir Internet ») ou on s’en passe (« Écran libre », « Les autres ») ;
- une action par intention, le système faisant le reste (démarrer, reprendre, libérer la mémoire) sans le demander ;
- une question seulement quand la réponse change quelque chose pour la personne, en premier lieu quand du travail pourrait être perdu ; la question posée au moment où elle se pose plutôt qu’une règle expliquée d’avance ;
- un retour visible pour tout ce qui prend du temps.

## Sécurité

Chaque modification s’évalue aussi pour les risques de sécurité qu’elle crée ou supprime, avant d’être proposée, et le résultat se dit dans la réponse, même quand il n’y en a pas :

- ce qui vient de l’extérieur (VM système, invités, appareils USB, réseau, fichiers d’une clé) est non fiable : borné, décodé strictement, vérifié avant usage ;
- les états transitoires comptent autant que l’état nominal : démarrage, arrêt, redémarrage d’une VM système, repli, échec d’une étape ;
- les décisions de sécurité restent à `osixia-atoll-agent`, pas à l’interface ni à une VM ;
- un risque accepté, ou une limite connue, s’écrit dans la section concernée de l’architecture, pas seulement dans la conversation ; AVANCEMENT.md n’en garde que la tâche qui la lèvera.

## Consommation des ressources

- On cherche une faible consommation au repos comme avec des îlots ouverts, dans `osixia-atoll-ui`, les services et les VM système ou invitées : CPU, mémoire, réveils et processus lancés comptent.
- Privilégier les événements et les suivis persistants partagés plutôt que les sondages répétés ; mutualiser les lectures d’un même état, arrêter les traitements devenus inutiles et éviter les animations ou mises à jour sans effet visible.
- Mesurer les opérations potentiellement coûteuses dans un scénario représentatif et comparer avant/après quand on optimise ; distinguer un pic de démarrage d’une charge continue. Les limites vont dans la section concernée de l’architecture, les mesures dans PERFORMANCE.md.
- Une optimisation ne doit ni affaiblir une protection ni allonger silencieusement un délai de révocation. Les VM système nécessaires à l’isolation restent en place ; leur consommation fait partie des vérifications.

## Technologies

On limite les technologies : n’en ajoute pas sans accord explicite.

- **Langages** : Go (avec cgo seulement pour les bibliothèques système, comme Wails le fait déjà pour GTK et WebKit), TypeScript pour le frontend, Bash pour les scripts de développement. Aucun autre langage, pas même pour un outil ou un prototype (pas de Python). Accordé le 6 novembre 2026 : l’extension `nautilus-python` qui ajoute « Envoyer vers… » dans Fichiers de GNOME, côté invité (ARCHITECTURE.md 11.7), limitée à ajouter l’entrée et lancer la commande Go, sans autre logique. Accordé le 10 novembre 2026 : cloud-init, programme Python de Debian et des autres systèmes, seulement dans la VM d’un îlot en construction (`osixia-atoll-islet build`), retiré de l’îlot à la fin ; nous n’en écrivons pas. Accordé le 30 novembre 2026 : PowerShell, seulement dans les invités Windows, pour construire un îlot Windows (`osixia-atoll-build.ps1`, le `setup.ps1` de sa recette), installer le service invité (`osixia-atoll-install-guest-agent.ps1`, lancé par `osixia-atoll-install-guest-agent.cmd`) et refaire le compte au premier démarrage de l’îlot, sans autre logique : ce qui décide ou vérifie reste en Go. Accordé le 8 décembre 2026 : `ukify` (Python, de systemd), seulement dans la CI qui assemble le système de notre ISO, pour fabriquer ses UKI ; nous n’en écrivons pas. Cette règle vaut pour ce qui entre dans le dépôt : pour ses propres manipulations, jamais versionnées (analyser, transformer un fichier une fois), un agent utilise l’outil qu’il veut, Python compris.
- **Interface** : React, Tailwind et uniquement des composants shadcn/ui natifs (voir README). Proposer un composant shadcn quand il s’y prête mieux qu’un assemblage fait main, même s’il n’est pas encore utilisé dans le projet (par exemple Toggle Group pour un choix parmi quelques options). L’ajouter avec `npx shadcn add`, puis relire ce qu’il change : il a déjà ajouté à tort un paquet npm `cn` à la place de `@/lib/utils`, à retirer.
- **Infobulles** : en ajouter seulement lorsqu’elles apportent une précision utile, pas systématiquement sur tous les contrôles ni pour répéter leur texte. Lorsqu’une infobulle est nécessaire, utiliser la composition partagée `Hint` (`ui/frontend/src/components/hint.tsx`), fondée sur les composants `Tooltip` natifs de shadcn/ui. Ne pas utiliser l’attribut HTML `title` pour les aides au survol ; neutraliser celui d’un composant natif par ses propriétés si nécessaire. Garder les libellés accessibles (`aria-label`) des boutons à icône.
- **Boutons** : la même règle sur toutes les pages. Ce qui commence ou confirme (« Se connecter », « Connecter », « Utiliser », y compris pour un appareil en attente, « Jumeler », « Activer », « Réessayer », « Confirmer ») est un bouton violet plein ; ce qui arrête (« Se déconnecter », « Déconnecter », « Retirer », « Ne plus utiliser ») un bouton à contour neutre : les deux se distinguent par leur couleur, pas seulement par un mot. « Annuler », « Ignorer », « Oublier » sont discrets, sans cadre. Ce qui détruit, une fois confirmé (« Oublier » ce Wi-Fi, « Supprimer », « Retirer » un îlot, « Réinitialiser », « Restaurer », « Forcer la fermeture »), est un bouton rouge : le bouton qui ouvre la confirmation reste discret ou à contour.
- **Verrouillage** : ce que la personne ne peut pas changer dit qui l’a décidé, toujours par les mêmes mots : « par l’administrateur » pour ce que l’administrateur local a fixé (mode administrateur, fichier d’organisation, import), « par votre organisation » pour un verrou du MDM, pour la personne ou pour tous (`setBy`, `ui/frontend/src/lib/organization.ts`, et les messages de `osixia-atoll-agent`), jamais le nom de l’organisation.
- **Contrats** : Protobuf, générés avec `make proto`.
- **Construction et publication des îlots** : GitLab CI (accordé le 10 novembre 2026), un `.gitlab-ci.yml` qui n’appelle que `osixia-atoll-islet`, sur un runner de `gitlab.osixia.net`.
- **Construction de la sonde** : GitLab CI (accordé le 8 décembre 2026), seulement pour `atoll/probe` : tests, binaire statique et sa publication.
- **CI d’Atoll** : GitHub Actions (accordé le 8 décembre 2026), seulement pour `osixia/atoll` : les tests à chaque push et pull request, la release sur étiquette (ARCHITECTURE.md 13.3).
- Une nouvelle dépendance (module Go, paquet npm, paquet système) se justifie et se propose avant d’être ajoutée ; les paquets système vont dans [scripts/install-deps.sh](scripts/install-deps.sh).

## Dépôt public

Le dépôt est public : rien de personnel ni d’une autre organisation qu’Osixia ne s’y écrit, ni dans un fichier, ni dans un commentaire du code, ni dans un test ou ses données, ni dans un message de commit, même pour expliquer un comportement observé (« une enceinte Bluetooth qui ne fait que du son », pas sa marque ni son modèle). Pas de nom de personne réelle (dire « le responsable du projet »), de nom d’employeur, de client ou d’organisation autre qu’Osixia (l’ANSSI et les projets dont Atoll dépend exceptés), de chemin d’un poste (`/home/<compte>`), de nom de réseau Wi-Fi ou de box réels, de modèle ou de marque de la machine ou des périphériques d’un essai (« le portable de développement », un processeur seulement quand une mesure en dépend), de numéro de série, d’adresse MAC ou IP réelle, de mot de passe, de clé ou de jeton, ni de binaire compilé. Les tests et les exemples prennent des valeurs inventées (`example.org`, « Maison », « Portable de Lucie », `AA:BB:CC:DD:EE:01`) ; un essai sur la machine se rapporte sans ces détails.

## Formats et données existantes

Pas de migration pour le moment : quand un format, une option, une préférence ou une clé de politique change, on le change directement, sans reprendre ce qui existe ni garder l’ancien à côté, aucun poste n’étant encore déployé. On évite seulement ce qui empêcherait de démarrer, et on dit en une ligne ce qui ne marche plus.

## Façon de travailler

- Dire franchement ce qui ne va pas dans une proposition du responsable du projet (organisation, nom, conception), avec la raison tirée du projet, avant de la suivre ; pas de critique pour la forme.
- Réponses courtes. Ne rien affirmer sur le projet sans l’avoir vérifié dans les documents d’architecture ou le code. Une question seulement quand la réponse change ce qu’on fait ; un point tranché ne se rouvre pas. Une incohérence (entre documents, ou entre un document et le code) se signale toujours.
- Un programme compilé à la main va dans `bin/` (`go build -o bin/…`), ou nulle part pour une simple vérification (`go build -o /dev/null`) : sans `-o`, Go l’écrit dans le dossier courant, dans le dépôt. Un fichier temporaire va dans `bin/`, exclu de Git, ou hors du dépôt.
- Après une modification de l’interface (frontend ou Go de `osixia-atoll-ui`), lancer soi-même `make dev-session` depuis la racine, qui recharge l’interface en gardant la session et les VM système, et dire qu’elle est rechargée.
- D’autres sessions travaillent en même temps dans les mêmes fichiers, et l’index Git est partagé : ne commiter que ses propres changements, jamais par `git add -u`, `git add .`, un simple `git commit` ni des morceaux de `git diff -U0` choisis par numéro. Construire le fichier commité depuis `HEAD` plus ses seules modifications, le vérifier, puis commiter depuis un index temporaire (`GIT_INDEX_FILE`, `read-tree HEAD`, `update-index --cacheinfo`, `write-tree`, `commit-tree`, `update-ref`) et remettre l’index réel à jour pour ses seuls fichiers (`git reset -q -- <fichiers>`). Un fichier généré (`agent.pb.go`) ne se découpe pas : attendre que l’autre session ait commité ses `.proto`.
