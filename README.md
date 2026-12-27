# Osixia Atoll

Osixia Atoll fait d’un ordinateur Linux un poste où l’on travaille dans
plusieurs environnements isolés les uns des autres, les **îlots** : un pour
Internet, un pour l’organisation, un pour un usage sensible… Chaque îlot est
une machine virtuelle ; l’ordinateur garde les frontières entre eux et avec le
réseau et les périphériques. Les réseaux privés, le Wi-Fi, l’USB et le
Bluetooth passent par de petites machines virtuelles système, pour que ce qui
vient de l’extérieur n’atteigne pas l’ordinateur.

La personne n’a pas à connaître l’informatique : une barre au bord de chaque
écran, que les îlots ne peuvent ni masquer ni imiter, dit où elle est et ouvre
Osixia Atoll, qui gère ses îlots, ses réglages et ses périphériques. Une
organisation peut en fixer les règles, avec ou sans serveur de gestion.

Osixia Atoll s’installe de deux façons : notre ISO, un système complet et
verrouillé, ou une session ajoutée à un Linux existant (Debian, Ubuntu),
moins protégée.

## Documents

- [ARCHITECTURE.md](ARCHITECTURE.md) : les décisions, les responsabilités, les règles de sécurité, les limites et les risques acceptés ;
- [AVANCEMENT.md](AVANCEMENT.md) : ce qui reste à faire et à essayer ;
- [PERFORMANCE.md](PERFORMANCE.md) : les mesures de consommation ;
- [CONFORMITE.md](CONFORMITE.md) : l’écart aux guides de l’ANSSI ;
- [AGENTS.md](AGENTS.md) : les règles de travail ;
- [agent/README.md](agent/README.md) : le service système `osixia-atoll-agent` ;
- [system-builder/README.md](system-builder/README.md) : le système de notre ISO et l’outil des organisations.

## Organisation du dépôt

```
atoll/
├── go.work               un module Go par projet, reliés tant que le dépôt est unique
├── contracts/            contrats versionnés, futur dépôt : Protobuf des canaux du poste, paquets Go
│                         partagés ; OpenAPI et JSON Schema des échanges avec le MDM, à venir
├── agent/                ce qui tourne en root sur l’ordinateur : l’agent, le service du coffre,
│                         le relais des envois, la récupération ; les agents des VM système
├── ui/                   ce qui tourne avec le compte de la personne ou sans droit : l’interface,
│                         la passerelle des îlots, la visionneuse, le téléchargeur confiné,
│                         la commande osixia-atoll, l’outil de création d’îlots
├── guest-agent/          le service invité, Linux et Windows
├── system-builder/       ce qui ne tourne jamais sur un poste : le système de notre ISO,
│                         la signature des paquets du service invité
└── scripts/, tools/      construction, installation et développement
```

**Noms.** Tout ce qu’Atoll installe, construit ou lit porte le préfixe `osixia-atoll` (programmes, unités, dossiers, fichiers temporaires) ou `OSIXIA_ATOLL_` (variables d’environnement, étiquettes), outils de développement compris (`osixia-atoll-dev-…`). Un programme s’appelle `osixia-atoll-<où>-<rôle>`, l’endroit seulement quand ce n’est pas l’ordinateur : `osixia-atoll-agent`, `osixia-atoll-ui`, `osixia-atoll-file-relay` sur l’ordinateur, `osixia-atoll-usbvm-agent` dans la VM USB, `osixia-atoll-guest-agent` dans un îlot. Le même nom sert dans le code et les documents. Ce qui est déjà rangé sous un dossier `osixia-atoll` (une socket, un sous-dossier) garde un nom court.

## Développer

Depuis le dépôt, avec le compte de session, sans `sudo` devant `make` :

```bash
make dev               # prépare ce qui manque (paquets, images des VM système, îlots), puis ouvre ou recharge Atoll
make dev-session       # recharge seulement l’interface, la session et les VM système gardées
make dev-session-logs  # l’état de l’interface et ses journaux
make install-dev-session  # ajoute « Atoll — développement » à l’écran de connexion
make dev-off           # ferme les îlots proprement et retire Atoll du système
make recover-dev       # secours : rend le réseau et l’USB à l’ordinateur
make dev-vm            # l’interface dans une fenêtre labwc, avec les VM des îlots
make dev-nested        # l’interface seule dans une fenêtre labwc, sans îlots
make test              # les tests
make proto             # régénère les contrats Protobuf
make preview           # les écrans hors de la fenêtre (démarrage, verrouillé, extinction) dans un navigateur
make islets            # comme make dev-islets, construit les îlots de développement signés par la clé du poste
make islets private    # ajoute au même catalogue local les recettes d’islets-private, signées par la clé du poste
make guest-update-media  # disque qui installe la mise à jour du service invité dans les îlots existants
make RELEASE=1 release GUEST_UPDATE_KEY=fichier  # les fichiers d’une release dans bin/release (fait par .github/workflows/release.yml)
make system-test       # la préparation d’une mise à jour du système dans la VM de construction (KVM) ; la publication du système : system-builder/README.md
```

Les clés de développement (éditeur `osixia-dev` et mises à jour du service
invité) sont créées par `make dev-keys` dans `.osixia-atoll-dev-signing/`,
ignoré par Git, et données à la compilation sauf avec `RELEASE=1`, où
le signataire des mises à jour du service invité les refuse. `make dev`
installe les paquets par `apt`, ceux de l’interface et la session « Osixia
Atoll » de l’écran de connexion compris ; ses réglages propres (compte de session,
appareils USB donnés un par un à la VM USB, liens hors de la VM pare-feu,
option de la clé du coffre effacée) sont un complément d’unité de
`osixia-atoll-agent`. `make dev` (s’il change l’agent) et `make dev-off`
refusent tant qu’une préparation de `osixia-atoll-islet` est ouverte sur Atoll.
Dans la session de développement, `make dev` attend jusqu’à cinq minutes le déverrouillage dans la fenêtre Atoll avant de vérifier les VM système.
`make recover-dev` sert quand `osixia-atoll-agent` lui-même ne démarre plus.
`make dev-vm` et `make dev-nested` se lancent depuis un terminal de la session de
développement d’Atoll : `osixia-atoll-agent` refuse tout programme hors de la session
logind à l’écran (ARCHITECTURE.md, section 6.2), et un terminal GNOME tourne sous
`systemd --user`, hors session ; lancées de là, elles le signalent.

L’interface n’utilise que des composants [shadcn/ui](https://ui.shadcn.com)
natifs, ajoutés sans modification avec `npx shadcn@4.21.1 add …` (seuls les
imports de `cn` pointent vers `@/lib/utils`), et le thème shadcn par défaut.

Pour vérifier le démarrage des cinq images système déjà construites dans
`bin/`, depuis la racine du dépôt avec accès à KVM, lancer sous Bash
la commande suivante. Elle ne confie aucun périphérique USB du poste aux VM.

```bash
env OSIXIA_ATOLL_USBVM_DEVICE= OSIXIA_ATOLL_USBVM_TEST=1 \
    OSIXIA_ATOLL_NETVM_TEST=1 OSIXIA_ATOLL_FWVM_TEST=1 \
    OSIXIA_ATOLL_VPNVM_TEST=1 OSIXIA_ATOLL_BTVM_TEST=1 \
    go test -count=1 -run '^TestBootImage$' -v ./agent/internal/{netvm,btvm,fwvm,vpnvm,usbvm}
```

## Commandes complémentaires

- `osixia-atoll` liste les commandes disponibles. En session ajoutée, `osixia-atoll recover` rend les périphériques à l’ordinateur (ARCHITECTURE.md, section 13.4).
- `osixia-atoll-islet release RECETTES -to DESTINATION` construit et publie les îlots (section 12.9).
- `osixia-atoll-islet mirror ADRESSE DOSSIER` copie le catalogue complet et ses fichiers. Avec `-islet internet -islet bureau`, seuls les fichiers de ces deux identifiants et de leurs bases sont copiés, toutes versions et architectures confondues. Avec `-islet internet:13`, la copie inclut les variantes qui portent l’étiquette `13` et leurs bases. Utiliser `-islet internet:latest` pour la dernière version de chaque architecture. Le catalogue signé reste entier. Pour limiter le contenu de la clé à cette sélection, partir d’un dossier vide. Les fichiers déjà présents ne sont pas supprimés.
- Pour installer hors ligne, mettre le résultat de `mirror` à la racine d’une clé FAT ou exFAT distincte de celle de l’ISO, ou dans un dossier par catalogue directement à la racine. Garder `catalog.json`, `catalog.sig`, `catalog.pub` et les parties ensemble. Brancher la clé avant le démarrage et la laisser en place jusqu’à la fin. L’installateur accepte jusqu’à 16 catalogues au total, ISO comprise. La clé publique du dossier ne donne aucun droit à son éditeur.
- Après installation, « Sur cet ordinateur » affiche le catalogue signé complet des éditeurs autorisés. Pour la version choisie, « à télécharger » indique la taille des images manquantes, bases comprises. L’ajout les demande au catalogue en ligne autorisé du même éditeur. Si une image à télécharger n’est plus disponible dans la version exacte ou si un fichier local est altéré, l’ajout échoue.
- Dans le projet distinct `atoll/probe`, `osixia-atoll-probe keygen` crée la clé de la sonde de l’organisation et `osixia-atoll-probe serve` répond aux défis du tunnel (section 9.1).

## Paquets Debian

Le fichier [debian/control](debian/control) décrit les dépendances des paquets. La section 13.3 d’ARCHITECTURE.md précise les règles de compatibilité et de publication.

Avec `RELEASE=1`, chaque paquet contient son inventaire CycloneDX 1.6 dans
`/usr/share/doc/<paquet>/sbom.cdx.json`. [La construction](scripts/packages.sh)
en extrait une copie à côté du `.deb` dans `bin/deb/`. Les paquets de
développement restent sans inventaire. Pour notre ISO, le constructeur
réunit ces inventaires avec les paquets Debian installés dans une
[SBOM du système](system-builder/README.md#inventaire-du-système) par version.

`DISTRIBUTIONS=id:version,…` (par exemple `make RELEASE=1
DISTRIBUTIONS=debian:trixie packages`) donne à `osixia-atoll-agent` les
versions de distribution pour lesquelles les paquets sont construits : `id`
et `version` sont l’`ID` et le `VERSION_CODENAME` ou le `VERSION_ID` de
`/etc/os-release`. En session ajoutée, sur une autre version, « À propos »
avertit qu’elle n’est pas encore prise en charge. Sans cette variable
(`make dev`, tests), l’avis est désactivé.

Le [générateur](system-builder/cmd/osixia-atoll-sbom) relève la version Debian,
les empreintes des fichiers installés par `dh_install`, les modules des exécutables
Go, les composants npm retenus par la construction de chaque fenêtre et les
versions fournies avec les images des VM système. Pour le portail, la construction
relève les paquets Debian installés après la configuration de la VM et vérifie
la présence de Cage et de Firefox ESR. Reconstruire les images dont le fichier
`VERSIONS` ne précise pas l’architecture des paquets (`paquet:architecture version`).
Pour le portail, lancer `scripts/vm.sh image portal` avec un dossier `bin/portal`
vide. Une image du portail sans `VERSIONS` reste utilisable en développement.
`scripts/build-portalvm.sh` construit la même VM comme les autres VM système ;
`scripts/try-portalvm.sh` l’ouvre à part, sans toucher à ce qui est installé.
Le paquet de publication
exige un inventaire et vérifie les empreintes du disque et de cet inventaire.
Les licences Go et npm sont
jointes dans le même dossier de documentation. Conserver le cache des modules
et la chaîne Go de la compilation jusqu’à la fin de la construction.

L’archive npm de `react-remove-scroll-bar` 2.3.8 déclare MIT sans inclure le
texte. Le fichier `LICENSE` du dépôt indiqué par son `package.json` est gardé
dans [`ui/frontend/licenses/`](ui/frontend/licenses/react-remove-scroll-bar-2.3.8.txt) ;
[la construction](ui/frontend/build.mjs) contrôle son empreinte avant de
l’inclure. Elle ne télécharge aucune licence.

| Paquet | Contenu | Construit |
| --- | --- | --- |
| `osixia-atoll-agent` | `osixia-atoll-agent`, `osixia-atoll-file-relay`, `osixia-atoll-sound-relay`, `osixia-atoll-erase` (effacement de l’ordinateur, seulement sur notre ISO), la commande commune `osixia-atoll`, unité systemd, comptes, règles | une fois (statique) |
| `osixia-atoll-recover` | programme privilégié de récupération, règle polkit et entrée de menu, en session ajoutée uniquement (ARCHITECTURE.md, section 13.4) | une fois (statique) |
| `osixia-atoll-guest-gateway` | passerelle des invités, son compte et son unité durcie | une fois (statique) |
| `osixia-atoll-ui` | `osixia-atoll-ui` avec son frontend | par version de distribution |
| `osixia-atoll-fetch` | téléchargeur confiné des catalogues et des îlots, pour l’interface et l’outil de création, aussi utilisable hors d’Atoll. Il télécharge aussi le système et porte les échanges avec le MDM pour l’agent (ARCHITECTURE.md, section 5) | une fois (statique) |
| `osixia-atoll-viewer` | visionneuse des îlots | par version de distribution |
| `osixia-atoll-session` | session : configuration labwc, entrée du gestionnaire de connexion | une fois |
| `osixia-atoll-vm-usb`, `-vm-net`, `-vm-fw`, `-vm-vpn`, `-vm-bt`, `-vm-portal` | une image de VM système par paquet, avec son agent | une fois |
| `osixia-atoll-guest-tools` | `osixia-atoll-guest-agent` Linux et Windows proposés aux îlots (ARCHITECTURE.md, section 13.1) | une fois |
| `osixia-atoll-install` | installateur de notre ISO (ARCHITECTURE.md, section 6.0, « Ce que démarre l’ISO ») et son unité, qui ne démarre qu’avec `osixia-atoll.install` dans la ligne de commande de l’UKI d’installation ; dans l’arbre signé, inerte sur un poste installé | une fois (statique) |
| `osixia-atoll-islet-builder` | outil de création d’îlots (`osixia-atoll-islet`, aussi `osixia-atoll islet`), facultatif | par version de distribution |

## Licence

Osixia Atoll est un logiciel libre d’Osixia :

- le code de l’ordinateur (`agent/`, `ui/`, `system-builder/`, `tools/`,
  `scripts/`, `debian/`) et la documentation sont sous
  [GPL v3](LICENSE) ;
- ce qui sert à d’autres logiciels ou part dans les îlots est sous
  [Apache 2.0](contracts/LICENSE) : `contracts/`, `guest-agent/` et
  `ui/internal/builder/guest/` ;
- les guides de l’ANSSI de `references/` gardent leur licence
  ([references/README.md](references/README.md)).

Le nom et le logo ne sont pas couverts par ces licences
([TRADEMARKS.md](TRADEMARKS.md)). Une contribution demande de signer
l’[accord de licence des contributeurs](CLA.md) ([CONTRIBUTING.md](CONTRIBUTING.md)).
