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

- [ARCHITECTURE.md](ARCHITECTURE.md) : ce qui est vrai du système, chaque point avec son statut (fait, cible, limite, risque accepté) ;
- [AVANCEMENT.md](AVANCEMENT.md) : ce qui reste à faire et à essayer ;
- [PERFORMANCE.md](PERFORMANCE.md) : les mesures de consommation ;
- [CONFORMITE.md](CONFORMITE.md) : l’écart aux guides de l’ANSSI ;
- [AGENTS.md](AGENTS.md) : les règles de travail ;
- [agent/README.md](agent/README.md) : le service système `osixia-atoll-agent` ;
- [system-builder/README.md](system-builder/README.md) : le système de notre ISO et l’outil des organisations.

## Développer

Depuis le dépôt, avec le compte de session, sans `sudo` devant `make` :

```bash
make dev               # prépare ce qui manque (paquets, images des VM système, îlots), puis ouvre ou recharge Atoll
make dev-session       # recharge seulement l’interface, la session et les VM système gardées
make dev-session-logs  # l’état de l’interface et ses journaux
make install-dev-session  # ajoute « Atoll — développement » à l’écran de connexion
make dev-off           # ferme les îlots proprement et retire Atoll du système
make recover-dev       # secours : rend le réseau et l’USB à l’ordinateur
make test              # les tests
make proto             # régénère les contrats Protobuf
make preview           # les écrans hors de la fenêtre (démarrage, verrouillé, extinction) dans un navigateur
make islets            # comme make dev-islets, construit les îlots de développement signés par la clé du poste
make islets private    # ajoute au même catalogue local les recettes d’islets-private, signées par la clé du poste
make guest-update-media  # disque qui installe la mise à jour du service invité dans les îlots existants
make RELEASE=1 release GUEST_UPDATE_KEY=fichier  # les fichiers d’une release dans bin/release (fait par .github/workflows/release.yml)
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

L’interface n’utilise que des composants [shadcn/ui](https://ui.shadcn.com)
natifs, ajoutés sans modification avec `npx shadcn@4.21.1 add …` (seuls les
imports de `cn` pointent vers `@/lib/utils`), et le thème shadcn par défaut.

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
