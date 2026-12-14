# Agent privilégié Osixia Atoll

`osixia-atoll-agent` est le service Go système prévu par l’architecture. Le premier
adaptateur est WireGuard ; la configuration et les attributions se font depuis
Osixia Atoll sans MDM.

## Installation sur le poste de développement

`make dev` construit et prépare l’ensemble du poste, agent et images
des VM système compris, puis ouvre l’interface. Il conserve les réglages déjà installés avec `--keep-config`, ajoute
les attributions réseau/Bluetooth manquantes avec `--dev-hardware` et refuse
de changer silencieusement le compte autorisé. La sélection automatique reste
limitée aux groupes PCI compatibles : Ethernet peut utiliser le relais de
développement moins isolé, si autorisé ; Bluetooth reste sur le poste si son
contrôleur USB n’est pas isolable ou porte du stockage. Le plan est affiché,
BlueZ est démarré et la disponibilité des VM configurées est attendue avant
de poursuivre. `bin/osixia-atoll-dev-hardware` affiche un plan sans rien modifier.
Pour une installation
manuelle ou pour remplacer les choix de matériel :

```bash
make deps
make packages
sudo bash scripts/install-packages.sh bin/deb/osixia-atoll-agent_*.deb
```

L’installation est une action administrateur explicite : elle installe les
paquets (ARCHITECTURE.md 13.3), puis démarre le service et l’active aux
démarrages suivants. L’interface reste exécutée sans privilèges. L’agent sert
le compte dont la session est à l’écran, d’après logind (ARCHITECTURE.md 6.2) ;
le complément d’unité
`/etc/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-dev.conf` ne garde
que les réglages de développement, sans aucun mot de passe.

Les configurations, clés et attributions sont dans
`/var/lib/osixia-atoll/agent/vpns.pb` (répertoire 0700, fichier 0600, remplacement
atomique). L’API locale `/run/osixia-atoll/agent.sock` utilise Protobuf, limite la
taille des messages et vérifie l’UID du processus appelant. Le client vérifie
que le service tourne sous root avant de transmettre une configuration.
Les clés privées et partagées ne sont jamais renvoyées à l’interface.
Le service dispose de `CAP_NET_BIND_SERVICE` pour fournir DHCP et DNS, en plus
des droits nécessaires aux raccordements réseau.

## Utilisation autonome

Dans Réseau, « Ajouter une connexion » importe un fichier WireGuard `.conf`
ou ouvre la saisie des paramètres. Une clé privée absente est créée par l’agent ;
sa clé publique apparaît dans les réglages. Un fichier contient une interface
et un correspondant ; paramètres inconnus et commandes sont refusés, jamais
exécutés. Les clés importées transitent pour leur enregistrement uniquement.

Dans la page de chaque environnement, Réseau attribue une connexion comme
indispensable ou facultative. Une connexion indispensable est maintenue active
et ne peut pas être coupée sans changer son attribution. Une connexion
facultative utilise le réseau ordinaire pour les autres destinations ; ses
destinations réservées restent inaccessibles lorsqu’elle est coupée.
Ses domaines DNS doivent être renseignés pour éviter de transmettre leurs
requêtes au réseau ordinaire. Les recouvrements de destinations et les DNS
incompatibles entre VPN d’un même environnement sont refusés.

La première attribution nécessite un environnement fermé : l’interface remplace
son accès QEMU utilisateur par le TAP persistant préparé par l’agent. Aucune VM
ouverte n’est arrêtée automatiquement. Les environnements non attribués gardent
leur raccordement actuel. Une VM absente est raccordée avant sa première
ouverture après installation.
Une fois ce raccordement préparé, les attributions peuvent changer pendant que
l’îlot est ouvert, sans le fermer.

## Réseau

Les tunnels sont dans la VM VPN et le filtrage des îlots dans la VM pare-feu,
toujours, jamais sur l’ordinateur (ARCHITECTURE.md 11.6.3 et 11.6.5). L’agent
crée les TAP `at-envN`, sans adresse, et les relie à la VM pare-feu ; sa table
nftables `inet osixia-atoll` bloque tout ce qui viendrait de ces liens sur
l’ordinateur. Le réseau `10.203.0.0/16` est réservé à ces raccordements et doit
être libre sur le poste. La VM pare-feu sert le DHCP et le DNS des îlots.
Quand la VM réseau tient les cartes, l’ordinateur sort lui-même par la VM
pare-feu, sur `at-fwh` ; sinon par ses cartes, `at-fwh` coupé.
Sans l’image de la VM VPN ou de la VM pare-feu, les îlots tournent sans réseau.

Les changements commencent par un plan fermé, confirmé par la VM pare-feu. Un
VPN indispensable non établi ferme son environnement. Un échec partiel garde
les raccordements fermés jusqu’à la réapplication de la configuration.

Les VM de développement restent sous libvirt utilisateur ; le passage à libvirt
système et le contrôle de leur définition par l’agent restent nécessaires pour
la frontière de confiance complète décrite dans l’architecture.

Le MDM n’est pas encore branché. Les trois autorisations (créer, attribuer,
connecter) sont contrôlées côté agent et viennent de la politique (`vpn`,
ARCHITECTURE.md 8) : sans elle, tout est permis. Les politiques MDM signées
passeront par la même politique.

## Vérifications

`make proto` génère les contrats. `make test` inclut les tests de l’agent :
import, droits, secrets, persistance, conflits, échecs partiels et fermeture,
ainsi que la publication des changements de connexion vers l’interface.
