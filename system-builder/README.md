# system-builder

Le système de notre ISO et l’outil des organisations (ARCHITECTURE.md 6.0 et 13.3).

## Assembler le système de notre ISO

`bin/osixia-atoll-system` (`make build`, module `system-builder/`) assemble le
système immuable de notre ISO (ARCHITECTURE.md 13.3), sans root : `mmdebstrap`
et `uidmap` (`make deps`), un dossier de travail hors du dossier personnel,
que le root d’un espace de noms puisse traverser.

```sh
B=$PWD/bin/osixia-atoll-system; W=/var/tmp/osixia-atoll-system
$B keygen -out $W/keys                 # clés d’essai (système, Secure Boot) et écritures signées, une fois
$B build -work $W/w -key $W/keys/system.key -version 2026.12.0 \
  -station bin/deb -development -kernel-args "console=ttyS0"
$B disk -work $W/w -version 2026.12.0 -out $W/disk.raw
```

La première construction prépare l’arbre forky et y reconstruit ostree avec
OpenSSL (une dizaine de minutes), gardé ensuite (`-refresh` pour le refaire).
Sur Ubuntu, sa clé de l’archive Debian est trop ancienne pour forky : la
donner une fois par `-keyring` (`debian-archive-keyring.gpg` de Debian).
`disk` fait une image à démarrer en UEFI (OVMF), système dans
l’emplacement a, fs-verity activé par une courte VM. `-kernel-args` n’est que
pour les essais, avec `-development` : une version de développement, jamais
publiée, qui seule garde les consoles de connexion (série, de VM, de
débogage) ; `systemd.debug_shell=/dev/ttyS0` y donne une console root
sans mot de passe. `build -vm` construit dans une VM forky, comme la CI :
`/dev/kvm` suffit, ni root ni conteneur privilégié ; le dépôt et les UKI
sortent dans `out/repo` et `out/uki` du dossier de travail, dont le disque de
travail de la VM garde l’arbre de construction et le dépôt d’une fois sur l’autre.

### Inventaire du système

Chaque construction produit `osixia-atoll-<version>.cdx.json` à côté des UKI.
Le fichier CycloneDX 1.6 contient les paquets du système (groupe `deb`),
leur architecture, le nom et la version du paquet source, et les composants
issus des inventaires Atoll. En dehors de `-development`, utiliser des
paquets Atoll construits avec `RELEASE=1`. Une SBOM manquante arrête la
construction. En développement, la propriété `osixia:inventory` vaut
`missing` sur les paquets concernés.

Le champ `purl` suit [ECMA-427](https://ecma-international.org/publications-and-standards/standards/ecma-427/).
Les paquets du système et des VM utilisent `pkg:deb`, avec `arch` et `distro`
(`trixie` pour le portail, `forky` ailleurs). Les paquets Atoll et les binaires
issus de la reconstruction d’OSTree portent `pkg:deb/osixia/`. Les modules Go
utilisent `pkg:golang`, les composants npm `pkg:npm` et la version d’Atoll
dans les initramfs `pkg:generic/osixia/osixia-atoll`.

Pour une organisation, la référence est le fichier inclus dans le déploiement
signé (§13.3). Après vérification du dépôt et du commit attendu avec la clé du
système déjà approuvée, on peut extraire l’inventaire sans démarrer le poste.
Avec `build -vm`, placer dans `WORK` le dossier de travail, dans `COMMIT`
l’empreinte vérifiée de la version et dans `VERSION` son numéro.

```sh
ostree cat --repo="$WORK/out/repo" "$COMMIT" /usr/share/osixia-atoll/sbom.cdx.json > inventaire.cdx.json &&
  cmp inventaire.cdx.json "$WORK/out/uki/osixia-atoll-$VERSION.cdx.json"
```

La copie à côté des UKI ne fait pas partie de la signature de `manifest.json`.

### Publication

Chaque construction écrit aussi `manifest.json` et `manifest.sig` à côté des
UKI. La signature Ed25519 brute de 64 octets couvre le JSON exact, saut de
ligne final compris. Publier ces deux fichiers ensemble avec les UKI de la
version et le dépôt correspondant. La clé de vérification doit déjà être
approuvée par le destinataire. Réserver une clé distincte aux essais,
en particulier aux images de développement avec console de débogage.

L’ISO embarque les deux fichiers dans `uki/` pour la mise à jour sans
démarrer sur la clé. Le système d’installation garde sa copie du même
manifeste sous la protection de dm-verity. Pour une publication HTTPS ou
une copie sur clé, garder les dossiers `uki/` et `repo/` côte à côte.
Pour la recherche en ligne, préparer le dossier de publication sur une
machine de confiance. Il contient les racines TUF signées et numérotées
depuis `1.root.json`, puis `timestamp.json`, `snapshot.json`, `targets.json`
et la cible `authorities.der`. Cette dernière contient les certificats DER
concaténés des autorités HTTPS de publication, un ou deux pendant la rotation.
Les rôles `root` et `targets` exigent chacun deux signatures sur trois clés
Ed25519. Préserver les octets exacts des versions précédentes, y compris les
espaces et fins de ligne. Incrémenter la version de chaque fichier modifié.
Conserver les clés privées TUF hors de la construction.

Une étiquette de version lance [le workflow de publication](../.github/workflows/release.yml),
qui n’appelle que ces cibles, chacune avec la seule clé dont elle se sert :

```sh
make system-test                      # la préparation d’un second déploiement, avec l’OSTree de la VM de construction, sans clé
make RELEASE=1 system-packages        # les paquets du système, sur Debian forky, avec les fichiers de make release (GUEST_RELEASE)
make RELEASE=1 system SYSTEM_KEYS=DOSSIER UPDATE_TRUST=trust.json
make RELEASE=1 system-release PUBLICATION_KEY=FICHIER
```

Le travail `system` reçoit les clés du système et du démarrage. Le dépôt
étant public, la machine que nomme `OSIXIA_ATOLL_SYSTEM_RUNNER` doit, quand
elle n’est pas hébergée par GitHub :

- être éphémère (`config.sh --ephemeral`) : une machine neuve pour chaque
  travail, détruite ensuite, pour que rien n’y reste d’un travail à l’autre ;
- être dans un groupe de runners limité à ce dépôt et au seul workflow
  `release.yml`, jamais ouverte à `test.yml`, que lance une pull request ;
- s’accompagner, dans les réglages d’Actions, de l’approbation exigée pour
  les workflows de toute pull request d’un contributeur externe.

Le workflow ne le vérifie pas : une machine ne prouve pas elle-même qu’elle
est éphémère, et les deux autres réglages sont ceux de GitHub.

`SYSTEM_KEYS` est un dossier comme celui de `keygen`, sans `PK.key` ni `KEK.key`, qu’une construction de publication refuse (« Clés de démarrage hors ligne », ci-dessous). Un binaire construit avec
`RELEASE=1` refuse les clés d’essai, reconnues au nom que `keygen` met par
défaut dans leurs certificats : faire les autres avec `-owner`. La dernière
cible contrôle les UKI et les inventaires, puis réunit dans `SYSTEM_DIR` :

| Fichier | Contenu |
| --- | --- |
| `osixia-atoll-<version>.iso` | l’ISO |
| `….iso.sha256`, `….iso.sha256.sig` | son empreinte, au format de `sha256sum`, et la signature Ed25519 brute de ce fichier |
| `osixia-atoll-<version>.cdx.json` | l’inventaire du système |
| `inventories/` | celui de chaque paquet Atoll dont il est fait |
| `updates/uki/`, `updates/repo/` | la source des mises à jour |

La clé de publication doit être celle d’un éditeur de
[`contracts/distribution`](../contracts/distribution/distribution.go), non
révoquée : toute autre est refusée. Avec sa partie publique en PEM, vérifier
l’ISO avant de faire la clé USB :

```sh
openssl pkeyutl -verify -rawin -pubin -inkey osixia.pem -in "$ISO.sha256" -sigfile "$ISO.sha256.sig" &&
  sha256sum --check --strict "$ISO.sha256"
```

Depuis ce dossier, assembler les fichiers déjà signés avec
`osixia-atoll-system trust -in . -out trust.json`. Le constructeur vérifie la
chaîne et les échéances. La première racine doit être authentifiée par
l’opérateur, sa signature seule ne prouve pas sa provenance.
Passer `-update-url https://example.org/releases -update-trust trust.json`
à `build`, avec ou sans `-vm`. Les deux options vont ensemble. Sans elles,
une image de développement accepte seulement les mises à jour sur clé.
L’adresse désigne le parent de `uki/` et `repo/`, sans paramètres,
identifiants ni redirection. Le déploiement contient `system.url` et
`trust.json` sous `/usr/lib/osixia-atoll/`. Le constructeur place aussi
`trust.json` dans `uki/` pour la publication et l’ISO.

Pour révoquer des UKI, passer `-revoked-ukis FICHIER` à `build` (pour Osixia, `system-builder/revoked-ukis`, qu’une révocation allonge et qu’on ne raccourcit jamais) : une
empreinte SHA-256 en hexadécimal par ligne, celle que le firmware calcule de
l’UKI signée (Authenticode), lignes vides et commentaires `#` ignorés. La
liste remplace en entier la dbx du firmware : y garder toutes les UKI
révoquées jusque-là. L’agent refuse une liste qui révoque l’UKI avec
laquelle l’ordinateur a démarré ; celle de l’autre emplacement peut l’être.
`enroll -revoked-ukis FICHIER` la signe d’abord hors ligne avec la KEK
(ci-dessous) ; le constructeur vérifie qu’elle porte ces UKI, et la range dans
`/usr/lib/osixia-atoll/secureboot/dbx.auth`. Sans option, ou fichier vide,
la version ne porte pas de dbx et celle du firmware reste. L’agent
l’applique au premier démarrage confirmé de la version
(`osixia-atoll-dbx.service`).

Renouveler les métadonnées avant expiration, même entre deux versions du
système. Publier atomiquement le nouveau `uki/trust.json`. Une ISO ancienne
peut avoir des métadonnées expirées. Dans ce cas, préparer une clé récente
avec Atoll ou reconstruire l’ISO. Le renouvellement des certificats HTTPS
ne change pas les clés du manifeste, du commit OSTree ou des UKI.

Le constructeur inclut l’inventaire des objets dans chaque commit signé
(`--generate-sizes`) et les listes `db` du produit, dont les certificats
vérifient les UKI, dans `/usr/lib/osixia-atoll/secureboot/`. Il faut reconstruire les versions d’essai
dépourvues de ces éléments pour tester la préparation du second déploiement.
L’agent lit la branche dans `/usr/lib/osixia-atoll/system.ref`, la version
dans `/usr/lib/os-release` et la clé publique du déploiement dans
`/usr/etc/ostree/initramfs-root-binding.key`. Une image antérieure sans
`system.ref` ne permet pas cette vérification.

`build -iso` fait aussi l’ISO de la version (ARCHITECTURE.md 6.0, « Ce que
démarre l’ISO »), dans `out/iso` avec `-vm` : à démarrer en UEFI, Secure Boot
coupé, son UKI d’installation n’étant signée par aucune clé de démarrage.
`keygen` fait aussi les clés Secure Boot d’essai (PK, KEK, db, en RSA 3072, dans
`secureboot/` à côté de `system.key`, ou `-secureboot`) : db signe
systemd-boot et les UKI des emplacements, par `systemd-sbsign` qu’appelle
ukify, et l’arbre porte les fichiers qui les enrôlent
(`/usr/lib/osixia-atoll/secureboot/*.auth`). Il fait aussi, dans le même
dossier, la clé d’essai de la politique du PCR 11 (`tpm2-pcr.key`, et sa
partie publique `tpm2-pcr-public-key.pem`) : ukify signe avec elle les
valeurs du PCR 11 de chaque UKI dans son initramfs (phase `enter-initrd`) et
y met la clé publique, que l’arbre porte aussi pour `osixia-atoll-agent`
(ARCHITECTURE.md 6.0.1, « Liaison au TPM »). Un dossier de clés fait avant
la reçoit par `keygen -pcr -out DIR`.

### Clés de démarrage hors ligne

`keygen` signe aussi les écritures que le firmware prend (`PK.auth`,
`KEK.auth`, `db.auth`) : pour un essai, rien d’autre à faire. Pour publier,
déplacer `PK.key` et `KEK.key` sur un support hors ligne, avec une copie de
`PK.crt` et `KEK.crt` ; le constructeur n’en a pas besoin. Les écritures se
refont hors ligne, puis se copient dans le `secureboot/` de la construction :

```sh
S=keys/secureboot; OFF=/chemin/hors-ligne
# Révoquer des UKI, ou refaire les écritures d’un dossier qui n’en a pas.
$B enroll -secureboot $S -keys $OFF -revoked-ukis system-builder/revoked-ukis
```

Sans `-keys`, PK et KEK sont lues dans `-secureboot`.

Remplacer `db` prend plusieurs versions (ARCHITECTURE.md 6.0.1,
« Remplacement de db ») :

1. `keygen -db -out nouveau` fait la nouvelle clé ; `enroll … -db
   ancien.crt,nouveau/secureboot/db.crt` signe la liste des deux. Publier une
   version encore signée par l’ancienne, et la garder disponible.
2. Mettre `db.key` et `db.crt` de la nouvelle clé dans le dossier de
   construction, et publier au moins deux versions.
3. `enroll … -db nouveau/secureboot/db.crt` signe la liste de la nouvelle
   seule, que porte la version suivante.

Garder les `db-1.auth`, `db-2.auth`… que laisse `enroll` : les ordinateurs en
retard et la réparation en ont besoin.

Pour des deltas petits, l’arbre est allégé avant son initramfs
(`internal/system/slim.go`) : modules du noyau décompressés puis `depmod`,
la construction échouant s’il en reste un compressé ; documentation (sauf
les fichiers `copyright`), manuels, `info`, aides et traductions hors
français et anglais retirés.

L’ISO est écrite par `xorriso`, son système d’installation en erofs par
`erofs-utils` (paquets Debian accordés le 8 décembre 2026). ostree est
reconstruit depuis la source Debian avec `--with-openssl` seul en plus.

## Règles du démarrage, dans le système assemblé

La mise en œuvre des règles d’ARCHITECTURE.md 13.3 :

- un arbre qui ne se monte pas redémarre : `FailureAction=reboot` sur
  `ostree-prepare-root`, dans l’initramfs ;
- systemd-boot choisit par la version de chaque UKI (`IMAGE_VERSION`) et son
  compteur d’essais, sans entrée par défaut imposée ;
- l’installateur inscrit dans `/etc/fstab` l’identifiant GPT de la partition
  EFI qu’il vient de créer. Son montage sur `/efi` permet à
  `systemd-bless-boot` de valider l’entrée. OSTree utilise `/boot`.
  Sur une racine chiffrée, systemd peut attendre en vain le lien générique
  `/dev/disk/by-designator/esp` même quand celui-ci est visible ;
- la validation attend le signal de disponibilité de l’agent via
  `boot-complete.target`. Lors d’un essai, `systemd-bless-boot.service`
  demande aussi le minuteur indépendant `osixia-atoll-boot-timeout.timer`.
  Un échec de l’agent peut annuler le démarrage de la cible. Le minuteur
  reste alors armé et déclenche le redémarrage forcé. Une confirmation
  réussie l’arrête. Le chien de garde matériel utilise `RuntimeWatchdogSec` ;
- le déploiement se fait avec `--retain`, sinon OSTree supprime celui vers
  lequel pointe un emplacement ;
- chaque UKI désigne son emplacement par `ostree androidboot.slot_suffix=_a`
  ou `_b` (le mot `ostree` seul déclenche les services d’OSTree) : la
  convention du mode « aboot » d’OSTree, venue des chargeurs d’Android, seule
  qu’OSTree reconnaisse pour un emplacement stable. L’initramfs la traduit en
  `/ostree/root.a` ou `root.b`, et le générateur de systemd en déduit le
  montage de `/var` ; un chemin `ostree=` fixe monte l’arbre mais laisse
  `/var` en lecture seule ;
- fs-verity est activé sur l’arbre copié par `ostree admin post-copy`.

## Essayer l’ISO dans une VM UEFI

Prévoir une VM QEMU isolée du réseau, avec OVMF, swtpm, 8 Gio de mémoire,
un disque virtuel vide de 40 Gio et l’ISO en clé USB en lecture seule.
Garder les variables UEFI et l’état du TPM entre les démarrages. Exposer
la virtualisation imbriquée et un IOMMU à la VM. Pour cet essai, QEMU prend
`-enable-kvm -cpu host -machine q35,kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on`.

Dans une copie propre, préparer les binaires et les images des six VM
système comme pour `make dev`, y compris `bash scripts/vm.sh image portal`.
Pour cet essai, partir d’un `bin/portal` vide afin de produire une image
QCOW2 compressée. Le script réutilise toute image déjà présente.
Construire les paquets ensemble, puis l’ISO avec une clé réservée aux essais.

```bash
bash scripts/packages.sh
B=$PWD/bin/osixia-atoll-system
W=/var/tmp/osixia-atoll-system
"$B" keygen -out "$W/keys"  # une seule fois
"$B" build -vm -iso -station bin/deb -work "$W/w" -key "$W/keys/system.key" \
  -version 2026.12.0 -development -kernel-args 'systemd.debug_shell=/dev/ttyS0 intel_iommu=on'
```

`-station` prend le dossier de paquets locaux produits par la construction.
Il suit les dépendances d’`osixia-atoll-station` entre paquets Atoll,
y compris les dépendances indirectes. Il refuse un paquet manquant ou en
double avant de lancer la VM. Les dépendances Debian et les contraintes de
version restent vérifiées par apt pendant l’assemblage. Pour un essai
partiel, les options `-deb` s’utilisent séparément de `-station`.
Quand l’agent est installé, le constructeur vérifie dans le système assemblé
les [capacités graphiques et audio de QEMU](../architecture/mises-a-jour.md#s13-3) avant la signature.

Réserver cette image à l’essai local, sa console série donne un accès root
sans authentification.

Le paquet Debian `locales` reste dans l’arbre de construction. Seules les
données compilées du français (`fr_FR.UTF-8`) et de l’anglais britannique
(`en_GB.UTF-8`) sont ajoutées au système. Ce choix règle notamment les dates
et les nombres. L’interface d’Atoll reste en français.

Sans fichier d’organisation, choisir la langue, le fuseau horaire, le clavier
et le disque à l’écran. Avec ce fichier, l’installation se fait seule sur
l’unique disque disponible, qui doit être vide. Après l’arrêt, retirer l’ISO
et démarrer sur le disque.

Pour l’essai chiffré, utiliser OVMF compatible Secure Boot en mode Setup,
avec un magasin de variables vierge, SMM et un TPM 2.0 virtuel. Vérifier
dans le journal de l’installation l’enrôlement des clés. Au premier
démarrage, contrôler que Secure Boot est actif, que les deux volumes
chiffrés sont ouverts, que l’agent lie leurs accès au PCR 7 puis retire
les accès provisoires et que `efi.mount` est actif. Répéter ces contrôles
de montage sur les deux versions du système.

- Un shell root attend sur la console série : rien n’y taper pendant le
  démarrage, qui reviendrait au menu du firmware.
- La souris se pilote par `input-send-event`, en positions absolues, sur le
  socket QMP de QEMU.
- L’écran en 640 × 480 vient de QEMU, dont l’affichage GTK préfère ce mode :
  `wlr-randr --output Virtual-1 --mode 1920x1080@60.000000Hz` le corrige,
  rien à faire dans Atoll.
- Un binaire neuf s’essaie sans refaire l’ISO : sur une clé USB branchée à
  chaud, monté par-dessus `/usr/libexec/osixia-atoll` par une unité `.mount`
  dans `/etc`.

### Automatiser l’installation et deux démarrages

Depuis la racine du dépôt, avec `bin/osixia-atoll-org` et l’ISO de
développement construite ci-dessus, lancer la commande suivante.

```bash
bash scripts/tests/iso-uefi.sh "$W/w/out/iso/osixia-atoll-2026.12.0.iso"
```

Le script prépare un fichier d’organisation d’essai, installe hors réseau
sur un disque virtuel neuf, puis démarre deux fois avec le même TPM et les
mêmes variables UEFI. Il conserve les échecs du premier contrôle même si
le deuxième réussit. La console de connexion série est désactivée pour
cet essai afin de laisser la console de débogage seule sur `ttyS0`.
Le dossier indiqué dans `bin/` contient le disque, les clés d’essai et les
journaux. Garder ces fichiers locaux. La console série de développement
donne accès à la VM sans authentification.

Les [contrôles dans la VM](../scripts/tests/iso-boot.sh) portent notamment
sur Secure Boot, les réglages du noyau, les volumes, le swap et le pilote
audio de QEMU. L’ouverture des îlots et le son restent à vérifier en
session.

Le disque installé sert ensuite aux autres
[essais automatiques](../scripts/tests/iso-system.sh), un par un, chacun sur
une copie jetée à la fin : `checks` (durcissement du système), `usb` (prises
données à la VM USB ou gardées), `tpm` (coupures au premier démarrage),
`disks` (installations à refuser) et `update` (mises à jour ratées).

```bash
bash scripts/tests/iso-system.sh bin/iso-uefi.XXXXXXXX checks
```

### Essayer le retour au système précédent

Installer une première version en A. Préparer une version supérieure de la
même branche avec les mêmes clés de test. Pour tester séparément les
services après le transfert, dans la VM de développement uniquement,
copier `uki/` et `repo/` dans
`/var/lib/osixia-atoll/agent/system-update/incoming/`. Ne donner à
l’agent aucun accès en écriture à la partition EFI. Depuis la console
de la VM, attendre que l’agent soit actif, puis lancer les deux tâches.

```bash
systemctl start osixia-atoll-system-prepare.service &&
  systemctl start osixia-atoll-system-stage.service
ls -l /efi/EFI/Linux
```

Le lancement direct des services contourne le suivi du transfert : B
reste en `.pending`. Redémarrer l’agent dans la VM : il retrouve la
version prête, l’enregistre dans
`/var/lib/osixia-atoll/agent/islet-updates.json` et la publie aussitôt
pour son essai (`osixia-atoll-system-select.service`). Sur la partition
EFI, B doit être en `+1.efi` avant toute extinction. Couper alors la VM sans l’éteindre :
elle doit démarrer en B. Pour répéter les essais, conserver ensemble le
disque, les variables UEFI et le TPM de la VM arrêtée.

La préparation lit `updateBootMinutes` dans la configuration de l’ordinateur
et écrit le délai dans le déploiement à essayer. Par exemple,
`{"updateBootMinutes":{"value":12,"imposed":true}}` impose douze minutes.
Le délai court depuis le démarrage du noyau. Une modification ultérieure
de la politique s’applique à la prochaine préparation.
Contrôler le délai et l’état avec
`systemctl show -p TimersMonotonic -p ActiveState osixia-atoll-boot-timeout.timer`.

Sur une copie à l’arrêt du disque installé en A, avec une copie des variables
UEFI et du TPM, déposer dans `EFI/Linux` de la partition EFI l’UKI B de la
même construction en renommant la fin `-b.efi` en `-b+1.efi`. Laisser
`root.b` absent. Vérifier dans la console que B est essayé, échoue et que
la VM redémarre seule en A. Contrôler `androidboot.slot_suffix=_a` dans
`/proc/cmdline`, le compteur épuisé de B (`+0-1.efi`), l’agent actif et
`findmnt /var/lib/osixia-atoll`. Cet essai couvre le retour après un échec
de démarrage avant le lancement de l’agent.

Sur une autre copie, avec B déployé et son lien `root.b` en place, vérifier
le démarrage en B et la disparition du compteur sur son UKI. Contrôler
l’ordre des quatre activations avec la commande suivante.

```bash
systemctl show -p Id -p ActiveState -p ActiveEnterTimestampMonotonic \
  osixia-atoll-agent.service osixia-atoll-boot-ok.service \
  boot-complete.target systemd-bless-boot.service
/usr/lib/systemd/systemd-bless-boot status
```

Les quatre unités doivent être actives dans cet ordre. Sur ce premier
démarrage réussi, le statut attendu est `good`. Vérifier séparément que
l’ouverture de l’espace de la personne fonctionne. La disponibilité du
service de l’agent ne suffit pas à le démontrer.

Enfin, repartir de B à un essai et provoquer un échec du service de l’agent
avant son signal de disponibilité, uniquement dans le déploiement B de la
VM de test. L’entrée B doit garder son compteur épuisé. Vérifier que la VM
redémarre **sans intervention** sur A, puis que l’agent y devient actif.
Un redémarrage manuel ne vérifie pas le délai de retour automatique.

Sur une autre copie de la VM, ajouter `ReadOnlyPaths=/efi` dans la section
`[Service]` de `systemd-bless-boot.service` pour ce seul essai. Vérifier
dans son journal que le renommage échoue sur un système de fichiers en
lecture seule. Même avec l’agent actif, le minuteur doit rester armé et
ramener la VM sur A à l’échéance. Vérifier que l’échec est enregistré
et que le prochain arrêt ne redonne pas un essai à B.

## Essayer l’ISO sur un vrai ordinateur

L’ISO d’essai prend `-development -kernel-args 'systemd.debug_shell=/dev/tty9'` au lieu
de `console=ttyS0` : une console root sans mot de passe sur Ctrl+Alt+F9,
pour les essais seulement. Elle s’écrit sur une clé
(`sudo dd if=….iso of=/dev/sdX bs=4M conv=fsync status=progress`, le
périphérique vérifié par `lsblk`). Sur l’ordinateur, tant que l’installation
ne fait pas le reste : Secure Boot coupé (l’UKI d’installation n’est pas
signée), un seul disque interne, vide et réservé à l’essai.
Suivre les mêmes étapes que dans la VM. Clé retirée, au redémarrage :
`findmnt /var/lib/osixia-atoll` et, avec un fichier d’organisation,
`ls -l /var/lib/osixia-atoll/agent/organization`.

## Préparer les postes d’une organisation

`bin/osixia-atoll-org` (`make build`) est l’outil de l’organisation
(ARCHITECTURE.md 6.0, « Installation depuis notre ISO ») : sa clé, son
fichier d’organisation signé, avec ou sans MDM, et son ISO, faite sans root
depuis celle d’Osixia, qui le scelle (`xorriso`, `erofs-utils`, `mtools`,
`fdisk`, `cryptsetup-bin` : `make deps`).

```sh
O=$PWD/bin/osixia-atoll-org
$O ca -name "Mon organisation" orga-ca.key  # CA hors ligne, et orga-ca.crt
$O keygen orga.key                     # orga.key, secrète, et orga.pub
$O certify -ca orga-ca.key -pub orga.pub -out orga.crt
$O file -key orga.key -certificate orga.crt -authority orga-ca.crt \
  -export EXPORT -out osixia-atoll.atollorg
$O iso -in osixia-atoll-2026.12.0.iso -file osixia-atoll.atollorg \
  [-catalogs DOSSIER] -export EXPORT -out orga.iso
```

`EXPORT` est le dossier d’un export sans protection fait en Administration
(organisation et ordinateur) : le fichier le désigne par l’empreinte de son
manifeste, et l’ISO le scelle avec lui. Un fichier fait avec
`-organization` ou `-computer` n’est plus accepté : le refaire ainsi.
`-administrator-code FICHIER` (réservé au compte, première ligne) y met
l’empreinte d’un code administrateur initial, de 16 caractères au moins,
reconnu au premier usage sur chaque ordinateur : le changer après la remise.
`-authenticated-disk` demande le disque authentifié (ARCHITECTURE.md 6.0.1,
« Chiffrement authentifié ») : l’installation, bien plus longue, écrit tout le
disque ; sur un ordinateur sans la chaîne renforcée, elle continue sans lui et
Administration et le MDM le disent. Donnée après l’installation, l’option ne
change pas le disque.

Le fichier peut porter un plan d’installation (ARCHITECTURE.md 6.0), vérifié
avant d’écrire sur le disque ; chaque partie est facultative :

- `-require-strengthened-chain` : l’installation s’arrête sur un ordinateur qui
  ne permet pas la chaîne renforcée ;
- `-language fr -time-zone Europe/Paris -keyboard fr`, les trois ensemble ;
- `-manufacturer` et `-model`, avec `-serial-number` pour un seul ordinateur :
  les textes exacts de `sys_vendor`, `product_name` et `product_serial` dans
  `/sys/class/dmi/id` ;
- `-update-url https://miroir.example.org/atoll -update-authority racine.crt`,
  les deux ensemble : l’ordinateur installé prend les mises à jour du système
  sur ce serveur, une copie de leur publication, que certifie cette racine.
  Sans MDM, l’adresse ne change plus sans réinstaller : prévoir une racine
  valable longtemps, les mises à jour par une clé restant possibles.

Un installateur plus ancien refuse un fichier dont il ne connaît pas le plan.
