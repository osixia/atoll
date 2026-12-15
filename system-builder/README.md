# system-builder

Le système de notre ISO et l’outil des organisations (ARCHITECTURE.md 6.0 et 13.3).

## Assembler le système de notre ISO

`bin/osixia-atoll-system` (`make build`, module `system-builder/`) assemble le
système immuable de notre ISO (ARCHITECTURE.md 13.3), sans root : `mmdebstrap`
et `uidmap` (`make deps`), un dossier de travail hors du dossier personnel,
que le root d’un espace de noms puisse traverser.

```sh
B=$PWD/bin/osixia-atoll-system; W=/var/tmp/osixia-atoll-system
$B keygen -out $W/keys                 # clés d’essai (système, Secure Boot), une fois
$B build -work $W/w -key $W/keys/system.key -version 2026.12.0 \
  -deb bin/deb/osixia-atoll-agent_….deb -development -kernel-args "console=ttyS0"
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
`build -iso` fait aussi l’ISO de la version (ARCHITECTURE.md 6.0, « Ce que
démarre l’ISO »), dans `out/iso` avec `-vm` : à démarrer en UEFI, Secure Boot
coupé, son UKI d’installation n’étant signée par aucune clé de démarrage.
`keygen` fait aussi les clés Secure Boot d’essai (PK, KEK, db, dans
`secureboot/` à côté de `system.key`, ou `-secureboot`) : db signe
systemd-boot et les UKI des emplacements, par `systemd-sbsign` qu’appelle
ukify, et l’arbre porte les fichiers qui les enrôlent
(`/usr/lib/osixia-atoll/secureboot/*.auth`).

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
- la partition EFI, reconnue par son type, est montée sur `/efi`, OSTree
  prenant `/boot`, pour que `systemd-bless-boot` y valide l’entrée ;
- la validation attend un service requis par `boot-complete.target`, dont le
  délai est un `JobTimeoutSec` avec `JobTimeoutAction=reboot-force` ; le
  chien de garde matériel est armé par `RuntimeWatchdogSec` ;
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

Les
paquets se construisent dans une copie propre du dépôt, puis l’ISO par
`build -vm -iso -development -kernel-args 'systemd.debug_shell=/dev/ttyS0 intel_iommu=on'` :
sans `osixia-atoll-station`, `osixia-atoll-desktop` ni la VM du portail,
jamais construite sur le poste de développement. Réserver cette image à
l’essai local, sa console série donne un accès root sans authentification.

Sans fichier d’organisation, choisir la langue, le fuseau horaire, le clavier
et le disque à l’écran. Avec ce fichier, l’installation se fait seule sur
l’unique disque disponible, qui doit être vide. Après l’arrêt, retirer l’ISO
et démarrer sur le disque.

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

### Essayer le retour au système précédent

Sur une copie à l’arrêt du disque installé en A, avec une copie des variables
UEFI et du TPM, déposer dans `EFI/Linux` de la partition EFI l’UKI B de la
même construction en renommant la fin `-b.efi` en `-b+1.efi`. Laisser
`root.b` absent. Vérifier dans la console que B est essayé, échoue et que
la VM redémarre seule en A. Contrôler `androidboot.slot_suffix=_a` dans
`/proc/cmdline`, le compteur épuisé de B (`+0-1.efi`), l’agent actif et
`findmnt /var/lib/osixia-atoll`. Cet essai couvre le retour après un échec
de démarrage. La pose d’une mise à jour complète reste à essayer.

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
$O keygen orga.key                     # orga.key, secrète, et orga.pub
$O file -key orga.key -computer ordinateur.json -out osixia-atoll.atollorg
$O iso -in osixia-atoll-2026.12.0.iso -file osixia-atoll.atollorg \
  [-catalogs DOSSIER] [-export DOSSIER] -out orga.iso
```
