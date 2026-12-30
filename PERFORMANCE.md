# Mesures de consommation

Ce que coûte Atoll, scénario par scénario : la dernière mesure de chacun, avec sa date et la machine ; l’ancienne seulement pour comparer une optimisation, avant et après. Une mesure refaite remplace l’ancienne ; celle d’un composant disparu s’en va. L’historique est dans Git (`git log -p -- PERFORMANCE.md`).

## Méthode

Relever sur une durée fixe les compteurs de CPU, la mémoire (PSS pour l’interface, dont les pages sont partagées ; RSS ou `memory.current` pour les VM), les processus lancés et les réveils (changements de contexte des fils) ; le `%CPU` cumulé de `ps` ne distingue pas un pic de démarrage d’une charge continue. Sans compilation pendant la mesure. CPU en pourcentage d’un cœur. Ne jamais arrêter une VM système ni allonger un délai de révocation pour obtenir un meilleur chiffre.

Scénarios :

1. Au repos, aucun îlot ouvert, interface masquée ;
2. Un îlot ouvert et immobile, puis plusieurs sur des écrans distincts ;
3. Accueil visible, puis Réseau et recherche Bluetooth ;
4. Carte son USB ou casque Bluetooth au repos, puis lecture et appel, avec et sans amélioration de la voix ;
5. Révocation d’un accès micro ou réseau ;
6. Démarrage : ordinateur, ouverture du coffre, VM système.

## File du journal sécurisé pour le MDM (24 décembre 2026)

Sur le poste de développement, taille du fichier JSON écrit par `mdmjournal.Queue.Give` avant la remise du premier lot de 512 entrées. La file contient 4 096 lignes `file-send-file` passées par `Select`. Chaque nom de fichier contient 144 caractères `&`, un numéro sur cinq chiffres et `.txt`. Ce cas limite mesure le coût de l’échappement HTML dans le JSON local.

Avec l’échappement HTML, le fichier occupe 4 205 572 octets et dépasse les 4 Mio admis à la relecture. Sans cet échappement, il occupe 1 256 453 octets et se relit intégralement. Le nombre d’entrées et les noms sont conservés.

## Disque authentifié (23 décembre 2026, i5-8265U)

Ce que coûte l’intégrité prévue pour `root` et data ([§6.0.1](architecture/identites-et-coffres.md#s6-0-1)) : LUKS2 AES-XTS par secteurs de 4 Kio, sans puis avec `--integrity hmac-sha256` et le journal de dm-integrity. VM jetable (4 processeurs virtuels, 3 Gio, noyau 7.3.6, cryptsetup 2.8.9), deux images de 9 Gio préallouées sur le SSD NVMe du portable, `cache=none`. Le coffre est un fichier creux de data, en LUKS2 sans intégrité, ext4 monté avec `discard` ; dedans, un qcow2 ouvert par `qemu-nbd` en `cache=none`, `aio=native`, `discard=unmap`, comme celui d’un îlot. `fio`, 12 s par mesure après 2 s de mise en route, cinq à neuf passages en ordre alterné ; seuls comptent ceux où le reste de l’ordinateur prenait moins de deux cœurs. Médiane, [extrêmes], et nombre de passages gardés, sans puis avec.

| Mesure | Sans intégrité | Avec intégrité | Passages |
| --- | ---: | ---: | ---: |
| data, lecture continue (Mio/s) | 834 [791-878] | 910 [811-1086] | 2, 5 |
| data, processeur de cette lecture (cœurs) | 0,3 | 3,7 | 2, 5 |
| data, écriture continue (Mio/s) | 430 [408-549] | 298 [101-576] | 5, 7 |
| data, lectures de 4 Kio par seconde | 88 700 [88 200-89 200] | 71 400 [41 500-71 700] | 2, 3 |
| data, écritures de 4 Kio par seconde | 113 000 [85 000-122 000] | 33 600 [24 600-59 200] | 6, 7 |
| data, écritures de 4 Kio suivies de `fsync`, par seconde | 943 [600-1 334] | 252 [149-573] | 6, 7 |
| Îlot, écriture continue (Mio/s) | 528 [417-711] | 71 [62-110] | 5, 6 |
| Îlot, écritures de 4 Kio par seconde | 38 000 [26 700-39 600] | 31 400 [20 500-33 400] | 5, 5 |
| Îlot, écritures de 4 Kio suivies de `fsync`, par seconde | 785 [688-845] | 231 [156-688] | 5, 6 |
| Îlot, `fsync`, médiane et 99e centile (ms) | 0,9 et 4,6 | 3,6 et 7,1 | 5, 6 |
| Îlot, profil de démarrage, 1 Gio à 90 % de lectures (s) | 9,0 | 13,4 | 6, 7 |

**Copies courtes et longues.** L’écriture continue dans l’îlot suit d’autres écritures : 3,3 s d’attente au 99e centile avec intégrité, 0,09 s sans. Une copie de 1 Gio après cinq secondes de repos, `fsync` compris, trois fois : 1 054 à 1 084 Mio/s sans, 544 à 578 avec. Ouvrir le loop du coffre en accès direct n’améliore rien (408 à 596 avec).

**Système réel.** Debian 14 démarrée dans une VM imbriquée, son disque dans le coffre, jusqu’à la demande de connexion, quatre fois en alternance : 21,0 s sans [20,9-21,2], 21,5 s avec [21,0-21,6]. Écriture de 3 000 fichiers de 20 Ko, synchronisés tous les 100 : 5,8 s sans [4,1-10,1], 5,8 s avec [3,3-9,1]. Un profil `fio` léger qui imite la bureautique (49 opérations par seconde) tient le même débit et prend moins de 0,1 cœur dans les deux cas.

**Processeur.** Celui-ci n’a pas d’instructions SHA : HMAC-SHA256 lui coûte environ un cœur pour 250 Mio/s lus. Un processeur qui les a devrait payer moins, non mesuré.

**Sans le journal**, pour information : 375 Mio/s en écriture continue dans l’îlot (un seul passage gardé). Ce mode n’est pas retenu : une coupure pendant une écriture peut y laisser des secteurs illisibles.

**Installation.** Écrire les étiquettes de 9 Gio prend 25 à 41 s (trois fois), le disque étant la limite. Par extrapolation, 20 à 35 min pour 500 Go, 40 à 70 min pour 1 To. Sans cette étape (`--integrity-no-wipe`), 0,6 s, mais un secteur jamais écrit est illisible et `mkfs.ext4` échoue.

**Place.** Étiquettes : 0,8 % du disque, plus 64 Mio de journal par volume, soit environ 4 Go sur 500 Go. cryptsetup refuse `--allow-discards` avec l’intégrité : la place libérée n’est jamais rendue au SSD. Le coffre reste creux : 500 Mio supprimés dedans sont rendus à data, avec comme sans intégrité.

**Protection vérifiée.** Un secteur de 4 Kio changé hors ligne : sans intégrité, le fichier se lit sans erreur avec un contenu faux ; avec, la lecture échoue, dans data comme à travers le coffre.

**Limites.** Un SSD partagé avec l’ordinateur en marche, un fichier image et une VM ajoutent leurs propres délais, et un SSD ralentit de lui-même quand on écrit longtemps. Ni l’usure, ni l’effet d’un SSD à qui rien n’est rendu, ni l’autonomie, ni un vrai îlot bureautique ou une visio ne sont mesurés.

## VM de conversion de « Rendre sûr » (24 décembre 2026)

Portable de développement, QEMU/KVM lancé directement, sans libvirt, 1 processeur virtuel, 1 024 Mio, arguments noyau de production ; un ordre de grandeur, à refaire par `osixia-atoll-agent`. Initramfs : 55 Mio décompressé, 20,5 Mio compressé (noyau, poppler-utils, DejaVu). Disque de LibreOffice (EROFS lz4hc et arbre dm-verity, polices d’Office comprises) : 259 Mio, pour 467 Mio de fichiers.

| Mesure | Valeur |
|---|---:|
| Démarrage jusqu’au programme de la VM, montage verity compris | 0,85 à 0,95 s (3,0 s machine chargée) |
| PDF de 20 pages, pages envoyées comprises | 0,95 s |
| Texte de 20 pages (odt, docx, doc, rtf) : en PDF, pages envoyées comprises | 0,6 à 3,9 s, 2 à 5,9 s |
| Classeur (ods, xlsx, xls) | 0,6 à 1,2 s, 1,5 à 2,7 s |
| Présentation de 20 diapositives (odp, pptx, ppt) | 0,4 à 0,5 s, 1,4 à 1,6 s |
| Document de 20 photos 2400 × 1800 (66 Mo) | 16 s, 20 s ; délai dépassé (90 s) à 640 Mio, 22 s à 768 Mio |
| Tout près de la limite de 128 Mio : PDF de 26 photos, image PNG de 16 bits | 5,4 s, 2,0 s |
| Tout près de la limite de 128 Mio : Word de 26 photos 2400 × 1800 (125 Mio) | 54 à 83 s, dont 47 à 73 s dans LibreOffice, machine chargée ; délai dépassé (90 s) à 896 Mio, LibreOffice arrêté faute de mémoire à 768 Mio |
| Mémoire maximale de QEMU | mémoire de la VM + environ 90 Mo (1,12 Go), toute touchée dès le démarrage |

1 024 Mio suffisent donc à un document de la taille maximale, sans grande marge : un ordinateur plus lent peut dépasser les 90 s. Ces essais de grands documents se refont avec `OSIXIA_ATOLL_CONVERTVM_TEST=1 go test -run TestBootImage ./agent/internal/convertvm`.

Rien ne tourne au repos ; une VM par envoi, le temps de l’envoi.

## TPM virtuelle d’un îlot (24 décembre 2026)

Portable de développement, `swtpm` 2.0 (banque SHA-256) et QEMU/KVM lancés directement, OVMF avec Secure Boot, image de démarrage signée de 90 Mio (noyau et initramfs), Debian forky. Démarrages alternés avec et sans TPM, trois de chaque.

| Mesure | Valeur |
|---|---:|
| Mémoire de `swtpm`, une fois la VM démarrée | 11,4 Mo de RSS, 3,8 Mo de PSS, 1,6 Mo à lui seul |
| De l’allumage au premier service, sans TPM | 10,2 à 13,5 s |
| De l’allumage au premier service, avec TPM | 14,8 à 19,9 s (4,6 à 7,2 s de plus) |

Presque tout ce temps est celui du micrologiciel, qui lit et mesure l’image de démarrage : il devrait suivre sa taille. Machine peu chargée, mais priorité basse (`nice`) ; ce n’est ni un vrai îlot, ni libvirt.

## Visionneuse sur deux écrans virtuels (22 décembre 2026)

Portable de développement, Debian sous KVM (3 processeurs, 3 Gio, virtio sans 3D), labwc avec deux sorties virtuelles, rendu logiciel, connexion SPICE directe en session de développement. Deux séries de six ouvertures, chacune sur un démarrage à froid de Debian. La VM reste ouverte entre les passages. À chaque passage, deux fenêtres Wayland vérifiées, mesure de la visionneuse à 3 s, capture du premier écran à 5 s puis sortie normale. Mesure des autres processus une seconde après la sortie. RSS en Kio et nombre de descripteurs dans `/proc`.

| Série | Visionneuse à la 6e ouverture | labwc après fermeture | QEMU après fermeture | Visionneuses restantes |
|---|---:|---:|---:|---:|
| Avant vérification de la connexion SPICE | 80 868 / 29 | 43 212 / 28 | 1 653 564 / 126 | 0 |
| Avec vérification | 84 620 / 29 | 43 612 / 28 | 1 628 440 / 126 | 0 |

Après correction, aux trois dernières ouvertures la visionneuse utilise 84 620 à 84 888 Kio et 29 descripteurs. Après chacune de ces fermetures, labwc garde 43 612 Kio et 28 descripteurs, QEMU 126 descripteurs. La mémoire de QEMU augmente encore de 14 828 Kio pendant ces trois passages. Le bureau invité finit de démarrer pendant l’essai. Ces séries courtes ne permettent pas de conclure sur une fuite à long terme. L’envoi prématuré de la disposition des écrans signalé par SPICE au premier passage de la première série ne se reproduit plus.

## Visionneuse sans les modules de GStreamer (23 décembre 2026)

Poste de développement, labwc isolé avec un écran virtuel, VM d’essai arrêtée au BIOS (64 Mio), connexion SPICE directe, visionneuse sous son filtre d’appels. Mesure de `smaps_rollup` 12 s après l’ouverture, écran affiché et immobile ; moyenne de trois ouvertures, en Mio. Avant, spice-gtk fait charger à GStreamer tous ses modules (110 sur ce poste) pour chercher des décodeurs vidéo ; après, aucun.

| Fenêtre | PSS avant | PSS après | Mémoire privée avant | Mémoire privée après |
|---|---:|---:|---:|---:|
| Îlot, sans 3D | 52,3 | 28,1 | 47,0 | 23,5 |
| Îlot, avec 3D | 71,7 | 48,0 | 61,2 | 37,9 |
| Bandeau (portail, navigateur de l’outil de création) | 54,5 | 30,2 | 49,2 | 25,3 |

Le gain dépend des modules installés. La VM d’essai n’a pas de système : ces chiffres ne comprennent pas ce qu’ajoute un bureau en usage.

## Services réseau isolés (21 décembre 2026)

Sur le poste de développement, [essais noyau](scripts/tests/vm-workers.sh) dans deux conteneurs jetables sans réseau extérieur. Chaque mesure porte sur le processus de service après les premières réponses, hors processus de test et mémoire de la VM.

| Processus | Mémoire résidente | Fils |
|---|---:|---:|
| DHCP et DNS du pare-feu, requêtes UDP et TCP | 10 088 Kio | 3 |
| Sondes VPN, DNS et HTTP sur WireGuard | 9 564 Kio | 3 |

Le processus des sondes n’a consommé aucun tic CPU mesurable en 2 s de repos. Les deux services ont repris après leur arrêt forcé sans interrompre le flux TCP déjà établi. Les mesures en conteneur ne donnent pas le coût de la VM entière.

## Nettoyage manuel des images (21 décembre 2026)

Sur un système de fichiers temporaire en mémoire, l’agent propose 12 Kio pour deux références sans utilisateur. Le fichier creux de 8 Mio occupe deux blocs de 4 Kio et sa couche un bloc. Après confirmation, les deux fichiers et leurs deux manifestes disparaissent. L’espace libre augmente de 20 Kio, dont 8 Kio pour les manifestes exclus de l’estimation. Mesure par `statfs` et comptage des blocs alloués dans le dossier avant et après suppression, avec des fichiers synthétiques.

## Reprise après une coupure de D-Bus (21 décembre 2026)

Deux essais Go isolés, chacun avec un `dbus-daemon` privé arrêté pendant 6 s puis relancé à la même adresse. NetworkManager et UPower sont simulés. Les suivis de l’agent (`hostnm` et `upower`) et de l’interface (`power`) perdent les valeurs précédentes en moins de 20 ms. Au retour du bus, l’agent retrouve le réseau et la batterie en 1 s, l’interface retrouve la batterie en 4 s. Un nouveau signal fait ensuite passer le suivi du Wi-Fi au câble et la charge de 51 à 52 % en 113 ms côté agent et la charge en 506 ms côté interface.

Temps CPU utilisateur et système de chaque processus de test, simulateurs compris, hors démon D-Bus. Les fenêtres au repos excluent le traitement des changements. Aucune charge continue observée.

| Suivi | Avant (3 s) | Bus coupé (6 s) | Après reprise (5 s) |
|---|---:|---:|---:|
| Agent, réseau et batterie | 0,38 ms | 2,44 ms | 0,38 ms |
| Interface, batterie | 3,98 ms | 0,15 ms | 0,30 ms |

## Vérification de la clé avant effacement (20 décembre 2026)

Dans une VM UEFI sous KVM (4 processeurs virtuels, 7 Gio), premier passage de `ostree fsck` sur le dépôt intact de l’ISO de développement montée en lecture seule par USB virtuel. Le contrôle des 21 064 objets d’un seul commit prend 76,04 s, chronométrées dans la VM. Cette mesure exclut le démarrage et le contrôle des UKI. Le cache du portable n’a pas été vidé. Le temps sur une clé physique reste à mesurer.

## Formats régionaux du système installé (20 décembre 2026)

Sur les deux installations UEFI en VM, `du -sh` mesure 3,0 Mio pour `/usr/lib/locale/fr_FR.utf8` et 2,9 Mio pour `/usr/lib/locale/en_GB.utf8`. Les sources de compilation de ces formats sont absentes du système installé.

## Fermeture de la racine chiffrée (20 décembre 2026)

Dans la VM KVM de 7 Gio installée depuis l’ISO de développement, la restauration de l’initramfs de 38 505 956 octets occupe 129 Mio dans `/run/initramfs` (mesure par `du -sh` après extraction). Cette allocation a lieu à l’arrêt. Un contrôle dans le dernier crochet de dracut a confirmé la disparition de `dm-0` avant la mise hors tension.

## VM du portail captif (30 décembre 2026)

Image de `scripts/build-portalvm.sh`, essayée par `TestPortalBootImage` et `scripts/try-portalvm.sh` : QEMU sans libvirt, 2 processeurs virtuels, 2 048 Mio, page servie par l’ordinateur. Trois premiers démarrages et six ouvertures. L’image d’avant, un disque QCOW2 Debian avec systemd, n’a pas été mesurée de la même façon ; seules les tailles se comparent.

| Mesure | Valeur |
| --- | ---: |
| Disque, arbre dm-verity compris | 220 262 400 octets (avant, compressé : 1 049 624 576) |
| Noyau et initramfs | 17 502 329 octets |
| Paquet Debian | 187 788 998 octets (avant : 1 034 230 602) |
| Premier démarrage, jusqu’à la VM prête pour l’instantané | 10,3 à 17,9 s |
| Prise de l’instantané | 0,8 s |
| Place de l’instantané | 795 Mio |
| Page demandée après restauration | 0,8 à 0,9 s |
| Mémoire résidente de QEMU au premier démarrage | 2 121 à 2 123 Mio |
| Mémoire résidente de QEMU, page ouverte puis utilisée | 924 à 1 063 Mio |

Consommation de QEMU, page blanche au repos et sans réseau, en part d’un processeur : 27 à 39 % quand la VM relisait en entier, cinq fois par seconde, les 4 096 octets de l’ouverture dans `fw_cfg` et que Firefox préparait d’avance sa page de nouvel onglet ; 9 à 14 % depuis qu’elle n’en lit que le début et que cette page est coupée. Avec Internet, Firefox met à jour ses listes pendant les premières minutes, par pointes jusqu’à un processeur.

## Second déploiement OSTree sur Atoll démarré (16 décembre 2026)

VM KVM du poste de développement, deux processeurs virtuels, 2 200 Mio de mémoire, disque de test en instantané, ext4 et composefs signé. Un passage avec de petits arbres et UKI de test signés. Signal de disponibilité de l’agent permanent simulé. Mesures systemd de la tâche de préparation, de la vérification des fichiers reçus à la conservation de l’UKI, hors transfert et tâche distincte de retrait de l’entrée EFI.

| Préparation | Temps écoulé | Temps CPU | Pic mémoire |
| --- | ---: | ---: | ---: |
| Emplacement libre | 3,98 s | 2,72 s | 145,2 Mio |
| Réutilisation de cet emplacement pour une autre version | 2,72 s | 2,30 s | 24,5 Mio |

Les deux passages se suivent dans la même VM. Les fichiers déjà protégés par fs-verity et les caches diffèrent.

Sur une installation complète de l’ISO de développement, VM KVM de quatre processeurs virtuels et 8 Gio, disque virtuel en clair, agent en service. Un passage de A à B avec les mêmes paquets et une version différente dans le système et ses images de démarrage. Les fichiers signés nécessaires à B sont déjà dans le dossier de réception. Mesures systemd par tâche, hors transfert et extinction.

| Tâche | Temps écoulé | Temps CPU | Pic mémoire |
| --- | ---: | ---: | ---: |
| Vérifier que l’emplacement B est libre | 1,84 s | 1,58 s | 113,5 Mio |
| Préparer le déploiement B | 81,75 s | 23,50 s | 274,1 Mio |
| Vérifier et déposer l’image de démarrage de 51 Mio sur la partition EFI | 1,61 s | 0,86 s | 72,4 Mio |

Les pics concernent des tâches successives. La durée dépend notamment des entrées-sorties de la VM. Cet essai ne mesure pas le coût d’une mise à jour qui renouvelle beaucoup de paquets.

Sur deux copies du même disque prêt à essayer B, sans ouverture de session, systemd confirme B à 10,61 s depuis le démarrage du noyau et arrête le minuteur. Avec l’agent bloqué avant son signal de disponibilité, le noyau redémarre à 301,03 s pour un délai de cinq minutes. Le retour sur A et la remise en service de son agent viennent ensuite.

Premier démarrage chiffré dans une VM de même taille avec Secure Boot et TPM 2.0 virtuel. Avec le lien générique de la partition EFI, systemd attend 90 s puis abandonne le montage. Sur une installation neuve avec l’installateur corrigé fourni séparément et la partition désignée par son identifiant GPT, le montage réussit à 6,34 s et l’agent est disponible à 15,34 s depuis le démarrage du noyau.

Essai de mise à jour avec Secure Boot, système et données chiffrés, accès liés au PCR 7. Sur cette première VM, le montage EFI a été corrigé dans le déploiement A avant la préparation de B. La politique signée à l’installation impose deux minutes. Un passage par cas, sans ouverture de session.

| Tâche sur disque chiffré | Temps écoulé | Temps CPU | Pic mémoire |
| --- | ---: | ---: | ---: |
| Vérifier que l’emplacement B est libre | 2,66 s | 2,62 s | 114,6 Mio |
| Préparer le déploiement B | 79,64 s | 20,02 s | 276,4 Mio |
| Vérifier et déposer l’image sur la partition EFI | 1,48 s | 1,21 s | 72,3 Mio |

| Essai chiffré | Événement mesuré depuis le démarrage du noyau de B | Temps |
| --- | --- | ---: |
| Agent disponible et confirmation possible | B confirmé, minuteur arrêté | 8,62 s |
| Agent bloqué avant son signal de disponibilité | Redémarrage forcé, journal détaillé en fin d’arrêt | 121,37 s |
| Partition EFI en lecture seule pour la confirmation | Redémarrage forcé | 126,14 s |

Dans les deux échecs, le temps comprend l’arrêt forcé après échéance du minuteur. A redémarre avec les deux volumes ouverts et l’agent actif.

Avec l’agent bloqué, le journal indique la fin des démontages à 121,16 s. Le système synchronise la racine chiffrée mais ne peut pas la détacher (trois tentatives entre 121,28 et 121,30 s). La racine composefs utilise encore les objets sous `/sysroot` et aucun `/run/initramfs/shutdown` n’est présent avant l’échéance. Sur une copie figée au redémarrage, avant toute écriture de A, les deux volumes ouverts en lecture seule sont propres et `e2fsck -fn` renvoie 0 pour chacun.

## Vérification avant effacement à l’installation (18 décembre 2026)

Sur le poste de développement, le contrôle préalable de l’installateur (`beforeWrite`) a pris **16,2 s** pour les 19 319 objets du dépôt extrait de l’ISO 2026.12.18. Un seul passage, avec la version d’OSTree du système Atoll, sur le disque local juste après extraction, cache non vidé. Le disque cible était simulé. Le temps de lecture sur une clé USB reste à mesurer.

## Lecture des objets OSTree dans une ISO de mise à jour (15 décembre 2026)

Sur le poste de développement, le lecteur de la VM USB parcourt localement une ISO hybride temporaire construite avec xorriso et Joliet. Lecture de 10 532 objets dans l’ordre des noms, soit 268 637 084 octets, et calcul des SHA-256, tous identiques à ceux des fichiers du dépôt. Temps médians de trois passages, hors construction de l’image, support physique, VM et transport.

| Lecture des répertoires Joliet | Médiane | Minimum à maximum |
|---|---:|---:|
| Sans cache | 1,803 s | 1,707 à 1,884 s |
| Un répertoire en cache par niveau | 0,909 s | 0,895 à 1,231 s |

## Contrôleur USB des îlots au repos (14 décembre 2026)

Sur le portable de développement, deux VM de test tournent en parallèle sous QEMU 10.2.1 et KVM avec la même configuration q35, deux processeurs virtuels, 384 Mio, Linux 7.3.8 en initramfs minimal et le pointeur USB virtuel. Une seule mesure de 30 s par processus QEMU, après chargement des pilotes et 4 s de repos, sans bureau ni redirection active.

| Contrôleurs | CPU d’un cœur | RSS finale | Changements de contexte par seconde |
|---|---:|---:|---:|
| xHCI 15 ports et EHCI | 1,33 % | 198,6 Mio | 289 |
| xHCI 15 ports seul | 1,20 % | 199,4 Mio | 283 |

Les écarts sur cet essai court ne permettent pas de conclure à une économie. Dans un essai séparé avec le xHCI seul, Linux a reconnu à chaud un clavier, une souris et un stockage simulés à 12, 480 et 5 000 Mbit/s respectivement. Ces vitesses indiquent le mode de connexion, sans mesure du débit utile.

## Essai ARM64 émulé sur AMD64 (14 décembre 2026)

Banc jetable hors du produit, sur l’Intel Core i5-8265U : QEMU 10.2.1 d’Ubuntu, machine `virt`, Cortex-A72, TCG multithread, deux processeurs et 1 Gio. Image officielle `debian-13-nocloud-arm64.qcow2` de Debian 13, empreinte SHA-512 vérifiée contre celle publiée, noyau `6.12.121+deb13-arm64`. Disque et surcouche dans `/tmp` (tmpfs). Le démarrage UEFI complet n’a pas donné de session pendant l’observation ; les mesures et échanges ci-dessous sont ceux du même noyau et de son initramfs démarrés directement avec `init=/bin/bash`, sans bureau ni initialisation normale de Debian. Ce ne sont pas des mesures d’un îlot Atoll utilisable.

Une copie inchangée de l’image du pare-feu `bin/fwvm` tourne en AMD64 sous KVM (192 Mio configurés). Les deux VM sont reliées par une carte `virtio-net-pci` de chaque côté et des sockets Unix QEMU, à la place des TAP du produit ; un répondant Ethernet/UDP fictif termine la sortie du pare-feu, sans réseau extérieur. Aucun îlot, périphérique physique ou service du poste n’a été repris ni arrêté.

| Mesure | Résultat |
| --- | ---: |
| Noyau ARM et initramfs jusqu’au shell de diagnostic | 27,1 s |
| SHA-256 de 256 blocs d’1 Mio, ARM64 émulé | 8,44 s |
| Même boucle Go compilée en AMD64 sur ce poste, une exécution | 1,26 s |
| QEMU ARM, CPU sur 30 s après la fin du calcul et 5 s d’attente | 2,27 % d’un cœur |
| QEMU ARM, mémoire en fin de relevé | 476,3 Mio PSS ; 490,8 Mio RSS |
| Copie du pare-feu, CPU sur ces mêmes 30 s | 100 % d’un cœur, anomalie à expliquer |

Le calcul choisi est environ 6,7 fois plus lent en émulation ; ce rapport ne s’extrapole ni à un navigateur ni à la visioconférence. La mesure de repos porte sur un shell et le service invité ARM64, pas sur un bureau ; le coût anormal du pare-feu doit être isolé avant toute comparaison de consommation avec Atoll. Aucune compilation pendant ces relevés.

**Échanges essayés.** Avec l’adresse IPv4 réglée manuellement, le même plan du pare-feu laisse passer un écho UDP, le coupe après confirmation du plan fermé puis le laisse de nouveau passer après réouverture ; réponses en 77 ms puis 5 ms, délai du client de 2 s pour constater la coupure, pas une mesure du délai de révocation. Le vrai `osixia-atoll-guest-agent` compilé en ARM64 annonce le protocole 8 et reçoit son accueil sur le canal virtio-serial actuel. Un support USB virtuel branché au contrôleur XHCI est lu en lecture seule et fournit les exécutables ; les contrôleurs XHCI/EHCI et la carte graphique virtio sont reconnus par Linux, sans accélération 3D. Ce n’est pas un essai de redirection depuis la VM USB, ni d’affichage de bureau par la visionneuse.

**Non abouti.** Le client DHCP de diagnostic n’a reçu aucune offre : la capture du lien montre une découverte IPv4 valide (longueurs et sommes de contrôle vérifiées), sans réponse. À reproduire avec un invité AMD64 dans le même banc pour séparer un défaut du banc, de l’image du pare-feu ou de l’invité. Le démarrage complet de Debian, le DHCP, le DNS, le bureau SPICE, la 3D, le son, les périphériques physiques et les sauvegardes restent à qualifier. Cet essai précède l’ajout du mode de dépannage ; il ne valide pas son parcours intégré. Traces et programmes jetables : `/tmp/osixia-atoll-arm-trial/`, notamment `trial.log`, `arm-console.log`, `normal-boot-console.log` et `fw-link.pcap` ; les grosses images de préparation sont retirées après l’essai.

## Taille des mises à jour du système sur maquette

Sur deux semaines de mises à jour de Debian forky incluant un nouveau noyau, la maquette décrite en [section 13.3](ARCHITECTURE.md) ramène le delta de **113 Mo à 25 Mo** au prix d’environ **450 Mo supplémentaires** sur disque. La taille sur le système installé reste à mesurer.

## Mémoire de la demande d’accord pour un clavier

Garder une fenêtre ouverte en permanence pour éviter la prise de focus demandait un processus web supplémentaire par écran, soit environ **45 Mo par écran**. La section 11.6.1 d’ARCHITECTURE.md décrit la limite de la vue temporaire retenue.

## Initramfs des UKI de notre ISO (13 décembre 2026)

UKI de l’emplacement a, version de développement, noyau 7.3.8 de forky, initramfs dracut `--no-hostonly` compressé en gzip. Avant (2026.12.7) : **55,1 Mo** compressés, **197 Mo** décompressés, dont 47 Mo de systèmes de fichiers, 25 Mo de contrôleurs SCSI et 12 Mo de réseau. Après `initramfsTrim` (`system-builder/internal/system/slim.go`, 2026.12.8) : **38,5 Mo** compressés, **129 Mo** décompressés (fs 11 Mo, SCSI 8,9 Mo, réseau 1,6 Mo) ; UKI de 53,4 Mo. Installation chiffrée, ouverture par le TPM et serrure liée au PCR 7 essayées avec lui dans une VM. Le reste du gros : 34 Mo de bibliothèques (libcrypto 6,4 Mo, glib et gio de `ostree`), le stockage (md 6,8 Mo, hid 5,6 Mo, usb 4,8 Mo, ata 4,3 Mo).

## Suppression d’une personne : nettoyage par des descripteurs (27 novembre 2026)

`BenchmarkRemoveTree`, Go linux/amd64, Intel Core i5-8265U, une exécution (`-benchtime=1x -benchmem`), `/tmp` en tmpfs : suppression et synchronisation d’un dossier de **1 000 petits fichiers**, préparés hors mesure. Résultat : **10,0 ms**, **85 312 octets alloués**, **3 047 allocations**. Aucun contenu de fichier n’est lu ; les noms sont traités par lots de 256, sans suivre les liens ni franchir un point de montage. Aucun traitement ni sondage permanent au repos ; une seule reprise des nettoyages en attente au démarrage du service.

Ce banc ne mesure ni l’effacement sur un disque physique, ni les échanges avec les VM système, ni la fermeture d’un coffre occupé. La durée et les ressources du retrait complet d’une personne avec de vrais îlots restent à mesurer sur notre ISO.

## Retrait du code : copie vers l’espace en clair (27 novembre 2026)

`BenchmarkCopyOut`, Go linux/amd64, Intel Core i5-8265U, une exécution (`-benchtime=1x -benchmem`), dans `/tmp` en tmpfs : un fichier alloué de 64 Mio est copié en flux et synchronisé, la source restant intacte. Mesure : **73,2 ms**, **916,9 Mo/s**, **1 062 912 octets alloués** et **86 allocations**. Le tampon de copie est de 1 Mio ; le dossier temporaire demande une copie supplémentaire des données, avec 64 Mio de marge contrôlée avant la copie. Aucun processus ni sondage n’est ajouté au repos ; la progression est envoyée tous les 64 Mio et à la fin.

Cette mesure porte sur la copie en mémoire et ses synchronisations, pas sur un disque physique ni sur la fermeture des îlots ou du coffre. Les tests séparés vérifient les liens, les disques QCOW2 avec parent, l’annulation avant publication et la conservation de la source. Restent les durées, le pic de mémoire global et l’occupation temporaire avec un véritable disque d’îlot sur notre ISO, ainsi que les coupures réelles avant et après publication.

## Duplication locale : préparation chiffrée de 64 Mio (27 novembre 2026)

Sur le portable Intel Core i5-8265U, Linux amd64, huit processeurs logiques : binaire de test Go déjà compilé, `BenchmarkLocalDuplicationPrepare`, une exécution (`-test.benchtime=1x`). Un contenu synthétique de 64 Mio est scellé sur le disque temporaire puis relu, vérifié et rechiffré dans l’import en attente avec un nouveau code d’activation. Le contenu est produit en flux, sans tampon de 64 Mio ; les dérivations de clés habituelles sont incluses. Ce scénario ne contient aucune référence d’image immuable : il ne mesure donc pas leur copie personnelle désormais nécessaire. Aucun service ni suivi n’est ajouté au repos.

| Mesure | Résultat |
| --- | ---: |
| Préparation mesurée par Go | 0,819 s (81,9 Mo/s) |
| Durée totale du processus de mesure | 1,00 s |
| Temps CPU utilisateur / système | 1,19 / 0,18 s |
| Pic RSS du processus de mesure | 146 828 Kio (143,4 Mio) |
| Fichiers temporaires cumulés à la fin de la préparation | 128,0 Mio |

Le pic mémoire est celui du processus de test ponctuel, pas celui de l’agent au repos. La place additionne la préparation et les données en attente coexistantes, avant suppression de la préparation. Cette mesure ne comprend ni l’ouverture/récupération d’un coffre, ni la conversion d’un QCOW2, ni la copie finale dans le nouveau coffre ; elle ne qualifie pas le coût d’un véritable îlot. Ces essais restent dans AVANCEMENT.md.

## Une Debian ouverte, toutes les VM système (scénario 2, 19 novembre 2026)

Relevé à 21 h 30 sur le portable de développement, dock débranché, `make dev-session` de 21 h 00 : VM système toutes en marche (VPN, pare-feu, réseau, USB avec `00:14.0` et `0d.0`, Bluetooth), Debian ouverte, un seul écran (eDP-1), secteur branché. Deux relevés de 60 s concordants, CPU en pourcentage d’un cœur (temps utilisateur et système de tous les fils), réveils comptés par les changements de contexte. **Pas au repos pour le réseau** : Debian recevait environ 4,8 Mo/s (3 000 paquets/s), sans qu’on sache quoi (mise à jour, vidéo).

| Groupe | CPU | Réveils/s | Mémoire |
| --- | ---: | ---: | ---: |
| Interface (`osixia-atoll-ui`, fenêtres des écrans, WebKit) | 2,4 % | 465 | 577 Mio PSS |
| dont `osixia-atoll-ui` principal | 1,8 % | 364 | |
| `osixia-atoll-agent` | 0,7 % | 175 | 22 Mio RSS |
| labwc et kanshi | 2,0 % | 30 à 55 | |
| VM pare-feu | 9,1 à 9,8 % | 1 290 | 200 Mio RSS |
| VM réseau | 9,0 à 9,2 % | 845 | 307 Mio RSS |
| VM USB | 0,1 % | 11 | 305 Mio RSS |
| VM Bluetooth | 0,2 % | 12 | 301 Mio RSS |
| VM VPN | 0,3 % | 16 | 240 Mio RSS |
| Debian | 1,8 à 2,0 % | 250 | 2 951 Mio RSS |
| Passerelle, libvirt | 0 % | 1 | |

- Le pare-feu et la VM réseau suivent le trafic de Debian : leurs fils `vhost` font l’essentiel des réveils (700 et 530 réveils/s pour le pare-feu, 460 pour la réseau). C’est une charge de débit (environ 18 % d’un cœur pour 4,8 Mo/s à travers les deux), pas une charge au repos : à refaire Debian inactive.
- Sans le dock, la VM USB revient au repos : 0,1 % et 11 réveils/s (2,4 % et 25 réveils/s le 16 novembre avant les événements du noyau, 25 % pendant le câble figé du 18 novembre). Aucun processus lancé par Atoll pendant le relevé : ceux qu’on voit viennent de l’éditeur (`gopls`).
- À regarder : `osixia-atoll-ui` principal, 364 réveils/s au repos de l’interface, et `osixia-atoll-agent`, 175 ; peut-être liés au trafic (lectures réseau), à vérifier Debian inactive. La VM Bluetooth occupe 301 Mio (195 le 16 novembre).
- Non mesuré : la puissance (RAPL demande root, `sudo` non disponible sans mot de passe pendant le relevé) et les interruptions au repos (7 300 à 9 900/s ici, trafic Wi-Fi compris ; 1 105 le 16 novembre au repos).

## Interface avec Windows ouvert, puis sans îlot (2 décembre 2026)

Deux relevés de 60 s dans la même session de développement sur le portable Intel Core i7-1255U. Fenêtre principale demandée masquée (visibilité non vérifiée). Deux processus QEMU d’îlot au premier passage, dont Windows, puis aucun processus QEMU. Les huit processus vivants de l’interface avaient les mêmes PID aux deux passages.

| Mesure | Avec Windows | Sans îlot |
| --- | ---: | ---: |
| Interface, CPU (% d’un cœur) | 3,4 % | 0,96 % |
| Interface, PSS | 579 Mio | 614 Mio |
| Dont les quatre moteurs de rendu WebKit | 402 Mio | 438 Mio |
| `osixia-atoll-ui` principal, changements de contexte/s | 192 | 188 |
| `osixia-atoll-ui` principal, CPU | 1,07 % | 0,63 % |
| `osixia-atoll-agent`, CPU et changements de contexte/s | — | 0,15 % et 30/s |

Sans îlot, 201 changements de contexte/s pour l’interface en comptant les fils présents aux deux bornes. Avec Windows, le delta d’un moteur WebKit était négatif en sommant les compteurs de tous les fils à chaque borne, donc pas de total fiable pour l’interface. PSS de `osixia-atoll-agent` inaccessible. La PSS est un instantané à la fin de chaque relevé. Reste à mesurer fenêtre affichée et à identifier les fils qui expliquent les changements de contexte du processus principal.

Après un rechargement de l’interface, toujours sans QEMU, un relevé de 15 s par fil a trouvé environ 11 changements de contexte/s dans le processus principal, puis un relevé de 30 s en a trouvé 249/s dans le principal, 528/s dans le processus des fenêtres d’écran et 385/s dans le moteur WebKit le plus actif. La visibilité des fenêtres et l’activité de l’utilisateur n’ont pas été contrôlées. La PSS de l’interface en fin de second relevé était de 528 Mio, dont 346 Mio dans les quatre moteurs de rendu. À reproduire avec fenêtre masquée, puis accueil affiché, sans interaction, pour attribuer les écarts.

## Windows 11 sur Ryzen 7 PRO 4750U

Sur secteur, profil Équilibré, KVM, QXL, 6 processeurs virtuels et 8 Gio. Dix intervalles de 3 s à partir de 1 min 55 s après le lancement de QEMU. Les fils des processeurs virtuels occupent en moyenne 373 % d’un cœur, soit 62 % des six. À chaque intervalle, un seul dépasse 80 % (83 à 89 %). Le fil SPICE de QEMU occupe 8 à 9 % d’un cœur. La visionneuse n’a pas été mesurée séparément. En fin de relevé, 3,9 Gio disponibles sur l’hôte et pression mémoire nulle sur les dix dernières secondes. Lecture d’une vidéo HD dans VLC, définition exacte, codec et cadence non relevés. Pas de comparaison à charge identique sur Intel ou avec dix processeurs.

Avec `streaming-video=filter` confirmé dans QEMU, sur secteur en profil Équilibré, le bureau semble plus réactif et les scènes en mouvement moins fluides. Windows tourne alors avec 4 processeurs et 6 Gio. Le même constat est rapporté avec 6 processeurs et 8 Gio, configuration confirmée dans QEMU. Le relevé de charge ne couvre pas un passage identifié de la vidéo.

Avec deux cartes virtio-gpu, `streaming-video=off`, 6 processeurs et 8 Gio, sur 12 intervalles de 3 s dans les deux premières minutes de fonctionnement, les processeurs virtuels occupent en moyenne 255 % d’un cœur, avec un pic à 585 % sur 3 s. Le fil SPICE occupe en moyenne 1,8 % et la visionneuse 6,1 % d’un cœur. L’activité dans Windows pendant le relevé reste inconnue, ce qui empêche de comparer ces chiffres à la lecture HD sous QXL.

Pendant la lecture HD dans VLC, profil Équilibré, KVM, deux cartes virtio 2D à une sortie chacune, `streaming-video=off`, 6 processeurs et 8 Gio confirmés dans QEMU. Sur 12 intervalles de 3 s, en pourcentage d’un cœur, les six processeurs virtuels occupent ensemble 232,3 % en moyenne (216,1 à 245,3 %), les fils SPICE 9,4 %, les autres fils de QEMU 27,1 % et la visionneuse 45,7 %. Le passage exact et les images perdues ne sont pas relevés. La comparaison avec QXL reste indicative. La vidéo paraît plus fluide, mais le pointeur suit avec un retard visible même sur le bureau avec VLC en pause. Le bureau Windows ne remplit pas tout l’écran.

Au rechargement sur un seul écran de 1920 × 1080 à l’échelle 1, la visionneuse demande d’abord 1280 × 720, puis 1920 × 1045 sous la barre. SPICE signale son agent connecté et la souris en mode client. La surface reçue reste à 1280 × 800 pendant les premières secondes. À proportions conservées, elle occupe 1672 × 1045, soit 124 pixels libres de chaque côté. Windows envoie ensuite 1920 × 1080. La définition pendant la lecture avant rechargement reste inconnue. Sur 1 024 mouvements, le traitement dans GTK prend en moyenne environ 25 µs et au maximum 98 µs. Cette mesure exclut l’attente avant traitement, le trajet dans Windows et l’affichage du résultat.

Lecture HD dans VLC à 1920 × 1080 confirmé avant et après le relevé, mêmes cartes virtio, profil Équilibré, 6 processeurs, 8 Gio et `streaming-video=off`. Sur 12 intervalles de 3 s, les processeurs virtuels occupent en moyenne 355 % d’un cœur, les fils SPICE 29,3 %, les autres fils de QEMU 38,9 % et la visionneuse 76,6 %. La vidéo est saccadée et le pointeur en retard. Le nombre d’images perdues et le délai de bout en bout restent inconnus.

Avec deux cartes QXL et `streaming-video=filter` confirmés dans QEMU, six processeurs et 8 Gio, la personne indique une définition de 1920 × 1045 sous la barre Atoll et ne perçoit plus de retard du pointeur. Le délai de bout en bout n’a pas été mesuré. Pendant la lecture signalée en profil Équilibré, sur douze intervalles de 3 s, les processeurs virtuels occupent en moyenne 362,8 % d’un cœur (339,2 à 440,2 %), les fils SPICE 8,3 %, la visionneuse 13,2 % et les autres fils de QEMU 19,9 %. La vidéo est jugée très saccadée. Le nombre d’images perdues reste inconnu.

Avec QXL et `streaming-video=off`, même passage à 1920 × 1045, profil Équilibré, six processeurs et 8 Gio. Sur douze intervalles de 3 s, les processeurs virtuels occupent en moyenne 367,7 % d’un cœur (343 à 398,5 %), les fils SPICE 9,2 %, la visionneuse 25,2 % et les autres fils de QEMU 21,6 %. La charge totale passe de 404,3 % à 423,8 % (+4,8 %). La vidéo paraît un peu plus fluide et la souris reste réactive. Les images perdues ne sont pas comptées.

Pendant la suite de la lecture, sur douze autres intervalles de 3 s, le processeur virtuel 0 occupe en moyenne 87 % d’un cœur (81,3 à 91,3 %). Il atteint 90 % sur deux intervalles. Les processeurs 1 à 5 occupent respectivement 53,8 %, 52,2 %, 53 %, 50,8 % et 54,1 % en moyenne. Ces intervalles ne permettent pas d’exclure des pics plus courts.

Sur 120 intervalles supplémentaires d’environ 250 ms avec `schedutil`, le processeur virtuel 0 occupe en moyenne 84,5 % d’un cœur et atteint environ 99 % sur un intervalle. Les cinq autres occupent de 51,2 à 56,9 % en moyenne. Le temps d’attente dans la file de l’ordonnanceur Linux reste inférieur à 0,1 % du temps écoulé pour chacun. Ce relevé ne distingue pas les tâches exécutées dans Windows.

Sur secteur avec `acpi-cpufreq`, le profil Équilibré reste sélectionné. En passant les 16 processeurs logiques de `schedutil` à `performance` pendant 36 s, les processeurs virtuels occupent en moyenne 365,5 % d’un cœur, SPICE 8,4 %, la visionneuse 24,0 % et les autres fils de QEMU 18,1 %. Total de 416 % contre 423,8 % avec `schedutil` sur un autre passage. La vidéo paraît un peu plus fluide avec `performance`. Ces relevés ne mesurent ni la cadence des images ni la consommation électrique.

Dans VLC pour Windows, sur une vidéo H.264 de 1920 × 1080 à 24 images par seconde, la personne relève environ 17 350 éléments décodés, 8 500 images affichées et 2 perdues. La durée du relevé est inconnue. Ces compteurs ne mesurent pas la présentation sur l’écran du poste.

Pendant la lecture signalée de cette vidéo, avec quatre processeurs, QXL, SPICE en mode `off` et une surface de 1920 × 1045, six intervalles totalisent 30,126 s. La visionneuse reçoit 445 notifications de mise à jour de rectangle SPICE et observe 446 dessins GTK dont 445 après une mise à jour (14,8 par seconde). Entre dessins après mise à jour, 31 écarts atteignent au moins deux périodes de la vidéo (83,34 ms), avec un maximum de 222 ms. Une notification ne représente pas nécessairement une image entière. Le signal de dessin précède la présentation physique. Les compteurs VLC n’ont pas été relevés simultanément.

Sur un second relevé, la trace QEMU `qxl_ring_command_get` activée environ 30 s donne 451 occurrences dans la fin du journal, toutes sur la carte 0 en mode natif. Le journal ne donne pas les bornes temporelles des lignes. Les six derniers intervalles de la visionneuse au terme du test donnent 447 notifications SPICE et 447 dessins après mise à jour en 30,159 s. Les fenêtres ne sont pas synchronisées. La cadence voisine de 15 par seconde est déjà observable au retrait des commandes QXL, toutes catégories confondues. Ces compteurs ne distinguent pas le rythme de production dans Windows d’une attente lors du traitement des commandes.

En petite fenêtre, la personne perçoit peu de changement. Neuf intervalles consécutifs après le redimensionnement donnent chacun 131 à 136 notifications SPICE en environ cinq secondes. Le nombre de notifications seul ne permet pas de déduire le nombre d’images vidéo distinctes.
Sur cinq intervalles après rechargement, 601 mises à jour de 100 000 pixels ou plus en 25,062 s (24,0 par seconde), aucune de 1 000 000 de pixels ou plus. Entre deux grandes mises à jour, 66 écarts sont inférieurs à 20 ms et 63 atteignent au moins 62,5 ms. La période nominale à 24 images par seconde est de 41,7 ms. La taille des rectangles ne permet pas de reconnaître le contenu ni de dénombrer les images distinctes.
En plein écran, après le premier intervalle de transition entièrement au-dessus du million de pixels, six intervalles totalisent 30,199 s. Les 448 notifications SPICE portent toutes sur au moins un million de pixels (14,8 par seconde), avec 448 dessins GTK après mise à jour. Entre grandes mises à jour, un seul écart est inférieur à 20 ms et 325 atteignent au moins 62,5 ms (73 % contre 10 % en petite fenêtre). La comparaison ne distingue pas la taille des zones du mode plein écran de VLC.
En fenêtre agrandie avec les commandes de VLC visibles, six intervalles totalisent 30,130 s. Sur 644 notifications SPICE, 562 portent sur au moins 100 000 pixels et toutes ces grandes mises à jour atteignent un million de pixels (18,7 par seconde). Entre grandes mises à jour, 117 écarts atteignent 62,5 ms (21 %). Le seuil d’un million ne donne pas la surface exacte. La scène et les dimensions de la vidéo ne sont pas contrôlées.

Avec QXL et `streaming-video=all` confirmés dans QEMU, quatre processeurs et 8 Gio, la vidéo paraît moins fluide. Sur douze intervalles de 3 s, les processeurs virtuels occupent 323,9 % d’un cœur en moyenne, les fils SPICE 9,5 %, la visionneuse 14,5 % et les autres fils de QEMU 21,8 %, soit 369,7 % au total. La cadence des images n’a pas été mesurée pendant ce relevé.

Avec quatre processeurs, la visionneuse additionne la surface des rectangles signalés par SPICE, recouvrements compris. Les trois passages se suivent sans synchronisation des scènes. Les intervalles de redimensionnement sont exclus. Les grandes mises à jour couvrent au moins 100 000 pixels chacune.

| VLC | Durée (s) | Grandes mises à jour | Par seconde | Millions de pixels/s (grandes zones) | Millions de pixels/s (total) | Écarts ≥ 62,5 ms entre grandes mises à jour |
|---|---:|---:|---:|---:|---:|---:|
| Petite fenêtre | 165,611 | 3 972 | 23,98 | 6,72 | 6,76 | 10,9 % |
| Plein écran | 100,477 | 1 503 | 14,96 | 29,03 | 29,03 | 67,6 % |
| Fenêtre agrandie | 45,200 | 855 | 18,92 | 27,27 | 27,39 | 19,4 % |

Entre fenêtre agrandie et plein écran, la surface moyenne des grands rectangles passe de 1,44 à 1,94 million de pixels. La surface cumulée par seconde augmente peu. Ces mesures suggèrent une limite de débit sans en identifier la cause. Elles ne mesurent ni les octets transmis ni les images distinctes.

Avec le lecteur Windows sur la même vidéo, quatre processeurs, 8 Gio, QXL et SPICE en mode `off`, la charge totale de QEMU et de la visionneuse est mesurée sur 36 s et la surface sur les sept derniers intervalles voisins de 5 s. En fenêtre, 645 grandes mises à jour en 35,164 s (18,34/s, 20,5 millions de pixels/s), dont 125 précédées d’un écart d’au moins 62,5 ms. Charge totale de 236,4 % d’un cœur. En plein écran, 402 grandes mises à jour en 35,180 s (11,43/s, 22,9 millions de pixels/s), dont 401 précédées d’un tel écart. Charge totale de 263,8 %. Les grands rectangles couvrent alors toute la surface de 1920 × 1045. Les scènes ne sont pas synchronisées avec les essais VLC.

Sur le même fichier relancé en plein écran avec VLC, les sept intervalles totalisent 523 grandes mises à jour en 35,351 s (14,79/s et 28,7 millions de pixels/s), dont 357 précédées d’un écart d’au moins 62,5 ms. Charge totale de 373,3 % sur 36 s. Les rectangles de 1,94 million de pixels et le passage lu diffèrent de ceux du lecteur Windows.

En demandant à une nouvelle instance de VLC la sortie GDI (`--vout=wingdi`), 492 grandes mises à jour en 35,243 s (13,96/s et 27,1 millions de pixels/s), dont 421 précédées d’un écart d’au moins 62,5 ms. Charge totale de 309 % sur 36 s. Le module réellement utilisé et la pause de la première instance ne sont pas confirmés. Ces essais ne permettent pas d’attribuer l’écart au seul choix du lecteur ou du module.

Sur le portable AMD, QEMU 10.0.13, QXL natif, quatre processeurs, 8 Gio, SPICE en mode `off`, VLC avec GDI demandé en plein écran. Seule la VRAM de la carte principale change. La seconde conserve 64 Mio, chaque carte garde 64 Mio de RAM dont 16 Mio pour VGA. Traces de la carte principale sur six intervalles de 5 s. Les publications regroupent plusieurs ressources. Les compteurs de la visionneuse couvrent sept intervalles voisins de 5 s distincts de la trace.

| VRAM principale | Commandes QXL | Demandes de libération transmises à SPICE | Publications de ressources libérées | Grandes mises à jour/s | Écarts ≥ 62,5 ms | Mémoire résidente de QEMU |
|---|---:|---:|---:|---:|---:|---:|
| 64 Mio | 437 | 36 | 36 | 13,96 | 421/492 | 8 794 848 Kio après 1 766 s |
| 256 Mio | 422 | 0 | 13 | 14,04 | 434/496 | 8 802 368 Kio après 222 s |

Les événements sont `qxl_ring_command_get`, `qxl_spice_oom` et `qxl_ring_res_push_rest`. Les demandes disparaissent sur ce relevé sans amélioration sensible de cadence. À 256 Mio, 496 grandes mises à jour en 35,327 s, 27,3 millions de pixels/s et une charge totale de 237,9 % d’un cœur sur 36 s. Les scènes, l’activité des autres lecteurs et la durée depuis le démarrage diffèrent. On ne peut attribuer les écarts de charge ou de mémoire résidente à la seule VRAM.

Répartition de la charge à 256 Mio sur le même poste, avec la sortie GDI demandée à VLC. Pour chaque fil de calcul virtuel, le temps invité de Linux est soustrait du temps utilisateur avant de compter la part de QEMU. Sur cinq intervalles de 5 s en plein écran, Windows occupe 141,4 % d’un cœur, le reste des fils des processeurs virtuels 16,0 %, SPICE 8,0 %, les autres fils de QEMU 21,0 % et la visionneuse 23,1 %. Sur les cinq intervalles voisins de la visionneuse, 360 grandes mises à jour en 25,157 s, soit 14,31/s et 27,8 millions de pixels/s. Le temps de Windows comprend le décodage, le rendu et les autres activités. La surface signalée ne donne pas le volume des copies mémoire.

Après fermeture des lecteurs et lancement de VLC en plein écran sans imposer de sortie vidéo, quatre processeurs, 8 Gio, QXL à 256 Mio sur la carte principale et SPICE en mode `off`. Sur 35,197 s, 526 grandes mises à jour et 526 dessins GTK après mise à jour (14,94/s et 29,0 millions de pixels/s). Entre grandes mises à jour, 369 écarts atteignent 62,5 ms. Sur 36 s, la charge des processeurs virtuels est de 320,0 % d’un cœur, celle des fils SPICE de 8,8 %, des autres fils de QEMU de 19,4 % et de la visionneuse de 24,8 %. Le relevé ponctuel Windows qui suit (`Win32_PerfFormattedData_PerfProc_Process.PercentProcessorTime`) indique une seule instance de VLC à 217 %, `System` à 64 % et `dwm` à 5 %. Ce point ne suffit pas à séparer décodage, rendu et travail du pilote. Les anciens essais de réduction avec plusieurs lecteurs ouverts ne permettent pas cette comparaison.

En fenêtre agrandie, sur quinze intervalles de 1 s, aucun fil de QEMU ni de la visionneuse ne dépasse 79 % d’un cœur. Le processeur virtuel le plus chargé occupe 72,5 % en moyenne, le fil principal de la visionneuse 23,4 %, celui de QEMU 16,9 % et le fil SPICE 7,7 %. Les trois derniers intervalles de la visionneuse donnent environ 27 millions de pixels/s. Des attentes ou des pics plus courts restent possibles.

Avec quatre processeurs virtuels, 8 Gio, QXL et `streaming-video=off`, profil Équilibré, la lecture semble un peu plus fluide qu’avec six. Deux relevés de douze intervalles de 3 s, en pourcentage d’un cœur. Le second fixe temporairement chaque processeur virtuel sur un cœur physique distinct du même groupe de cache L3.

| Placement | Processeurs virtuels | SPICE | Visionneuse | Autres fils QEMU | Total |
|---|---:|---:|---:|---:|---:|
| Libre | 337,8 | 8,8 | 24,8 | 23,0 | 394,4 |
| Quatre cœurs du même groupe | 321,5 | 7,7 | 22,1 | 19,2 | 370,4 |

Aucune différence de fluidité perceptible entre les deux placements. Les totaux sont calculés avant arrondi. Le pic sur 3 s des processeurs virtuels passe de 382,4 à 333,1 %. Les scènes ne sont pas synchronisées et la définition n’a pas été relevée de nouveau. Cet essai ne sépare pas les effets du cache, du placement fixe et de la charge de la vidéo.

### Trixie et Forky en plein écran sur le même portable AMD

Windows 11, VLC, écran de 1 920 × 1 045, quatre processeurs virtuels, 8 Gio, QXL et SPICE en mode `off`. Pour comparer à surface égale, la référence Trixie est le relevé VLC de 35,197 s, distinct du passage ETW. Sous Forky, les sept premiers intervalles complets après le passage en plein écran donnent chacun une surface moyenne de 1 940 565 pixels par grande mise à jour.

| Système hôte | Durée | Grandes mises à jour | Par seconde | Écarts ≥ 62,5 ms |
|---|---:|---:|---:|---:|
| Trixie, Linux 6.12.117, QEMU 10.0.13 | 35,197 s | 526 | 14,94 | 369 |
| Forky, Linux 7.3.9, QEMU 11.1.4 | 35,319 s | 500 | 14,16 | 367 |

Sous Forky, sur quatre intervalles voisins de 5 s, les fils des processeurs virtuels de QEMU occupent en moyenne 385,8 % d’un cœur, SPICE 8,4 %, la visionneuse 22,9 % et les autres fils de QEMU 18,5 %. Le dernier intervalle atteint 397,1 % pour les quatre processeurs virtuels. Aucun gain perçu. Les scènes ne sont pas synchronisées et l’activité de fond de Windows après le démarrage n’est pas isolée. Ce relevé ne suffit pas à conclure à une régression. Les mises à jour ne dénombrent pas les images vidéo distinctes.

### Copie en mémoire vidéo QXL sur le même processeur

Essai isolé sous Linux invité avec QEMU 10.0.13, KVM, un processeur virtuel et 384 Mio, sans disque, réseau ni SPICE. La carte de test expose aussi sa mémoire vidéo par une région PCI 64 bits de 512 Mio (BAR 4). Les mêmes 8 premiers Mio sont mappés successivement sans cache (UC−) et avec regroupement des écritures (WC), types vérifiés dans la table PAT de l’invité. Copie ligne par ligne de 1 045 lignes à quatre octets par pixel. Après échauffement, médiane de trois séries de six copies, en ms par image.

| Accès et méthode | 1 857 px | 1 856 px | Retour à 1 857 px |
|---|---:|---:|---:|
| UC−, blocs de 16 octets (`MOVUPS`) | 78,53 | 52,73 | 79,23 |
| UC−, `copy` de Go par ligne | 23,33 | 23,08 | 22,99 |
| WC, blocs de 16 octets | 2,43 | 1,32 | 1,49 |
| WC, `copy` de Go par ligne | 1,42 | 2,26 | 2,12 |

À 24 images/s, une image dure 41,67 ms. Seule la copie par blocs de 16 octets en UC− dépasse cette durée ici. Retirer un pixel par ligne rend sa longueur multiple de 64 octets. L’effet dépend de la routine de copie. Cet essai ne mesure ni les instructions ni le type de mémoire effectivement utilisés par le pilote Windows.

Dans Windows, VLC en plein écran pendant une lecture continue, quatre processeurs, QXL à 256 Mio, SPICE en mode `off`. Pour chaque définition, les trois premiers intervalles complets après exclusion de celui de la transition donnent les résultats suivants.

| Écran Windows | Rectangle reçu | Grandes mises à jour | Durée | Mises à jour/s |
|---|---|---:|---:|---:|
| 1 920 × 1 045 | 1 857 × 1 045 | 223 | 15,106 s | 14,76 |
| 1 920 × 1 044 | 1 856 × 1 044 | 226 | 15,053 s | 15,01 |
| 1 920 × 1 045 | 1 857 × 1 045 | 224 | 15,068 s | 14,87 |

Le gain du test isolé ne se reproduit pas en changeant la largeur du rectangle reçu. Les scènes diffèrent et le pas des lignes en mémoire dans Windows reste inconnu.

Autre essai isolé sur la région PCI 32 bits de la carte de test (BAR 1). Le modèle reprend le parcours de bas en haut, la limite de 64 Kio par bloc et la mise à jour de la taille du bloc à chaque ligne de `QxlDevice::PutBytesAlign`. La source a un pas de 7 680 octets. Les blocs sont préalloués tous les 64 Kio, sans les coûts d’allocation ni de publication du pilote. Deux décalages de départ sont simulés. Médianes en ms par image de 1 045 lignes, trois séries de six copies.

| Largeur | Décalage dans le bloc | Blocs de 16 octets | `copy` par ligne |
|---|---:|---:|---:|
| 1 857 px | 20 octets | 62,15 | 22,02 |
| 1 857 px | 32 octets | 63,31 | 21,34 |
| 1 856 px | 20 octets | 70,81 | 21,39 |
| 1 856 px | 32 octets | 44,87 | 20,69 |

Une longueur de ligne multiple de 64 octets ne garantit donc pas un gain, même dans ce modèle. La proximité de certaines durées avec les 66,7 ms correspondant à 15 mises à jour/s ne permet pas d’attribuer cette cadence à la copie dans Windows.

Les deux contrôleurs QXL déclarent la version `10.0.0.21000` dans `Win32_VideoController`. La fréquence renvoyée est vide ou vaut 1, sans indication exploitable. La lecture de `EnableVSync` sous `Services\QxlDod\Parameters` ne renvoie aucune valeur, sans distinction entre absence et erreur de lecture.

Dans [l’archive SPICE 0.21](https://www.spice-space.org/download/windows/qxl-wddm-dod/qxl-wddm-dod-0.21/spice-qxl-wddm-dod-0.21-no-MSIs.zip), le fichier INF amd64 annonce la même version. Le symbole `PutBytesAlign` du PDB commence à l’adresse relative 0x133c8. L’appel à 0x13558 rejoint la routine de copie à 0x4ac0. Pour une ligne de 7 428 octets entre zones disjointes, elle aligne la destination puis écrit par paires de 16 octets (`MOVDQA`). L’identité binaire avec le pilote installé reste à vérifier.

En simulant cet alignement sur BAR 1 avec un décalage initial de 20 octets, les médianes pour 1 857, 1 856 puis 1 857 pixels sont de 49,41, 47,77 et 47,89 ms par image en écriture croissante et de 49,26, 47,26 et 47,25 ms en écriture décroissante. Le code Go émet des `MOVUPS` à des adresses alignées dans la boucle centrale. Il reproduit la taille et le sens des écritures sans reproduire exactement les instructions du pilote. Ces durées dépassent le budget de 41,67 ms dans ce modèle, sans mesurer la durée réelle dans Windows.

### Regroupement des écritures avec la routine QXL 0.21 sous Forky

Sur le même processeur, QEMU 11.1.4 et Linux 7.3.9, essai dans un invité Linux isolé sans disque ni réseau, un processeur virtuel, 384 Mio. La routine `PutBytesAlign` des [sources SPICE 0.21](https://www.spice-space.org/download/windows/qxl-wddm-dod/qxl-wddm-dod-0.21/spice-qxl-wddm-dod-0.21-0-sources.zip) est compilée séparément. Le banc remplace l’allocateur par des blocs réservés à l’avance et simule la copie Windows par des écritures alignées de 16 octets. Lignes parcourues de bas en haut, 1 857 × 1 045, pas source de 7 680 octets, barrière mémoire après chaque image. Pour chaque mode, 21 images chronométrées entre deux images de contrôle dont tous les pixels ont été comparés à la source.

| Région QXL et type PAT observé dans l’invité | Médiane par image |
|---|---:|
| BAR 1, UC− | 56,530 ms |
| BAR 4, UC− | 56,218 ms |
| BAR 4, WC | 1,654 ms |
| BAR 4, retour UC− | 56,252 ms |
| BAR 1, retour UC− | 56,278 ms |

Le rapport de 34 sur BAR 4 concerne la copie isolée. Cette région 64 bits de 512 Mio est ajoutée pour l’essai. Linux ne propose pas de fichier `resource1_wc` pour la région 32 bits utilisée par le pilote Windows. Le banc ne vérifie ni le type de cache obtenu sur cette région sous Windows, ni la publication concurrente des commandes, ni la cadence dans VLC.

### Temps de préparation mesuré dans Windows par ETW

VLC, vidéo à 24 images/s, écran de 1 920 × 1 045, QXL 10.0.0.21000. Trois intervalles consécutifs de la visionneuse donnent 224 grandes mises à jour en 15,086 s (14,85/s) et 224 dessins après mise à jour. La surface moyenne est identique dans chacun des trois intervalles, 1 851 429 pixels. Elle diffère des 1 940 565 pixels des essais précédents.

Trace limitée au fournisseur QXL, indicateur 1, niveau 4, horloge système, durée demandée de 15 s, console réduite pour ne pas recouvrir la vidéo. D’après les symboles de la version 0.21, l’événement 257 précède la préparation du rectangle modifié et le 298 suit la construction réussie de la commande de dessin. Appariement chronologique sur le même fil, pour les rectangles de 1 851 429 pixels. Sur 228 débuts en 15,092 s, 227 paires exploitables. Les intervalles de la visionneuse et de la trace ne sont pas synchronisés.

| Mesure | Durée |
|---|---:|
| Entre deux débuts en moyenne | 66,48 ms |
| Préparation minimale | 44,40 ms |
| Préparation médiane | 49,29 ms |
| Préparation moyenne | 50,10 ms |
| 90ᵉ percentile | 54,32 ms |
| Préparation maximale | 71,03 ms |

La préparation représente environ 75 % de l’intervalle moyen entre deux débuts. Même le minimum dépasse les 41,67 ms disponibles à 24 images/s. La différence des moyennes (16,38 ms) ne localise pas le temps restant. La mesure inclut les allocations, les copies et les éventuelles attentes ou interruptions pendant la préparation. Elle ne permet pas de séparer leurs coûts ni de conclure à une limite fixe à 15 images/s. Le coût de la trace elle-même n’est pas isolé.

### QXL amont et regroupement des écritures sous Windows 11 sur AMD

Trois copies du même disque de test hors réseau, 4 processeurs, 8 Gio, deux cartes QXL, un écran actif de 1 920 × 1 080, sans visionneuse SPICE. Même révision amont `459536ecb9b2df9656277b9bbd8b155b04b6ed01`, même EWDK, Win10Release x64, signature de test et version 10.0.0.21002. Contrôle de version sur les deux cartes et comparaison de l’empreinte du pilote installé avec celle du binaire produit. Le témoin conserve les barrières mémoire et le traitement des erreurs du correctif. Seule la demande de regroupement des écritures en VRAM change entre le témoin et le candidat.

Trois séries successives de 360 dessins GDI de 1 857 × 1 045 à 24 Hz par variante. Paires ETW 257 et 298 associées par fil et dimensions. Cadence entre le premier et le dernier début de préparation retenus.

| Variante | Paires par série | Débuts/s par série | Durée moyenne par série (ms) |
|---|---|---|---|
| Amont | 198 / 190 / 187 | 13,19 / 12,68 / 12,47 | 62,701 / 66,961 / 67,794 |
| Témoin sans regroupement | 191 / 198 / 192 | 12,74 / 13,23 / 12,86 | 65,735 / 63,790 / 65,777 |
| Regroupement demandé | 229 / 360 / 360 | 15,25 / 24,02 / 24,03 | 3,096 / 3,572 / 3,517 |

La médiane des trois moyennes passe de 65,735 à 3,517 ms entre témoin et candidat (facteur 18,7). La première série du candidat ne donne que 229 paires aux dimensions attendues malgré 360 appels réussis. Une capture QEMU par variante correspond exactement à l’un des huit motifs sur les 1 940 565 pixels. Ce contrôle ponctuel ne couvre ni les transitions ni le pointeur.

VLC 3.0.24 en plein écran, H.264 1 920 × 1 080 à 24 images/s. Trace demandée pendant 15 s, 19 s après le lancement de VLC. Rectangles d’au moins 1 880 × 1 040. L’arrêt de la trace peut allonger la fenêtre, le passage exact dépend du délai d’ouverture. Les premiers essais amont et témoin sans paire exploitable ont été rejoués.

| Variante | Paires | Débuts/s | Moyenne (ms) | Médiane (ms) | 90ᵉ percentile (ms) |
|---|---:|---:|---:|---:|---:|
| Amont | 228 | 13,91 | 56,119 | 55,008 | 62,101 |
| Témoin sans regroupement | 219 | 14,48 | 54,279 | 53,279 | 59,313 |
| Regroupement demandé | 360 | 23,76 | 3,567 | 2,403 | 3,502 |

Ordre des essais fixe (candidat, témoin, amont). Le candidat a redémarré après l’interruption du processus de test, les autres pilotes ont été mesurés après installation. Ces résultats mesurent la préparation dans le pilote sur AMD. Le type de cache effectif et le nombre d’images distinctes affichées par la visionneuse restent inconnus.

## Vidéo plein écran dans Windows (8 décembre 2026, i5-8265U)

Windows 11 (QXL, sans 3D, 4 processeurs, 8 Gio), connexion SPICE remise à la visionneuse, une vidéo plein écran dans Edge (format et définition non relevés). CPU par fil sur 15 s, en pourcentage d’un cœur : les 4 processeurs virtuels de 79 à 83 % chacun (325 % en tout), le fil SPICE de QEMU 4,5 %, son fil principal 3,9 %, la visionneuse 17 %, `osixia-atoll-agent` sous 0,5 %. **Le décodage et le dessin dans Windows dominent**, l’affichage coûte environ 26 % ; l’invité est presque saturé.

## Attente des changements de osixia-atoll-agent (2 décembre 2026)

Sur le portable Intel Core i7-1255U, un processus QEMU présent, une sonde Go utilisant le client IPC normal a ajouté une attente `ACTION_WATCH` à la fois, sans modifier l’état. Après la première réponse, **12 réponses sur 12** sont arrivées sans changement d’instance ni de révision, après **5,002 à 5,003 s** chacune, avec **457 octets de protobuf** par réponse. Sur 60,03 s, la sonde a consommé **19,35 ms de CPU** (0,032 % d’un cœur), formatage des résultats et mesure inclus. Cela chiffre le transport et le décodage côté sonde. Le traitement dans `osixia-atoll-ui` et la construction de la réponse dans `osixia-atoll-agent` restent à isoler, le noyau refusant le profilage `perf` de ces processus avec les droits disponibles.

## Son d’un îlot piloté par osixia-atoll-agent (30 novembre 2026, portable)

Debian ouverte depuis 40 s, aucun son joué. Son serveur PipeWire et son wireplumber, sous le compte de l’îlot : 8,6 et 14,9 Mio RSS (bibliothèques partagées comprises ; PSS illisible sans root), aucun temps CPU ni changement de contexte sur 30 s. **À mesurer** : en lecture et au micro (CPU, réveils, délai du son), et le gain d’une configuration sans wireplumber.

## Prêt d’un dock DisplayLink à l’ordinateur

Deux écrans 1920×1080 : la VM USB entre 0,4 et 1 % d’un cœur au repos, 4 à 8 % en travail courant, jusqu’à 19 % en pointe ; le relais USB/IP de l’ordinateur 0 à 2 % ; le reste est DisplayLinkManager, comme sans Atoll.

## Premier message du pare-feu en virtualisation imbriquée

Sur le portable de développement, ISO de développement du 21 décembre 2026 dans une VM KVM de 4 processeurs virtuels et 7 Gio, mémoire adossée à un fichier. Une copie isolée de la VM pare-feu (KVM, 1 processeur virtuel, 128 Mio, noyau 7.3.8, sept cartes virtuelles sans liaison) démarre trois fois dans chaque configuration, en alternance. Délai du lancement de QEMU aux premiers octets sur le canal de contrôle, relevé toutes les 100 ms.

| Ports racine PCIe ajoutés | Essai 1 | Essai 2 | Essai 3 |
|---|---:|---:|---:|
| 0 | 9,7 s | 1,9 s | 3,2 s |
| 60 | 15,7 s | 15,5 s | 21,2 s |

La VM de libvirt réserve 60 ports. L’agent attend 15 s à partir de la lecture du premier message, après connexion au canal. Le banc compte aussi le lancement du processus et utilise des cartes sans liaison. Ces durées expliquent pourquoi le démarrage mérite un contrôle séparé du suivi en fonctionnement. Elles ne mesurent ni un démarrage sur matériel physique ni le délai de coupure du réseau.

## Mémoire au démarrage du pare-feu avec Linux 7.3.9

Sur le portable de développement, une copie isolée de `bin/fwvm` sous KVM, un processeur virtuel, 60 ports racine PCIe et six cartes sans liaison. Un essai par taille, limité à dix secondes, sans envoi de règles. La mémoire disponible est celle que le premier programme relève au démarrage, avant la configuration des liens.

| Mémoire attribuée | Mémoire disponible (Kio) | Résultat |
|---|---:|---|
| 128 Mio | 14 096 | Le noyau tue `ip` faute de mémoire, puis la VM s’arrête avant le premier message. |
| 160 Mio | 41 528 | 43 octets reçus sur le canal de contrôle. |
| 192 Mio | 69 700 | 43 octets reçus sur le canal de contrôle. |
| 256 Mio | 127 580 | 37 octets reçus en neuf secondes. Le test séparé `TestBootImage` confirme l’application des règles. |

Ces essais ne mesurent ni le pic pendant l’application des règles ni la consommation en charge.

## Mémoire disponible dans les autres VM système avec Linux 7.3.9

Sous KVM, un processeur virtuel, sans périphérique physique, un démarrage par configuration. Le relevé de `MemAvailable` au lancement du programme initial ne donne pas le minimum sous charge.

| VM | Mémoire attribuée | Mémoire disponible (Kio) |
|---|---:|---:|
| USB | 256 Mio | 71 464 |
| USB | 512 Mio | 310 096 |
| Bluetooth | 256 Mio | 107 820 |
| VPN | 256 Mio | 122 684 |
| Réseau | 256 Mio | Épuisement pendant le déballage de l’archive, avant le relevé. Même échec dans `TestBootImage`. |
| Réseau | 320 Mio | 147 036 |
| Réseau | 512 Mio | 320 208 |

Avec 512 Mio, le test KVM `TestBootImage` de la VM réseau reçoit le premier message après 1,887 s, constate la connexion Ethernet simulée après 2,251 s et sa désactivation après 2,314 s.

## VM système au repos (scénario 1)

- **Au démarrage, sans îlot ni réseau privé** (22 novembre 2026, portable) : seules la VM pare-feu (226 Mio résidents) et la VM réseau (371 Mio) tournent ; la VM VPN ne démarre qu’avec un réseau privé.
- **VM USB** (16 novembre 2026, portable de développement, aucun périphérique, 1 h 20 de marche) : avant les événements du noyau, 350 Mio, 2,4 % d’un cœur et 25 réveils/s, l’agent de la VM relisant chaque seconde `/sys`, les prises audio et les claviers ; après (19 novembre, ci-dessus), 0,1 % et 11 réveils/s. Sa mémoire est réservée d’avance par les contrôleurs donnés entiers (VFIO).
- **VM Bluetooth** (16 novembre 2026, portable de développement, aucun périphérique) : 195 Mio, 0,37 % et 12,6 réveils/s ; 301 Mio le 19 novembre. Le relais du son ferme le flux vers la VM après 5 s de silence. **À mesurer** : en lecture audio, avec une enceinte (CPU, réveils, délai du son).

## Coffre (scénario 6, 24 novembre 2026, portable)

Création d’un coffre : 21,3 s, 56 s de processeur, 1 Gio de mémoire au plus fort (trois Argon2id ; la récupération en coûte cinq). Pic seulement, rien au repos ; les requêtes de création, d’ouverture, de fermeture et de récupération ont 2 minutes (`agentipc.SlowRequestTime`).

## Code administrateur et export sans TPM (26 novembre 2026, i5-8265U)

Bancs Go 1.26, Linux amd64, Intel Core i5-8265U, sans TPM : trois séries de cinq opérations, sans compilation concurrente. Médiane des moyennes par série ; fichiers d’état dans le dossier temporaire du banc. Vérification avec le bon code, incluant l’écriture durable de l’essai puis de sa réussite ; export d’une politique vide protégé par son propre code généré, sans écriture USB. Argon2id : 3 passes, 64 Mio, un fil.

| Opération | Temps par opération | Allocations cumulées par opération |
| --- | ---: | ---: |
| Vérifier le code administrateur | 143 ms (141 à 143 ms selon la série) | 64,02 Mio |
| Protéger l’export | 142 ms (142 à 151 ms selon la série) | 64,01 Mio |

Les allocations sont celles de `go test -benchmem`, pas un pic RSS ni de la mémoire conservée au repos. Mesure ponctuelle, sans relevé de CPU ou de réveils au repos ; elle ne couvre ni le coût du TPM physique, ni la création initiale de la paire de récupération, ni la lecture et l’écriture d’une clé USB. Bancs reproductibles : `BenchmarkVerifyCodeWithoutTPM` (`internal/admin`) et `BenchmarkGeneratedExport` (`internal/policybundle`), `-benchtime=5x -count=3`.

## Voix du lecteur d’écran : Siwis et Estelle (24 novembre 2026, i7-1255U)

Référence Atoll : Siwis medium et Piper 1.8.0. Estelle : Pocket TTS de la publication 4.0.1, modèle français six couches, modes standard et int8. Sur i7-1255U, trois lancements par configuration. Chaque lancement produit « espace » à froid puis deux séries identiques de onze annonces et lettres à vitesse native. Cache d’Atoll et lecture sonore exclus. Le banc utilise la sortie WAV de Piper et la réponse en flux de Kyutai sur 127.0.0.1. Les délais suivants sont des médianes. Les secondes CPU cumulent tous les fils du moteur.

| Mesure | Siwis | Estelle standard | Estelle int8 |
| --- | ---: | ---: | ---: |
| Premier « espace » complet, à froid | 364 ms | 427 ms | 488 ms |
| CPU jusqu’au premier « espace » | 0,36 s | 1,31 s | 1,01 s |
| Pic de RAM jusqu’au premier « espace » | 132 Mio | 649 Mio | 437 Mio |
| Premiers octets audio, moteur chargé | 54 ms | 50 ms | 29 ms |
| Annonce complète, moteur chargé | 54 ms | 219 ms | 122 ms |
| CPU pour 22 annonces | 2,15 s | 29,02 s | 16,96 s |
| RAM résidente après les annonces | 129 Mio | 739 Mio | 418 Mio |
| Pic de RAM sur la série | 245 Mio | 768 Mio | 464 Mio |

Aucun temps CPU détecté sur les trois secondes d’attente entre la série et l’arrêt, avec une résolution de 10 ms du compteur. Le délai avant les premiers octets ne mesure ni le démarrage du son dans PipeWire ni l’interruption lors d’un changement de focus. La quantification actuelle se fait au chargement et utilise les mêmes fichiers distribués.

| Distribution x86-64 | Piper et Siwis | Pocket TTS et Estelle |
| --- | ---: | ---: |
| Archive gzip à télécharger | 72 Mio | 167 Mio |
| Fichiers installés, taille logique | 99 Mio | 240 Mio |

## Suivis par événements plutôt que par sondage (17 novembre 2026)

### Îlots suivis sans sondage (21 décembre 2026)

L’interface ne lance plus `virsh`. Après une première lecture, `Manager.Run` redemande les états ensemble à chaque notification de `Libvirt.ManagedChanged`. Côté agent, `managedStates` exécute encore un `virsh domstats` par demande groupée.

Essai Go isolé sur 28 entrées, dont 24 îlots ajoutés, avec le suivi de l’interface et une réponse groupée simulée. Pendant 60 s au repos après la première lecture, aucune nouvelle demande, 0,745 ms de CPU et 31 changements de contexte pour le processus de test. Puis 100 notifications successives, chacune après traitement de la précédente, donnent 100 lectures groupées en 6,88 ms, pour 8,81 ms de CPU cumulées sur les fils du processus. Ces mesures excluent le transport, l’agent et libvirt.

### Écrans et règles du pare-feu sans sondage (17 novembre 2026)

**Écrans.** `display.Service.Run` lançait `wlr-randr` deux fois toutes les 3 s : `refresh` lisait les écrans, puis `load` les relisait. Un passage les lit maintenant une fois, et une seconde seulement quand il vient d’allumer un écran (`rescue`) ou de changer une échelle. Sous labwc, les écrans branchés ou débranchés arrivent par les événements du noyau (`SUBSYSTEM=drm`, `watchUevents`, la même écoute que la luminosité, et seulement les messages du noyau) : lus 300 ms après l’événement, la rafale passée, puis 2 s après, kanshi les ayant placés. Une relecture toutes les 30 s reste pour ce que le noyau ne voit pas, comme les écrans d’un labwc imbriqué ; toutes les 3 s si l’écoute tombe. Mesure, interface rechargée, Atoll au repos : 13 `wlr-randr` en 30 s avant (une partie échappe au relevé), aucun en 60 s après. Pas encore essayé avec un écran branché ou débranché pour de vrai.

**Règles du pare-feu.** Le suivi du VPN de l’agent réécrivait toutes les 5 s les règles de sa table `nft`, même identiques et même sans VPN : 6 `nft` en 30 s au repos. Il compare maintenant la génération de nf_tables, que le noyau incrémente à chaque transaction de règles par n’importe quel programme, lue par un message netlink (`vpn.NFTGeneration`), sans processus : mêmes règles et même génération que sa dernière écriture, il ne réécrit pas. La génération n’est retenue que si l’écriture l’a avancée d’exactement un (rien d’autre entre-temps) ; illisible, en échec ou mêlée à une autre modification, les règles sont réécrites au tour suivant, comme avant. Une règle retirée ou une table vidée par un autre programme est donc réécrite au plus tard 5 s après, comme avant. Pas encore mesuré sur l’agent installé (`make dev`).

### Appareils USB et passerelle sans sondage (17 novembre 2026)

**Périphériques USB.** `hostsettings` suit les événements du noyau (`SUBSYSTEM=usb`, `kernelevent.Watch`, partagé avec les écrans et la luminosité) et relit les périphériques 300 ms après la rafale d’un branchement. Le suivi de l’agent déclenche `Host.WakeUSB` au démarrage, à la perte ou à la reprise de la liaison et pour les changements qui concernent les périphériques, leurs détenteurs ou les règles, y compris les chiffres tapés sur un clavier de la VM USB. Une variation du seul réseau ne le déclenche plus. La relecture complète reste prévue toutes les 30 s, celle de l’USB toutes les 2 s si l’écoute du noyau tombe.

**Passerelle.** `osixia-atoll-guest-gateway` lisait chaque seconde le dossier des canaux et rappelait chaque îlot non connecté, fermé compris : un îlot fermé garde son canal, refusé à chaque fois. Mesure, Debian ouvert, Internet et Ubuntu fermés, 30 s : 40 ms de CPU et 468 réveils. Le dossier est maintenant suivi par inotify (`watchChannels`) : un îlot qui démarre, dont QEMU crée le canal, est connecté aussitôt ; un canal refusé et vieux de plus de 10 s n’est plus rappelé avant que sa VM redémarre ; une connexion terminée, la VM pouvant tourner encore, est reprise après 1 s comme avant. Relu toutes les 30 s ; chaque seconde tant que le dossier n’existe pas, ou pour la session si inotify tombe.

**Mesures de la passerelle (21 décembre 2026).** Sur le poste de développement, en 60 s au repos, la passerelle installée passe de 6 308 à 6 316 Kio de mémoire résidente. Les compteurs de temps CPU ne changent pas à la résolution de 10 ms. Les sept fils cumulent 64 changements de contexte volontaires. Un canal invité est présent, sans connexion active confirmée.

Avec le binaire reconstruit, une interface et un invité simulés connectés sur des sockets privées, deux autres canaux fermés depuis plus d’une minute, la mémoire résidente passe de 8 308 à 8 472 Kio en 60 s. Les neuf fils cumulent 2,10 ms de CPU et 49 passages sur processeur d’après `/proc/PID/task/*/schedstat`. Un passage sur processeur peut aussi suivre une préemption. Le nombre exact de réveils avec des îlots réels reste à mesurer.

## Mécanismes déjà favorables

- Un seul `pw-dump -m -N` persistant pour la topologie et le routage audio ;
  pas de nouveau relevé complet périodique par invité. Les événements sont
  regroupés, les graphes bornés et invalidés dès une perte de suivi.
- Les mesures CPU/mémoire/disque des invités sont séparées de `Snapshot` et
  demandées seulement par la page visible, sans chevauchement des requêtes.
- L’assistance évite les lectures système lorsque la fenêtre est cachée et
  ne superpose pas deux relevés.
- L’alimentation suit D-Bus avec regroupement des événements ; son relevé de
  rattrapage est d’une minute. Clavier et pointeur n’ont pas de boucle de
  commandes périodique dans leurs services de réglages.
- L’agent invité n’a pas de travail périodique nominal après sa connexion ;
  le réglage du volume est un essai de démarrage borné, pas un sondage continu.
- Les relais de données utilisent des lectures bloquantes ; DHCP/DNS ont
  des limites de concurrence. Ne pas ajouter de cache DNS partagé entre
  invités ou tunnels pour économiser des requêtes.

## Délais côté hôte (14 décembre 2026)

Médianes de cinq essais sur le portable de développement. La fenêtre simulée mesure le temps de `show(ViewFull)` jusqu’à l’appel de présentation sur un écran, hors rendu. L’essai réseau utilise le bus D-Bus privé de `testRadios`, 24 réseaux et 8 périphériques simulés. Le délai va du premier de dix signaux consécutifs à la lecture des 27 propriétés réseau, à la milliseconde près.

| Opération | Avant | Après |
| --- | ---: | ---: |
| Présentation de la grande fenêtre | 180,6 ms | 100,3 ms |
| Relecture du réseau de l’ordinateur | 328 ms | 108 ms |

**Sortie audio commune des îlots.** Essai de `pw-cat` sur un serveur PipeWire privé avec la configuration de l’îlot et une sortie vers un tube. Le générateur fournit 3,2 s de son stéréo à 48 kHz, après 100 ms de démarrage. Deux passages par réglage et taille de bloc. Le compteur des échantillons par canal permet de détecter les pertes après la première seconde.

Avec des blocs de 1 024 échantillons par canal, aucune perte pour la cible par défaut de 100 ms ni pour 30 et 40 ms. Avec 2 048, aucune perte par défaut, des pertes aux deux passages à 30 et 40 ms. La cible de 20 ms a aussi perdu des échantillons sur un flux par blocs de 10 ms. La cible de lecture commune reste inchangée. Le banc ne mesure ni le délai complet depuis un îlot ni le Bluetooth.

## Son de la VM Bluetooth (14 décembre 2026)

Essai local du relais `feed` sur le portable de développement. Un flux stéréo 48 kHz, 16 bits, arrive par blocs de 10 ms pendant 1,4 s. Un lecteur simulé consomme le son au même rythme après un éventuel retard initial. Il lit par périodes de 37,5 puis 20 ms, durées obtenues avec `aplay -D null` pour les tampons demandés de 150 puis 80 ms. La file du relais passe de 15 à 5 blocs et le tube Linux de 65 536 à 4 096 octets sur ce banc.

Âge médian du premier échantillon de chaque lecture à la sortie du tube, sur les 500 dernières millisecondes du flux, médiane de trois essais. La mesure s’arrête avant l’encodage et la transmission à l’enceinte.

| Démarrage du lecteur simulé | Avant | Après | Son écarté après réglage |
| --- | ---: | ---: | ---: |
| Immédiat | 31 ms | 11 ms | Aucun |
| Retardé de 300 ms | 301 ms | 71 ms | 230 ms |

En lecture régulière, aucun bloc perdu pour des arrivées groupées de 1 024 ou 2 048 échantillons par canal, avec le lecteur simulé puis avec `aplay -D null`. Une file de trois blocs perdait du son à 2 048. Des arrivées de 4 096 échantillons par canal peuvent encore dépasser la file de cinq blocs. Le délai audible et les coupures restent à vérifier avec une enceinte.

## Actualisations de l’interface (14 décembre 2026)

Médianes de trois essais sur le portable de développement (Intel Core i5-8265U). Chaque ligne isole une opération, avec 24 réseaux Wi-Fi et 8 périphériques Bluetooth simulés. Les durées dépendent de la charge de la machine. Les octets alloués sont cumulés par opération. Ces essais ne mesurent ni la mémoire résidente ni la consommation CPU de la session entière.

| Opération | Durée avant → après | Octets alloués avant → après | Allocations avant → après |
| --- | ---: | ---: | ---: |
| État des barres | 680,18 → 86,14 µs | 407 073 → 47 736 | 2 338 → 253 |
| Relecture après un signal Bluetooth | 4,59 → 0,37 ms | 555 753 → 96 592 | 14 807 → 1 691 |
| Réponse inchangée de l’agent | 59,77 → 34,20 µs | 21 352 → 10 536 | 254 → 100 |

Les trois mesures se lancent à la racine du dépôt.

```sh
go test ./ui/internal/desktop ./ui/internal/hostsettings ./ui/internal/agentclient -run '^$' -bench '^Benchmark(BarState|BluetoothRefresh|WatchReport)$' -benchmem -count=3
```

- `BarState` construit l’état pour un écran principal sans îlot visible, hors envoi et affichage. Les lectures avec copie du dernier état des VM système passent de 14 à 1 pour le réseau et de 12 à 1 pour le Bluetooth.
- `BluetoothRefresh` utilise un bus D-Bus privé avec NetworkManager et BlueZ simulés dans le processus du test, un inventaire USB vide et les lectures des réglages déjà mutualisées dans les deux cas. Le délai de regroupement des signaux est exclu. Les lectures de propriétés réseau passent de 27 à 0.
- `WatchReport` comprend aussi un VPN. Il mesure la copie du message, sa publication et la comparaison des états, hors transport et attente entre deux réponses.

Contrôle du maintien du verrouillage lors d’une coupure de l’agent, sur les mêmes données. Médianes de cinq passages alternés par version, 600 ms par mesure, en fonctionnement normal. La variante écran verrouillé ajoute à chaque réponse un verrouillage inchangé de révision 2.

| Opération | Durée avant → après | Allocations par opération, inchangées |
| --- | ---: | ---: |
| Réponse inchangée de l’agent | 34,59 → 34,47 µs | 100 |
| Même réponse, écran verrouillé | 35,66 → 35,90 µs | 102 |
| État des barres | 90,69 → 88,80 µs | 253 |
| Relecture après un signal Bluetooth | 368,68 → 370,00 µs | 1 691 |

Le test de la fenêtre principale vérifie qu’une série de dix événements pendant une lecture de l’état ne déclenche qu’une lecture supplémentaire. Dix événements reçus fenêtre masquée déclenchent une seule lecture à sa réouverture. Une transition du verrouillage ou un changement de vue déclenche immédiatement sa propre lecture.

## Bluetooth et VPN au repos (14 décembre 2026)

Avec un adaptateur réservé au Bluetooth éteint, le relais demandait à la VM USB d’ouvrir un flux **60 fois en une minute simulée** (une tentative immédiate puis 59 autres). Il attend désormais que la VM Bluetooth soit prête, soit **0 demande** sur la même durée. La mesure compte les appels à `dialVM` avec une ouverture simulée en échec. Elle ne mesure pas le CPU des VM sur le portable.

Les tests `TestIdleRequiresConfirmedStop` et `TestBluetoothRetriesRefusedStopThenSleeps` simulent un refus d’arrêt des VM VPN et Bluetooth. Une fois l’arrêt confirmé, ils ne relèvent aucun nouvel appel à libvirt pendant une heure simulée.

## Relais Ethernet USB et cycles d’ouverture (14 décembre 2026)

Sur une carte Ethernet USB simulée, les tentatives de connexion au canal de la VM réseau passent de **30 à 0 par minute** quand cette VM est arrêtée. À la perte de la VM USB, elles passent également de **30 à 0 par minute**. L’essai compte les appels à `carryOnce` avec une ouverture en échec et une horloge simulée. La confirmation de disponibilité entre les deux coupures déclenche une tentative immédiate.

Pour l’ouverture et la fermeture d’un îlot sur deux écrans, l’essai enchaîne `Prepare`, `Show` et `Control(ReleaseStop)`. Le gestionnaire utilise un îlot simulé et lance un processus de test à la place de l’afficheur. Les relevés après 250, 500, 1 500 et 3 000 cycles donnent chacun 2 goroutines, 6 descripteurs ouverts et aucun processus enfant restant. Entre les cycles 500 et 3 000, le tas Go après collecte passe de 975 128 à 1 041 928 octets. Le profil attribue l’essentiel de la hausse à la création de goroutines et au suivi des commandes par Go. Cet essai ne mesure ni QEMU ni le rendu des écrans.

## Mémoire des VM système et de l’interface (14 décembre 2026)

### Images des VM système

Sur le portable de développement, démarrage séparé sous KVM, un processeur, sans périphérique physique, disque ni réseau extérieur. On compare la même archive de démarrage avant et après compression Zstandard au niveau 9, déjà utilisée pour le réseau et le Bluetooth. On relève la mémoire résidente de QEMU (`VmRSS`) 15 secondes après le relevé de mémoire de l’agent invité et le maximum atteint jusque-là (`VmHWM`). Une mesure par variante, en Mio.

| VM | Allocation | RSS avant | RSS après | Pic avant | Pic après |
|---|---:|---:|---:|---:|---:|
| Pare-feu | 128 | 202,4 | 192,7 | 208,1 | 198,1 |
| VPN | 192 | 274,9 | 258,2 | 278,6 | 262,0 |
| USB | 256 | 346,4 | 336,1 | 347,3 | 338,2 |

Le gain cumulé des trois mesures séparées atteint 37 Mio. Seul le gain des VM en marche s’applique. Les tests de démarrage du pare-feu et du VPN ont appliqué leur configuration avec les archives compressées. Pour le Bluetooth et le réseau (256 Mio chacun), un relevé précoce, une demi-seconde après celui de l’agent, donne respectivement 325,5 et 365,7 Mio résidents. Ce banc ne mesure ni les contrôleurs confiés aux VM ni leur activité en charge.

### Démarrage de la VM réseau sous Debian forky

Avec le noyau Debian 7.3.8, le test `TestBootImage` de `netvm` sous KVM garde 256 Mio et utilise une carte Ethernet simulée. La mémoire s’épuise pendant le déballage de l’archive de démarrage quand les fichiers de firmware sont déjà décompressés. Leur compression individuelle par Zstandard permet au noyau de décompresser uniquement les fichiers demandés par les pilotes.

| Espace occupé dans l’image | Avant | Après |
|---|---:|---:|
| Répertoire du firmware | 124 Mio | 38 Mio |
| Arborescence complète déballée | 183 Mio | 97 Mio |
| Archive de démarrage compressée | 50 Mio | 62 Mio |

Les 139 fichiers recompressés sont identiques après décompression. Avec le module `cfg80211` chargé au démarrage, la carte simulée se connecte en 2,1 s. Ces tailles mesurent les fichiers, pas la mémoire résidente de QEMU.

### Interface

Un écran, aucun îlot ouvert, seul le pare-feu en marche. La somme des PSS de `osixia-atoll-ui` et de ses descendants passe de 521 à 486 Mio, dont 352 puis 318 Mio pour les quatre processus de rendu WebKit. Les fenêtres avaient tourné 20 minutes avant la première mesure et 85 secondes après le rechargement. L’écart ne permet pas d’isoler le gain durable à usage identique.

Sur un écran virtuel, dans WebKitGTK 6, le même voile ouvert contient 23 éléments sous la racine de la page. Deux secondes après la fermeture, il en reste 23 avant la modification et aucun après. La mémoire du processus de rendu reste proche de 70 Mio dans les deux cas. Retirer les éléments ne force pas WebKit à rendre immédiatement la mémoire.

Le JavaScript chargé au démarrage de la fenêtre principale passe de 1 607 412 à 1 248 421 octets, module commun compris. Les graphiques chargent 353 448 octets à la première mesure. Sur disque, exclure les maquettes locales du binaire de développement ramène sa taille de 67,3 à 28,4 Mio.

## À mesurer ou à regarder

- `osixia-atoll-ui` principal (364 réveils/s) et `osixia-atoll-agent` (175) au repos de l’interface, Debian inactive, pour savoir s’ils suivent le trafic (19 novembre).
- La puissance (RAPL, demande root) et les interruptions au repos.
- Scénarios 3 à 5, jamais mesurés avant/après ; l’appel audio et les flux du son.
- Mesurer le coût d’une connexion par appel à `osixia-atoll-agent` avant d’envisager un transport partagé. L’agent doit authentifier chaque connexion.
- Vérifier les minuteurs des pages cachées.

## Export chiffré par morceaux

Mesure locale du chiffrement seul, sans USB ni ouverture de coffre : Intel Core i5-8265U, linux/amd64, `go test ./agent/internal/policybundle -run '^$' -bench 'BenchmarkStream$' -benchmem -benchtime=1s`. Pour 8 Mio, morceaux de 256 Kio : 79,55 ms/op, 105,44 Mo/s, 8 928 858 octets alloués cumulés et 276 allocations/op. La dérivation initiale du code est exclue de cette mesure ; les allocations cumulées ne sont pas une mesure de mémoire résidente. Le test de fichier creux de 64 Gio vérifie la copie des seules plages présentes, sans lecture de tous ses zéros. Restent à mesurer sur matériel : pic mémoire, stockage temporaire, durée complète sur clé, coût de conversion d’un disque représentatif et récupération successive de plusieurs coffres.

Conversion confinée seule, sur tmpfs (Core i7-1255U, QEMU 10.2.1, trois essais) : disque QCOW2 synthétique de 32 Gio, couche intermédiaire de 192 Mio de données et couche courante de 128 Mio, dont 64 Mio recouvrent la couche intermédiaire. La sortie occupe 256,38 Mio alloués ; avec les deux copies d’entrée, le maximum observé par somme des blocs en fin de conversion atteint 577,01 Mio, hors référence locale et paquet. Conversion, changement de parent et validation de la sortie prennent 0,13 à 0,15 s. `time` rapporte 25 700 à 26 116 Kio de RSS maximal, sans sommer les processus simultanés. `qemu-img compare` confirme le contenu à chaque essai. La mesure sur un coffre avec un disque d’îlot réel reste à faire.

## Lecture stricte des documents JSON (14 décembre 2026)

Sur le portable de développement (Intel Core i5-8265U), `go test ./contracts/strictjson -run '^$' -bench BenchmarkDocument -benchmem -count=3`, sans compilation concurrente. Document synthétique valide de 1 000 entrées de catalogue (77 013 octets), mêmes données et même destination pour les deux lecteurs ; médiane de trois essais. Le nouveau lecteur refuse aussi les clés répétées et borne l’imbrication.

| Lecteur | Durée par document | Octets alloués par document | Allocations |
| --- | ---: | ---: | ---: |
| Ancien décodeur | 1,25 ms | 438 889 | 2 031 |
| Lecture stricte | 4,51 ms | 1 482 372 | 45 051 |

Le contrôle supplémentaire coûte environ 3,26 ms et 1 Mio d’allocations cumulées pour ce document. Il intervient au chargement, sans processus ni suivi périodique supplémentaire ; ces allocations ne sont pas une mesure de mémoire conservée ni de pic RSS. Le changement de version conserve et publie les générations par renommage, sans ajouter de copie intégrale du disque.

## Fenêtre active lors d’une demande d’envoi (21 décembre 2026)

Sur le poste de développement, labwc isolé avec deux écrans virtuels et deux fenêtres GTK 3 portant les identifiants des visionneuses. 150 interrogations successives de labwc par [le contrôle de la fenêtre active](ui/internal/labwc/focus.go) en 34,2 ms, soit 0,23 ms en moyenne par interrogation, connexion Wayland comprise. Temps écoulé, hors lancement des fenêtres et sans transfert de fichier. Aucune connexion de suivi conservée entre deux demandes.

## Envoi de fichiers entre deux processus invités (21 décembre 2026)

Sur le poste de développement, deux processus de transfert et le relais reliés par des sockets Unix locales ont transmis 3 221 422 088 octets en 9,256 s, soit 332 Mio/s. Le lot contenait sept fichiers et trois dossiers. Les empreintes SHA-256 concordent, y compris pour les deux fichiers renommés à la réception. Cet essai exclut les VM, les ports virtio et le lancement par systemd.

## Vitesse des téléchargements d’îlots (21 décembre 2026)

Sur le poste de développement, huit téléchargements de 4 Mio depuis un serveur HTTPS local. Mesure de l’ouverture du fichier de catalogue jusqu’à la fin du téléchargement sur disque, avec le moteur de transfert dans le processus de test. Chaque paire représente une base puis un îlot. Le réglage change pendant le premier fichier des deux paires automatiques. La nouvelle valeur s’applique au fichier suivant.

| Mode | Réglage en Mio/s | Premier fichier en Mio/s | Second fichier en Mio/s |
|---|---|---:|---:|
| Automatique | 2 puis 4 | 1,99 | 3,98 |
| Automatique | 4 puis sans limite | 3,99 | 286,79 |
| Manuel | 4 pour les téléchargements automatiques | 191,38 | 284,59 |
| Manuel | 1 pour les téléchargements automatiques | 297,38 | 268,86 |

Les valeurs sans plafond dépendent du serveur local et de la petite taille des fichiers. Les essais excluent le lancement du processus confiné, l’import et l’écriture des disques des îlots.
