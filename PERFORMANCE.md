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

## VM de conversion de « Rendre sûr » (22 décembre 2026)

Portable de développement, QEMU/KVM lancé directement, sans libvirt, 1 processeur virtuel, 1 024 Mio, arguments noyau de production ; un ordre de grandeur, à refaire par `osixia-atoll-agent`. Initramfs : 55 Mio décompressé, 20,5 Mio compressé (noyau, poppler-utils, DejaVu). Disque de LibreOffice (EROFS lz4hc et arbre dm-verity, polices d’Office comprises) : 259 Mio, pour 467 Mio de fichiers.

| Mesure | Valeur |
|---|---:|
| Démarrage jusqu’au programme de la VM, montage verity compris | 0,85 à 0,95 s (3,0 s machine chargée) |
| PDF de 20 pages, pages envoyées comprises | 0,95 s |
| Texte de 20 pages (odt, docx, doc, rtf) : en PDF, pages envoyées comprises | 0,6 à 3,9 s, 2 à 5,9 s |
| Classeur (ods, xlsx, xls) | 0,6 à 1,2 s, 1,5 à 2,7 s |
| Présentation de 20 diapositives (odp, pptx, ppt) | 0,4 à 0,5 s, 1,4 à 1,6 s |
| Document de 20 photos 2400 × 1800 (66 Mo) | 16 s, 20 s ; délai dépassé (90 s) à 640 Mio, 22 s à 768 Mio |
| Mémoire maximale de QEMU | mémoire de la VM + environ 90 Mo (1,12 Go), toute touchée dès le démarrage |

Rien ne tourne au repos ; une VM par envoi, le temps de l’envoi.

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

## Image du portail dans l’ISO de développement (20 décembre 2026)

Deux installations UEFI en VM KVM (4 processeurs virtuels, 7 Gio, disque vierge de 40 Gio, démarrage sécurisé et TPM virtuel). Même contenu du disque virtuel du portail vérifié avec `qemu-img compare`. Une conversion avec `qemu-img convert -c` a pris 55 s sur le poste de développement.

| Taille en octets | QCOW2 initial | QCOW2 compressé |
| --- | ---: | ---: |
| Image du portail | 2 459 762 688 | 1 049 624 576 |
| Paquet Debian du portail | 938 421 798 | 1 034 230 602 |
| ISO complète | 4 468 123 648 | 4 292 618 240 |

Les ISO ont des versions différentes. Sur la première, la lecture à froid par composefs a échoué deux fois au premier accès au portail, une fois par démarrage. Sur la seconde, les six contrôles SHA-256 sont passés dès le premier accès, celui du portail aussi après vidage des caches de la VM. Cet essai ne mesure pas le coût de décompression pendant la navigation.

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
