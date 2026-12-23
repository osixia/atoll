# Conformité aux guides de l’ANSSI

L’écart entre Osixia Atoll et les guides de l’ANSSI, exigence par exigence, pour notre ISO et pour la session ajoutée ; les guides sont dans `references/anssi/`.
Une décision s’écrit dans ARCHITECTURE.md ; ce document n’y fait que renvoyer (« Renvoi », section d’ARCHITECTURE.md ou fichier), jamais l’inverse, et un fait n’est écrit qu’à un endroit.

**Référentiel** : notre ISO vise PA-114 (ARCHITECTURE.md 1, « Référentiel visé ») ; la session ajoutée est hors référentiel, son Linux et son compte restant ceux de la personne (2.1). PA-114 admet sur un même poste des environnements de sensibilités différentes, Diffusion Restreinte comprise, quand le poste tient toutes ses fonctions, recommandations et hypothèses : les avis plus anciens de PG-075, PA-022 et PA-085 (plusieurs VM sur un même système ne séparent pas deux sensibilités, sauf produit évalué) se lisent à sa lumière.

**Chaîne renforcée** : les lignes « Notre ISO » sur le démarrage, le chiffrement de `root` et data et le TPM supposent la chaîne renforcée (TPM2, firmware qui accepte les clés du produit). Sans elle, l’ISO s’installe sans Secure Boot, `root` et data en clair, le coffre restant le même (risque accepté, 2.1 « Chaîne renforcée ») ; un fichier d’organisation peut l’exiger.

**Statuts** : fait (codé et essayé) ; codé (écrit et codé, pas encore essayé sur une ISO construite ou sur la machine) ; cible (écrit dans l’architecture, pas codé) ; partiel ; risque accepté et limite connue (écrits dans l’architecture) ; écart à trancher (voir « À trancher ») ; conforme par configuration (ouvert par défaut ou au choix, l’organisation qui vise la Diffusion Restreinte le ferme dans sa configuration) ; lecture retenue (l’exigence se lit comme l’architecture l’écrit, tenue en partie hors du poste, avec la limite qui reste écrite) ; hors périmètre ; à vérifier. Une case « ISO / session » donne le statut de chaque mode.

## À trancher

Un point par ligne, à discuter avec le responsable du projet ; la décision prise va dans ARCHITECTURE.md et la ligne sort d’ici.


## PA-114 v1.0 — poste de travail multi-environnements (16/01/2026)

`references/anssi/pa-114-poste-multi-environnements-v1.0.pdf`. Dans le guide, « socle » désigne l’ordinateur avec `osixia-atoll-agent` et `osixia-atoll-ui`, « domaine utilisateur » un îlot, « domaine support » une VM système ou un processus confiné. La session ajoutée, où le socle n’est pas maîtrisé, est hors de son champ : ses cases « hors périmètre » ne valent pas conformité.

### Fonctions de sécurité (chapitre 3)

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| 3.1.1 Démarrage intègre, sans retour arrière | Secure Boot aux clés du produit, UKI signée à ligne de commande figée, TPM lié au PCR 7 et à une politique signée du PCR 11 ; liste dbx livrée avec chaque version et écrite par `osixia-atoll-agent` pour refuser une ancienne UKI : codée, avec refus d’une liste qui révoque l’UKI démarrée | Démarrage du Linux de la personne | codé / hors périmètre | 6.0.1, 6.3 |
| 3.1.2 Firmware non modifiable par l’utilisateur | Mot de passe du firmware gardé par qui l’administre, posé à la préparation par les organisations, recommandé ailleurs ; rien ne le vérifie | — | partiel / hors périmètre | 6.0.1, 11.1.3 |
| 3.2.1 Exécutables inaltérables, même par root | `/usr` monté par composefs signé, chaque fichier vérifié par fs-verity ; `/etc` et `/var` restent modifiables | — | partiel / hors périmètre | 6.0.1, 13.3 |
| 3.2.2 Noyau intègre en mémoire (Lockdown) | `lockdown=confidentiality` dans la ligne de commande signée de chaque UKI, Secure Boot ou non | — | codé / hors périmètre | 6.0.1 |
| 3.2.3 Code noyau signé | Lockdown refuse tout module non signé par Debian ; `blockedModules` interdit des modules ; chargement des modules verrouillé après le démarrage, root compris, la liste des modules d’Atoll chargée avant ; avant le verrou, root peut faire charger tout module signé | — | codé / hors périmètre | 6.0.1, 10, 11.6.2 |
| 3.3.1 Toutes les données chiffrées et authentifiées | `root` et data en LUKS2 avec intégrité (AES-XTS, HMAC-SHA256, journal de dm-integrity), les coffres authentifiés par celle de data, non codé : aujourd’hui sans authentification (`vault.go`, `osixia-atoll-install/disk.go`) ; la clé de volume n’est jamais renouvelée (`cryptsetup reencrypt` refuse un volume avec intégrité) : la serrure provisoire de l’installation est rendue inutilisable par la remise à zéro du TPM au premier démarrage, codée (`diskseal.go`, `tpmclear`), à essayer sur l’ISO, et qui a ouvert `root` avant garde sa clé (risque accepté) ; swap chiffré à clé aléatoire et copies de travail des exports et des imports sans authentification | Coffre chiffré sans authentification ; `root`, data et swap à l’administrateur du Linux | cible / cible | 6.0.1 « Chiffrement authentifié » et « Premier démarrage », 2.1 |
| 3.3.2 ESP sans secret | Binaires signés et `loader.conf` ; une graine aléatoire de systemd-boot peut y être écrite | — | à vérifier / hors périmètre | 6.0.1 |
| 3.3.3 Composant matériel pour les secrets | TPM pour `root` (data par une clé gardée dans `root`), PIN du coffre, code administrateur et autorisation « lockout » ; certificat IKEv2 hors TPM (strongSwan signe) ; identité MDM dans le TPM non codée | Pas de PIN : coffre par code long (Argon2id) ou clé FIDO2 ; TPM pour le compteur d’essais | partiel / partiel | 6.0.1, 9, 12.10 |
| 3.3.4 Données d’un îlot chiffrées par un facteur de l’utilisateur | Coffre obligatoire par personne ; restent hors coffre le dossier du compte (chiffré par data) et la copie des réglages d’écran ; une session compromise peut sortir des disques du coffre | Idem | partiel / partiel | [2.1](architecture/installation.md#le-coffre) |
| 3.3.5 Algorithmes conformes au RGS | AES-XTS, Argon2id, AES-GCM, ML-KEM-768 + X25519, Ed25519, WireGuard (ChaCha20-Poly1305, Curve25519), PBKDF2 des images d’export ; aucune analyse RGS | Idem | à vérifier / à vérifier | 6.0.1, 6.3 |
| 3.4.1 Mémoire des îlots protégée du socle, même root | QEMU sous une identité propre à l’îlot ; ni `ptrace` ni `/proc/<pid>/mem` pour personne (Yama 3), mémoire du noyau illisible (Lockdown) ; root peut encore la faire copier par libvirt, sans VM confidentielles | Compte de la personne et root dans la confiance | risque accepté / risque accepté | 11.1, 2.1 |
| 3.4.2 Chiffrement de la RAM | Lu et montré, pas exigé | — | risque accepté / hors périmètre | 11.1.3 |
| 3.5.1, 3.5.4 Socle durci et minimal | Pas de getty ni de shell de débogage, `rd.shell=0`, SysRq coupé, sockets libvirt en `0600`, VM système durcies par `vminit` ; noyau durci par la ligne de commande et sysctl ; système durci (montages, processus séparés, umask, unités activées sur liste, aucune copie mémoire d’un programme planté, Ctrl+Alt+Suppr sans effet), codé ; pilotes des radios et des ports inutiles : voir « À trancher » | — | partiel / hors périmètre | 2.1, 6.0.1, 11.1, 11.6 |
| 3.5.2 Secrets effacés de la mémoire au plus tôt | Clé du coffre effacée au verrouillage, derrière une option de développement ; copies du texte non garanties effacées | Idem | partiel / partiel | 11.1.3, 11.7 |
| 3.5.3 Contrôle d’accès obligatoire | AppArmor pour QEMU et `swtpm` (paquet `apparmor` exigé par `osixia-atoll-agent`, AppArmor du noyau de Debian), et pour le serveur de son des îlots, leurs relais du son et la visionneuse, en mode observation (3.6.3) ; passerelle des invités, relais, tâches réseau et du système confinés par systemd ; `osixia-atoll-agent` borné par systemd et par son profil AppArmor, codé, en mode observation qui ne refuse rien jusqu’à son essai sur l’ISO, sans borner ce qu’il fait faire par libvirt, systemd ou le service des coffres ; service des coffres, tâches du démarrage et du système (mise sous scellés des disques, fermeture des exports, `dbx`, verrou de `root`, préparation et pose des versions, résolution des noms, contrôleurs USB, verrou des modules), session (labwc) et `osixia-atoll-ui` sous leur profil, codés, en mode observation, avec le durcissement systemd de la session sur l’ISO (sans `NoNewPrivileges`) ; en session ajoutée sur un Linux dont AppArmor est coupé, tout tourne sans profil, QEMU compris, signalé par l’anomalie (risque accepté, 10) | Idem | partiel / partiel | 7.1, 10, 11.1, 11.3, 11.7, `agent/deploy/`, `ui/deploy/apparmor/` |
| 3.5.5 Noyau durci | Noyau Debian, durci par la ligne de commande et sysctl ; ni noyau ni options de compilation propres, écart justifié | — | codé, écart justifié / hors périmètre | 6.0.1 |
| 3.5.6 Atténuations micro-architecturales | `nosmt=force`, `mitigations=auto`, `pti=on` ; coût accepté, à mesurer | — | codé / hors périmètre | 6.0.1 |
| 3.6.1 Un VMM par îlot | Un QEMU par îlot | Idem | fait / fait | 11.1 |
| 3.6.2 Périphérique émulé propre à l’îlot | Oui ; quand elle est activée, la 3D, rendue dans le QEMU de chaque îlot, partage le processeur graphique et son pilote sur l’ordinateur | Idem | risque accepté / risque accepté | 11.1, 11.3 |
| 3.6.3 VMM et émulateurs chacun dans son domaine | QEMU sous l’identité de l’îlot, AppArmor (sVirt), seccomp de libvirt (`-sandbox on`, `spawn=deny`), cgroup ; `swtpm` sous la même identité avec son profil ; PipeWire et WirePlumber de l’îlot sous la même identité, confinés par systemd (appels système d’un service, ni réseau, ni périphérique) et par leur profil AppArmor, en mode observation qui ne refuse rien jusqu’à son essai sur l’ISO ; entre ses deux tubes et la session, un relais du son par sens, lancé par `osixia-atoll-agent` seulement pendant que l’îlot a ce sens autorisé et arrêté pour le couper, sous un compte à lui, confiné par systemd et par son profil AppArmor (mode observation), sans rien de la session que la connexion qu’elle lui passe : le micro comme la sortie appliqués par `osixia-atoll-agent`, sans dépendre de l’interface ; rendu 3D (virgl, pilote Mesa de l’ordinateur) dans le processus de QEMU, groupe `render` (risque accepté, 11.1) ; visionneuse, qui décode ce qu’envoie QEMU, images 3D comprises : un processus par îlot, dans le compte de la session, sous son profil AppArmor (ses connexions, Wayland, le nœud de rendu, ce que lisent GTK, fontconfig et Mesa), en mode observation qui ne refuse rien jusqu’à son essai sur l’ISO, avec environnement réduit, `no_new_privs` et filtre d’appels ; le pilote graphique reste hors de portée du profil | Idem | partiel / partiel | 11.1, 11.3, 10.1 |
| 3.6.4 Surface minimale | La 3D élargit la surface. Pour la Diffusion Restreinte, désactivation imposée à tous les îlots (`isletGraphics3d`). Au démarrage complet, QEMU sans virgl ni SPICE GL, compte géré sans groupe `render`. Accès effectifs au GPU à vérifier sur l’ISO. La visionneuse conserve son propre accès | Idem | codé, à vérifier / hors périmètre | 11.3 |
| 3.7.1 Passage PCI sûr | Seulement vers les VM système, groupe IOMMU entier vérifié ; qualification par modèle à faire | IOMMU non garantie : l’ordinateur garde alors USB et réseau | partiel / partiel | 11.6 |
| 3.8.1 Périphérique jamais à deux îlots en même temps | USB et caméra à un îlot ; micro et son partagés, autorisés par îlot : l’organisation ne les ouvre qu’à un îlot par archipel (passage acoustique entre archipels qui cohabitent : risque accepté) | Idem | conforme par configuration / hors périmètre | 10.1, 10.4 |
| 3.8.2 Usage alterné sans fuite, démontré | Périphérique retiré du premier îlot avant d’aller à un autre, clés reprises au verrouillage ; pas de démonstration | Idem | écart à trancher / écart à trancher | 10.4, 11.6.1 |
| 3.8.3 Stockage lisible seulement par l’îlot qui l’a écrit | Une clé passe d’un îlot à l’autre ; l’organisation ne laisse le stockage USB qu’à un îlot | Idem | conforme par configuration / hors périmètre | 10.4, 11.6.1 |
| 3.8.4 Stockage amovible sans rupture d’isolation | Clés montées et lues par la VM USB ; démonstration à rédiger | L’ordinateur monte la clé, lecture bornée | partiel / partiel | 11.6.1 |
| 3.9.1 Réseau du socle hors de la main de l’utilisateur | Wi-Fi au choix (admis) ; VPN et portail à la main de la personne si la politique le permet | L’ordinateur garde sa pile hors session | partiel / hors périmètre | 9, 9.4 |
| 3.9.2 Flux selon les règles de chaque îlot | Profils par îlot, « VPN requis » | Idem pendant la session | fait / partiel | 9 |
| 3.9.3 Socle dans un VPN non débrayable | Réseau privé de l’ordinateur dans sa configuration (`computerVpn`) : dès le démarrage, avant toute ouverture de coffre, l’ordinateur ne sort que par lui, mises à jour et MDM compris, et nul ne lui rend Internet en direct ; l’organisation qui vise la Diffusion Restreinte l’impose. Sans VM réseau, il ne s’applique pas | — | codé, conforme par configuration / hors périmètre | 9 |
| 3.9.4 DHCP minimal | La VM réseau fait le DHCP ; `osixia-atoll-agent` borne le réseau reçu (plage privée de 65 536 adresses au plus), les DNS et les serveurs d’heure ; liste minimale des options non fixée | — | partiel / hors périmètre | 11.6.3 |
| 3.9.5, 3.9.6 Pas de réseau entre îlots ni avec le socle | Un lien par îlot vers la VM pare-feu ; canal de l’agent invité hors IP | Idem pendant la session Atoll ; hors session, îlots sans réseau | fait / partiel | 9, 7.1, 11.6.3, 11.6.5 |
| 3.9.7 Pas d’usurpation sur le réseau virtuel | Lien propre à chaque îlot, adresse source vérifiée par la VM pare-feu | Idem | fait / partiel | 11.6.3 |
| 3.9.8 Réseau des îlots seulement par le socle | Aucune carte réseau donnée à un îlot | Idem | fait / fait | 9 |
| 3.9.9 Pas d’usurpation vers l’extérieur | Traduction d’adresses par la VM pare-feu et la VM réseau | Par l’ordinateur quand il garde ses cartes | codé / codé | 11.6.3 |
| 3.9.10 Tout filtrer, socle compris | Ordinateur derrière la VM pare-feu, exceptions bornées pour NTS (3.10.1) | L’ordinateur garde sa pile | conforme par configuration / hors périmètre | 9, 11.6.3 |
| 3.10.1 Heure intègre (NTS) | Chrony en NTS uniquement, liste imposable (`timeServers`), aucune source DHCP. Certificats, filtrage et remise à l’heure à essayer sur l’ISO | Service de la distribution | codé, à vérifier / hors périmètre | 11.6.3 |
| 3.10.2 Même heure pour le socle et les VM système | Horloge de l’hôte (`sysvm.ClockXML`, `utc`), pas de NTP dans les VM système | Idem | à vérifier / à vérifier | 11.6 |
| 3.11.1, 3.11.2 Journaux dans un domaine dédié, intègres | journald de l’ordinateur, gardé d’un démarrage à l’autre dans `/var` sur `root` (`Storage=persistent`, codé, à essayer sur l’ISO), taille par défaut, durée de conservation réglable (`journalRetention`, `MaxRetentionSec=` posé par `osixia-atoll-agent`, un an par défaut, de 3 mois à 2 ans, codé, à essayer sur l’ISO) ; root seul le lit, une personne seulement ses propres programmes ; consoles des VM système dans `/var/log/libvirt/qemu/`, root seul. Option « Journal sécurisé » (`secureJournal`, désactivée par défaut, activée par l’organisation qui vise la Diffusion Restreinte) : journald scellé (`Seal=yes`, clés de `journalctl --setup-keys`), clé de vérification hors de l’ordinateur (au MDM, ou montrée une fois à l’administrateur), copie de l’audit et des pannes au MDM par liste de champs admis et file bornée (`secure_journal.go`, `mdmjournal`), codé, à essayer sur l’ISO ; la clé et la file ne partent pas encore, faute d’échange avec le MDM, et la clé ne se montre pas encore à l’administrateur (contrat à ajouter). Pas de VM dédiée à la journalisation : le MDM, hors du poste, tient le rôle du domaine dédié, et ce qui attend dans la file reste à la portée de root (lecture retenue). Sans l’option, root ou un service privilégié compromis peut modifier ou effacer le journal sans trace | Journal de la distribution, réglé par elle, sans l’option | conforme par configuration, lecture retenue / hors périmètre | 13.2 |
| 3.11.3 Contenu minimal des journaux | Politique, autorisations, opérations sensibles, envois de fichiers, de texte copié et de liens (sans leur contenu), portail captif, mode administrateur, TPM, secrets donnés à la VM réseau ; manquent les essais du code de déverrouillage, les tunnels VPN et l’échec d’une mise à jour | Idem | partiel / partiel | 13.2, 9.4, 11.6.3, 11.7, 12.10 |
| 3.11.4 Aucun secret dans les journaux | Jamais mots de passe, clés ni codes | Idem | fait / fait | 13.2, 6.0 |
| 3.11.5 Journaux des îlots gardés dans l’îlot | Rien des invités n’est journalisé comme preuve | Idem | fait / fait | 13.2 |
| 3.12.1 Mise à jour atomique avec repli | Second déploiement OSTree, déploiement et UKI précédents gardés | Mises à jour de la distribution, sans Atoll | codé / hors périmètre | 13.3 |
| 3.12.2 Échec journalisé | États explicites ; journalisation de l’échec non écrite | Idem | partiel / partiel | 13.3 |
| 3.12.3 Mises à jour signées et vérifiées | Arbre OSTree, UKI et manifeste signés, vérifiés par le poste ; sans chaîne renforcée, rien ne vérifie l’UKI au démarrage | Signatures APT | codé / partiel | 13.2, 13.3 |
| 3.13.1 à 3.13.4 Rôles séparés, chacun dans son domaine | Rôles et séparation tenus par l’administration du MDM, hors du poste ; sur le poste, un seul mode administrateur local, de dépannage, qui peut tout faire sur l’ordinateur (limite écrite) ; ordinateur personnel sans rôles | Linux de la personne | lecture retenue / hors périmètre | 12.10 (« Rôles d’administration »), 12, 11.4 |
| 3.13.5 Pas d’accès aux données des personnes | Le mode administrateur ne donne pas de terminal sur l’hôte. L’export des données d’une autre personne reste possible sous les conditions de la section 8.6 | Idem | partiel / partiel | 8.6, 11.4, 12.10 |
| 3.13.6 Rôles conformes à PA-022 | Ceux de l’administration par le MDM, dans le système d’information de l’organisation, qui suit PA-022 | Linux de la personne | lecture retenue / hors périmètre | 12.10 (« Rôles d’administration ») |
| 3.13.7 Authentification forte de l’administration | Code administrateur, et clé de sécurité FIDO2 de l’administrateur en plus quand la configuration de l’ordinateur l’exige (`adminKeyRequired`), que l’organisation qui vise la Diffusion Restreinte impose ; vérification par `osixia-atoll-agent` codée, enregistrement des clés pas encore relié à l’interface ; par défaut, code seul, et sans code administrateur la session ouverte a les fonctions réservées (limite écrite) ; la clé, sous son propre code, est aussi demandée pour la récupération d’un coffre, le déblocage du TPM et l’admission par le code administrateur, mais l’interface ne transmet pas encore le code de la clé | Idem, hors référentiel | conforme par configuration / hors périmètre | 12.10 (« Clé de sécurité de l’administrateur ») |
| 3.14.1 Démarrage sécurisé de chaque îlot | Windows : Secure Boot avec SMM et les clés Microsoft du modèle de variables de la distribution (`OVMF_VARS_4M.ms.fd`), coupé pendant sa construction, rétabli à la vérification. Linux : réglage « Démarrage vérifié », désactivé par défaut, le même Secure Boot que Windows, imposé ou proposé par la politique pour un îlot (`secureBoot`) ou pour tous (`isletSecureBoot`), sinon au choix de la personne, jamais par l’image ; l’organisation qui vise la Diffusion Restreinte l’impose pour tous ; sans lui, noyau et chargeur de l’îlot non vérifiés, modifiables par root dans l’îlot sur sa surcouche jusqu’à sa réinitialisation (un îlot éphémère repart neuf à chaque démarrage) ; en mode de dépannage ARM64, le même avec le firmware ARM64 de Debian (`AAVMF_VARS.ms.fd`), sans SMM ; pas de Secure Boot pendant une construction Linux ; mesures du firmware dans le vTPM dans tous les cas ; un redémarrage demandé par l’îlot l’arrête et `osixia-atoll-agent` le relance ; sous réglage imposé, variables UEFI relues avant chaque démarrage et refaites si Secure Boot est coupé ou les clés changées ; USB donné seulement une fois le service invité connecté, pour un îlot où il a déjà répondu. Limites : menu UEFI encore ouvert, ses changements valant pour le démarrage en cours (PK effacée, démarrage unique sur un fichier du disque ou par le réseau) ; îlot dont le service n’a jamais répondu : USB dès le démarrage ; réglage proposé ou choisi non vérifié ; en mode de dépannage ARM64, variables UEFI protégées par le seul noyau de l’îlot, sans SMM ; dbx figée à la création des variables, sauf mise à jour par l’invité ; initramfs non vérifié par GRUB ; image vérifiée seulement à l’import (12.6) | Idem | conforme par configuration / conforme par configuration | 11.1, 11.2.2, 8.5, `contracts/isletdomain/domain.go`, `agent/cmd/osixia-atoll-agent/managed_boot.go`, `agent/internal/uefivars`, `ui/internal/builder/session.go` |
| 3.14.2, 3.14.3 vTPM par îlot, cloisonné | `swtpm` par îlot, Linux comme Windows (`tpm-tis` pour l’ARM64 émulé), sous l’identité de l’îlot, confiné par son profil | Idem | codé / codé | 11.1, 11.2.2 |
| 3.15.1 Authentification avant tout accès aux îlots | Coffre obligatoire, ouvert par le code de déverrouillage | Ouverture de session Linux en plus | codé / codé | [2.1](architecture/installation.md#le-coffre), 6.0.1 |
| 3.15.2 Authentification forte | Un facteur par défaut ; clé FIDO2 avec son code, que l’organisation qui vise la Diffusion Restreinte impose ; la clé de secours rouvre une fois d’un seul facteur | Idem | conforme par configuration / hors périmètre | 6.0.1 |
| 3.16.1 Savoir avec quel îlot on interagit | Barre dessinée par l’hôte | Idem | fait / fait | 10.7 |
| 3.17.1 Options de l’utilisateur sans effet sur la sécurité | Bornées par la politique, décidées par `osixia-atoll-agent` ; VPN « au choix » | Idem | partiel / partiel | 8, 9 |
| 3.17.2 Options dans un domaine dédié | Dans `osixia-atoll-ui`, hors de tout îlot, décidées par `osixia-atoll-agent` ; pas d’espace réservé aux seuls réglages (limite) | Idem | limite connue / limite connue | 5 |
| 3.18.1 Seuls des fichiers entre îlots | Texte copié et liens web aussi, fermés par défaut ; l’organisation qui vise la Diffusion Restreinte les ferme et les verrouille | Idem | conforme par configuration / hors périmètre | 11.7 |
| 3.18.2 À sens unique, par couple d’îlots | Poussé par la source ; séparation par archipels, envoi et réception fermés par îlot dans la configuration de l’organisation, pour tous ceux avec qui il cohabite (limite) | Idem | conforme par configuration / hors périmètre | 11.7 |
| 3.18.3 Désignation dans l’îlot source | « Envoyer vers » | Idem | fait / fait | 11.7 |
| 3.18.4 Acceptation dans un domaine support | Barre de l’hôte, décision de `osixia-atoll-agent`, dans le socle | Idem | partiel / partiel | 11.7 |
| 3.18.5 Chaque envoi journalisé | Source, destination, nombres, tailles, issue, refus compris avec leur raison, chemin, taille et empreinte SHA-256 de chaque fichier (`file_send.go`) ; texte copié et liens sans leur contenu : taille et empreinte SHA-256 du texte, nom d’hôte seul du lien (`clipboard.go`) ; journal local | Idem | codé / codé | 11.7 |
| 3.18.6, 3.18.7 Analyse confinée, une instance par envoi | « Rendre sûr » dans une VM jetable ; relais sans droits | Idem | cible / cible | 11.7 |

### Recommandations non fonctionnelles (chapitre 4)

| Exigence | Notre ISO | Statut | Renvoi |
| --- | --- | --- | --- |
| 1 Poste mono-utilisateur (hypothèse) | Le poste peut être partagé, chaque personne avec son propre compte Linux ; l’organisation qui vise la Diffusion Restreinte n’en inscrit qu’une (ARCHITECTURE.md 1) | conforme par configuration | [2.1](architecture/installation.md#personnes-et-comptes), 6.1 |
| 4.1.1 Socle au niveau du domaine le plus sensible | Le socle porte `osixia-atoll-ui` et une pile graphique complète | à vérifier | — |
| 4.2.1 Architecture, surface d’attaque, modèle d’attaquant | ARCHITECTURE.md ; pas de modèle d’attaquant formel | partiel | — |
| 4.2.2 SBOM avec chaque mise à jour | [Inventaire CycloneDX](README.md#paquets-debian) dans chaque paquet Debian de publication. Les paquets de Debian du système (noyau, QEMU…) n’en ont pas ; inventaire du système à construire | partiel | 13.2, 13.3 |
| 4.3.1 Effacement sécurisé | Remise et réinstallation décrites ; pas de procédure de fin de vie | partiel | 6.0, 6.0.1 |
| 4.4.1 Fonctions testables par un évaluateur | Scénarios d’acceptation | partiel | 15 |
| 4.5.1 Défense en profondeur | VM système, relais confinés, `osixia-atoll-agent` seul décideur | fait | 4, 11.6 |
| 4.6.1 Maintien en condition opérationnelle et de sécurité | Aucun engagement dans le projet libre | hors périmètre | — |
| 4.6.2 Délai de correctif annoncé | Aucun engagement dans le projet libre | hors périmètre | — |
| 4.6.3 Aucune vulnérabilité publique restante | Mises à jour pilotées ; un report long peut la laisser | partiel | 13.3 |

## BP-028 v2.0 — configuration d’un système GNU/Linux (03/10/2022)

`references/anssi/bp-028-configuration-linux-v2.0.pdf`. En session ajoutée, le Linux est celui de la personne : ce guide y est hors périmètre, sauf les lignes qui portent sur Atoll lui-même. Écartées : R46 à R49 (SELinux, Debian utilisant AppArmor), R15 à R27 (options de compilation du noyau, noyau Debian), R38 à R44 (sudo, absent de notre ISO, où aucun programme setuid ne fait passer root, ce que la construction vérifie, 6.0.1), R67, R69, R70, R74, R75 (services serveur, messagerie, authentification distante).

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R1, R2 Matériel et UEFI configurés | Qualification par modèle | — | cible / hors périmètre | 6.0.1 |
| R3, R4 Secure Boot, clés remplacées | Clés du produit seules, sans Microsoft, enrôlées à l’installation | — | codé / hors périmètre | 6.0.1 |
| R5 Mot de passe du chargeur | systemd-boot sans mot de passe ; UKI figée, éditeur coupé (`loader.conf` : `timeout 0`, `editor no`), ligne de commande donnée à une UKI signée ignorée sous Secure Boot ; mot de passe du firmware gardé par qui l’administre | — | codé / hors périmètre | 6.0.1 |
| R6 Ligne de commande et initramfs protégés | UKI signée, `rd.shell=0 rd.emergency=reboot` | — | codé / hors périmètre | 6.0.1 |
| R7 IOMMU | Exigée et vérifiée à l’installation ; `intel_iommu=on iommu=force iommu.strict=1 efi=disable_early_pci_dma` | Sans IOMMU, l’ordinateur garde USB et réseau | codé / limite connue | 2.1, 6.0.1, 11.6 |
| R8, R9, R11 Options mémoire et noyau, Yama | `init_on_alloc`, `init_on_free` (à la place de `page_poison`), `pti=on`, `slab_nomerge`, `page_alloc.shuffle=1`, `nosmt=force` et `mitigations=auto` (Spectre, MDS, L1TF) ; sysctl `kptr_restrict=2`, `dmesg_restrict=1`, `perf_event_paranoid=3`, `unprivileged_bpf_disabled=1`, SysRq coupé ; Yama à 3. Non retenus : `slub_debug`, `mce=0`, `rng_core.default_quality`, `pid_max`, les bornes de `perf`, `panic_on_oops` | — | codé, partiel / hors périmètre | 6.0.1, 11.1 |
| R10 Chargement des modules désactivé | `kernel.modules_disabled=1` posé après la détection du matériel, l’attente des cartes son (30 secondes au plus) et la liste des modules d’Atoll, fixée à la construction, avant `osixia-atoll-agent` et toute saisie de code ; modules interdits par l’administrateur (`blockedModules`) ; pilotes USB de l’hôte écartés dès le démarrage ; verrou aussi dans les VM système | — | codé / hors périmètre | 6.0.1, 10, 11.6.2 |
| R12, R13 Réseau IPv4, IPv6 coupé | Sysctl IPv4 de R12, sauf `ip_forward=1` sur l’hôte pour la sortie de la VM pare-feu ; pas de pile IPv6 dans le noyau de l’ordinateur (`ipv6.disable=1`), la VM réseau gardant la sienne | Derrière la VM pare-feu pendant la session, sans les sysctl ; IPv6 coupé sur les liens d’Atoll | codé, partiel / partiel | 6.0.1, 11.6.3 |
| R14 Sysctl des systèmes de fichiers | `fs.suid_dumpable=0`, `fs.protected_fifos=2`, `fs.protected_regular=2`, `fs.protected_symlinks=1`, `fs.protected_hardlinks=1` | — | codé / hors périmètre | 6.0.1 |
| R28 Partitionnement et options de montage | data, `/efi`, `/var`, `/tmp` (en mémoire) et `/dev/shm` en `nodev,nosuid,noexec`, coffre en `nodev,nosuid`, `/usr` en lecture seule ; `/proc` en `hidepid=invisible`, seuls logind, polkit et `osixia-atoll-agent` voyant tous les processus par un groupe dédié ; `/var` sur `root`, sans partition à lui | Coffre en `nodev,nosuid` | codé, partiel / partiel | 6.0.1 |
| R29 Accès à `/boot` restreint | `/efi` réservé à root (`umask=0077`) | — | codé / hors périmètre | 6.0.1 |
| R30, R34, R35 Comptes de service | Un compte par îlot et pour le portail, sans shell | Idem | fait / fait | 11.1, 9.4 |
| R31 Mots de passe robustes | Longueur fixée par la politique | Idem | fait / fait | 6.0.1 |
| R32 Sessions expirées | Verrouillage après inactivité | Idem | fait / fait | 11.1.3 |
| R33 Imputabilité des actions d’administration | Comptes des personnes sans mot de passe ni shell ni droits administrateur, aucune console de connexion, PAM des sessions qui refuse toute authentification, root sans mot de passe utilisable (`*`) ; actions sous le code administrateur et changements des règles imputés dans l’audit à la personne de la session et à la clé de sécurité de l’administrateur qui a servi, codé ; sur un poste géré, le MDM trace qui consulte le code, qui change après chaque usage, codé côté ordinateur, le MDM et le transport restant à faire ; avec le journal sécurisé, programmes lancés en root depuis une session notés avec l’identité de la personne (`auid`), codé ; limite : sans clé exigée ni MDM, le code partagé ne dit pas qui l’a tapé | Compte de la personne, souvent capable de passer root | codé, partiel sans clé ni MDM / risque accepté | 2, 2.1, 12.10, 13.2 |
| R36, R50 Umask, droits | `UMask=0077` pour `osixia-atoll-agent`, la session d’une personne et les fenêtres de démarrage et d’installation | `UMask=0077` pour `osixia-atoll-agent` ; la session suit le Linux de la personne | codé / fait | 6.0.1, `agent/deploy/osixia-atoll-agent.service` |
| R51 Secrets changés dès l’installation | Clés de `root`, data et du swap, serrures et clé de `root` tirées au hasard pour chaque poste à l’installation, jamais un mot de passe commun ni un volume préchiffré copié ; aucun compte avec un mot de passe par défaut | — | codé / hors périmètre | 6.0.1 |
| R37, R45 AppArmor | QEMU et `swtpm` confinés ; `osixia-atoll-agent`, `osixia-atoll-vault`, les tâches du démarrage et du système (mise sous scellés des disques et fermeture des exports comprises), la session, `osixia-atoll-ui`, le serveur de son des îlots, leurs relais du son et la visionneuse sous leur profil, en mode observation (voir PA-114 3.5.3) | Idem | partiel / partiel | 10, 11.1 |
| R52 Sockets protégées | Sockets libvirt en `0600`, socket de la passerelle à root puis au compte servi | Idem | fait / fait | 11.1, 7.1 |
| R53 à R55 Propriétaires, sticky bit, répertoires temporaires | La construction refuse un fichier sans propriétaire ou sans groupe, un dossier ouvert à tous en écriture sans sticky bit et un fichier ouvert à tous en écriture ; fichiers temporaires de la session d’une personne dans son dossier d’exécution, en mémoire ; dossier du compte remis à zéro à chaque démarrage | — | codé / hors périmètre | 2.1, 6.0.1 |
| R56, R57 setuid | Bit retiré à `passwd`, `chfn`, `chsh`, `gpasswd`, `chage`, `su`, `mount`, `umount`, `unix_chkpwd`, `fusermount3` et à l’assistant USB de SPICE ; gardé par le seul lanceur du bus système ; tout autre refusé à la construction | — | codé / hors périmètre | 6.0.1 |
| R58, R62, R63 Paquets et services minimaux | Composition fixée (`basePackages` en minbase et dépendances d’`osixia-atoll-station`), documentation retirée ; unités activées sur une liste de la construction, minuteurs d’`apt` et `e2scrub` masqués, libvirt sans réseau ni filtres par défaut, LLMNR et mDNS coupés, choix du démarrage suivant réservé à root | — | codé / hors périmètre | 6.0.1, 13.3 |
| R59, R60 Dépôts de confiance | Arbre OSTree signé | `InRelease` vérifié par `apt` | codé / fait | 13.3 |
| R61 Mises à jour régulières | Pilotées | Par la distribution, comme sans Atoll | codé / hors périmètre | 13.3 |
| R64 à R66 Privilèges et cloisonnement des services | `NoNewPrivileges`, `ProtectSystem=strict`, sVirt, seccomp, virtualisation imbriquée coupée | Idem | fait / fait | 11.1, `contracts/isletdomain/domain.go` |
| R68 Mots de passe stockés | Codes dérivés par Argon2id ou scellés dans le TPM | Idem | fait / fait | 6.0.1 |
| R71, R72 Journalisation | Journal local de l’agent, remonté au MDM quand le poste est géré (pas codé) | Idem | partiel / partiel | 13.2 |
| R73 auditd | Avec le journal sécurisé, désactivé par défaut : auditd et une liste courte de règles (comptes et authentification, configuration de `/etc`, clés des disques, modules, `ptrace`, programmes et montages de root depuis une session, heure), non verrouillées ; journal d’auditd non scellé, sa copie dans journald scellée et copiée au MDM ; root peut l’arrêter | — | codé, conforme par configuration / hors périmètre | 13.2 |
| R76, R77 Scellement de l’intégrité | UKI signée ; `/usr` vérifié fichier par fichier (composefs, fs-verity) ; `/etc` et `/var` non scellés | — | partiel / hors périmètre | 6.0.1, 13.3 |
| R78 à R80 Services réseau | L’ordinateur n’expose rien | L’ordinateur garde ses services | fait / hors périmètre | 11.6.3 |

## DAT-NT-011 v1.1 — sécurité de la virtualisation (26/09/2013)

`references/anssi/dat-nt-011-virtualisation-v1.1.pdf`. Toujours la note de référence de l’ANSSI sur ce sujet. Écartée : R9 (formation), hors produit.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R1 Politique de sécurité déclinée pour la virtualisation | ARCHITECTURE.md | Idem | fait / fait | — |
| R2 Veille des vulnérabilités | QEMU, libvirt et noyau de Debian, mis à jour par OSTree sur l’ISO, par `apt` en session ; veille non écrite | Idem | partiel / partiel | 13.2, 13.3 |
| R3 Surface d’attaque réduite | HPET coupé, pas de transfert de fichiers SPICE ni de virtiofs ; presse-papiers SPICE ouvert ; 3D désactivable (PA-114 3.6.4) | Idem | codé, à vérifier / risque accepté | 11.3, 11.7 |
| R4, R5 Architecture et matériel qui cloisonnent | IOMMU exigée, VM système | Sans IOMMU, l’ordinateur tient USB et réseau | fait / limite connue | 11.6, 2.1 |
| R6 Plan de reprise | Sauvegardes locales, retour arrière ; plan de reprise de l’organisation hors produit | Idem | partiel / partiel | 11.2.5 |
| R7, R8 Administration séparée | `osixia-atoll-agent` seul pilote ; rôles d’administration tenus par le MDM, hors du poste ; un seul mode administrateur local, sans code sur un poste qui n’en a pas, code et clé de sécurité quand la configuration les exige | Idem | lecture retenue / hors périmètre | 5, 12.10 (« Rôles d’administration ») |
| Produits qualifiés à préférer | Évaluation à mener, CSPN d’abord | Hors référentiel | cible / hors périmètre | 1 |

## PG-075 v1.2 — SI sensibles et Diffusion Restreinte (24/09/2021)

`references/anssi/pg-075-si-sensibles-dr-v1.2.pdf`. Lu pour la virtualisation, le poste multiniveau et l’installation (R35) seulement ; le reste vise l’architecture d’un SI.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| Hyperviseur de type 2 seulement avec accord ; R52− poste multiniveau seulement avec des mécanismes évalués | KVM sur un système complet, conçu pour PA-114 ; pas d’usage Diffusion Restreinte avant évaluation | Jamais pour un usage Diffusion Restreinte | cible / hors périmètre | 1, 6.1 |
| R35 Durcir matériels et logiciels ; origine et intégrité authentifiées avant l’installation | ISO signée par Osixia, empreinte publiée, vérifiée par l’opérateur avant de faire la clé ; rien ne la vérifie au premier démarrage (firmware en mode Setup) ; système de l’installation vérifié par dm-verity ; noyau et système durcis (6.0.1), pilotes des radios et des ports inutiles : voir « À trancher » | Paquets par l’`apt` de la distribution, dépôt signé | partiel / partiel | 6.0, 13.3 |

## PA-022 v3.0 — administration sécurisée (11/05/2021)

`references/anssi/pa-022-administration-securisee-v3.0.pdf`. Lu pour la virtualisation seulement ; le reste vise un SI d’administration.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R7, R9− Deux zones de confiance sur un même socle virtualisé ne sont pas cloisonnées par défaut (ex. îlot d’administration à côté d’un îlot Internet) | Atoll n’est pas évalué : une organisation qui le fait le fait sous sa propre homologation (ARCHITECTURE.md 1) | Jamais | risque accepté / hors périmètre | 1 |

PA-085 (protection des systèmes essentiels, 18/12/2020) porte le même avis ; il n’est pas copié dans `references/`.

## PA-054 v2 — nomadisme numérique (13/11/2023)

`references/anssi/pa-054-nomadisme-v2.pdf`.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R5 Poste nomade dédié à une personne identifiée, R5− cloisonnement en cas de partage | L’agent crée un compte par personne. Le poste peut être partagé ; l’organisation qui vise la Diffusion Restreinte n’inscrit qu’une personne (ARCHITECTURE.md 1). | Chaque personne utilise son propre compte Linux. Le poste peut être partagé. | conforme par configuration / hors périmètre | [2.1](architecture/installation.md#personnes-et-comptes), [attribution des comptes](agent/cmd/osixia-atoll-agent/person_account.go) |
| R8 Démarrage intègre | Voir PA-114 3.1.1 | — | partiel / hors périmètre | 6.0.1 |
| R9, R9+ Disque chiffré par TPM, carte à puce en renforcé | TPM, PCR 7 et politique signée du PCR 11, sans PIN ; intégrité de `root` et data, non codée (voir PA-114 3.3.1) ; pas de carte à puce | — | risque accepté, intégrité cible / hors périmètre | 6.0.1 |
| R10 Périphériques amovibles maîtrisés | VM USB, règles de périphériques | Seulement pendant la session Atoll | fait / partiel | 10.4, 11.6 |
| R11 Protection non modifiable | Politique imposée, « VPN requis » par îlot | root garde la main | fait / risque accepté | 8, 9, 2.1 |
| R11+ VPN automatique, non débrayable | Réseau privé de l’ordinateur imposé par sa configuration, monté dès le démarrage, sans sortie directe (voir PA-114 3.9.3) ; « VPN requis » par îlot ; VM pare-feu et VM VPN distinctes | — | codé, conforme par configuration / hors périmètre | 9 |
| R12, R14 Surface d’attaque et fonctions de sécurité de l’OS | Noyau et système durcis ; le reste, voir BP-028 ; Wi-Fi et Bluetooth coupés par la politique ; NFC, FireWire, modem 4G/5G intégré et lecteur de cartes mémoire coupés par « Matériel à couper » (`hardwareOff`), aucun par défaut, l’organisation qui vise la Diffusion Restreinte coupant ce qu’elle n’utilise pas ; un lecteur tenu par un contrôleur SD générique n’est pas coupé | — | partiel, matériel codé et conforme par configuration / hors périmètre | 6.0.1, 10 |
| R13 IPv6 coupé | IPv4 seul, sans pile IPv6 dans le noyau de l’ordinateur, sauf la VM réseau | IPv4 seul, sauf la VM réseau | codé / fait | 6.0.1, 11.6.3 |
| R15 Quarantaine des postes non à jour | Ancienneté suivie ; refus par le MDM non décrit | Idem | partiel / partiel | 13.3 |
| R16 Délai d’inactivité réduit | Délais par la politique | Idem | fait / fait | 11.1.3 |
| R17 VPN IPsec ou TLS | IKEv2 dans la VM VPN ; WireGuard hors de la recommandation | Idem | partiel / partiel | 9 |
| R18 Pare-feu local | VM pare-feu et barrière sur l’ordinateur | Pile de l’ordinateur hors session | fait / partiel | 11.6.3 |
| R19, R20− Pas de tunnel partagé | Profil réseau par îlot, Internet direct à côté d’un VPN permis par défaut ; l’organisation qui vise la Diffusion Restreinte ferme « Le reste d’Internet » de chacun de ses îlots et l’impose | Idem | conforme par configuration / hors périmètre | 9 |
| R21, R22 DNS et DHCP bornés | DNS imposé par îlot ; réseau reçu par DHCP borné ; serveurs VPN résolus par DNS hors tunnel (R21−) | Idem | partiel / partiel | 9, 11.6.3 |
| R23 Portails captifs bloqués | Permis par défaut dans une VM jetable ; l’organisation qui vise la Diffusion Restreinte les interdit et l’impose (`portalPages`) | Idem | conforme par configuration / hors périmètre | 9.4 |
| R24− Détection de l’environnement | Présence prouvée par la sonde | Idem | à vérifier / à vérifier | 9.2 |
| R26, R29 Authentification forte | Code de déverrouillage ; clé FIDO2 imposable par la politique | Idem | partiel / partiel | 6.0.1 |
| R27, R31 Poste authentifié, secrets dans un composant sûr | Identité du poste dans le TPM, non codée | Idem quand un TPM existe | cible / cible | 6.0.1 |
| R32 Autorités de certification strictes | Aucune autorité publique par défaut | Idem | à vérifier / à vérifier | 13.3 |
| R45 Produits avec un visa de l’ANSSI | Évaluation à mener | Hors référentiel | cible / hors périmètre | 1 |
| R46 Administration sécurisée | Voir PA-114 3.13 : rôles et authentification forte réglés, accès aux données des personnes partiel (3.13.5) | Idem | partiel / partiel | 12.10 |
| R48 Supervision de l’état du poste | Remontée au MDM ; attestation TPM à concevoir | Idem | partiel / partiel | 2.1 |
| R49, R50 Journaux centralisés | Journal d’audit remonté au MDM quand le poste est géré, pas codé | Idem | cible / cible | 13.2, 7.3 |

## Non lu

- PG-040, « Recommandations pour la mise en place de cloisonnement système » (2017), auquel PA-114 3.5.3 renvoie.
- La figure 1 de PA-114 (seuls sa légende et le texte qui la décrit).
- PA-085 en entier ; PG-075 et PA-022 hors de leurs passages sur la virtualisation.

## Sources

- [PA-114 v1.0](https://messervices.cyber.gouv.fr/documents-guides/anssi-fondamentaux-securisation-poste-multi-environnements-v1-0.pdf)
- [BP-028 v2.0](https://messervices.cyber.gouv.fr/documents-guides/fr_np_linux_configuration-v2.0.pdf)
- [DAT-NT-011 v1.1](https://messervices.cyber.gouv.fr/documents-guides/NP_Virtualisation_NoteTech_v1-1.pdf)
- [PG-075 v1.2](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-recommandations_architectures_systemes_information_sensibles_ou_diffusion_restreinte-v1.2.pdf)
- [PA-022 v3.0](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-admin_securisee_si_v3-0.pdf)
- [PA-054 v2](https://messervices.cyber.gouv.fr/documents-guides/guide_nomadisme_anssi_pa_054_v2.pdf)
- [PA-085](https://messervices.cyber.gouv.fr/documents-guides/guide_protection_des_systemes_essentiels.pdf)
