# Conformité aux guides de l’ANSSI

L’écart entre Osixia Atoll et les guides de l’ANSSI, exigence par exigence, pour notre ISO et pour la session ajoutée ; les guides sont dans `references/anssi/`.
Une décision s’écrit dans ARCHITECTURE.md ; ce document n’y fait que renvoyer (« Renvoi », section d’ARCHITECTURE.md ou fichier), jamais l’inverse, et un fait n’est écrit qu’à un endroit.

**Référentiel** : notre ISO vise PA-114 (ARCHITECTURE.md 1, « Référentiel visé ») ; la session ajoutée est hors référentiel, son Linux et son compte restant ceux de la personne (2.1). PA-114 admet sur un même poste des environnements de sensibilités différentes, Diffusion Restreinte comprise, après évaluation du produit : les avis plus anciens de PG-075, PA-022 et PA-085 (plusieurs VM sur un même système ne séparent pas deux sensibilités, sauf produit évalué) se lisent à sa lumière.

**Chaîne renforcée** : les lignes « Notre ISO » sur le démarrage, le chiffrement de `root` et data et le TPM supposent la chaîne renforcée (TPM2, firmware qui accepte les clés du produit). Sans elle, l’ISO s’installe sans Secure Boot, `root` et data en clair, le coffre restant le même (risque accepté, 2.1 « Chaîne renforcée ») ; un fichier d’organisation peut l’exiger.

**Statuts** : fait (codé et essayé) ; codé (écrit et codé, pas encore essayé sur une ISO construite ou sur la machine) ; cible (écrit dans l’architecture, pas codé) ; partiel ; risque accepté et limite connue (écrits dans l’architecture) ; écart à trancher (voir « À trancher ») ; hors périmètre ; à vérifier. Une case « ISO / session » donne le statut de chaque mode.

## À trancher

Un point par ligne, à discuter avec le responsable du projet ; la décision prise va dans ARCHITECTURE.md et la ligne sort d’ici.

- Chiffrement authentifié (LUKS2 `--integrity`) : l’absence d’authentification est constatée (6.0.1), pas écrite comme risque accepté : PA-114 3.3.1 ; PA-054 R9.
- Durcissement du noyau et du système de l’ISO : sysctl (BP-028 R9, R11 à R14), atténuations Spectre, `iommu=force`, IPv6 coupé au noyau, éditeur de systemd-boot ; liste de durcissement à écrire : PA-114 3.5.1, 3.5.4, 3.5.5, 3.5.6 ; BP-028 R5, R7 à R9, R11 à R14, R28, R33, R38 à R44, R56, R57 ; PA-054 R12, R14 ; PG-075 R35.
- Verrou général des modules après le démarrage (`modules_disabled`, déjà posé dans les VM système par `vminit`), `osixia-atoll-agent` chargeant des modules à la demande ; PA-114 3.2.3 ; BP-028 R10. Choix proposé : risque accepté tout de suite, puis verrou après le relevé sur la machine des modules chargés au fil d’une journée d’usage.
- Profils AppArmor de `osixia-atoll-agent` et `osixia-atoll-ui` : PA-114 3.5.3 ; BP-028 R37, R45.
- Journal protégé, dans un domaine dédié ou signé : PA-114 3.11.1, 3.11.2 ; BP-028 R73, R76, R77.
- Journal du texte copié et des liens : PA-114 3.11.3, 3.18.5.
- Heure par NTS : PA-114 3.10.1.
- Démarrage sécurisé des îlots Linux : PA-114 3.14.1.
- Identité séparée de QEMU pour le PipeWire de l’îlot : PA-114 3.6.3.
- Partage du poste entre comptes distincts, au regard de l’hypothèse mono-utilisateur de PA-114 §1 et du cloisonnement de PA-054 R5− : PA-114 1 ; PA-054 R5.
- Texte copié et liens entre îlots, le guide n’admettant que des fichiers ; séparation par archipels plutôt que par couple d’îlots et par sens (11.7), écrite sans être déclarée comme écart à PA-114 : PA-114 3.18.1, 3.18.2.
- Micro et sortie son partagés par plusieurs îlots en même temps ; démonstration de l’usage alterné sans fuite : PA-114 3.8.1, 3.8.2.
- Clé USB écrite par un îlot lisible ailleurs : PA-114 3.8.3.
- VPN de l’ordinateur imposé par défaut, et portail captif quand une organisation gère le poste : PA-114 3.9.3 ; PA-054 R11+, R23.
- Tunnel partagé (« avec ou sans Internet direct à côté », 9.1), sans risque accepté écrit : PA-054 R20−.
- Délai de correctif annoncé, maintien en condition de sécurité : PA-114 4.6.1, 4.6.2.
- Rôles d’administration séparés, conformes à PA-022, authentification forte du mode administrateur : PA-114 3.13.1 à 3.13.4, 3.13.6, 3.13.7 ; DAT-NT-011 R7, R8 ; PA-054 R46.
- Réglages de la personne dans un domaine dédié : PA-114 3.17.2.
- Îlot d’administration à côté d’un îlot Internet avant évaluation : ARCHITECTURE.md 1 ne limite que la Diffusion Restreinte : PA-022 R9−.

## PA-114 v1.0 — poste de travail multi-environnements (16/01/2026)

`references/anssi/pa-114-poste-multi-environnements-v1.0.pdf`. Dans le guide, « socle » désigne l’ordinateur avec `osixia-atoll-agent` et `osixia-atoll-ui`, « domaine utilisateur » un îlot, « domaine support » une VM système ou un processus confiné. La session ajoutée, où le socle n’est pas maîtrisé, est hors de son champ : ses cases « hors périmètre » ne valent pas conformité.

### Fonctions de sécurité (chapitre 3)

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| 3.1.1 Démarrage intègre, sans retour arrière | Secure Boot aux clés du produit, UKI signée à ligne de commande figée, TPM lié au PCR 7 et à une politique signée du PCR 11 ; liste dbx livrée avec chaque version et écrite par `osixia-atoll-agent` pour refuser une ancienne UKI : codée, avec refus d’une liste qui révoque l’UKI démarrée | Démarrage du Linux de la personne | codé / hors périmètre | 6.0.1, 6.3 |
| 3.1.2 Firmware non modifiable par l’utilisateur | Mot de passe du firmware gardé par qui l’administre, posé à la préparation par les organisations, recommandé ailleurs ; rien ne le vérifie | — | partiel / hors périmètre | 6.0.1, 11.1.3 |
| 3.2.1 Exécutables inaltérables, même par root | `/usr` monté par composefs signé, chaque fichier vérifié par fs-verity ; `/etc` et `/var` restent modifiables | — | partiel / hors périmètre | 6.0.1, 13.3 |
| 3.2.2 Noyau intègre en mémoire (Lockdown) | `lockdown=confidentiality` dans la ligne de commande signée de chaque UKI, Secure Boot ou non | — | codé / hors périmètre | 6.0.1 |
| 3.2.3 Code noyau signé | Lockdown refuse tout module non signé par Debian ; `blockedModules` interdit des modules ; root peut charger tout module signé, faute de verrou général | — | partiel / hors périmètre | 6.0.1, 10, 11.6.1 |
| 3.3.1 Toutes les données chiffrées et authentifiées | LUKS2 pour `root`, data et les coffres, swap chiffré à clé aléatoire, sans authentification (`vault.go`, `osixia-atoll-install/disk.go`) | Swap à l’administrateur du Linux | écart à trancher / écart à trancher | 6.0.1, 2.1 |
| 3.3.2 ESP sans secret | Binaires signés et `loader.conf` ; une graine aléatoire de systemd-boot peut y être écrite | — | à vérifier / hors périmètre | 6.0.1 |
| 3.3.3 Composant matériel pour les secrets | TPM pour `root` (data par une clé gardée dans `root`), PIN du coffre, code administrateur et autorisation « lockout » ; certificat IKEv2 hors TPM (strongSwan signe) ; identité MDM dans le TPM non codée | Pas de PIN : coffre par code long (Argon2id) ou clé FIDO2 ; TPM pour le compteur d’essais | partiel / partiel | 6.0.1, 9, 12.10 |
| 3.3.4 Données d’un îlot chiffrées par un facteur de l’utilisateur | Coffre obligatoire par personne ; restent hors coffre le dossier du compte (chiffré par data) et la copie des réglages d’écran ; une session compromise peut sortir des disques du coffre | Idem | partiel / partiel | [2.1](architecture/installation.md#le-coffre) |
| 3.3.5 Algorithmes conformes au RGS | AES-XTS, Argon2id, AES-GCM, ML-KEM-768 + X25519, Ed25519, WireGuard (ChaCha20-Poly1305, Curve25519), PBKDF2 des images d’export ; aucune analyse RGS | Idem | à vérifier / à vérifier | 6.0.1, 6.3 |
| 3.4.1 Mémoire des îlots protégée du socle, même root | QEMU sous une identité propre à l’îlot ; ni `ptrace` ni `/proc/<pid>/mem` pour personne (Yama 3), mémoire du noyau illisible (Lockdown) ; root peut encore la faire copier par libvirt, sans VM confidentielles | Compte de la personne et root dans la confiance | risque accepté / risque accepté | 11.1, 2.1 |
| 3.4.2 Chiffrement de la RAM | Lu et montré, pas exigé | — | risque accepté / hors périmètre | 11.1.3 |
| 3.5.1, 3.5.4 Socle durci et minimal | Pas de getty ni de shell de débogage, `rd.shell=0`, SysRq coupé, sockets libvirt en `0600`, VM système durcies par `vminit` ; pas de liste de durcissement écrite | — | partiel / hors périmètre | 2.1, 6.0.1, 11.1, 11.6 |
| 3.5.2 Secrets effacés de la mémoire au plus tôt | Clé du coffre effacée au verrouillage, derrière une option de développement ; copies du texte non garanties effacées | Idem | partiel / partiel | 11.1.3, 11.7 |
| 3.5.3 Contrôle d’accès obligatoire | AppArmor pour QEMU et `swtpm` (paquet `apparmor` exigé par `osixia-atoll-agent`) ; relais confinés par systemd ; rien pour `osixia-atoll-agent` ni `osixia-atoll-ui` | Idem | partiel / partiel | 11.1, 11.7 |
| 3.5.5 Noyau durci | Noyau Debian standard | — | écart à trancher / hors périmètre | — |
| 3.5.6 Atténuations micro-architecturales | Rien d’écrit | — | écart à trancher / hors périmètre | — |
| 3.6.1 Un VMM par îlot | Un QEMU par îlot | Idem | fait / fait | 11.1 |
| 3.6.2 Périphérique émulé propre à l’îlot | Oui, sauf le rendu 3D commun | Idem | risque accepté / risque accepté | 11.1, 11.3 |
| 3.6.3 VMM et émulateurs chacun dans son domaine | QEMU confiné par îlot ; `swtpm` sous l’identité de l’îlot avec son profil ; PipeWire sous la même identité ; rendu 3D dans un processus distinct exigé, pas codé | Idem | partiel / partiel | 11.1, 11.3, 10.1 |
| 3.6.4 Surface minimale | XML écrit par Atoll ; la 3D élargit la surface | Idem | risque accepté / risque accepté | 11.3 |
| 3.7.1 Passage PCI sûr | Seulement vers les VM système, groupe IOMMU entier vérifié ; qualification par modèle à faire | IOMMU non garantie : l’ordinateur garde alors USB et réseau | partiel / partiel | 11.6 |
| 3.8.1 Périphérique jamais à deux îlots en même temps | USB et caméra à un îlot ; micro et son partagés | Idem | écart à trancher / écart à trancher | 10.1, 10.4 |
| 3.8.2 Usage alterné sans fuite, démontré | Périphérique retiré du premier îlot avant d’aller à un autre, clés reprises au verrouillage ; pas de démonstration | Idem | écart à trancher / écart à trancher | 10.4, 11.6.1 |
| 3.8.3 Stockage lisible seulement par l’îlot qui l’a écrit | Une clé passe d’un îlot à l’autre | Idem | écart à trancher / écart à trancher | 10.4, 11.6.1 |
| 3.8.4 Stockage amovible sans rupture d’isolation | Clés montées et lues par la VM USB ; démonstration à rédiger | L’ordinateur monte la clé, lecture bornée | partiel / partiel | 11.6.1 |
| 3.9.1 Réseau du socle hors de la main de l’utilisateur | Wi-Fi au choix (admis) ; VPN et portail à la main de la personne si la politique le permet | L’ordinateur garde sa pile hors session | partiel / hors périmètre | 9, 9.4 |
| 3.9.2 Flux selon les règles de chaque îlot | Profils par îlot, « VPN requis » | Idem pendant la session | fait / partiel | 9 |
| 3.9.3 Socle dans un VPN non débrayable | Option, pas par défaut | — | écart à trancher / hors périmètre | 9 |
| 3.9.4 DHCP minimal | La VM réseau fait le DHCP ; `osixia-atoll-agent` borne le réseau reçu (plage privée de 65 536 adresses au plus), les DNS et les serveurs d’heure ; liste minimale des options non fixée | — | partiel / hors périmètre | 11.6.3 |
| 3.9.5, 3.9.6 Pas de réseau entre îlots ni avec le socle | Un lien par îlot vers la VM pare-feu ; canal de l’agent invité hors IP | Idem pendant la session Atoll ; hors session, îlots sans réseau | fait / partiel | 9, 7.1, 11.6.3, 11.6.5 |
| 3.9.7 Pas d’usurpation sur le réseau virtuel | Lien propre à chaque îlot, adresse source vérifiée par la VM pare-feu | Idem | fait / partiel | 11.6.3 |
| 3.9.8 Réseau des îlots seulement par le socle | Aucune carte réseau donnée à un îlot | Idem | fait / fait | 9 |
| 3.9.9 Pas d’usurpation vers l’extérieur | Traduction d’adresses par la VM pare-feu et la VM réseau | Par l’ordinateur quand il garde ses cartes | codé / codé | 11.6.3 |
| 3.9.10 Tout filtrer, socle compris | Ordinateur derrière la VM pare-feu, exceptions bornées | L’ordinateur garde sa pile | partiel / partiel | 9, 11.6.3 |
| 3.10.1 Heure intègre (NTS) | NTP en clair par systemd-timesyncd ; une heure fausse admise côté VPN comme une panne | — | écart à trancher / hors périmètre | 11.6.3 |
| 3.10.2 Même heure pour le socle et les VM système | Horloge de l’hôte (`sysvm.ClockXML`, `utc`), pas de NTP dans les VM système | Idem | à vérifier / à vérifier | 11.6 |
| 3.11.1, 3.11.2 Journaux dans un domaine dédié, intègres | Journal local de `osixia-atoll-agent`, copie remontée au MDM quand le poste est géré (pas codée) ; rien ne protège le journal local | Idem | écart à trancher / écart à trancher | 13.2 |
| 3.11.3 Contenu minimal des journaux | Politique, autorisations, opérations sensibles, envois de fichiers, portail captif, mode administrateur, TPM, secrets donnés à la VM réseau ; manquent les essais du code de déverrouillage, le texte copié et les liens, les tunnels VPN et l’échec d’une mise à jour | Idem | partiel / partiel | 13.2, 9.4, 11.6.3, 11.7, 12.10 |
| 3.11.4 Aucun secret dans les journaux | Jamais mots de passe, clés ni codes | Idem | fait / fait | 13.2, 6.0 |
| 3.11.5 Journaux des îlots gardés dans l’îlot | Rien des invités n’est journalisé comme preuve | Idem | fait / fait | 13.2 |
| 3.12.1 Mise à jour atomique avec repli | Second déploiement OSTree, déploiement et UKI précédents gardés | Mises à jour de la distribution, sans Atoll | codé / hors périmètre | 13.3 |
| 3.12.2 Échec journalisé | États explicites ; journalisation de l’échec non écrite | Idem | partiel / partiel | 13.3 |
| 3.12.3 Mises à jour signées et vérifiées | Arbre OSTree, UKI et manifeste signés, vérifiés par le poste ; sans chaîne renforcée, rien ne vérifie l’UKI au démarrage | Signatures APT | codé / partiel | 13.2, 13.3 |
| 3.13.1 à 3.13.4 Rôles séparés, chacun dans son domaine | Un seul mode administrateur dans `osixia-atoll-ui` | Idem | écart à trancher / écart à trancher | 12.10, 11.4 |
| 3.13.5 Pas d’accès aux données des personnes | Le mode administrateur ne donne pas de terminal sur l’hôte. L’export des données d’une autre personne reste possible sous les conditions de la section 8.6 | Idem | partiel / partiel | 8.6, 11.4, 12.10 |
| 3.13.6 Rôles conformes à PA-022 | Rien d’écrit | Idem | écart à trancher / écart à trancher | 12.10 |
| 3.13.7 Authentification forte de l’administration | Code administrateur seul ; sans code administrateur, la session ouverte a les fonctions réservées (limite écrite) | Idem | écart à trancher / écart à trancher | 12.10 |
| 3.14.1 Démarrage sécurisé de chaque îlot | Windows avec Secure Boot ; Linux sans ; menu UEFI non verrouillé ; non écrit | Idem | écart à trancher / écart à trancher | 11.1, `contracts/isletdomain/domain.go` |
| 3.14.2, 3.14.3 vTPM par îlot, cloisonné | `swtpm` par îlot, Linux comme Windows (`tpm-tis` pour l’ARM64 émulé), sous l’identité de l’îlot, confiné par son profil | Idem | codé / codé | 11.1, 11.2.2 |
| 3.15.1 Authentification avant tout accès aux îlots | Coffre obligatoire, ouvert par le code de déverrouillage | Ouverture de session Linux en plus | codé / codé | [2.1](architecture/installation.md#le-coffre), 6.0.1 |
| 3.15.2 Authentification forte | Un facteur ; clé FIDO2 possible, imposable par la politique | Idem | partiel / partiel | 6.0.1 |
| 3.16.1 Savoir avec quel îlot on interagit | Barre dessinée par l’hôte | Idem | fait / fait | 10.7 |
| 3.17.1 Options de l’utilisateur sans effet sur la sécurité | Bornées par la politique, décidées par `osixia-atoll-agent` ; VPN « au choix » | Idem | partiel / partiel | 8, 9 |
| 3.17.2 Options dans un domaine dédié | Dans `osixia-atoll-ui` | Idem | écart à trancher / écart à trancher | — |
| 3.18.1 Seuls des fichiers entre îlots | Texte copié et liens web aussi | Idem | écart à trancher / écart à trancher | 11.7 |
| 3.18.2 À sens unique, par couple d’îlots | Poussé par la source ; séparation par archipels, exclusions par îlot pour l’envoi et la réception | Idem | écart à trancher / écart à trancher | 11.7 |
| 3.18.3 Désignation dans l’îlot source | « Envoyer vers » | Idem | fait / fait | 11.7 |
| 3.18.4 Acceptation dans un domaine support | Barre de l’hôte, décision de `osixia-atoll-agent`, dans le socle | Idem | partiel / partiel | 11.7 |
| 3.18.5 Chaque envoi journalisé | Source, destination, nombres, tailles, issue, refus compris avec leur raison, chemin, taille et empreinte SHA-256 de chaque fichier (`file_send.go`) ; journal local | Idem | partiel / partiel | 11.7 |
| 3.18.6, 3.18.7 Analyse confinée, une instance par envoi | « Rendre sûr » dans une VM jetable ; relais sans droits | Idem | cible / cible | 11.7 |

### Recommandations non fonctionnelles (chapitre 4)

| Exigence | Notre ISO | Statut | Renvoi |
| --- | --- | --- | --- |
| 1 Poste mono-utilisateur (hypothèse) | Le poste peut être partagé. Chaque personne a son propre compte Linux. | écart à trancher | [2.1](architecture/installation.md#personnes-et-comptes), 6.1 |
| 4.1.1 Socle au niveau du domaine le plus sensible | Le socle porte `osixia-atoll-ui` et une pile graphique complète | à vérifier | — |
| 4.2.1 Architecture, surface d’attaque, modèle d’attaquant | ARCHITECTURE.md ; pas de modèle d’attaquant formel | partiel | — |
| 4.2.2 SBOM avec chaque mise à jour | [Inventaire CycloneDX](README.md#paquets-debian) dans chaque paquet Debian de publication. Les paquets de Debian du système (noyau, QEMU…) n’en ont pas ; inventaire du système à construire | partiel | 13.2, 13.3 |
| 4.3.1 Effacement sécurisé | Remise et réinstallation décrites ; pas de procédure de fin de vie | partiel | 6.0, 6.0.1 |
| 4.4.1 Fonctions testables par un évaluateur | Scénarios d’acceptation | partiel | 15 |
| 4.5.1 Défense en profondeur | VM système, relais confinés, `osixia-atoll-agent` seul décideur | fait | 4, 11.6 |
| 4.6.1 Maintien en condition opérationnelle et de sécurité | Rien d’écrit | écart à trancher | — |
| 4.6.2 Délai de correctif annoncé | Rien d’écrit | écart à trancher | — |
| 4.6.3 Aucune vulnérabilité publique restante | Mises à jour pilotées ; un report long peut la laisser | partiel | 13.3 |

## BP-028 v2.0 — configuration d’un système GNU/Linux (03/10/2022)

`references/anssi/bp-028-configuration-linux-v2.0.pdf`. En session ajoutée, le Linux est celui de la personne : ce guide y est hors périmètre, sauf les lignes qui portent sur Atoll lui-même. Écartées : R46 à R49 (SELinux, Debian utilisant AppArmor), R15 à R27 (options de compilation du noyau, noyau Debian), R51 (niveau renforcé), R67, R69, R70, R74, R75 (services serveur, messagerie, authentification distante).

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R1, R2 Matériel et UEFI configurés | Qualification par modèle | — | cible / hors périmètre | 6.0.1 |
| R3, R4 Secure Boot, clés remplacées | Clés du produit seules, sans Microsoft, enrôlées à l’installation | — | codé / hors périmètre | 6.0.1 |
| R5 Mot de passe du chargeur | UKI figée ; éditeur de systemd-boot non coupé (`loader.conf` : `timeout 0`) ; mot de passe du firmware gardé par qui l’administre | — | écart à trancher / hors périmètre | 6.0.1 |
| R6 Ligne de commande et initramfs protégés | UKI signée, `rd.shell=0 rd.emergency=reboot` | — | codé / hors périmètre | 6.0.1 |
| R7 IOMMU | Exigée et vérifiée à l’installation ; pas d’`iommu=force` | Sans IOMMU, l’ordinateur garde USB et réseau | partiel / limite connue | 2.1, 11.6 |
| R8, R9, R11 Options mémoire et noyau, Yama | SysRq coupé ; le reste rien d’écrit | — | écart à trancher / hors périmètre | 6.0.1 |
| R10 Chargement des modules désactivé | Modules interdits par l’administrateur (`blockedModules`), pilotes USB de l’hôte écartés dès le démarrage, appels de chargement interdits à `osixia-atoll-agent` ; verrou général dans les VM système seulement | — | partiel / hors périmètre | 10, 11.6.2 |
| R12, R13 Réseau IPv4, IPv6 coupé | Derrière la VM pare-feu, IPv6 coupé ; `ip_forward=1` sur l’hôte pour la sortie de la VM pare-feu ; pas d’`ipv6.disable=1` ni de liste de sysctl | Idem pendant la session | partiel / partiel | 11.6.3 |
| R14 Sysctl des systèmes de fichiers | Rien d’écrit | — | écart à trancher / hors périmètre | — |
| R28 Partitionnement et options de montage | data et `/efi` en `nodev,nosuid,noexec`, coffre en `nodev,nosuid`, `/usr` en lecture seule ; pas de `/tmp` ni de `/var` séparés | Coffre en `nodev,nosuid` | partiel / partiel | 6.0.1 |
| R29 Accès à `/boot` restreint | `/efi` réservé à root (`umask=0077`) | — | codé / hors périmètre | 6.0.1 |
| R30, R34, R35 Comptes de service | Un compte par îlot et pour le portail, sans shell | Idem | fait / fait | 11.1, 9.4 |
| R31 Mots de passe robustes | Longueur fixée par la politique | Idem | fait / fait | 6.0.1 |
| R32 Sessions expirées | Verrouillage après inactivité | Idem | fait / fait | 11.1.3 |
| R33, R38 à R44 Imputabilité, sudo | Comptes des personnes sans mot de passe ni shell ni droits administrateur, aucune console de connexion, PAM des sessions qui refuse toute authentification, pas de sudo, root sans mot de passe utilisable (`*`) ; pas d’imputabilité des actions root | Compte de la personne, souvent capable de passer root | partiel / risque accepté | 2, 2.1 |
| R36, R50 Umask, droits | `UMask=0077` pour `osixia-atoll-agent` | Idem | fait / fait | `agent/deploy/osixia-atoll-agent.service` |
| R37, R45 AppArmor | QEMU et `swtpm` confinés ; rien pour `osixia-atoll-agent` ni `osixia-atoll-ui` | Idem | partiel / partiel | 11.1 |
| R52 Sockets protégées | Sockets libvirt en `0600`, socket de la passerelle à root puis au compte servi | Idem | fait / fait | 11.1, 7.1 |
| R53 à R55 Répertoires temporaires | Dossier du compte remis à zéro à chaque démarrage ; pas de liste | — | à vérifier / hors périmètre | 2.1 |
| R56, R57 setuid | Pas d’inventaire | — | écart à trancher / hors périmètre | — |
| R58, R62, R63 Paquets et services minimaux | Composition fixée (`basePackages` en minbase et dépendances d’`osixia-atoll-station`), documentation retirée ; pas de revue des services actifs | — | partiel / hors périmètre | 13.3 |
| R59, R60 Dépôts de confiance | Arbre OSTree signé | `InRelease` vérifié par `apt` | codé / fait | 13.3 |
| R61 Mises à jour régulières | Pilotées | Par la distribution, comme sans Atoll | codé / hors périmètre | 13.3 |
| R64 à R66 Privilèges et cloisonnement des services | `NoNewPrivileges`, `ProtectSystem=strict`, sVirt, seccomp, virtualisation imbriquée coupée | Idem | fait / fait | 11.1, `contracts/isletdomain/domain.go` |
| R68 Mots de passe stockés | Codes dérivés par Argon2id ou scellés dans le TPM | Idem | fait / fait | 6.0.1 |
| R71, R72 Journalisation | Journal local de l’agent, remonté au MDM quand le poste est géré (pas codé) | Idem | partiel / partiel | 13.2 |
| R73 auditd | Non prévu | — | écart à trancher / hors périmètre | — |
| R76, R77 Scellement de l’intégrité | UKI signée ; `/usr` vérifié fichier par fichier (composefs, fs-verity) ; `/etc` et `/var` non scellés | — | partiel / hors périmètre | 6.0.1, 13.3 |
| R78 à R80 Services réseau | L’ordinateur n’expose rien | L’ordinateur garde ses services | fait / hors périmètre | 11.6.3 |

## DAT-NT-011 v1.1 — sécurité de la virtualisation (26/09/2013)

`references/anssi/dat-nt-011-virtualisation-v1.1.pdf`. Toujours la note de référence de l’ANSSI sur ce sujet. Écartée : R9 (formation), hors produit.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R1 Politique de sécurité déclinée pour la virtualisation | ARCHITECTURE.md | Idem | fait / fait | — |
| R2 Veille des vulnérabilités | QEMU, libvirt et noyau de Debian, mis à jour par OSTree sur l’ISO, par `apt` en session ; veille non écrite | Idem | partiel / partiel | 13.2, 13.3 |
| R3 Surface d’attaque réduite | HPET coupé, pas de transfert de fichiers SPICE ni de virtiofs ; presse-papiers SPICE ouvert ; la 3D reste | Idem | risque accepté / risque accepté | 11.3, 11.7 |
| R4, R5 Architecture et matériel qui cloisonnent | IOMMU exigée, VM système | Sans IOMMU, l’ordinateur tient USB et réseau | fait / limite connue | 11.6, 2.1 |
| R6 Plan de reprise | Sauvegardes locales, retour arrière ; plan de reprise de l’organisation hors produit | Idem | partiel / partiel | 11.2.5 |
| R7, R8 Administration séparée | `osixia-atoll-agent` seul pilote ; un seul mode administrateur, sans code sur un poste qui n’en a pas | Idem | écart à trancher / écart à trancher | 5, 12.10 |
| Produits qualifiés à préférer | Évaluation à mener, CSPN d’abord | Hors référentiel | cible / hors périmètre | 1 |

## PG-075 v1.2 — SI sensibles et Diffusion Restreinte (24/09/2021)

`references/anssi/pg-075-si-sensibles-dr-v1.2.pdf`. Lu pour la virtualisation, le poste multiniveau et l’installation (R35) seulement ; le reste vise l’architecture d’un SI.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| Hyperviseur de type 2 seulement avec accord ; R52− poste multiniveau seulement avec des mécanismes évalués | KVM sur un système complet, conçu pour PA-114 ; pas d’usage Diffusion Restreinte avant évaluation | Jamais pour un usage Diffusion Restreinte | cible / hors périmètre | 1, 6.1 |
| R35 Durcir matériels et logiciels ; origine et intégrité authentifiées avant l’installation | ISO signée par Osixia, empreinte publiée, vérifiée par l’opérateur avant de faire la clé ; rien ne la vérifie au premier démarrage (firmware en mode Setup) ; système de l’installation vérifié par dm-verity ; durcissement : voir « À trancher » | Paquets par l’`apt` de la distribution, dépôt signé | partiel / partiel | 6.0, 13.3 |

## PA-022 v3.0 — administration sécurisée (11/05/2021)

`references/anssi/pa-022-administration-securisee-v3.0.pdf`. Lu pour la virtualisation seulement ; le reste vise un SI d’administration.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R7, R9− Deux zones de confiance sur un même socle virtualisé ne sont pas cloisonnées par défaut (ex. îlot d’administration à côté d’un îlot Internet) | Admis par PA-114 après évaluation ; ARCHITECTURE.md 1 ne limite que la Diffusion Restreinte | Jamais | écart à trancher / hors périmètre | 1 |

PA-085 (protection des systèmes essentiels, 18/12/2020) porte le même avis ; il n’est pas copié dans `references/`.

## PA-054 v2 — nomadisme numérique (13/11/2023)

`references/anssi/pa-054-nomadisme-v2.pdf`.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R5 Poste nomade dédié à une personne identifiée, R5− cloisonnement en cas de partage | L’agent crée un compte par personne. Le poste peut être partagé. | Chaque personne utilise son propre compte Linux. Le poste peut être partagé. | écart à trancher / écart à trancher | [2.1](architecture/installation.md#personnes-et-comptes), [attribution des comptes](agent/cmd/osixia-atoll-agent/person_account.go) |
| R8 Démarrage intègre | Voir PA-114 3.1.1 | — | partiel / hors périmètre | 6.0.1 |
| R9, R9+ Disque chiffré par TPM, carte à puce en renforcé | TPM, PCR 7 et politique signée du PCR 11, sans PIN ni intégrité ; pas de carte à puce | — | risque accepté / hors périmètre | 6.0.1 |
| R10 Périphériques amovibles maîtrisés | VM USB, règles de périphériques | Seulement pendant la session Atoll | fait / partiel | 10.4, 11.6 |
| R11 Protection non modifiable | Politique imposée, « VPN requis » par îlot | root garde la main | fait / risque accepté | 8, 9, 2.1 |
| R11+ VPN automatique, non débrayable | Option, pas par défaut ; VM pare-feu et VM VPN distinctes | — | écart à trancher / hors périmètre | 9 |
| R12, R14 Surface d’attaque et fonctions de sécurité de l’OS | Voir BP-028 | — | écart à trancher / hors périmètre | — |
| R13 IPv6 coupé | IPv4 seul, sauf la VM réseau | Idem | fait / fait | 11.6.3 |
| R15 Quarantaine des postes non à jour | Ancienneté suivie ; refus par le MDM non décrit | Idem | partiel / partiel | 13.3 |
| R16 Délai d’inactivité réduit | Délais par la politique | Idem | fait / fait | 11.1.3 |
| R17 VPN IPsec ou TLS | IKEv2 dans la VM VPN ; WireGuard hors de la recommandation | Idem | partiel / partiel | 9 |
| R18 Pare-feu local | VM pare-feu et barrière sur l’ordinateur | Pile de l’ordinateur hors session | fait / partiel | 11.6.3 |
| R19, R20− Pas de tunnel partagé | Profil réseau par îlot, Internet direct à côté d’un VPN permis par la politique | Idem | écart à trancher / écart à trancher | 9, 9.1 |
| R21, R22 DNS et DHCP bornés | DNS imposé par îlot ; réseau reçu par DHCP borné ; serveurs VPN résolus par DNS hors tunnel (R21−) | Idem | partiel / partiel | 9, 11.6.3 |
| R23 Portails captifs bloqués | Permis par défaut dans une VM jetable, interdits par `portalPages` | Idem | écart à trancher / écart à trancher | 9.4 |
| R24− Détection de l’environnement | Présence prouvée par la sonde | Idem | à vérifier / à vérifier | 9.2 |
| R26, R29 Authentification forte | Code de déverrouillage ; clé FIDO2 imposable par la politique | Idem | partiel / partiel | 6.0.1 |
| R27, R31 Poste authentifié, secrets dans un composant sûr | Identité du poste dans le TPM, non codée | Idem quand un TPM existe | cible / cible | 6.0.1 |
| R32 Autorités de certification strictes | Aucune autorité publique par défaut | Idem | à vérifier / à vérifier | 13.3 |
| R45 Produits avec un visa de l’ANSSI | Évaluation à mener | Hors référentiel | cible / hors périmètre | 1 |
| R46 Administration sécurisée | Voir PA-114 3.13 | Idem | écart à trancher / écart à trancher | 12.10 |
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
