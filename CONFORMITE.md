# Conformité aux guides de l’ANSSI

L’écart entre Osixia Atoll et les guides de l’ANSSI, exigence par exigence, pour notre ISO et pour la session ajoutée ; les guides sont dans `references/anssi/`.
Une décision s’écrit dans ARCHITECTURE.md ; ce document n’y fait que renvoyer (« Renvoi », section d’ARCHITECTURE.md ou fichier), jamais l’inverse, et un fait n’est écrit qu’à un endroit.

**Référentiel** : notre ISO vise PA-114 (ARCHITECTURE.md 1, « Référentiel visé ») ; la session ajoutée est hors référentiel, son Linux et son compte restant ceux de la personne (2.1). PA-114 admet sur un même poste des environnements de sensibilités différentes, Diffusion Restreinte comprise, après évaluation du produit : les avis plus anciens de PG-075, PA-022 et PA-085 (plusieurs VM sur un même système ne séparent pas deux sensibilités, sauf produit évalué) se lisent à sa lumière.

**Statuts** : fait ; cible (écrit dans ARCHITECTURE.md, pas construit ; l’ISO n’existe pas encore) ; partiel ; risque accepté et limite connue (écrits dans ARCHITECTURE.md) ; écart à trancher (voir « À trancher ») ; hors périmètre ; à vérifier. Une case « ISO / session » donne le statut de chaque mode.

## À trancher

Un point par ligne, à discuter avec le responsable du projet ; la décision prise va dans ARCHITECTURE.md et la ligne sort d’ici.

- Chiffrement authentifié (LUKS2 `--integrity`), aujourd’hui risque accepté (6.0.1) : PA-114 3.3.1.
- Durcissement du noyau et du système de l’ISO : Lockdown, Yama et `ptrace_scope`, options de l’UKI et sysctl, options de montage, root verrouillé et pas de sudo, atténuations Spectre : PA-114 3.2.2, 3.4.1, 3.5.1, 3.5.5, 3.5.6 ; BP-028 R8 à R14, R28, R33, R38 à R44.
- Verrou général des modules après le démarrage (`modules_disabled`), `osixia-atoll-agent` chargeant des modules à la demande : BP-028 R10 ; PA-114 3.2.3.
- Profils AppArmor de `osixia-atoll-agent` et `osixia-atoll-ui` : PA-114 3.5.3 ; BP-028 R37, R45.
- Journal protégé, dans un domaine dédié ou signé : PA-114 3.11.1, 3.11.2 ; BP-028 R73, R76, R77.
- Journal des envois entre îlots (nom, empreinte, heure, sens, refus) : PA-114 3.18.5.
- Heure par NTS : PA-114 3.10.1.
- Identité séparée de QEMU pour `swtpm` et le PipeWire de l’îlot : PA-114 3.6.3, 3.14.3.
- Évaluer le partage du poste entre comptes distincts au regard de l’hypothèse mono-utilisateur de PA-114 §1 et des mesures de cloisonnement de PA-054 R5−.
- Texte copié et liens entre îlots, le guide n’admettant que des fichiers ; règles par couple d’îlots et par sens : PA-114 3.18.1, 3.18.2.
- Micro et sortie son partagés par plusieurs îlots en même temps : PA-114 3.8.1.
- Clé USB écrite par un îlot lisible ailleurs : PA-114 3.8.3.
- VPN de l’ordinateur imposé par défaut, et portail captif quand une organisation gère le poste : PA-114 3.9.3 ; PA-054 R23.
- Délai de correctif annoncé : PA-114 4.6.2.
- Rôles d’administration séparés, authentification forte du mode administrateur : PA-114 3.13 ; PA-054 R26 à R29.

## PA-114 v1.0 — poste de travail multi-environnements (16/01/2026)

`references/anssi/pa-114-poste-multi-environnements-v1.0.pdf`. Dans le guide, « socle » désigne l’ordinateur avec `osixia-atoll-agent` et `osixia-atoll-ui`, « domaine utilisateur » un îlot, « domaine support » une VM système ou un processus confiné. La session ajoutée, où le socle n’est pas maîtrisé, est hors de son champ : ses cases « hors périmètre » ne valent pas conformité.

### Fonctions de sécurité (chapitre 3)

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| 3.1.1 Démarrage intègre, sans retour arrière | Secure Boot aux clés du produit, UKI figée, TPM lié au PCR 7 et à une politique signée du PCR 11 réservant l’ouverture à l’initramfs des UKI signées ; refus d’une ancienne UKI révoquée à concevoir | Démarrage du Linux de la personne | partiel / hors périmètre | 6.0.1 |
| 3.1.2 Firmware non modifiable par l’utilisateur | Mot de passe du firmware propre au poste ; qui le pose et le garde n’est pas décrit | — | partiel / hors périmètre | 6.0.1 |
| 3.2.1 Exécutables inaltérables, même par root | Système immuable : `/usr` monté par composefs depuis l’arbre signé, chaque fichier vérifié par fs-verity ; `/etc` et `/var` restent modifiables | — | cible / hors périmètre | 6.0.1, 13.3 |
| 3.2.2 Noyau intègre en mémoire (Lockdown) | Rien d’écrit | — | écart à trancher / hors périmètre | — |
| 3.2.3 Code noyau signé | Modules signés sous Secure Boot, non écrit ; modules interdits par l’administrateur (`blockedModules`) | — | à vérifier / hors périmètre | 10 |
| 3.3.1 Toutes les données chiffrées et authentifiées | LUKS2 partout, swap compris, sans authentification ; le coffre sans `--integrity` | Swap à l’administrateur du Linux | risque accepté / limite connue | 6.0.1, 2.1, `agent/internal/vault/vault.go` |
| 3.3.2 ESP sans secret | Binaires signés seulement | — | cible / hors périmètre | 6.0.1 |
| 3.3.3 Composant matériel pour les secrets | TPM pour `root` (data par une clé gardée dans `root`), clés VPN et MDM | TPM pour le coffre s’il existe | cible / partiel | 6.0.1 |
| 3.3.4 Données d’un îlot chiffrées par un facteur de l’utilisateur | [Coffre obligatoire](architecture/installation.md#le-coffre) par personne. | Idem | partiel / partiel | 2.1 |
| 3.3.5 Algorithmes conformes au RGS | AES-XTS, Argon2id, AES-GCM, non documenté | Idem | à vérifier / à vérifier | — |
| 3.4.1 Mémoire des îlots protégée du socle, même root | Yama, Lockdown non écrits | Compte de la personne et root dans la confiance | écart à trancher / risque accepté | 2.1 |
| 3.4.2 Chiffrement de la RAM | Lu, vérifié et signalé, pas exigé | — | partiel / hors périmètre | 15 |
| 3.5.1, 3.5.4 Socle durci et minimal | Pas de liste de durcissement | — | écart à trancher / hors périmètre | — |
| 3.5.2 Secrets effacés de la mémoire au plus tôt | Clé du coffre effacée au verrouillage, derrière une option de développement ; copies du texte non garanties effacées | Idem | partiel / partiel | 11.1.3, 11.7 |
| 3.5.3 Contrôle d’accès obligatoire | AppArmor pour QEMU et les relais ; rien pour `osixia-atoll-agent` ni `osixia-atoll-ui` | Idem | partiel / partiel | 11.1, 11.7 |
| 3.5.5 Noyau durci | Noyau Debian standard | — | écart à trancher / hors périmètre | — |
| 3.5.6 Atténuations micro-architecturales | Rien d’écrit | — | écart à trancher / hors périmètre | — |
| 3.6.1 Un VMM par îlot | Un QEMU par îlot | Idem | fait / fait | 11.1 |
| 3.6.2 Périphérique émulé propre à l’îlot | Oui, sauf le rendu 3D commun | Idem | risque accepté / risque accepté | 11.1, 11.3 |
| 3.6.3 VMM et émulateurs chacun dans son domaine | QEMU confiné par îlot ; `swtpm` et PipeWire sous la même identité | Idem | partiel / partiel | 11.1, 10.1 |
| 3.6.4 Surface minimale | XML écrit par Atoll ; la 3D élargit la surface | Idem | risque accepté / risque accepté | 11.3 |
| 3.7.1 Passage PCI sûr | Seulement vers les VM système, groupe IOMMU entier vérifié | IOMMU non garantie : l’ordinateur garde alors USB et réseau | fait / partiel | 11.6 |
| 3.8.1 Périphérique jamais à deux îlots en même temps | USB et caméra à un îlot ; micro et son partagés | Idem | écart à trancher / écart à trancher | 10.1, 10.4 |
| 3.8.2 Usage alterné sans fuite, démontré | Rien d’écrit | Idem | écart à trancher / écart à trancher | — |
| 3.8.3 Stockage lisible seulement par l’îlot qui l’a écrit | Une clé passe d’un îlot à l’autre | Idem | écart à trancher / écart à trancher | 11.6.1 |
| 3.8.4 Stockage amovible sans rupture d’isolation | Lecture des clés par l’ordinateur bornée ; démonstration à rédiger | Idem | partiel / partiel | 11.6.1 |
| 3.9.1 Réseau du socle hors de la main de l’utilisateur | Wi-Fi au choix (admis) ; VPN et portail à la main de la personne si la politique le permet | L’ordinateur garde sa pile hors session | partiel / hors périmètre | 9, 9.4 |
| 3.9.2 Flux selon les règles de chaque îlot | Profils par îlot, « VPN requis » | Idem pendant la session | fait / partiel | 9 |
| 3.9.3 Socle dans un VPN non débrayable | Option, pas par défaut | — | écart à trancher / hors périmètre | 9 |
| 3.9.4 DHCP minimal | La VM réseau fait le DHCP, `osixia-atoll-agent` vérifie les valeurs | — | à vérifier / hors périmètre | 11.6.3 |
| 3.9.5, 3.9.6 Pas de réseau entre îlots ni avec le socle | Un lien par îlot vers la VM pare-feu ; canal de l’agent invité hors IP | Idem pendant la session Atoll ; hors session, îlots sans réseau | fait / partiel | 9, 7.1, 11.6.3, 11.6.5 |
| 3.9.7 Pas d’usurpation sur le réseau virtuel | Lien propre à chaque îlot | Idem | fait / partiel | 11.6.3 |
| 3.9.8 Réseau des îlots seulement par le socle | Aucune carte réseau donnée à un îlot | Idem | fait / fait | 9 |
| 3.9.9 Pas d’usurpation vers l’extérieur | Traduction d’adresses par la VM pare-feu, probable | Idem | à vérifier / à vérifier | `agent/internal/fwvm` |
| 3.9.10 Tout filtrer, socle compris | Ordinateur derrière la VM pare-feu, exceptions bornées | L’ordinateur garde sa pile | partiel / partiel | 9, 11.6.3 |
| 3.10.1 Heure intègre (NTS) | NTP, NTS évoqué sans statut | — | écart à trancher / hors périmètre | 11.6.3 |
| 3.10.2 Même heure pour le socle et les VM système | Horloge de l’hôte (`sysvm.ClockXML`), probable | Idem | à vérifier / à vérifier | — |
| 3.11.1, 3.11.2 Journaux dans un domaine dédié, intègres | Journal local de `osixia-atoll-agent` | Idem | écart à trancher / écart à trancher | 13.2 |
| 3.11.3 Contenu minimal des journaux | Politique, autorisations, opérations sensibles ; authentifications, envois et VPN pas listés | Idem | partiel / partiel | 13.2 |
| 3.11.4 Aucun secret dans les journaux | Jamais mots de passe, clés ni codes | Idem | fait / fait | 13.2, 6.0 |
| 3.11.5 Journaux des îlots gardés dans l’îlot | Rien des invités n’est journalisé comme preuve | Idem | fait / fait | 13.2 |
| 3.12.1 Mise à jour atomique avec repli | Second déploiement OSTree, déploiement et UKI précédents gardés | Mises à jour de la distribution, sans Atoll | cible / hors périmètre | 13.3 |
| 3.12.2 Échec journalisé | États explicites ; journalisation non précisée | Idem | partiel / partiel | 13.3 |
| 3.12.3 Mises à jour signées et vérifiées | Arbre OSTree et UKI signés, vérifiés par le poste | Signatures APT | cible / partiel | 13.2, 13.3 |
| 3.13.1 à 3.13.4 Rôles séparés, chacun dans son domaine | Un seul mode administrateur dans `osixia-atoll-ui` | Idem | écart à trancher / écart à trancher | 12.10, 11.4 |
| 3.13.5 Pas d’accès aux données des personnes | Le mode administrateur ne donne pas de terminal sur l’hôte. L’export des données d’une autre personne reste possible sous les conditions de la section 8.6 | Idem | partiel / partiel | 8.6, 11.4, 12.10 |
| 3.13.7 Authentification forte de l’administration | Code administrateur seul ; mode administrateur sans code sur un poste sans code | Idem | écart à trancher / écart à trancher | 12.10 |
| 3.14.1 Démarrage sécurisé de chaque îlot | Windows avec Secure Boot ; Linux sans ; menu UEFI non verrouillé | Idem | limite connue / limite connue | 11.1 |
| 3.14.2, 3.14.3 vTPM par îlot, cloisonné | `swtpm` pour Windows, sous l’identité de QEMU ; rien pour Linux | Idem | partiel / partiel | 11.1, 11.2.2 |
| 3.15.1, 3.15.2 Authentification avant tout accès aux îlots | Code de déverrouillage ; ordinateur personnel sans code ; un seul facteur | Ouverture de session Linux en plus | partiel / partiel | 6.0.1, 2.1 |
| 3.16.1 Savoir avec quel îlot on interagit | Barre dessinée par l’hôte | Idem | fait / fait | 10.7 |
| 3.17.1 Options de l’utilisateur sans effet sur la sécurité | Bornées par la politique, décidées par `osixia-atoll-agent` ; VPN « au choix » | Idem | partiel / partiel | 8, 9 |
| 3.17.2 Options dans un domaine dédié | Dans `osixia-atoll-ui` | Idem | écart à trancher / écart à trancher | — |
| 3.18.1 Seuls des fichiers entre îlots | Texte copié et liens aussi | Idem | écart à trancher / écart à trancher | 11.7 |
| 3.18.2 À sens unique, par couple d’îlots | Poussé par la source ; règle par archipel | Idem | écart à trancher / écart à trancher | 11.7 |
| 3.18.3 Désignation dans l’îlot source | « Envoyer vers » | Idem | fait / fait | 11.7 |
| 3.18.4 Acceptation dans un domaine support | Barre de l’hôte, décision de `osixia-atoll-agent`, dans le socle | Idem | partiel / partiel | 11.7 |
| 3.18.5 Chaque envoi journalisé | Rien de précis | Idem | écart à trancher / écart à trancher | 11.7 |
| 3.18.6, 3.18.7 Analyse confinée, une instance par envoi | « Rendre sûr » dans une VM jetable ; relais sans droits | Idem | cible / cible | 11.7 |

### Recommandations non fonctionnelles (chapitre 4)

| Exigence | Notre ISO | Statut | Renvoi |
| --- | --- | --- | --- |
| 1 Poste mono-utilisateur (hypothèse) | Le poste peut être partagé. Chaque personne a son propre compte Linux. | écart à trancher | [2.1](architecture/installation.md#personnes-et-comptes), 6.1 |
| 4.1.1 Socle au niveau du domaine le plus sensible | Le socle porte `osixia-atoll-ui` et une pile graphique complète | à vérifier | — |
| 4.2.1 Architecture, surface d’attaque, modèle d’attaquant | ARCHITECTURE.md ; pas de modèle d’attaquant formel | partiel | — |
| 4.2.2 SBOM avec chaque mise à jour | [Inventaire CycloneDX](README.md#paquets-debian) dans chaque paquet Debian de publication. Reste à compléter le détail des images et à réunir les inventaires pour chaque version du système. | partiel | 13.2, 13.3 |
| 4.3.1 Effacement sécurisé | Remise et réinstallation décrites ; pas de procédure de fin de vie | partiel | 6.0, 6.0.1 |
| 4.4.1 Fonctions testables par un évaluateur | Scénarios d’acceptation | partiel | 15 |
| 4.5.1 Défense en profondeur | VM système, relais confinés, `osixia-atoll-agent` seul décideur | fait | 4, 11.6 |
| 4.6.2 Délai de correctif annoncé | Rien d’écrit | écart à trancher | — |
| 4.6.3 Aucune vulnérabilité publique restante | Mises à jour pilotées ; un report long peut la laisser | partiel | 13.3 |

## BP-028 v2.0 — configuration d’un système GNU/Linux (03/10/2022)

`references/anssi/bp-028-configuration-linux-v2.0.pdf`. En session ajoutée, le Linux est celui de la personne : ce guide y est hors périmètre, sauf les lignes qui portent sur Atoll lui-même. Écartées : R46 à R49 (SELinux, Debian utilisant AppArmor), R15 à R27 (options de compilation du noyau, noyau Debian), les recommandations de services serveur.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R1, R2 Matériel et UEFI configurés | Qualification par modèle | — | cible / hors périmètre | 6.0.1 |
| R3, R4 Secure Boot, clés remplacées | Clés du produit seules, sans Microsoft | — | cible / hors périmètre | 6.0.1 |
| R5 Mot de passe du chargeur | UKI figée ; éditeur de systemd-boot coupé et garde du mot de passe du firmware à écrire | — | à vérifier / hors périmètre | 6.0.1 |
| R6 Ligne de commande et initramfs protégés | UKI signée, initramfs sans shell | — | cible / hors périmètre | 6.0.1 |
| R7 IOMMU | Exigée | Sans IOMMU, l’ordinateur garde USB et réseau | cible / limite connue | 2.1, 11.6 |
| R8, R9, R11 Options mémoire et noyau, Yama | Rien d’écrit | — | écart à trancher / hors périmètre | — |
| R10 Chargement des modules désactivé | Modules désignés interdits par l’administrateur (fait, à essayer) ; pas de verrou général | — | partiel / hors périmètre | 10 |
| R12, R13 Réseau IPv4, IPv6 coupé | Derrière la VM pare-feu, IPv6 coupé ; pas de liste de sysctl | Idem pendant la session | partiel / partiel | 11.6.3 |
| R14 Sysctl des systèmes de fichiers | Rien d’écrit | — | écart à trancher / hors périmètre | — |
| R28 Partitionnement et options de montage | Options de montage absentes | — | écart à trancher / hors périmètre | 13.3 |
| R29 Accès à `/boot` restreint | ESP sans secret | — | partiel / hors périmètre | 6.0.1 |
| R30, R34, R35 Comptes de service | Un compte par îlot et pour le portail | Idem | fait / fait | 11.1, 9.4 |
| R31 Mots de passe robustes | Longueur fixée par la politique | Idem | fait / fait | 6.0.1 |
| R32 Sessions expirées | Verrouillage après inactivité | Idem | fait / fait | 11.1.3 |
| R33, R38 à R44 Imputabilité, sudo | Compte de la session sans droits administrateur ; root verrouillé et absence de sudo non écrits | Compte de la personne, souvent capable de passer root | partiel / risque accepté | 2, 2.1 |
| R36, R50 Umask, droits | `UMask=0077` pour `osixia-atoll-agent` | Idem | fait / fait | `agent/deploy/osixia-atoll-agent.service` |
| R37, R45 AppArmor | QEMU et `swtpm` confinés ; rien pour `osixia-atoll-agent` ni `osixia-atoll-ui` | Idem | partiel / partiel | 11.1 |
| R56, R57 setuid | Pas d’inventaire | — | écart à trancher / hors périmètre | — |
| R58, R62, R63 Paquets et services minimaux | Composition de l’ISO non fixée | — | cible / hors périmètre | 13.3 |
| R59, R60 Dépôts de confiance | `apt` signé, options non sûres refusées | Idem | fait / fait | 13.3 |
| R61 Mises à jour régulières | Pilotées | Par la distribution, comme sans Atoll | cible / hors périmètre | 13.3 |
| R64 à R66 Privilèges et cloisonnement des services | `NoNewPrivileges`, `ProtectSystem=strict`, sVirt, seccomp, virtualisation imbriquée coupée | Idem | fait / fait | 11.1, `contracts/isletdomain/domain.go` |
| R71, R72 Journalisation | Journal de l’agent borné, remonté au MDM | Idem | partiel / partiel | 13.2 |
| R73 auditd | Non prévu | — | écart à trancher / hors périmètre | — |
| R76, R77 Scellement de l’intégrité | UKI signée ; `/usr` vérifié fichier par fichier (composefs, fs-verity) ; `/etc` et `/var` non scellés | — | partiel / hors périmètre | 6.0.1, 13.3 |
| R78 à R80 Services réseau | L’ordinateur n’expose rien | L’ordinateur garde ses services | fait / hors périmètre | 11.6.3 |

## DAT-NT-011 v1.1 — sécurité de la virtualisation (26/09/2013)

`references/anssi/dat-nt-011-virtualisation-v1.1.pdf`. Toujours la note de référence de l’ANSSI sur ce sujet. Écartée : R9 (formation), hors produit.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R1 Politique de sécurité déclinée pour la virtualisation | ARCHITECTURE.md | Idem | fait / fait | — |
| R2 Veille des vulnérabilités | QEMU, libvirt et noyau de la distribution, mis à jour par `apt` ; veille non écrite | Idem | partiel / partiel | 13.2 |
| R3 Surface d’attaque réduite | HPET coupé, pas de transfert SPICE ni de virtiofs ; la 3D reste | Idem | risque accepté / risque accepté | 11.3, 11.7 |
| R4, R5 Architecture et matériel qui cloisonnent | IOMMU exigée, VM système | Sans IOMMU, l’ordinateur tient USB et réseau | fait / limite connue | 11.6, 2.1 |
| R6 Plan de reprise | Sauvegardes locales, retour arrière | Idem | fait / fait | 11.2.5 |
| R7, R8 Administration séparée | `osixia-atoll-agent` seul pilote ; code administrateur distinct | Idem | fait / fait | 5, 12.10 |
| Produits qualifiés à préférer | Évaluation à mener, CSPN d’abord | Hors référentiel | cible / hors périmètre | 1 |

## PG-075 v1.2 — SI sensibles et Diffusion Restreinte (24/09/2021)

`references/anssi/pg-075-si-sensibles-dr-v1.2.pdf`. Lu pour la virtualisation, le poste multiniveau et l’installation (R35) seulement ; le reste vise l’architecture d’un SI.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| Hyperviseur de type 2 seulement avec accord ; poste multiniveau seulement avec des mécanismes évalués | KVM sur un système complet, conçu pour PA-114 ; pas d’usage Diffusion Restreinte avant évaluation | Jamais pour un usage Diffusion Restreinte | cible / hors périmètre | 1 |
| R35 Origine et intégrité authentifiées avant l’installation | ISO signée par Osixia, empreinte publiée, vérifiée par l’opérateur avant de faire la clé ; rien ne la vérifie au premier démarrage (firmware en mode Setup) ; système de l’installation vérifié par dm-verity | Paquets par l’`apt` de la distribution, dépôt signé | cible / cible | 6.0, 13.3 |

## PA-022 v3.0 — administration sécurisée (11/05/2021)

`references/anssi/pa-022-administration-securisee-v3.0.pdf`. Lu pour la virtualisation seulement ; le reste vise un SI d’administration.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| Deux zones de confiance sur un même socle virtualisé ne sont pas cloisonnées par défaut (ex. îlot d’administration à côté d’un îlot Internet) | Admis par PA-114 après évaluation ; pas avant | Jamais | cible / hors périmètre | 1 |

PA-085 (protection des systèmes essentiels, 18/12/2020) porte le même avis ; il n’est pas copié dans `references/`.

## PA-054 v2 — nomadisme numérique (13/11/2023)

`references/anssi/pa-054-nomadisme-v2.pdf`.

| Exigence | Notre ISO | Session ajoutée | Statut (ISO / session) | Renvoi |
| --- | --- | --- | --- | --- |
| R5 Poste nomade dédié à une personne identifiée, R5− cloisonnement en cas de partage | L’agent crée un compte par personne. Le poste peut être partagé. | Chaque personne utilise son propre compte Linux. Le poste peut être partagé. | à vérifier / à vérifier | [2.1](architecture/installation.md#personnes-et-comptes), [attribution des comptes](agent/cmd/osixia-atoll-agent/person_account.go) |
| R8 Démarrage intègre | Voir PA-114 3.1.1 | — | cible / hors périmètre | 6.0.1 |
| R9, R9+ Disque chiffré par TPM, carte à puce en renforcé | TPM, PCR 7 et politique signée du PCR 11, sans PIN ; pas de carte à puce | — | risque accepté / hors périmètre | 6.0.1 |
| R10 Périphériques amovibles maîtrisés | VM USB, règles de périphériques | Seulement pendant la session Atoll | fait / partiel | 10.4, 11.6 |
| R11 Protection non modifiable, VPN automatique | Politique imposée, « VPN requis » par îlot | root garde la main | fait / risque accepté | 8, 9, 2.1 |
| R13 IPv6 coupé | IPv4 seul, sauf la VM réseau | Idem | fait / fait | 11.6.3 |
| R15 Quarantaine des postes non à jour | Ancienneté suivie ; refus par le MDM non décrit | Idem | partiel / partiel | 13.3 |
| R16 Délai d’inactivité réduit | Délais par la politique | Idem | fait / fait | 11.1.3 |
| R17 VPN à l’état de l’art | WireGuard et IKEv2 dans la VM VPN | Idem | fait / fait | 9 |
| R18 Pare-feu local | VM pare-feu et barrière sur l’ordinateur | Pile de l’ordinateur hors session | fait / partiel | 11.6.3 |
| R19, R20 Pas de tunnel partagé | Profil réseau par îlot, voulu | Idem | partiel / partiel | 9 |
| R21, R22 DNS et DHCP bornés | DNS imposé par îlot ; DHCP borné non décrit | Idem | partiel / partiel | 9, 11.6.3 |
| R23 Portails captifs bloqués | Permis par défaut dans une VM jetable, interdits par `portalPages` | Idem | écart à trancher / écart à trancher | 9.4 |
| R26 à R29 Authentification forte | Un seul facteur, le code de déverrouillage (clé FIDO2 possible pour le coffre) | Idem | écart à trancher / écart à trancher | 6.0.1 |
| R27, R31 Poste authentifié, secrets dans un composant sûr | Identité et clés nées dans le TPM | Idem quand un TPM existe | cible / partiel | 6.0.1 |
| R45 Produits avec un visa de l’ANSSI | Évaluation à mener | Hors référentiel | cible / hors périmètre | 1 |
| R48 Supervision de l’état du poste | Remontée au MDM ; attestation TPM à concevoir | Idem | partiel / partiel | 2.1 |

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
