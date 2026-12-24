# Osixia Atoll — architecture du système de gestion des environnements

Ce document fixe les décisions d’architecture d’Osixia Atoll, les responsabilités, les frontières de confiance, les règles de sécurité, les limites et les risques acceptés. Les règles décrivent le fonctionnement retenu. Elles ne garantissent pas qu’une protection est opérationnelle sur un poste donné. Le code fait foi pour le comportement effectif. [AVANCEMENT.md](AVANCEMENT.md) rassemble les travaux, les questions ouvertes et les essais. Les détails de l’interface se lisent dans le code.

## Sommaire

Le présent document rassemble les objectifs, les exigences, les frontières de confiance et les contrats communs. Les douze documents ci-dessous en font partie. Les numéros de section sont communs à tous les fichiers.

Dans ce fichier, consulter les [objectifs](#s1), les [exigences](#s2), les [projets](#s3), les [frontières de confiance](#s4), les [composants de l’hôte](#s5), les [contrats](#s7), les [règles d’interface](#s14) et les [références techniques](#s16).

| Sujet | Sections |
| --- | --- |
| [Installation et inscription](architecture/installation.md) | [2.1](architecture/installation.md#s2-1), [6.0](architecture/installation.md#s6-0), [6.0.2](architecture/installation.md#s6-0-2) |
| [Identités, coffres et autorisations](architecture/identites-et-coffres.md) | [6](architecture/identites-et-coffres.md#s6), [6.0.1](architecture/identites-et-coffres.md#s6-0-1), [6.1](architecture/identites-et-coffres.md#s6-1), [6.1.1](architecture/identites-et-coffres.md#s6-1-1), [6.2](architecture/identites-et-coffres.md#s6-2), [6.3](architecture/identites-et-coffres.md#s6-3) |
| [Politiques, configuration et transferts de poste](architecture/politiques.md) | [8](architecture/politiques.md#s8), [8.1](architecture/politiques.md#s8-1), [8.2](architecture/politiques.md#s8-2), [8.3](architecture/politiques.md#s8-3), [8.4](architecture/politiques.md#s8-4), [8.5](architecture/politiques.md#s8-5), [8.6](architecture/politiques.md#s8-6), [8.7](architecture/politiques.md#s8-7) |
| [Réseau, pare-feu et VPN](architecture/reseau.md) | [9](architecture/reseau.md#s9), [9.1](architecture/reseau.md#s9-1), [9.2](architecture/reseau.md#s9-2), [9.3](architecture/reseau.md#s9-3), [9.4](architecture/reseau.md#s9-4), [9.5](architecture/reseau.md#s9-5), [11.6.3](architecture/reseau.md#s11-6-3) |
| [Isolation, ressources et échanges entre îlots](architecture/isolation.md) | [11](architecture/isolation.md#s11), [11.1](architecture/isolation.md#s11-1), [11.1.1](architecture/isolation.md#s11-1-1), [11.2](architecture/isolation.md#s11-2), [11.2.1](architecture/isolation.md#s11-2-1), [11.2.2](architecture/isolation.md#s11-2-2), [11.2.3](architecture/isolation.md#s11-2-3), [11.2.4](architecture/isolation.md#s11-2-4), [11.2.5](architecture/isolation.md#s11-2-5), [11.5](architecture/isolation.md#s11-5), [11.6](architecture/isolation.md#s11-6), [11.6.5](architecture/isolation.md#s11-6-5), [11.7](architecture/isolation.md#s11-7) |
| [Audio, USB, Bluetooth et saisie](architecture/peripheriques.md) | [10.1](architecture/peripheriques.md#s10-1), [10.4](architecture/peripheriques.md#s10-4), [10.5](architecture/peripheriques.md#s10-5), [10.6](architecture/peripheriques.md#s10-6), [11.6.1](architecture/peripheriques.md#s11-6-1), [11.6.2](architecture/peripheriques.md#s11-6-2), [11.6.4](architecture/peripheriques.md#s11-6-4) |
| [Création, distribution et instances des îlots](architecture/ilots.md) | [12.4](architecture/ilots.md#s12-4), [12.5](architecture/ilots.md#s12-5), [12.6](architecture/ilots.md#s12-6), [12.7](architecture/ilots.md#s12-7), [12.8](architecture/ilots.md#s12-8), [12.9](architecture/ilots.md#s12-9), [12.11](architecture/ilots.md#s12-11) |
| [Session, affichage, verrouillage et énergie](architecture/session.md) | [10](architecture/session.md#s10), [10.2](architecture/session.md#s10-2), [10.3](architecture/session.md#s10-3), [10.7](architecture/session.md#s10-7), [10.8](architecture/session.md#s10-8), [11.1.2](architecture/session.md#s11-1-2), [11.1.3](architecture/session.md#s11-1-3), [11.3](architecture/session.md#s11-3), [11.4](architecture/session.md#s11-4) |
| [Administration, audit et commandes](architecture/administration.md) | [12.10](architecture/administration.md#s12-10), [13.2](architecture/administration.md#s13-2), [13.4](architecture/administration.md#s13-4) |
| [MDM et gestion centralisée](architecture/mdm.md) | [7.3](architecture/mdm.md#s7-3), [12](architecture/mdm.md#s12), [12.1](architecture/mdm.md#s12-1), [12.2](architecture/mdm.md#s12-2), [12.3](architecture/mdm.md#s12-3) |
| [Mises à jour de l’hôte et des invités](architecture/mises-a-jour.md) | [13](architecture/mises-a-jour.md#s13), [13.1](architecture/mises-a-jour.md#s13-1), [13.3](architecture/mises-a-jour.md#s13-3) |
| [Validation de sécurité](architecture/validation.md) | [15](architecture/validation.md#s15) |

<a name="s1"></a>

## 1. Objectif

Le produit se nomme **Osixia Atoll**, toujours en entier, du texte de l’interface aux identifiants techniques. Le poste est l’atoll, chaque environnement un **îlot**, les îlots sont réunis en **archipels** et l’hôte est le récif qui garde les frontières. Ce document garde « environnement » comme terme technique.

Construire une solution de sécurité permettant de gérer, depuis un poste Linux, plusieurs environnements isolés. Le modèle prévoit des conteneurs, des microVM et des VM locales, ainsi que l’accès à des bureaux ou VM distants en extension. Un MDM central définit les politiques du poste et les environnements disponibles. Le poste conserve ses fonctions locales autorisées sans connexion au MDM à partir de sa dernière configuration valide ; l’accès distant nécessite que son infrastructure reste joignable.

L’utilisateur travaille dans les environnements invités ; il est supposé ne rien connaître à l’informatique et ne pas vouloir s’y intéresser, ce qui guide toute l’interface (mots de tous les jours, une action par intention, questions limitées à ce qui le concerne, en premier lieu la perte de travail). Une interface graphique exécutée sur l’hôte lui permet de gérer les fonctions autorisées du poste. Une barre dessinée par l’hôte au bord de chaque écran, que les environnements ne peuvent ni masquer ni recouvrir, affiche l’environnement en cours, ce qui attend la personne et les états du poste, et ouvre cette interface (section [10.7](architecture/session.md#s10-7)).

Pour les environnements locaux, la sécurité repose sur des contrôles appliqués par l’hôte : aucun environnement invité, même compromis, ne doit pouvoir élargir ses autorisations ou contourner son attribution réseau. Pour un environnement distant, les autorisations locales sont imposées sur le poste, tandis que l’isolation de la charge et son réseau nécessitent des contrôles sur l’infrastructure distante.

**Référentiel visé**. Notre ISO vise le guide de l’ANSSI « Sécurisation du poste de travail multi-environnements (non classifiés) » (PA-114, 2026). Ce guide admet sur un même poste des environnements de sensibilités différentes, Diffusion Restreinte comprise, quand le poste tient toutes ses fonctions, recommandations et hypothèses : Atoll vise à les tenir, et [CONFORMITE.md](CONFORMITE.md) dit les écarts qui restent. L’organisation qui en fait un usage Diffusion Restreinte reste responsable d’homologuer son système, comme l’exige la réglementation de la Diffusion Restreinte (II 901). PA-114 supposant un poste à une seule personne, elle n’inscrit qu’une personne sur chacun de ses ordinateurs, l’ajout d’une personne étant réservé à l’administrateur sous le code administrateur qu’elle impose (section [12.10](architecture/administration.md#s12-10)). Pour cet usage, elle impose un code administrateur sur ses ordinateurs, ce que leur configuration permet, et qui protège aussi la limite d’essais du TPM (section [12.10](architecture/administration.md#s12-10), « Code administrateur exigé »). Par son MDM, elle ferme aussi l’administration sur place, ce code ne servant plus qu’à débloquer une personne (même section, « Pas d’administration sur place »). Elle demande le disque authentifié dans le fichier d’organisation que suit l’installation (section [6.0.1](architecture/identites-et-coffres.md#s6-0-1), « Chiffrement authentifié »). Elle active aussi le journal sécurisé, qui scelle le journal de l’ordinateur, y ajoute l’audit du noyau (auditd) et en copie l’audit et les pannes à son MDM (section [13.2](architecture/administration.md#s13-2), « Journal sécurisé »). Elle donne à chacun de ses ordinateurs son propre réseau privé, en IPsec/IKEv2 par certificat, par lequel seul il sort, mises à jour et MDM compris (section [9](architecture/reseau.md#s9), « Réseau privé de l’ordinateur »). **Limite** : Atoll n’a pas l’agrément Diffusion Restreinte, que la réglementation demande au VPN, au chiffrement des supports amovibles et à celui des postes nomades ; il se présente comme conçu en suivant ce guide, jamais comme agréé ni prêt pour la Diffusion Restreinte. L’organisation qui en a besoin y ajoute des produits agréés, sous son homologation. Atoll n’étant pas un produit évalué par l’ANSSI, une organisation qui place un îlot d’administration de son système d’information à côté d’un îlot ouvert sur Internet, que le guide d’administration sécurisée (PA-022) ne permet qu’avec un produit évalué, le fait sous sa propre homologation. La session ajoutée ne vise jamais ce référentiel : son Linux et son compte restent ceux de la personne (section [2.1](architecture/installation.md#s2-1)).

<a name="s2"></a>

## 2. Exigences confirmées

| Domaine | Exigence |
| --- | --- |
| Hôte | Linux : Debian (Debian 14 « forky » pour notre ISO), Ubuntu en session ajoutée, NixOS en extension ; architecture initiale AMD64 sur processeurs Intel et AMD. La portabilité ARM64 ne garantit la prise en charge d’aucun modèle. |
| Usages invités | Bureautique, navigateurs et visioconférence ; dimensionnement de référence : deux VM simultanées, le plus souvent une ; pas de limite fixée par le produit, un maximum éventuel est défini par la politique (section [8.2](architecture/politiques.md#s8-2)) ; une visioconférence en cours par poste. Performances graphiques élevées pour ces usages, sans objectif jeux ou logiciels graphiques lourds. |
| Ressources des VM | RAM fixe et vCPU définis par le MDM par environnement et profil matériel ; réserve pour l’hôte, sans surallocation mémoire. Refus explicite si le budget ne permet pas un démarrage, sans arrêt automatique d’une autre VM. Modifications appliquées au prochain arrêt/démarrage ; droits de modification utilisateur encadrés par le MDM. |
| Cycle de vie des VM | Démarrage manuel ou automatique selon le MDM après ouverture de l’espace personnel LUKS. Arrêt propre en premier, dans un délai propre à chaque îlot fixé par la politique, puis la question de forcer ou la coupure selon le cas (section [11.1.2](architecture/session.md#s11-1-2)). Fermeture du coffre après arrêt effectif des VM et services associés. Changement de personne par redémarrage du poste. |
| Images invitées | Images préparées par le projet ou images clients conformes à nos prérequis et à une procédure de qualification. |
| Disques VM | Références immuables et versionnées, communes ou personnelles (section [2.1](architecture/installation.md#s2-1)), puis instances personnelles à l’attribution ; pour QEMU, un seul disque par VM, surcouche QCOW2 dans l’espace personnel. La réinitialisation suit la section [11.2](architecture/isolation.md#s11-2). Une réinstallation de l’ordinateur les efface avec tout le disque ; leur secours est un export (sections [6.0](architecture/installation.md#s6-0) et [8.6](architecture/politiques.md#s8-6)). |
| Place de stockage | Aucune limite par espace personnel. Une opération d’Atoll qui laisserait moins de 2 Gio, sur data ou dans le coffre où elle écrit, est refusée avant de commencer (section [11.2.3](architecture/isolation.md#s11-2-3)) ; occupation et alertes visibles dans Wails. Aucune suppression automatique d’instance pour libérer de la place. Le nettoyage des références communes est décrit en section [11.2.1](architecture/isolation.md#s11-2-1). |
| Retrait d’un environnement | Retirer une attribution bloque les démarrages et déclenche l’arrêt d’une instance active selon la politique (section [8.2](architecture/politiques.md#s8-2)). Un îlot que la politique interdit est effacé avec ses fichiers ; un îlot venu d’elle et qu’elle n’impose plus l’est aussi si la personne n’a que les îlots imposés, et reste sinon (section [8.5](architecture/politiques.md#s8-5)). Dans les autres cas, supprimer l’instance personnelle est une opération explicite distincte. La référence commune est conservée par défaut (section [11.2.1](architecture/isolation.md#s11-2-1)). |
| Installation et chiffrement | Avec un fichier d’organisation, installation sans question ; sans, sur l’ISO générique, seulement les questions qui comptent (langue et clavier, fuseau horaire, disque, confirmation d’effacer) ; intervention de l’opérateur selon le mode d’inscription (section [6.0](architecture/installation.md#s6-0)). Avec la chaîne renforcée, système et data chiffrés et authentifiés par LUKS2 avec des clés propres au poste (section [6.0.1](architecture/identites-et-coffres.md#s6-0-1)) et déverrouillés sans saisie par le TPM. Sans elle, les limites de la section [2.1](architecture/installation.md#s2-1) s’appliquent. Premier démarrage d’une personne seulement si l’administrateur ou le MDM l’a ajoutée (section [6.0.1](architecture/identites-et-coffres.md#s6-0-1)). Chaque personne a son propre coffre dans les trois modes ([§2.1](architecture/installation.md#le-coffre)). |
| ISO préconfigurées | Une seule ISO ; le fichier d’organisation, posé à côté ou scellé dans une ISO de l’organisation, donne, s’il y en a un, le MDM et doit pouvoir donner un plan d’installation : langue et clavier, exigences de l’organisation, éventuellement un modèle matériel ou un poste précis. Prérequis et matériel attendu vérifiés avant toute écriture : un écart arrête l’installation avec un message explicite, sans forçage (section [6.0](architecture/installation.md#s6-0)). **Limite** : le plan ne porte ni le stockage, ni le Wi-Fi de préparation, ni la source du système (section [6.0](architecture/installation.md#s6-0), « Plan d’installation »). Support multiboot selon la section [6.0](architecture/installation.md#s6-0) (« Support multiboot »). |
| Installation automatique | Avec un fichier d’organisation, sélection des disques et partitionnement sans intervention selon la section [6.0](architecture/installation.md#s6-0). Tous les catalogues de la clé et leurs fichiers présents sont copiés sans question. Le choix des îlots se fait à la création de la clé (`osixia-atoll-islet mirror`, section [6.0](architecture/installation.md#s6-0)). Après les contrôles, installation sans confirmation intermédiaire d’effacement ou de partitionnement. |
| Avant personnalisation | Au premier démarrage, l’inscription auprès d’une organisation par le réseau ou une clé USB, aucun environnement de travail ni terminal pendant l’inscription. Remplacement par la politique signée après approbation (section [6.0](architecture/installation.md#s6-0)). |
| Réseau de personnalisation | Câble, ou Wi-Fi ouvert ou à mot de passe, en DHCP ; confiance dans le MDM par le fichier d’organisation ou l’autorité d’Osixia, pas par le réseau ; inscriptions limitables par le MDM à des plages d’adresses (section [6.0](architecture/installation.md#s6-0)). |
| Horloge initiale | Sur notre ISO, horloge du firmware puis heure authentifiée dès que le réseau est autorisé (section [11.6.3](architecture/reseau.md#s11-6-3)). Aucun contournement des vérifications temporelles. |
| Reprise de personnalisation | Reprise automatique des échanges MDM et téléchargements après interruption, sans nouvelle inscription ni approbation déjà acquise. Reprise des opérations LUKS par les seuls mécanismes cryptsetup qualifiés ; sinon, diagnostic et maintien en préparation. |
| Approbation et inventaire | Par défaut, QR code affiché dans Wails, scanné avec le mobile sécurisé de l’opérateur ayant accès au MDM sur un réseau de confiance. Approbation automatique possible en campagne (section [6.0](architecture/installation.md#s6-0)). Identifiant d’inventaire unique et lisible attribué dans le MDM, proposé automatiquement. |
| Démarrage de confiance | Renforcement facultatif, y compris avec notre ISO (section [13.3](architecture/mises-a-jour.md#s13-3)) : Secure Boot avec les seules clés du produit dans le firmware (PK, KEK, db), sans clé Microsoft ; UKI minimale signée, noyau Debian et initramfs limité au déverrouillage du système et au montage d’un arbre signé par la clé du système qu’il porte ; TPM2 et firmware qualifiés par modèle. |
| VM système | Contrôleurs USB, cartes réseau, tunnels VPN et pages de portail captif confiés à des VM système du produit plutôt qu’à l’hôte ; IOMMU exigée (section [11.6](architecture/isolation.md#s11-6)). |
| Architecture invitée | En local, architecture de l’hôte en priorité ; mode de dépannage par émulation pour un îlot Linux ARM64 sur un hôte AMD64 (section [11.1](architecture/isolation.md#s11-1)). Pour un environnement distant, elle dépend du serveur et du client d’accès. |
| Visioconférence | Webcam et partage d’écran requis ; le partage est limité à la VM concernée. |
| Session hôte | Confinement de la session et accès au terminal de l’hôte (section [11.4](architecture/session.md#s11-4)). |
| Environnements | Modèle commun pour conteneurs, microVM et VM locales ; bureaux ou VM distants prévus comme extension. Capacités qualifiées par type. |
| Affichage | Environnement en plein écran ; plusieurs écrans pour les VM ; plusieurs environnements en fenêtres si possible. |
| Interface hôte | Application Wails, backend Go, frontend TypeScript, Tailwind et shadcn/ui. |
| Intégration invitée | Agent invité Linux et Windows, sans icône : écrans, clavier, fuseau et heure, volume, envois entre îlots, sa propre mise à jour (section [7.1](#s7-1)). États et accès à l’interface dans la barre Osixia Atoll de l’hôte. |
| Veille et verrouillage | Aucune veille de l’hôte, même temporaire. Fermeture du capot, verrouillage manuel ou inactivité : VM en pause aussitôt, poste verrouillé après un court délai, aucun nouveau périphérique attribué aux îlots, clé du coffre effacée de la mémoire. **Limite** : cet effacement n’est pas garanti ; sans lui, la clé reste en mémoire pendant le verrouillage. Le code de déverrouillage de la personne, celui du démarrage, reprend tout, VM et 3D comprises, sans nouvelle connexion dans les îlots. Extinction propre tard, ou batterie critique ; délais courts en lieu public. Détail et risque accepté en section [11.1.3](architecture/session.md#s11-1-3). |
| Profils d’énergie et alimentation | Portables sur batterie, PC fixes sur secteur et PC fixes sur onduleur. Profil habituel et optimisation sur batterie pilotés par `osixia-atoll-agent`. Seuils de batterie ou d’onduleur de la configuration de l’ordinateur : alerte de batterie faible, puis extinction d’urgence sans engager d’installation de mises à jour (section [10.3](architecture/session.md#s10-3)). |
| Mises à jour de l’OS hôte | Sur notre ISO, un système immuable (OSTree, composefs, fs-verity) : Osixia assemble et signe chaque version, le poste n’en télécharge que les fichiers changés, en arrière-plan, les prépare dans un second déploiement et démarre dessus au démarrage suivant, quelle que soit la façon dont l’ordinateur s’est éteint, avec retour automatique ; correctifs et nouvelle version de Debian par le même chemin. En session ajoutée, Atoll, qui ne distribue que ses programmes, en paquets Debian découpés par service, chacun avec sa SBOM, passe par l’`apt` de la distribution (section [13.3](architecture/mises-a-jour.md#s13-3)), la distribution se mettant à jour elle-même. Seul le téléchargement se reporte, pour le système de notre ISO comme pour les îlots ; ce report peut être interdit par le MDM et prend fin à l’âge maximal d’une nouvelle version (`updateMaxAge`, section [13.3](architecture/mises-a-jour.md#s13-3)). Une mise à jour prête attend un redémarrage, jamais forcé ; l’organisation peut fixer un délai passé lequel aucun îlot éteint ne s’ouvre avant (`updateInstallDays`). |
| Modèle de menace | Les environnements invités et leur agent invité peuvent être compromis, y compris avec des droits administrateur dans l’invité. |
| Compte hôte | Un compte Linux par personne, dans les trois modes ; sur notre ISO, créé par `osixia-atoll-agent`, sans droits administrateur, son répertoire remis à zéro à chaque démarrage ; en session ajoutée, le compte de la personne sur son Linux (risque accepté, section [2.1](architecture/installation.md#s2-1)). Les personnes sont séparées par leurs comptes, par leurs coffres et par `osixia-atoll-agent` (section [2.1](architecture/installation.md#s2-1)). Avec la chaîne renforcée, le système est déverrouillé par le TPM, et data par une clé gardée dans le système ; la personne se désigne, puis saisit une seule fois son propre secret, qui n’ouvre que son coffre. |
| Postes partagés | Plusieurs personnes peuvent utiliser un même poste sans pouvoir lire ou modifier de façon contrôlée les données d’une autre, ni piéger le système pour capturer son secret. Avec un accès physique, la destruction ou la restauration d’un état antérieur du disque ne peuvent pas être empêchées ; le retour arrière de l’état de sécurité du produit est détecté (section [6.0.1](architecture/identites-et-coffres.md#s6-0-1)). La séparation est assurée par l’hôte ; le login des invités la complète sans la remplacer. |
| MDM | Une instance dédiée par organisation, sur un cluster Kubernetes ; console web et backend distincts ; dimensionnement pour 10 000 postes par organisation. Il ne gère que les ordinateurs installés avec notre ISO (section [2.1](architecture/installation.md#s2-1), « Gestion par un MDM »). |
| Infrastructure serveur | Composants open source et auto-hébergés, stockage et distribution des images compris ; aucun service cloud propriétaire requis. Images sur un volume persistant du cluster, servies en HTTPS par le backend Go du MDM, comme les paquets des outils du produit. |
| Distribution hors ligne des images | Préchargement dès l’installation par l’opérateur, ou import depuis une clé USB dans Wails. Références publiées avec signatures et manifestes ; mêmes vérifications et autorisations que le parcours connecté. |
| Connexions lentes | Fonctionnement prévu sur des connexions très lentes ou intermittentes : téléchargements en tâche de fond avec reprise, débit limitable, transferts étalés sans échéance bloquante, volumes minimisés, préchargement USB comme parcours nominal pour les sites mal connectés. |
| Authentification MDM | Comptes locaux par mot de passe, LDAP et OpenID Connect (OIDC). |
| Hors ligne | Fonctions locales autorisées par la dernière configuration valide, sans autorisation centrale à chaque action. Un environnement distant reste tributaire de la connectivité à son serveur. |
| Minimum fonctionnel | Haut-parleurs et microphones, réseau filaire, Wi-Fi, VPN IPsec et WireGuard, multi-écran pour les VM et périphériques USB disponibles pour les VM. |
| Réseau | Attribution par environnement d’un ou plusieurs VPN, chacun obligatoire ou au choix, avec ou sans Internet direct à côté, ou d’aucun accès, selon la politique (section [9.1](architecture/reseau.md#s9-1)). |
| Périphériques et modules Linux | Liste de filtrage des périphériques fournie par le MDM, appliquée par l’agent et la VM système USB ; les politiques de configuration peuvent aussi interdire le chargement de certains modules Linux sur l’hôte, sur notre ISO (section [10](architecture/session.md#s10)), où plus aucun module ne se charge une fois l’ordinateur démarré (section [6.0.1](architecture/identites-et-coffres.md#s6-0-1), « Noyau durci »). |
| Langages | Go pour les backends et composants système ; TypeScript pour les frontends web. |

L’accès à des bureaux ou VM distants fait partie du modèle d’extension et relève des contrats communs. Le modèle ne dépend d’aucun protocole, client ou fournisseur particulier. Les exigences détaillées pour les disques, le multi-écran et la visioconférence portent d’abord sur les VM locales, sans garantie automatique pour les autres types.

<a name="s3"></a>

## 3. Organisation en projets

Le poste est réuni dans un seul dépôt ; ce qui tourne chez l’organisation a son propre dépôt sur `gitlab.osixia.net` : le MDM (`atoll/mdm`, avec `mdm-backend` et `mdm-frontend`) et la sonde des connexions sécurisées (`atoll/probe`, `osixia-atoll-probe`, section [9.1](architecture/reseau.md#s9-1)), qui suit une version de `contracts`.

Les modules Go sont réunis par `go.work`. Les services privilégiés relèvent de `agent`, les programmes sans privilèges de `ui` et le service des îlots de `guest-agent`. La construction du système de notre ISO et la signature des paquets du service invité restent hors du poste, dans `system-builder`. Le [README](README.md#organisation-du-dépôt) décrit l’organisation du dépôt.

**Rangement.** Un module se choisit d’abord par où son code tourne et avec quels droits, puis par le code qu’il partage, Go interdisant d’importer l’`internal/` d’un autre module : les agents des VM système restent dans `agent`, dont ils partagent les protocoles, le démarrage et les paquets de chaque VM, côté ordinateur et côté VM ; `osixia-atoll-islet`, qui ouvre aussi une fenêtre sur le poste, reste dans `ui`. Ce qu’un autre dépôt importe (la sonde, le MDM) est dans `contracts`. Chaque programme est dans `cmd/` sous son nom (section [13.4](architecture/administration.md#s13-4)).

| Projet | Responsabilités | Technologies |
| --- | --- | --- |
| `osixia-atoll-ui` | L’interface de l’hôte, sans privilège, affiche les îlots et les barres et transmet les demandes de la personne à `osixia-atoll-agent`. Le projet comprend aussi la passerelle des invités et le téléchargement des catalogues et des îlots de la personne. | Wails, Go, TypeScript, Tailwind, shadcn/ui |
| `osixia-atoll-agent` | Le service privilégié prend les décisions de sécurité, contrôle les autorisations et pilote les îlots (section [11.1](architecture/isolation.md#s11-1)). Il gère les politiques et configurations, les personnes et coffres, le réseau des îlots et les réseaux privés, les VM système, les périphériques, les envois et les mises à jour de l’hôte. Il assure aussi les échanges avec le MDM (section [5](#s5)). | Go, services Linux |
| `osixia-atoll-guest-agent` | Service invité sans icône : écrans de l’îlot, disposition du clavier, fuseau et heure, volume, envoi et réception de fichiers et de liens (section [11.7](architecture/isolation.md#s11-7)), sa propre mise à jour (section [13.1](architecture/mises-a-jour.md#s13-1)). Une base commune, adaptée à Linux et à Windows. | Go |
| `mdm-frontend` | Console d’administration des postes, politiques, îlots et événements. Dépôt `atoll/mdm`. | TypeScript, Tailwind, shadcn/ui |
| `mdm-backend` | API, inscription des postes, authentification, autorisations administratives, politiques, inventaire et audit. Dépôt `atoll/mdm`. | Go |

Les projets ne dépendent les uns des autres que par le module `contracts`, ce qu’un contrôle d’intégration continue vérifie (`check-project-deps`). Les canaux internes au poste y sont décrits en Protobuf, par paquets versionnés (`osixia.atoll.guestagent.v1`, `osixia.atoll.agent.v1`), leur compatibilité contrôlée en intégration continue (`buf breaking` contre la base). Les échanges avec le MDM, ouverts aux intégrations des clients, sont décrits en OpenAPI 3.1, leurs messages fermés en Protobuf et les documents signés en JSON Schema (section [7.3](architecture/mdm.md#s7-3)), leurs changements incompatibles détectés. Le dépôt `atoll/mdm` n’en dépend que par une version étiquetée, jamais par le code interne du poste. Un contrat interne à un projet, comme celui entre la passerelle des invités et le backend Wails, reste dans ce projet. Le frontend du MDM n’est jamais l’autorité d’autorisation : le backend vérifie toutes les opérations.

**Licences**. Le poste est libre et gratuit, le MDM vendu, en ligne ou installé chez l’organisation. Le code de l’ordinateur (`agent`, `ui`, `system-builder`, `tools`, `scripts`, `debian`) et la documentation sont sous GPL v3 seule ; ce que d’autres logiciels importent ou que les îlots emportent, sous Apache 2.0, pour qu’un logiciel fermé, le MDM d’abord, ou une image d’îlot puisse l’intégrer sans devenir libre : `contracts`, `guest-agent`, `ui/internal/builder/guest` (scripts et extension copiés dans les invités), ainsi que la sonde (`atoll/probe`) et les recettes d’îlots (`atoll/islets`). Le MDM (`atoll/mdm`) et les recettes internes (`atoll/islets-private`) sont propriétaires, tous droits réservés. Chaque dossier sous une autre licence que son parent porte son `LICENSE`, et `debian/copyright` les reprend dans chaque paquet. Toute contribution extérieure passe par un accord de licence (`CLA.md`), qui laisse Osixia la distribuer sous toute licence ; le nom et le logo restent hors des licences (`TRADEMARKS.md`). **Risque accepté** : le poste et ses contrats étant libres, un tiers peut écrire son propre MDM ou redistribuer Atoll sous un autre nom. **Limite** : les licences des dépendances (modules Go, paquets npm), dont certaines demandent leur texte avec le programme, doivent accompagner les paquets.

<a name="s4"></a>

## 4. Vue d’ensemble et frontières de confiance

```mermaid
flowchart TB
    Admin[Administrateur MDM] --> Web[Frontend MDM]
    Web --> API[Backend MDM]
    API --> DB[(Politiques, inventaire et audit)]

    subgraph Host[Hôte Linux — Debian ou NixOS]
        UI[Backend Go Wails — compte utilisateur]
        Front[Frontend Wails]
        Front <-->|Bindings restreints| UI
        Agent[Agent hôte — services Go]
        Agent <-->|Canal privé| FetchMDM[osixia-atoll-fetch --mdm]
        Cache[(Dernière politique valide)]
        OS[Services système et isolation réseau]
        Bridge[Passerelle des invités — processus dédié sans secret, projet osixia-atoll-ui]
        UI <-->|IPC local authentifié| Agent
        VMs[VM système — USB, réseau, pare-feu, VPN, Bluetooth, portail]
        Agent -->|Pilotage, canaux bornés| VMs
        Agent --> Cache
        Agent --> OS
        Bridge <-->|Messages validés : écrans, envois, mises à jour| UI
    end

    FetchMDM <-->|Connexion sortante authentifiée| API
    Guest[Agent invité Linux ou Windows — invité non fiable] <-->|virtio-serial, une socket par instance| Bridge
```

Le chemin de communication est **agent invité → passerelle des invités → backend Go Wails → agent privilégié** pour les opérations système initiées ensuite par l’utilisateur dans la GUI. L’agent invité n’a aucun accès direct au backend Wails ni à l’agent privilégié. La passerelle ne lui transmet que les informations prévues par le contrat de la section [7.1](#s7-1).

Les VM système (section [11.6](architecture/isolation.md#s11-6)) tiennent les contrôleurs USB, les cartes réseau, les tunnels, le Bluetooth et les pages de portail captif, pilotées par l’agent par des canaux bornés, afin que l’hôte ne lise ni périphérique USB ni paquet venu de l’extérieur.

Les composants d’un même projet ne partagent pas forcément un processus ni des privilèges. La réception et la validation des messages invités appartiennent à `osixia-atoll-ui` et s’exécutent dans la passerelle des invités, processus distinct du backend Wails, sous un compte système dédié, sans droits root et sans accès à l’identité MDM du poste (section [7.1](#s7-1)).

<a name="s5"></a>

## 5. Décision : deux composants côté hôte

**Le poste comporte deux composants applicatifs : `osixia-atoll-ui` (frontend et backend Go Wails, passerelle des invités, sans privilèges) et `osixia-atoll-agent` (service Go privilégié). Aucun synchroniseur MDM séparé n’est prévu.** La passerelle des invités, processus de `osixia-atoll-ui` dédié aux messages invités, ne communique ni avec le MDM ni avec l’agent. Les réglages laissés à la personne (Wi-Fi, périphériques d’un îlot, son code…) se font dans l’interface de `osixia-atoll-ui`, sur l’ordinateur et hors de tout îlot, et chacun est décidé et vérifié par `osixia-atoll-agent` dans les bornes de la configuration : c’est le domaine dédié aux options de l’utilisateur de PA-114 (3.17.2). **Limite** : ce domaine est le programme de toute l’interface, pas un espace réservé aux réglages.

Le service privilégié **`osixia-atoll-agent`** tient notamment les réseaux privés et le réseau des îlots, et pilote les VM système ; aucun autre service privilégié n’est ajouté, sauf ceux qu’il lance pour une tâche bornée (service du coffre, qui monte aussi les clés lues par l’ordinateur, section [11.6.1](architecture/peripheriques.md#s11-6-1) ; relais des envois).

**Transport du poste.** L’agent pilote directement le téléchargement du système et les échanges MDM par des instances ponctuelles et sans privilèges de `osixia-atoll-fetch`. Le téléchargement et le mode `--mdm` ont des confinements distincts. Ce dernier est réservé aux échanges prévus par le contrat avec le seul MDM autorisé, sans redirection. Chaque tâche reçoit le strict nécessaire par un canal privé, avec des entrées et sorties bornées. L’interface garde ses propres téléchargements de catalogues et d’îlots (section [12.9](architecture/ilots.md#s12-9)). Elle transmet les demandes de la personne et affiche les résultats. Son redémarrage ne coupe pas les tâches du poste. L’indépendance de l’interface ne change aucune règle d’ouverture du réseau (notamment section [2.1](architecture/installation.md#s2-1), coffre fermé).

**Contrôles du mode `--mdm`.** L’entrée est séparée du téléchargement. Elle refuse un fichier à la place du canal privé, un correspondant sans droits root et une exécution en root. Ces contrôles ne prouvent pas à eux seuls l’identité de l’agent. Les échanges exigent le contrat et les protections de la section [6.1.1](architecture/identites-et-coffres.md#s6-1-1). Il porte un seul échange, vers la seule adresse que donne l’agent, puis se termine ; il rend la réponse fermée ou une cause d’une liste fermée, jamais un texte du serveur. Avant la résolution du nom, Landlock n’ouvre en TCP que le port du MDM et le port 53 ; sans Landlock pour le réseau, aucun échange n’a lieu. La connexion TCP établie, et avant de lire le premier octet du MDM, seccomp refuse toute autre connexion. **Limites.** L’hôte n’est pas limité par le noyau : c’est le programme qui choisit l’adresse d’après le nom, et un programme compromis par une réponse DNS pourrait joindre d’autres serveurs sur ces deux ports, ou envoyer de l’UDP n’importe où, jusqu’à la fin de l’échange.

**Isolement IP.** Le service permanent conserve les décisions de routage et de sécurité, les communications locales et le pilotage des VM. Il ne doit disposer ni de `AF_INET` ni de `AF_INET6`. Les lectures DNS des serveurs de tunnel et d’heure et les échanges directs des sondes de présence restent séparés de `fetch` (section [9.2](architecture/reseau.md#s9-2)). **Limite.** Le service permanent garde les deux familles de sockets IP, dont sa sonde de présence du niveau simple se sert (section [9.2](architecture/reseau.md#s9-2)) : une faille de ce service peut ouvrir des connexions IP sans passer par les tâches confinées.

**Tâches réseau du poste.** L’agent demande à systemd de démarrer des unités ponctuelles prédéfinies, sans privilèges, avec un confinement propre à chaque usage. Le téléchargement du système dispose de HTTPS et de la résolution de noms, le mode MDM du seul accès à l’instance autorisée, la résolution DNS des seuls échanges avec les résolveurs prévus et les sondes directes des seules destinations autorisées. L’agent choisit l’unité selon l’opération. Aucune demande extérieure ne fournit de nom d’unité, de commande ou de permission. Une tâche peut regrouper les échanges d’une même opération sous les mêmes droits. Elle cesse quand l’opération se termine ou que l’accès est retiré. Un échec ne fait jamais reprendre la communication par le service permanent. L’installation du système reste hors réseau (section [13.3](architecture/mises-a-jour.md#s13-3)).

Pour le téléchargement du système, la résolution DNS des serveurs VPN et d’heure et les échanges de la présence sur place, systemd reçoit les connexions locales réservées à root et lance un processus sous une identité temporaire sans privilèges. Une seule connexion transporte les demandes successives d’une opération, en Protobuf borné ; chaque échange de la présence sur place a la sienne et son processus. Les réponses et les fichiers sont vérifiés par l’agent. **Limite.** Le contrôle des résolveurs et des destinations HTTPS repose en partie sur chaque processus et sur le pare-feu commun. La restriction des familles de sockets ne garantit pas à elle seule une liste de destinations. La tâche de la présence sur place n’a pas cette limite : elle ouvre une connexion vers la seule adresse que donne l’agent, puis, avant de lire le premier octet du réseau, seccomp lui refuse toute autre connexion et tout envoi ailleurs. La sonde de présence du niveau simple reste dans le service permanent, avec ses deux familles de sockets IP (limite de l’isolement IP ci-dessus). Le choix d’unités prédéfinies pour ces tâches ne restreint pas à lui seul les autres appels de l’agent à systemd. Le retrait des accès IP directs exige de vérifier les droits effectifs des tâches et les programmes qui héritent des restrictions du service.

L’agent expose une API locale restreinte. Il traite comme non fiables l’interface et les processus de transport, y compris leurs réponses locales. Il vérifie la destination, la validité et l’authenticité des documents et empêche qu’un fichier soit substitué après contrôle. Un transport compromis peut retarder ou empêcher la synchronisation. L’agent garde la dernière politique valide, contrôle ses échéances et continue d’imposer les restrictions.

Le remplacement de l’agent est un mécanisme borné de `osixia-atoll-agent` et de son intégration aux services système, pas un troisième service permanent. La nouvelle version arrive par son paquet, avec les mises à jour de l’OS, et prend effet au démarrage suivant ; sur notre ISO, l’ordinateur revient au déploiement précédent si les services ne confirment pas leur démarrage (section [13.3](architecture/mises-a-jour.md#s13-3)).

La GUI n’a que l’API locale utilisateur autorisée : elle ne peut ni modifier directement les politiques actives ni demander une commande arbitraire.

<a name="s7"></a>

## 7. Contrats entre composants

<a name="s7-1"></a>

### 7.1 Canal entre l’agent invité, la passerelle des invités et l’interface

L’agent invité ne parle qu’à la **passerelle des invités** (`osixia-atoll-guest-gateway`), un processus de `osixia-atoll-ui` à part de l’interface, jamais à l’interface elle-même, à son frontend ni à `osixia-atoll-agent`. La passerelle concentre l’analyse des octets venus des invités dans un processus petit et sans secret : une faille de ce code ne donne accès ni à l’identité du poste auprès du MDM, ni à `osixia-atoll-agent`, ni au réseau.

**Processus.** Un service système permanent, démarré avec l’ordinateur et indépendant de la session, sous un compte à lui (`osixia-atoll-guest-gateway`), sans accès au répertoire de la session, aux sockets de `osixia-atoll-agent` ni à l’identité du poste ; durci (aucun réseau, seulement des sockets Unix, système en lecture seule, sans nouveaux privilèges, filtre des appels système, mémoire et tâches bornées). Quand l’interface ne répond pas, la passerelle le dit à l’agent invité, sans garder de demande en attente.

**Transport et identité.** Pour une VM QEMU, le canal est un port virtio-serial (`net.osixia.atoll.guest-agent`) relié sur l’hôte à une socket Unix propre à cette VM : aucun réseau ; sous Windows, le pilote `vioserial` de virtio-win. Une seule passerelle sert toutes les VM : elle sait de quelle VM vient un message par le chemin de sa socket, jamais par ce que déclare l’agent invité, si bien qu’une VM compromise ne peut pas se faire passer pour une autre ; elle découvre les sockets sans pouvoir en créer ni en renommer. Leur dossier (`/run/osixia-atoll/guest-agent/<îlot>/`) est créé par `osixia-atoll-agent`, modifiable par root seul ; `osixia-atoll-agent` ne donne au groupe de la passerelle que les sockets des îlots de la personne ouverte, et reprend les autres, à son démarrage comme au changement de personne ; la passerelle lâche un canal repris. Ni la session ni un îlot ne peuvent échanger les sockets de deux îlots.

**Protocole.** Sur ce canal, seuls les messages et les champs explicitement prévus par le contrat `osixia.atoll.guestagent.v1` sont autorisés.

- de l’invité : `Hello` (version et capacités, dont la passerelle garde l’intersection admise, section [13.1](architecture/mises-a-jour.md#s13-1)), `SendOffer` (proposer un envoi, section [11.7](architecture/isolation.md#s11-7)), et ce que demande sa mise à jour (section [13.1](architecture/mises-a-jour.md#s13-1)) ;
- de l’hôte : `Welcome`, `Screens` (le nombre d’écrans montrés, section [10.2](architecture/session.md#s10-2)), `Sharing` (s’il y a d’autres îlots vers qui envoyer, section [11.7](architecture/isolation.md#s11-7)), `Regional` (clavier et fuseau, section [10.6](architecture/peripheriques.md#s10-6)), `Clock` (heure de l’ordinateur), `FilesOpen` et `SendClosed` (le port des envois et leur issue).

Aucune commande shell, aucun chemin de fichier (une offre ne porte qu’un nom, vérifié), aucune adresse arbitraire, aucune instruction de modification système ; le contenu des envois et les liens passent par un port distinct, ouvert seulement pendant un envoi accepté (section [11.7](architecture/isolation.md#s11-7)). L’hôte affiche lui-même les indicateurs du poste dans sa barre (section [10.7](architecture/session.md#s10-7)). Le contrat ne permet à l’invité ni de recevoir le contenu de cette barre ni de demander l’ouverture d’une vue de l’hôte. L’agent invité ne verrouille pas la session de l’îlot : le poste verrouillé, les îlots sont en pause (section [11.1.3](architecture/session.md#s11-1-3)), le verrouillage automatique des îlots étant coupé.

**Trames.** Un message Protobuf de 4 Kio au plus, décodé strictement (champs et valeurs inconnus refusés, contraintes de chaque champ vérifiées) ; aucun protocole RPC ni pile HTTP exposé à l’invité. Le débit est limité par VM, le budget restant lié à l’îlot après une reconnexion, compté avant le décodage ; une violation coupe le canal au moins cinq secondes. Le décodeur est éprouvé par fuzzing.

**Avec l’interface**. La passerelle n’accepte que le compte que sert `osixia-atoll-agent` (section [6.2](architecture/identites-et-coffres.md#s6-2)), sans jamais lui parler : sa socket pour l’interface (`/run/osixia-atoll/guest-gateway.sock`), créée par systemd, est à root seul, et `osixia-atoll-agent` la donne au compte qu’il sert, jamais au compte de la fenêtre de démarrage, qui ne joint donc pas la passerelle. Le système refuse ainsi tout autre compte avant la passerelle ; elle vérifie en plus que celui qui se connecte est le propriétaire de la socket, et lâche l’interface quand il change. **Limite** : au changement de compte, en session ajoutée, l’ancienne interface reste connectée le temps que la passerelle le voie, ses îlots déjà repris ; sans suivi par le noyau (inotify), elle relit la socket toutes les 5 secondes. Le contrat entre elles est interne à `osixia-atoll-ui`. La passerelle ne transmet que des événements validés, avec l’identifiant d’îlot tiré du canal, jamais d’octets bruts, et l’interface les revérifie ; dans l’autre sens, une liste fermée de champs. Ni l’une ni l’autre ne fait d’un message invité une opération privilégiée : une modification système demande toujours une action de la personne dans l’interface, soumise à `osixia-atoll-agent`.

**Dépendances.** La passerelle est un programme à part, limité au décodeur du contrat invité, au contrat avec l’interface et à la bibliothèque standard, sans TLS, client MDM, client de `osixia-atoll-agent` ni Wails ; `make` vérifie ses dépendances contre une liste admise, pour qu’une faille du décodeur ne trouve dans ce processus ni le code ni les accès des autres composants.

**Compromission de la passerelle** : elle peut falsifier les annonces de version et les offres d’envoi d’un îlot, ou ne pas transmettre un message ; elle n’a accès ni à l’identité du poste, ni aux secrets, ni à `osixia-atoll-agent`, ni au réseau, et ne décide d’aucun envoi, que `osixia-atoll-agent` revérifie (section [11.7](architecture/isolation.md#s11-7)).

<a name="s7-2"></a>

### 7.2 Backend Go Wails vers agent

L’API locale exprime des intentions typées, une par demande : ajouter un îlot, rejoindre un réseau, donner un périphérique à un îlot, ouvrir le coffre, changer un réglage dans les bornes de la politique…

Ce sont des messages Protobuf bornés sur une socket Unix locale, contrat `osixia.atoll.agent.v1`, sans gRPC ; l’agent vérifie l’identité de l’appelant à la connexion, refuse les champs et valeurs inconnus, et valide arguments et autorisations à chaque appel. L’interface suit l’état par une demande d’attente (`ACTION_WATCH`), à laquelle l’agent répond dès qu’il change. L’agent utilise les interfaces système adaptées, sans exécuter de script fourni par l’interface. Les états courants transmis par l’agent et les erreurs structurées ne contiennent aucun secret. Les erreurs ne révèlent pas de détails internes au frontend.

Seule la réponse à une opération explicitement prévue et autorisée peut transmettre un secret au backend Go de Wails pour l’usage défini par le contrat. Le backend ne transmet au frontend que les secrets destinés à être affichés, comme un nouveau code d’activation ou de secours. Un jeton de catalogue privé reste réservé au backend pour la lecture du catalogue (section [12.9](architecture/ilots.md#s12-9)).

Les bindings Wails exposent uniquement les méthodes nécessaires. L’application charge ses ressources locales et contrôle les navigations et ouvertures externes. Du contenu invité ou distant ne doit pas devenir du code dans la WebView.

<a name="s14"></a>

## 14. Règle de développement des interfaces

Les deux frontends emploient les composants natifs de shadcn/ui selon les règles d’interface d’AGENTS.md (section [Technologies](AGENTS.md#technologies), puce « Interface »).

<a name="s16"></a>

## 16. Références techniques pour les propositions

- [Pilote QEMU/KVM de libvirt](https://www.libvirt.org/drvqemu.html).
- [Formats de disque QEMU : QCOW2 et images de référence](https://www.qemu.org/docs/master/system/images.html#disk-image-file-formats).
- [Contrôle de cohérence des images avec qemu-img](https://www.qemu.org/docs/master/tools/qemu-img.html#cmdoption-qemu-img-check).
- [QMP et gestion libvirt](https://www.libvirt.org/manpages/virsh.html).
- [Sauvegarde et reprise de l’état d’exécution d’une VM avec libvirt](https://www.libvirt.org/manpages/virsh.html#save).
- [Backends graphiques virtio-gpu de QEMU](https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html).
- [Description des périphériques et backends audio libvirt](https://www.libvirt.org/formatdomain.html).
- [Canaux libvirt virtio-serial reliés à une socket Unix de l’hôte](https://www.libvirt.org/formatdomain.html#channel).
- [Multi-écran SPICE](https://www.spice-space.org/multiple-monitors.html).
- [FAQ cryptsetup/LUKS : clés de volume et emplacements de déverrouillage](https://kernel.googlesource.com/pub/scm/utils/cryptsetup/cryptsetup/+/refs/heads/master/FAQ.md).
- [Enrôlement LUKS2 avec TPM2, PIN et suppression des anciens accès](https://github.com/systemd/systemd/blob/main/man/systemd-cryptenroll.xml).
- [Spécification des UKI (UAPI Group)](https://uapi-group.org/specifications/specs/unified_kernel_image/).
- [ukify : construction et signature des UKI et des politiques PCR](https://github.com/systemd/systemd/blob/main/man/ukify.xml).
- [systemd-boot : enrôlement des clés Secure Boot depuis l’ESP](https://github.com/systemd/systemd/blob/main/man/loader.conf.xml).
- [systemd-pcrlock : politiques TPM et prévention des retours de version](https://github.com/systemd/systemd/blob/main/man/systemd-pcrlock.xml).
- [Vérification de l’intégrité des volumes avec dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html).
- [fs-verity : intégrité des fichiers en lecture seule et authentification des empreintes](https://docs.kernel.org/filesystems/fsverity.html).
- [OSTree : système en arbre de fichiers signé, déploiements et deltas](https://ostreedev.github.io/ostree/).
- [composefs : montage vérifié par fs-verity d’un arbre de fichiers](https://github.com/composefs/composefs).
- [APT : téléchargement séparé de l’installation des paquets](https://manpages.debian.org/trixie/apt/apt-get.8.en.html).
- [NixOS : préparation d’une configuration et activation au prochain démarrage](https://nixos.org/manual/nixos/stable/#sec-changing-config).
- [Profils d’énergie disponibles et état appliqué via power-profiles-daemon](https://upower.pages.freedesktop.org/power-profiles-daemon/gdbus-org.freedesktop.UPower.PowerProfiles.html).
- [UPower : état d’alimentation et batterie composite](https://upower.freedesktop.org/docs/UPower.html).
- [Network UPS Tools : supervision d’onduleurs locaux et partagés sur le réseau](https://networkupstools.org/docs/user-manual.chunked/ar01s02.html).
- [Modèle de sécurité des conteneurs LXC](https://linuxcontainers.org/lxc/security/).
- [Exemple de conception d’un moteur de microVM : Firecracker](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md).
- [Informations matérielles DMI/SMBIOS et limites de fiabilité](https://manpages.debian.org/bookworm/dmidecode/dmidecode.8.en.html).
- [RFC 8628, section 3.3.1 : principe de validation depuis un autre appareil avec un QR code](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.3.1), référence de parcours sans choix arrêté du protocole d’enrôlement.
- [systemd-cryptsetup : déverrouillage des volumes et acquisition temporaire des secrets](https://github.com/systemd/systemd/blob/main/man/systemd-cryptsetup.xml).
- [crypttab : configuration des volumes chiffrés](https://github.com/systemd/systemd/blob/main/man/crypttab.xml).
- [RFC 8915, Network Time Security](https://www.rfc-editor.org/rfc/rfc8915.html).
- [Chrony, configuration des sources d’heure authentifiées](https://chrony-project.org/doc/4.7/chrony.conf.html).
