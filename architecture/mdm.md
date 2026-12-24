# MDM et gestion centralisée

[Architecture et sommaire](../ARCHITECTURE.md#sommaire)

- [7.3 Échanges du poste avec le MDM](#s7-3)
- [12. MDM et administration](#s12)
- [12.1 Déploiement et dimensionnement](#s12-1)
- [12.2 Authentification des administrateurs](#s12-2)
- [12.3 Distribution des îlots par le MDM](#s12-3)

<a name="s7-3"></a>

### 7.3 Échanges du poste avec le MDM

**Contrat de transport.** Les règles de cette section supposent un client MDM connecté au serveur. **Limite** : le client n’échange rien avec le MDM par le réseau (section [5](../ARCHITECTURE.md#s5), « Contrôles du mode `--mdm` »). Le MDM fournit, versionnées et signées, la configuration de l’organisation, celle de chaque ordinateur et la politique de chaque personne (section [2.1](installation.md#s2-1)), ciblées sur le poste ou ses groupes. Les signatures se vérifient localement, indépendamment de la sécurité du transport.

Les versions de protocole, la rotation des certificats et des clés de signature et les migrations de schéma sont explicites. Une requête rejouée ne répète pas une opération non idempotente. Les images et artefacts téléchargés sont vérifiés avant utilisation.

**Contrats ouverts.** Le MDM expose deux API HTTP décrites en OpenAPI 3.1, rédigées avant leur implémentation et publiées pour les intégrations des clients :

- l’**API poste** (`/device/v1`), utilisée par l’agent via le mode MDM de `osixia-atoll-fetch` : inscription, politiques et enveloppes, remontée d’état et du journal d’audit (section [13.2](administration.md#s13-2)), demandes d’assistance, téléchargements ; authentification mutuelle TLS avec l’identité du poste ;
- l’**API d’administration** (`/admin/v1`), utilisée par la console et les outils des clients ; authentification par compte local, LDAP ou OIDC et contrôle des rôles (section [12.2](#s12-2)).

HTTP/1.1 et HTTPS classiques, sans protocole RPC, y compris sur les liaisons lentes. **Transport entre le poste et le MDM.** Dès l’inscription, la session TLS relie directement le poste au MDM, y compris si un proxy relaie les octets sans les déchiffrer. L’organisation exclut ces échanges de l’inspection TLS. Le poste refuse tout certificat inattendu ou expiré selon les règles de la section [6.0](installation.md#s6-0), sans dérogation possible, même pour un administrateur. Les téléchargements sont des ressources immuables, avec reprise et validation. Le poste interroge le MDM par requêtes conditionnelles, avec une temporisation aléatoire pour étaler la charge du parc. Le code serveur et client est généré à partir des spécifications.

**Ce que l’ordinateur donne au MDM.** Rien d’autre que ce qui suit, et seulement à son MDM.

- *À l’inscription*, dans la demande (section [6.0](installation.md#s6-0)) : l’empreinte du fichier d’organisation reçu, qui lie la demande à cette organisation ; les clés publiques du poste et l’endroit de sa clé de signature (TPM ou logicielle) ; l’échéance ; la version d’Atoll ; le mode (notre ISO ou session ajoutée), d’après lequel le MDM refuse une session ajoutée (section [2.1](installation.md#s2-1), « Gestion par un MDM ») ; la chaîne renforcée ou non, la présence d’un TPM, le chiffrement du disque ; le fabricant, le modèle et le numéro de série lus dans le DMI/SMBIOS, pour éviter les erreurs d’affectation, sans prouver l’identité du poste. Ces constats sont des déclarations du poste tant que le TPM n’atteste rien.
- *Son état*, à chaque échange : les versions d’Atoll, du système et des images des VM système ; les mises à jour (disponible, téléchargée, en attente d’un redémarrage et depuis quand, reportée et jusqu’à quand, en échec), le délai pour redémarrer, sa fin et si les îlots ne s’ouvrent plus (section [13.3](mises-a-jour.md#s13-3), « Délai pour redémarrer »), et depuis quand le système n’est plus à jour (section [13.3](mises-a-jour.md#s13-3), « Ordinateur trop ancien ») ; la révision appliquée de chaque document (organisation, ordinateur, politique de chaque personne) ; les protections (Secure Boot, chaîne renforcée, chiffrement, disque authentifié ou non et demandé ou non par l’organisation, un secteur refusé depuis le démarrage (section [6.0.1](identites-et-coffres.md#s6-0-1), « Chiffrement authentifié »), TPM, code administrateur posé, avec l’identifiant du changement qui l’a donné, vide pour un code choisi sur place) ; les personnes du poste par leur identifiant, si chacune a commencé et si elle a été ajoutée sur place, avec l’identifiant de la source seulement si ses règles du MDM ont été copiées sur ce même ordinateur (section [8.2](politiques.md#s8-2)) ; tous les îlots de chaque personne, ajoutés par elle compris, et leur version, un îlot sans image vérifiée donné comme « îlot non vérifié », sans le nom que la personne lui a donné ; le retrait d’un îlot par la politique (section [8.5](politiques.md#s8-5), « Présence levée »), avec sa raison (interdit, plus imposé) et ce qu’il attend (l’ouverture de l’espace, la fermeture de l’îlot, la reprise après un échec), puis, une fois effacé et alors seulement, l’îlot, la raison et la date, le dernier retrait de chacun, gardé jusqu’à un échange réussi, 128 au plus sur l’ordinateur, les plus anciens oubliés au-delà ; la demande de certificat de l’ordinateur pour les réseaux d’entreprise, quand l’un d’eux la demande ou que sa clé existe, l’état du certificat (prêt, absent, expiré, pas encore valable, d’une autre clé, TPM inutilisable, occupé ou changé) et son échéance (section [9.5](reseau.md#s9-5), « Certificat de l’ordinateur »), jamais le nom du réseau ; l’espace disque libre ; le journal de l’ordinateur en panne, depuis quand et combien de lignes manquent, ou sa dernière panne depuis le démarrage de `osixia-atoll-agent`, avec sa fin (section [13.2](administration.md#s13-2), « Journal en panne ») ; le dernier retour à la version précédente qui a repris d’anciens fichiers de l’état, avec les deux versions, sa date et les parties reprises, jusqu’à la mise à jour suivante (section [13.3](mises-a-jour.md#s13-3), « État d’Atoll et retour arrière ») ; la date du dernier échange.
- *Avec le journal sécurisé* (section [13.2](administration.md#s13-2), « Journal sécurisé ») : sa clé de vérification, jusqu’à ce que le MDM réponde qu’il la garde durablement (`JournalKey` et `JournalKeyReceived`, `contracts/proto/osixia/atoll/mdmreport/v1`) ; les pannes de l’ordinateur (VM système tombée puis revenue, service en échec, programme planté, erreur du noyau), sans le texte de leurs messages ; et le journal d’audit : changements de politique, décisions d’autorisation et opérations sensibles, essais des codes, création et fermeture des coffres, état des tunnels, mises à jour réussies ou en échec, îlot refusé en attendant un redémarrage, avec la version prête, jamais l’îlot (section [13.2](administration.md#s13-2), « Codes, espaces, réseaux privés et mises à jour »). Un essai y donne la sorte de code et son résultat, jamais le code ni sa longueur ; un tunnel, son changement d’état et sa cause avec un identifiant tiré au hasard, jamais son nom ni son serveur, ajouté par la personne ou non. Une action sous le code administrateur et un changement des règles y donnent la personne de la session par son identifiant (section [13.2](administration.md#s13-2), « Imputation ») ; la clé du réseau privé de l’ordinateur ou celle des réseaux d’entreprise changée, et leur certificat installé, n’y donnent rien d’autre, ni la clé, ni le certificat, ni le nom du réseau. Un envoi de fichiers entre îlots y donne le nombre, la taille et le nom de chaque fichier et son issue (envoyé, refusé, échec, annulé) ; un envoi de texte copié, la taille et l’empreinte du texte et son issue, un lien ouvert d’un îlot dans un autre, le seul nom de son site (`example.org`) et son issue (section [11.7](isolation.md#s11-7), « Politique ») ; un périphérique, son type, son numéro de série et la décision (utilisé, refusé) ; un enregistrement de l’audit du noyau, sa règle, l’appel système, son résultat, les comptes et le programme système en cause, sans ligne de commande ni chemin.
- *Le code administrateur tiré après un usage*, sur un ordinateur géré (section [12.10](administration.md#s12-10), « Rotation du code sur un poste géré ») : l’identifiant du changement et le code chiffré pour la clé de chiffrement du MDM, à chaque échange jusqu’à ce que le MDM réponde qu’il le garde durablement, par ce même identifiant (`AdministratorCodeChange` et `AdministratorCodeReceived`, `contracts/proto/osixia/atoll/mdmreport/v1`). Le MDM le garde chiffré, n’en confirme la réception qu’une fois écrit durablement, et en réserve la lecture à l’assistance habilitée, chaque lecture journalisée et imputée à qui l’a faite.
- *Les demandes d’assistance* (ci-dessous).

**Jamais.** Ni le contenu du coffre ou des îlots, ni mot de passe, code ou clé, hors la clé de vérification du journal sécurisé et le code administrateur chiffré pour le MDM, ni les réseaux Wi-Fi utilisés, ni la position de l’ordinateur, ni les sites visités dans un îlot, hors le nom du site d’un lien ouvert d’un îlot dans un autre avec le journal sécurisé. « À propos » dit à la personne ce que son organisation voit.

**Pas d’effacement à distance.** Le MDM n’a aucun ordre pour effacer un ordinateur : volé, il n’aurait pas de réseau pour le recevoir, personne n’ouvrant son espace (section [2.1](installation.md#s2-1)), et une erreur ou un MDM compromis effacerait un parc. Perdu ou volé, l’organisation le retire du MDM et lui ferme ses serveurs ; les données des personnes restent chiffrées dans leur coffre. Le retrait d’un îlot par la politique, effacement compris, est une autre règle (section [8.5](politiques.md#s8-5), « Présence levée »), qu’un MDM compromis pourrait employer.

**Demande d’assistance**. Avec un MDM, la personne peut envoyer une demande à son organisation, que la console montre comme une alerte. L’interface remet la demande à l’agent qui la fait transmettre par l’API poste. Elle porte le texte de la personne, facultatif, borné et transmis comme du texte brut, jamais interprété, avec le nom de l’ordinateur, la version d’Atoll et l’état déjà remonté ; rien du coffre ni des îlots. L’écran dit ce qui part avant l’envoi. Ce n’est pas une décision de sécurité : `osixia-atoll-ui` espace les envois ; une session compromise peut en envoyer de fausses ou en empêcher. Sans MDM, pas de demande : l’assistance se joint par les coordonnées de l’organisation.

**Documents signés.** Configurations, politiques, manifestes et enveloppes destinées à l’agent sont des documents autonomes, signés sur leurs octets exacts, décrits en JSON Schema et versionnés indépendamment des API, qui les transportent sans les réencoder : ni un proxy ni une évolution de l’API ne modifient les octets signés. Le parcours USB hors ligne transporte les mêmes documents ; la demande et la réponse d’inscription, elles, sont en Protobuf canonique, la réponse étant le même fichier par clé ou par le réseau et portant ces documents signés (section [6.0](installation.md#s6-0), « Fichiers et vérifications »). Le protocole ne fixe pas de format de signature commun à tous les échanges.

**Vérification locale.** Pour les configurations et politiques, `contracts/policy` vérifie la signature Ed25519 de la clé du MDM et son certificat jusqu’à une CA de l’organisation, avec sa liste de révocation (section [6.0](installation.md#s6-0), « Autorités »). La signature couvre le préfixe propre au MDM suivi des octets exacts du document. Cette vérification et l’application des verrous (section [8.2](politiques.md#s8-2)) fonctionnent indépendamment du client MDM.

<a name="s12"></a>

## 12. MDM et administration

**Répartition des responsabilités.** Dans le modèle de gestion centralisée, le serveur MDM distribue les documents de l’organisation par l’intermédiaire du client du poste. La vérification des signatures (section [7.3](#s7-3)), la conservation des documents (section [2.1](installation.md#s2-1)) et l’application des règles et des verrous (section [8.2](politiques.md#s8-2)) relèvent de `osixia-atoll-agent` et restent indépendantes du transport.

Avec ou sans MDM, les mêmes documents décrivent un poste : la configuration de l’organisation et celle de l’ordinateur, transportées par le fichier d’organisation (section [6.0](installation.md#s6-0)), et la politique de chaque personne (section [8](politiques.md#s8)). Avec le MDM, le serveur les signe. Sans MDM, l’administrateur local les règle, et l’export de la politique les emporte sur une clé (section [8](politiques.md#s8)). Les îlots arrivent par les catalogues et les fichiers d’îlot, signés par leur éditeur, avec ou sans MDM (sections [12.7](ilots.md#s12-7) et [12.9](ilots.md#s12-9)). Une politique reçue sur une clé ne lève jamais une restriction imposée par le MDM ; les décisions de sécurité restent à `osixia-atoll-agent`.

**Serveur et console.** Le backend MDM sépare l’identité des postes de celle des administrateurs. L’authentification administrative permet une authentification forte et des rôles qui limitent les opérations sur les postes, les politiques et les secrets.

La console prépare une politique, contrôle sa cohérence, puis la publie explicitement. Le backend garde l’historique des révisions et leur auteur. La portée d’une publication est visible, pour limiter les erreurs touchant tout un parc.

Les clés de signature des politiques sont séparées des données ordinaires et réservées au mécanisme de publication autorisé. Les secrets des réseaux privés ne sont jamais en clair dans une politique : ils voyagent dans des enveloppes chiffrées pour le poste (section [6.1.1](identites-et-coffres.md#s6-1-1)), leur rotation suit la section [6.3](identites-et-coffres.md#s6-3).

<a name="s12-1"></a>

### 12.1 Déploiement et dimensionnement

Chaque organisation a sa propre instance MDM, sur un cluster Kubernetes, sans application multitenant partagée. Identités de postes, données, clés de signature et secrets restent séparés entre instances.

Dimensionnement pour **10 000 postes par organisation**. La capacité dépend du rythme de synchronisation, des volumes d’audit, de la rétention et de la taille des artefacts. Prévoir des API répliquées, une coordination explicite des tâches de fond, des reprises idempotentes, une limitation de charge et des reconnexions étalées au hasard, pour éviter une synchronisation massive du parc.

Les données durables résistent au remplacement des pods. Les images sont sur un volume persistant du cluster, servies directement par le backend du MDM (section [12.3](#s12-3)), avec des limites de concurrence et de débit qui préservent les requêtes de politiques et d’administration. Kubernetes ne garantit pas à lui seul la disponibilité ni la restauration des données.

L’architecture permet sauvegardes, restauration et rotation des clés sans réinscrire inutilement tout le parc.

<a name="s12-2"></a>

### 12.2 Authentification des administrateurs

Trois modes : comptes locaux par mot de passe, LDAP et OpenID Connect (OIDC, interprétation retenue du besoin « OpenID »). Ils concernent l’administration du MDM ; l’identité des postes reste distincte et les personnes s’authentifient toujours dans leurs VM.

Comptes locaux : dérivation robuste avec sel, protection contre les tentatives répétées, récupération contrôlée. LDAP : chiffré, serveur vérifié, droits de lecture minimaux. OIDC : émetteur, destinataire et validité des jetons vérifiés, flux adapté à une console web.

Les identités externes sont liées à des identifiants stables ; un nom ou une adresse identique ne suffit pas à fusionner des comptes. Groupes LDAP et claims OIDC ne donnent des rôles que par un mapping explicite.

<a name="s12-3"></a>

### 12.3 Distribution des îlots par le MDM

Le MDM publie les îlots de son organisation comme tout éditeur : un catalogue signé et des fichiers d’îlot (sections [12.7](ilots.md#s12-7) et [12.9](ilots.md#s12-9)), sur un volume persistant, servis en HTTPS par son backend, en flux, mémoire bornée, avec reprise, annulation et limites de concurrence et de débit. Le service ne donne que la lecture des fichiers publiés ; un identifiant ne désigne jamais un chemin du volume. Un catalogue privé demande l’accès de la personne (section [2.1](installation.md#s2-1)) ; les droits sont vérifiés à chaque requête, reprise comprise, et connaître l’adresse d’un fichier ne le rend pas public. Seuls les fichiers complets et vérifiés sont publiés ; un import pas terminé reste en zone de préparation, invisible des postes, et passe la validation de la section [12.5](ilots.md#s12-5) avant d’être signé par un administrateur habilité.

Sur le poste, rien ne change d’un catalogue d’éditeur : téléchargement par `osixia-atoll-fetch`, avec la règle de débit de la section [13.3](mises-a-jour.md#s13-3), sans échéance qui bloque, repris après coupure ou redémarrage ; vérification de la signature du manifeste et de l’empreinte du disque, inspection confinée, ajout vérifié par `osixia-atoll-agent` (sections [12.7](ilots.md#s12-7) et [12.10](administration.md#s12-10)). Une ancienne version signée n’est acceptée que si la politique l’admet encore (section [12.9](ilots.md#s12-9)). Pour les sites mal connectés, la clé de catalogues est le parcours ordinaire (section [12.4](ilots.md#s12-4)).

[Architecture et sommaire](../ARCHITECTURE.md#sommaire)
