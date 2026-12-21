# Validation de sécurité

[Architecture et sommaire](../ARCHITECTURE.md#sommaire)

<a name="s15"></a>

## 15. Validation de sécurité attendue

Chaque scénario d’acceptation renvoie à la section qui fixe la règle.

**Invités et passerelle**

- Un invité compromis envoie un message malformé, hors liste ou trop gros, se fait passer pour un autre îlot ou sature le canal : refusé, coupé, mis au repos (section [7.1](../ARCHITECTURE.md#s7-1)).
- La passerelle est compromise : elle ne lit ni secret ni identité du poste, ne joint ni `osixia-atoll-agent` ni le réseau, et ne décide d’aucun envoi (section [7.1](../ARCHITECTURE.md#s7-1)).
- Une VM exploite l’émulation graphique ou un périphérique virtuel : elle reste dans son processus, sans accès aux autres îlots, au reste du coffre ni aux sockets de `osixia-atoll-agent` (sections [11.1](isolation.md#s11-1), [11.3](session.md#s11-3)).
- Un îlot dessine une imitation de la barre ou d’une fenêtre de l’hôte : elle reste sous la vraie barre, qui nomme l’îlot affiché (section [10.7](session.md#s10-7)).
- Le partage d’écran d’un îlot ne montre ni l’interface ni les autres îlots (section [11.3](session.md#s11-3)).

**Interface et `osixia-atoll-agent`**

- Une interface compromise demande ce que la politique ou la configuration interdit, ou un secret : `osixia-atoll-agent` refuse (sections [5](../ARCHITECTURE.md#s5), [8.2](politiques.md#s8-2)).
- Une personne demande l’état ou les îlots d’une autre : `osixia-atoll-agent` ne répond que pour la personne ouverte (section [2.1](installation.md#s2-1)).
- Un programme du compte servi lancé hors de la session à l’écran, depuis une connexion à distance ou comme service de son gestionnaire de services : `osixia-atoll-agent` refuse ses demandes (section [6.2](identites-et-coffres.md#s6-2)).
- Le code administrateur est essayé en série, puis `osixia-atoll-agent` redémarre ou l’horloge recule : les essais restent freinés ; avec un TPM, aucun vérificateur du disque ne permet de les déplacer hors ligne (section [12.10](administration.md#s12-10)).
- Le TPM refuse, disparaît ou a été effacé : la cause est distinguée d’un code faux, aucun repli logiciel ni ouverture automatique de l’administration (section [12.10](administration.md#s12-10)).
- L’autorisation « lockout » du TPM est lue sur son bus, ou `agent/admin.json` est copié : ni l’une ni l’autre ne permet de chercher le code administrateur hors ligne ; la valeur ne s’ouvre qu’après la vérification du code, et une coupure à chaque étape de la pose, du changement ou du retrait du code laisse le TPM et le fichier cohérents, ou une autorisation reposée ou un changement fini à la vérification suivante (section [12.10](administration.md#s12-10)).
- Une coupure pendant la création, le changement ou le retrait du code laisse un état cohérent ; un fichier invalide ou perdu après initialisation ne rend pas l’administration libre (section [12.10](administration.md#s12-10)).
- Un modèle importé sans MDM respecte l’autorisation locale ; avec un MDM indisponible, seule l’autorisation préalable applicable permet la création locale. Aucun verrou du MDM du destinataire n’est levé ; l’état de base exclut les modifications des îlots sources (section [8.6](politiques.md#s8-6)).
- Un réglage verrouillé pour tous par le MDM est refusé en mode administrateur, par la personne et à l’import ; un document de verrous altéré, d’un autre poste ou plus ancien est refusé et ne lève rien (section [8.2](politiques.md#s8-2)).
- Un export protégé par son code généré ou son mot de passe choisi s’importe sans modifier le code administrateur ; mauvais code, paramètres de dérivation hors bornes ou fichiers altérés sont refusés (section [8.6](politiques.md#s8-6)).

**Démarrage, coffres et récupération**

- Avec la chaîne renforcée, le noyau, l’initramfs ou la ligne de commande sont modifiés, une UKI non signée est présentée, Secure Boot est coupé : `root` et data ne s’ouvrent pas (section [6.0.1](identites-et-coffres.md#s6-0-1)).
- Avec la chaîne renforcée, l’UKI authentique démarre un autre `root`, en clair, ou le système en marche, l’initramfs quitté, demande au TPM la clé de `root` : le TPM refuse ; data, sans serrure TPM, ne s’ouvre que par sa clé gardée dans `root`. Une UKI d’une nouvelle version, signée de la même clé de politique, les ouvre sans nouvelle liaison (section [6.0.1](identites-et-coffres.md#s6-0-1)).
- Avec la chaîne renforcée, dbx change : `root` s’ouvre au démarrage suivant, puis la serrure de l’ancien PCR 7 a disparu ; une coupure à chaque étape (liaison, écriture de dbx, retrait) laisse `root` ouvert au démarrage suivant ; un PCR 7 suivant qui ne peut pas être prévu fait refuser la liste, dbx inchangée. Une version d’une nouvelle clé de la politique du PCR 11 ouvre `root`, le retour à la précédente aussi tant que son UKI est sur la partition EFI ; ensuite, une UKI de l’ancienne clé ne l’ouvre plus (sections [6.0.1](identites-et-coffres.md#s6-0-1) et [6.3](identites-et-coffres.md#s6-3)).
- Avant le secret, une console, une combinaison de touches, un périphérique Thunderbolt ou USB non admis ne donnent ni shell ni accès à la mémoire (sections [6.0.1](identites-et-coffres.md#s6-0-1), [11.6.2](peripheriques.md#s11-6-2)).
- Deux personnes, même avec le même secret, n’ouvrent chacune que leur coffre ; aucune ne peut lire ni modifier celui de l’autre, ni ce qu’elle a hors coffre réservé à root (sections [2.1](installation.md#s2-1), [6.1](identites-et-coffres.md#s6-1)).
- Après un changement de PIN, l’ancien PIN, même avec une copie ancienne de `agent/vault-pins.json`, n’ouvre plus le coffre ; un changement coupé à chaque étape laisse le coffre ouvert par l’ancien PIN ou par le nouveau (sections [6.0.1](identites-et-coffres.md#s6-0-1), [6.3](identites-et-coffres.md#s6-3)).
- Une clé de secours utilisée est remplacée ; la serrure de récupération ouvre un coffre avec la clé de récupération du poste (sections [6.0.1](identites-et-coffres.md#s6-0-1), [6.3](identites-et-coffres.md#s6-3)).
- Après un changement du code administrateur, l’ancien code, même avec une copie ancienne de `agent/admin.json`, n’ouvre ni la nouvelle clé privée de récupération ni la nouvelle autorisation « lockout » ; un coffre pas encore rouvert se récupère avec le nouveau code ; l’ancienne clé est oubliée dès que plus aucun coffre ni aucune donnée en attente ne lui est scellé (sections [6.3](identites-et-coffres.md#s6-3), [12.10](administration.md#s12-10)).
- Un en-tête de `root` ou de data copié avant le premier démarrage n’ouvre plus le volume une fois sa clé renouvelée, ni l’ancienne clé de data lue dans `root`, ni une clé de `root` lue avant le renouvellement ; une coupure pendant le rechiffrement laisse `root` ouvert par le TPM et data par sa clé dans `root` au démarrage suivant, qui reprend le rechiffrement, et la serrure provisoire n’ouvre jamais la nouvelle clé (section [6.0.1](identites-et-coffres.md#s6-0-1)).
- Un disque ancien est restauré : le retour est détecté (section [6.0.1](identites-et-coffres.md#s6-0-1)).

**Installation et MDM**

- Un fichier d’organisation altéré, d’une autre organisation ou présenté à un ordinateur déjà inscrit ou qui n’est plus neuf est refusé (section [6.0](installation.md#s6-0)).
- Un document altéré, destiné à un autre poste ou plus ancien est refusé ; le MDM indisponible puis un redémarrage laissent les fonctions permises et l’isolement (sections [8.3](politiques.md#s8-3), [8.7](politiques.md#s8-7)).
- La connexion tombe pendant l’inscription, puis l’interface ou `osixia-atoll-agent` redémarre : la reprise retrouve la même inscription sans nouvelle approbation (section [6.0](installation.md#s6-0)).

**VM système et périphériques**

- Une clé au système de fichiers malformé, un périphérique à la fois stockage et clavier, une classe inconnue n’exposent que la VM USB ; un message hors schéma de cette VM est refusé (section [11.6.1](peripheriques.md#s11-6-1)).
- L’USB tenu par l’ordinateur, une clé lue ou écrite n’est montée que dans l’espace de montage de la tâche du service du coffre, que la session ne voit pas ; `osixia-atoll-agent` n’a pas le droit de monter (section [11.6.1](peripheriques.md#s11-6-1)).
- Seuls les claviers admis selon la section [11.6.1](peripheriques.md#s11-6-1) peuvent saisir du texte ; une souris sous le même concentrateur qu’un clavier en attente, ou apparue avec lui, ne clique pas avant que ce clavier soit accepté (section [11.6.1](peripheriques.md#s11-6-1)) ; la VM USB tuée redémarre. Après trois échecs, vérifier sur notre ISO le repli signalé et, avec `usbFallbackOff`, la poursuite des redémarrages sans repli. En session ajoutée, vérifier la restitution de tout l’USB dans les deux cas (section [11.6.1](peripheriques.md#s11-6-1)).
- Un périphérique branché alors qu’aucun îlot n’y a droit reste en attente ; une règle qui l’interdit le retire aussitôt (section [10.4](peripheriques.md#s10-4)).
- Une carte réseau USB ou un périphérique composite à fonction réseau ne donne pas de sortie à un îlot sans réseau ou en sortie par réseaux privés (sections [9](reseau.md#s9), [10.4](peripheriques.md#s10-4)).
- Une bascule de fonction (section [11.6.5](isolation.md#s11-6-5)) est interrompue, ou la personne ne confirme pas : retour à l’état d’avant, jamais une fonction à moitié donnée.

**Réseau**

- Un îlot en sortie par ses réseaux privés ne joint rien hors de ses tunnels, pendant un redémarrage ou un arrêt de la VM VPN comme quand elle est compromise ; ni fuite de DNS ni d’IPv6 au changement de réseau (sections [9](reseau.md#s9), [11.6.3](reseau.md#s11-6-3)).
- Une VM réseau compromise ne fait accepter aucun document et n’atteint ni l’hôte ni les îlots hors de leurs règles (section [11.6.3](reseau.md#s11-6-3)).
- La VM réseau démarre sans aucun secret de Wi-Fi ; elle n’obtient que celui d’un réseau enregistré pour la personne ouverte, que les règles laissent rejoindre et qu’elle dit à portée, au débit borné ; toute autre demande est refusée (section [11.6.3](reseau.md#s11-6-3)).
- Deux îlots sur un même tunnel ne se parlent pas sans règle qui le permette (section [9](reseau.md#s9)).

**Îlots et images**

- Refuser un fichier d’îlot dont le parent ne correspond pas à la couche déclarée, qui contient des données externes ou dont la structure est incohérente ou hors limites, même bien signé. À l’ajout, vérifier le refus d’une signature fausse sous une clé connue ou d’une clé révoquée, y compris pour un parent déjà présent. Vérifier séparément les règles des fichiers non signés ou signés par une clé inconnue (sections [12.5](ilots.md#s12-5), [12.7](ilots.md#s12-7) et [12.9](ilots.md#s12-9)).
- Une personne ne voit ni les images privées ni les îlots d’une autre (section [2.1](installation.md#s2-1)).
- Une image encore utilisée n’est pas retirée ; deux îlots d’une même image ont chacun leur surcouche et leur TPM virtuelle (sections [11.2](isolation.md#s11-2), [12.11](ilots.md#s12-11)).
- Une mise à jour d’îlot interrompue ne se compte pas comme faite et ne perd pas le travail (section [12.9](ilots.md#s12-9)).
- Un ancien catalogue signé, resservi après celui qui a mis à jour un îlot, ne lui fait prendre aucune version, remise à neuf comprise (section [12.9](ilots.md#s12-9)).
- Un îlot réécrit l’en-tête de son disque pour nommer un autre parent : il ne démarre pas, et libvirt n’ouvre aucun fichier que nomme cet en-tête (section [11.2](isolation.md#s11-2)).
- Une demande directe de sauvegarde, de restauration ou de réinitialisation interdite laisse le disque, les points de sauvegarde et l’état de l’îlot intacts (section [11.2.5](isolation.md#s11-2-5)).
- Deux relais simultanés ont des comptes distincts. L’arrêt ou la révocation de l’un laisse l’autre continuer. Un échec d’attribution du compte empêche le transfert (section [11.7](isolation.md#s11-7)).
- Une demande d’envoi pendant un clic dans l’îlot ne doit ni capter ce clic ni ouvrir de fenêtre. Ouvrir la demande depuis la barre, puis reconnecter la source avec une autre demande de même identifiant. Le choix précédent ne doit déclencher aucun envoi ([§11.7](isolation.md#s11-7)).
- Un envoi entre îlots que la cohabitation ou les règles refusent est refusé par `osixia-atoll-agent`, quoi que dise l’interface (section [11.7](isolation.md#s11-7)).

**Mises à jour**

- Un paquet ou une UKI non signés, ou un dépôt ancien présenté comme récent, ne s’installent pas ; une interface compromise peut retarder une mise à jour, pas en faire passer une autre (section [13.3](mises-a-jour.md#s13-3)).
- Les reports ne dépassent pas leurs règles, hors ligne, interface fermée et après redémarrage (section [13.3](mises-a-jour.md#s13-3)).
- Un démarrage raté après mise à jour revient seul à la version d’avant (section [13.3](mises-a-jour.md#s13-3)).
- Sur notre ISO, un programme de `/usr` modifié, même par root, ne se lit plus ; un arbre non signé ou d’une autre clé ne se déploie pas (section [13.3](mises-a-jour.md#s13-3), avec la mise à jour sur le poste).

**Verrouillage et énergie**

- Dans chacun des trois modes, interrompre la création du coffre, puis tenter d’ouvrir l’espace personnel et de démarrer un îlot. L’agent doit refuser les deux opérations jusqu’à l’ouverture du coffre, même si la bienvenue est désactivée ([§2.1](installation.md#le-coffre)).
- Poste verrouillé, simuler un coffre absent et un service des coffres indisponible. Une demande de reprise sans code doit laisser le poste verrouillé et les îlots en pause. Vérifier ensuite la reprise par le code de déverrouillage et par la récupération autorisée ([§11.1.3](session.md#s11-1-3)).

- Le capot fermé ou le poste verrouillé : îlots en pause, aucun nouveau périphérique attribué aux îlots ; verrouillé, clé du coffre effacée de la mémoire ; le code de déverrouillage reprend tout (section [11.1.3](session.md#s11-1-3) ; la clé effacée derrière une option de développement).
- Le seuil de batterie déclenche l’extinction d’urgence, sans préparer de mise à jour ; vérifier la perte de mesure avant et pendant le compte à rebours, puis le retour du secteur selon la section [10.3](session.md#s10-3) (voir aussi section [13.3](mises-a-jour.md#s13-3)).
- Au bout du délai d’extinction d’un verrouillage ou à la batterie critique, un îlot qui ne se ferme pas, une interface absente, plantée ou refusée ne gardent pas l’ordinateur allumé : `osixia-atoll-agent` coupe les îlots et éteint (section [11.1.2](session.md#s11-1-2)).

[Architecture et sommaire](../ARCHITECTURE.md#sommaire)
