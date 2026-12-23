# Validation avant publication

Base commune 459536ecb9b2df9656277b9bbd8b155b04b6ed01 du dépôt Freedesktop spice/win32/qxl-wddm-dod.

Construire trois variantes x64 Win10Release dans des copies distinctes avec le même kit, le même numéro et la même signature de test. Garder la signature de test dans des invités isolés. Restaurer le même état arrêté avant chaque essai et vérifier le binaire chargé.

- Témoin amont sans correctif.
- Témoin UC avec control-uc-only.patch seul. Il conserve les barrières et le traitement des erreurs.
- Candidat avec qxl-vram-wc.patch seul. Seul ce fichier est destiné à la revue.

Sur AMD puis Intel, relever CPU, noyau, QEMU, configuration KVM/PAT et périphériques affectés. Distinguer la demande WC, son acceptation par Windows et le type effectif sur BAR 1. Ne pas déduire ce dernier de la seule cadence. Vérifier le repli en simulant un refus WC dans une compilation de test séparée, puis contrôler la libération des ressources en cas de double échec.

Alterner les variantes sur au moins trois séries. Reprendre le scénario GDI de MR.md, puis le même passage VLC 1080p24 avec une seule instance. Relever séparément les temps ETW, les pertes VLC, les mises à jour SPICE, les affichages côté client et la charge CPU. Comparer les images sur des motifs connus et vérifier les mouvements et clics du pointeur.

Répéter démarrages à froid, redémarrages et reconnexions, avec un puis deux écrans. Vérifier les coordonnées négatives, les changements de résolution et le retour au plein écran. Consigner tout blocage avec la variante exacte. Suspendre la diffusion en cas de corruption ou de régression inexpliquée.
