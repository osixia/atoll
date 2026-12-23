# Reprendre les essais QXL sur Intel

Branche `labo/qxl-intel`. Ce dossier rassemble les essais et la proposition de contribution au [pilote QXL Windows](https://gitlab.freedesktop.org/spice/win32/qxl-wddm-dod). La MR reste en brouillon. Garder ce dossier sur la branche de laboratoire.

## Où reprendre

Lire [les mesures AMD](../../PERFORMANCE.md#qxl-amont-et-regroupement-des-écritures-sous-windows-11-sur-amd) et [le protocole](TESTS.md). Le prochain essai compare les trois pilotes sur un vrai processeur Intel sous KVM. Garder la même géométrie et les mêmes ressources. Enregistrer les résultats dans PERFORMANCE.md avec le processeur, les versions du noyau et de QEMU et les conditions de mesure.

| Copie | Source du pilote | Rôle |
|---|---|---|
| base | Révision amont inchangée | Référence |
| uc | [Correctif témoin](control-uc-only.patch) | Barrières et gestion des erreurs, sans demande de regroupement |
| wc | [Correctif candidat](qxl-vram-wc.patch) | Même code avec regroupement demandé sur la VRAM |

Les trois pilotes portent le numéro 10.0.0.21002. Le numéro seul ne les distingue pas. Le disque de mesure vérifie aussi l’empreinte du pilote installé par rapport au binaire construit dans chaque copie. Ne pas intervertir les fichiers.

## Transfert privé

Récupérer séparément `qxl-prive.tar` et `SHA256SUMS` sur le poste AMD dans `bin/transfert-qxl/`. L’archive contient Windows, les états TPM et UEFI, le média de test et les vidéos. Elle contient des données sensibles et n’est pas chiffrée. Utiliser un support privé chiffré, conserver les droits restrictifs et vérifier l’empreinte par un canal de confiance. Ne jamais déposer ces fichiers sur GitHub. Garder l’archive intacte pour pouvoir repartir du même état.

Sur le poste Intel, placer les deux fichiers dans `bin/transfert-qxl/` à la racine du dépôt. Prévoir environ 40 Go pour le transfert et l’extraction, plus la croissance des disques. Extraire uniquement une archive de confiance dans un dossier neuf sur un système de fichiers Linux. Depuis la racine, sans sudo, exécuter ce bloc dans Bash.

```bash
(
  set -eu
  umask 077
  (cd bin/transfert-qxl && sha256sum -c SHA256SUMS)
  mkdir bin/qxl-prive
  tar --no-same-owner -xf bin/transfert-qxl/qxl-prive.tar -C bin/qxl-prive
  chmod 400 bin/qxl-prive/ab/reference.qcow2
  for variante in base uc wc; do
    bash laboratoire/qxl/labo.sh bin/qxl-prive "$variante" verifier
  done
)
```

Le disque commun `ab/reference.qcow2` doit rester en lecture seule. Les trois disques différentiels le retrouvent par chemin relatif. Les lectures avec `verifier` contrôlent leur structure. Le support Windows d’installation et le kit EWDK ne sont pas nécessaires pour rejouer les essais.

## Lancer une variante

Prérequis locaux : KVM accessible, QEMU x86 avec QXL et SPICE, qemu-img, OVMF 4M, swtpm, flock et remote-viewer. Une seule variante à la fois. Le lanceur utilise quatre processeurs, 8 Gio et deux cartes QXL de 256 et 64 Mio. Il désactive le réseau, le presse-papiers et le transfert de fichiers. Le socket SPICE local est sans authentification. Conserver le dossier privé en mode 0700.

```bash
bash laboratoire/qxl/labo.sh bin/qxl-prive base demarrer
```

Dans un autre terminal depuis la même racine, ouvrir la visionneuse.

```bash
bash laboratoire/qxl/labo.sh bin/qxl-prive base voir
```

Remplacer `base` par `uc` ou `wc` dans les deux commandes. Éteindre normalement Windows avant de changer de variante. Fermer la visionneuse laisse Windows en marche. Ne pas interrompre QEMU pendant les écritures.

## Rejouer les mesures

Dans Windows, repérer le lecteur contenant `measure.cmd`. Vérifier que le premier écran seul est actif en 1920 × 1080. Dans une invite de commandes administrateur, adapter la lettre et le nom de variante puis exécuter par exemple `F:\measure.cmd base`. Le paramètre sert d’étiquette. Le script contrôle les deux cartes, lance trois séries GDI puis VLC. Fermer la visionneuse pendant le test pour reproduire les essais AMD. La rouvrir après environ trois minutes et relever `C:\Lab\results.txt` avant tout nouvel essai. Pour VLC seul, utiliser `F:\film.cmd base`. Pour une lecture manuelle, ouvrir `Bunny24.cmd` sur le DVD vidéo. Ne pas relancer les scripts de compilation du DVD pour ces essais.

Les programmes [GDI](gdi/main_windows.go) et [VLC](vlc/main_windows.go) lisent les événements ETW 257 et 298 de ces compilations. Recontrôler ces numéros pour tout autre binaire. Une absence de paires ne mesure pas une cadence nulle. Vérifier le lancement du film, la taille et la fraîcheur du fichier de résultats. L’outil [pixels](pixels/main.go) compare une capture PNG du motif GDI à huit images attendues. Utiliser uniquement des captures locales du banc, hors Git. Une image correcte donne 1 940 565 correspondances sur une seule case.

```bash
GOOS=windows GOARCH=amd64 go build -o bin/wc.exe laboratoire/qxl/gdi/main_windows.go
GOOS=windows GOARCH=amd64 go build -o bin/video.exe laboratoire/qxl/vlc/main_windows.go
go run laboratoire/qxl/pixels/main.go bin/motif.png
```

Ces compilations ne changent pas le DVD de test. Pour observer séparément le rendu dans Atoll, compiler la visionneuse avec `-ldflags '-X main.displayDiagnostics=1'`. Les mises à jour SPICE et les dessins GTK ne comptent pas les images effectivement présentées.

## Contribution à proposer

Révision de départ `459536ecb9b2df9656277b9bbd8b155b04b6ed01`. Dans une copie propre de cette révision, appliquer un seul correctif à la fois avec `git apply --check` puis `git apply`. Préserver les fins de ligne du pilote. Pour reconstruire, utiliser le même EWDK, Win10Release x64 et la même signature de test dans des copies Windows isolées. Les réglages de compilation du laboratoire figurent dans `bench.cmd` sur le DVD privé. Le kit lui-même reste sur le poste AMD.

Mettre à jour [le brouillon anglais](MR.md) après les essais Intel. Seul le correctif candidat est destiné au projet SPICE. Signaler les limites des mesures, le premier essai à 229 paires, le blocage de démarrage et les soucis de pointeur observés sur l’ancien prototype. Vérifier si ces problèmes se reproduisent sur la révision amont avant d’en attribuer la cause. Ne joindre aucun binaire, certificat, journal brut ni capture de session.
