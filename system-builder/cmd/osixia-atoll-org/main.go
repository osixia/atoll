// Command osixia-atoll-org is the tool of an organization that prepares its
// computers (ARCHITECTURE.md 6.0, « Fichier d’organisation » and
// « Autorités »), apart from osixia-atoll-islet, that of the publishers of
// islets: it makes the organization's CA, kept offline in a file of its
// own, and its signing key, which the CA certifies; it revokes a
// certificate by a new revocation list of the CA; it writes the
// organization file, naming its CAs and signed by the key, with or without
// an MDM, and makes its ISO, which seals it. It never runs on the
// computers it prepares.
//
//	osixia-atoll-org ca -name NOM [-years N] FICHIER
//	osixia-atoll-org keygen FICHIER
//	osixia-atoll-org certify -ca FICHIER -pub FICHIER.pub [-name NOM] [-days N] -out FICHIER.crt
//	osixia-atoll-org revoke -ca FICHIER -certificate FICHIER.crt... [-list FICHIER.crl] -out FICHIER.crl
//	osixia-atoll-org file -key FICHIER -certificate FICHIER.crt -authority FICHIER.crt...
//	                      [-mdm-origin URL -mdm-encryption-key B64 -mdm-exchange-key B64 -mdm-tls-authority FICHIER]
//	                      [-export DOSSIER [-administrator-code FICHIER]] [-authenticated-disk]
//	                      [-require-strengthened-chain]
//	                      [-language LANGUE -time-zone FUSEAU -keyboard CLAVIER]
//	                      [-manufacturer FABRICANT -model MODÈLE [-serial-number NUMÉRO]]
//	                      [-update-url URL -update-authority FICHIER]
//	                      [-previous FICHIER] -out FICHIER
//	osixia-atoll-org iso -in ISO -file FICHIER [-catalogs DOSSIER] [-export DOSSIER] -out ISO
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/system-builder/internal/system"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("osixia-atoll-org: ")
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "ca":
		err = newAuthority(os.Args[2:])
	case "keygen":
		err = keygen(os.Args[2:])
	case "certify":
		err = certify(os.Args[2:])
	case "revoke":
		err = revoke(os.Args[2:])
	case "file":
		err = file(os.Args[2:])
	case "iso":
		err = iso(os.Args[2:])
	default:
		command, ok := developmentCommands[os.Args[1]]
		if !ok {
			usage()
		}
		err = command(os.Args[2:])
	}
	if err != nil {
		log.Fatal(err)
	}
}

// developmentCommands are the commands of a development build only
// (-tags development), never of a published one.
var developmentCommands = map[string]func([]string) error{}

func usage() {
	fmt.Fprintln(os.Stderr, `Utilisation :
  osixia-atoll-org ca -name NOM [-years N] FICHIER
                                    crée l’autorité (CA) de l’organisation : FICHIER, sa clé, à
                                    garder hors ligne, et FICHIER.crt, son certificat, que nomme
                                    le fichier d’organisation
  osixia-atoll-org keygen FICHIER   crée une clé de signature et sa partie publique (.pub) : celle
                                    du MDM, ou celle de l’organisation sans MDM
  osixia-atoll-org certify -ca FICHIER -pub FICHIER.pub [-name NOM] [-days N] -out FICHIER.crt
                                    certifie une clé de signature par la CA, une nouvelle pour
                                    remplacer une clé perdue ou volée, sans réinscrire les postes
  osixia-atoll-org revoke -ca FICHIER -certificate FICHIER.crt... [-list FICHIER.crl] -out FICHIER.crl
                                    écrit la liste de révocation de la CA, plus récente que -list,
                                    dont elle reprend les certificats révoqués ; le MDM la donne
                                    aux postes, la clé de l’inscription hors ligne aussi
  osixia-atoll-org file -key FICHIER -certificate FICHIER.crt -authority FICHIER.crt...
                        [-mdm-origin URL -mdm-encryption-key B64 -mdm-exchange-key B64
                         -mdm-tls-authority FICHIER]
                        [-export DOSSIER [-administrator-code FICHIER]] [-authenticated-disk]
                        [-require-strengthened-chain]
                        [-language LANGUE -time-zone FUSEAU -keyboard CLAVIER]
                        [-manufacturer FABRICANT -model MODÈLE [-serial-number NUMÉRO]]
                        [-update-url URL -update-authority FICHIER]
                        [-previous FICHIER] -out FICHIER
                                    écrit le fichier d’organisation, qui nomme ses CA (une, ou
                                    deux pour en changer), signé par la clé ; sans MDM, il désigne
                                    le dossier d’export, sans protection, qui l’accompagne, posé
                                    sur une clé à côté de lui sous le nom export, et
                                    l’empreinte d’un code administrateur initial, lu dans FICHIER ;
                                    avec -authenticated-disk, avec ou sans MDM, il demande un disque
                                    qui refuse de lire ce qui a été modifié ou abîmé : seulement à
                                    l’installation, plus longue, et sur un ordinateur qui permet la
                                    protection la plus forte, sinon elle continue sans lui, ce que
                                    disent Administration et le MDM ;
                                    avec -require-strengthened-chain, l’installation s’arrête avant
                                    d’écrire sur un ordinateur qui ne permet pas la protection la
                                    plus forte (TPM 2.0, Secure Boot en mode Setup) ;
                                    -language (fr, en), -time-zone (Europe/Paris) et -keyboard (fr,
                                    ch+fr) règlent ensemble l’ordinateur installé ;
                                    avec -manufacturer et -model, l’installation s’arrête sur un
                                    autre modèle, avec -serial-number sur tout autre ordinateur :
                                    les textes exacts de sys_vendor, product_name et product_serial
                                    dans /sys/class/dmi/id ;
                                    avec -update-url et -update-authority, l’ordinateur installé
                                    prend les mises à jour du système sur ce serveur de
                                    l’organisation, une copie de leur publication, que certifie
                                    cette racine ; le MDM peut ensuite en donner un autre ;
                                    avec -previous, le fichier qu’ont les postes, il vérifie qu’ils
                                    prendront celui-ci à sa place. Changer de CA se fait en deux
                                    fichiers, donnés aux postes l’un après l’autre : le premier,
                                    signé par une clé de l’ancienne, nomme les deux (-authority
                                    deux fois) ; le second, signé par une clé que certifie la
                                    nouvelle, ne nomme plus qu’elle
  osixia-atoll-org iso -in ISO -file FICHIER [-catalogs DOSSIER] [-export DOSSIER] -out ISO
                                    fait l’ISO de l’organisation depuis celle d’Osixia, qui scelle
                                    son fichier, ses catalogues et son dossier d’export`)
	os.Exit(2)
}

// keygen makes a signing key: that of the MDM, which signs the file, the
// responses, the configurations and the policies; without an MDM, one of
// the organization's, never the one that signs its catalogues. The CA
// certifies it (certify). As osixia-atoll-islet keygen does: the seed in
// hex, readable by the person alone, its public part beside it
// (organization.key or organization gives organization.pub), printed too.
func keygen(args []string) error {
	if len(args) != 1 {
		return errors.New("Donnez le fichier de la clé.")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pub := strings.TrimSuffix(args[0], ".key") + ".pub"
	if _, err := os.Lstat(pub); err == nil {
		return fmt.Errorf("%s existe déjà.", pub)
	}
	if err := writeNew(args[0], hex.EncodeToString(private.Seed())+"\n", 0o600); err != nil {
		return err
	}
	if err := writeNew(pub, hex.EncodeToString(public)+"\n", 0o644); err != nil {
		os.Remove(args[0])
		return err
	}
	fmt.Println(hex.EncodeToString(public))
	return nil
}

// writeNew writes a file that must not exist yet.
func writeNew(path, text string, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.WriteString(text)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func file(args []string) error {
	fs := flag.NewFlagSet("file", flag.ExitOnError)
	keyFile := fs.String("key", "", "clé de signature (keygen), celle du MDM s’il y en a un")
	certificateFile := fs.String("certificate", "", "certificat de cette clé (certify)")
	var authorities files
	fs.Var(&authorities, "authority", "certificat d’une CA de l’organisation (ca), répétable pour en changer")
	origin := fs.String("mdm-origin", "", "origine HTTPS du MDM")
	encryption := fs.String("mdm-encryption-key", "", "clé publique du MDM qui ferme les codes administrateur, en base64")
	exchange := fs.String("mdm-exchange-key", "", "clé publique du MDM qui ferme les échanges des ordinateurs, une autre, en base64")
	authority := fs.String("mdm-tls-authority", "", "autorité du certificat TLS du MDM, PEM ou DER")
	export := fs.String("export", "", "dossier d’export sans protection, fait par un administrateur, sans MDM")
	adminCode := fs.String("administrator-code", "", "fichier qui contient le code administrateur initial, sans MDM : seule son empreinte va dans le fichier")
	authenticatedDisk := fs.Bool("authenticated-disk", false, "demande un disque authentifié à l’installation, avec ou sans MDM")
	var plan planFlags
	plan.register(fs)
	previous := fs.String("previous", "", "fichier d’organisation qu’ont les postes, que celui-ci doit pouvoir remplacer")
	out := fs.String("out", "", "fichier d’organisation à écrire, "+orgfile.Name+" sur une clé")
	fs.Parse(args)
	if *keyFile == "" || *certificateFile == "" || len(authorities) == 0 || *out == "" || fs.NArg() != 0 {
		usage()
	}
	var former *orgfile.File
	if *previous != "" {
		raw, err := os.ReadFile(*previous)
		if err != nil {
			return err
		}
		if former, err = orgfile.Read(raw, time.Time{}); err != nil {
			return fmt.Errorf("%s : %w", *previous, err)
		}
	}
	signer, err := readSigner(*keyFile, *certificateFile)
	if err != nil {
		return err
	}
	org := &enrollmentv1.Organization{AuthenticatedDisk: *authenticatedDisk}
	if org.Plan, err = plan.plan(); err != nil {
		return err
	}
	for _, path := range authorities {
		der, err := readCertificate(path)
		if err != nil {
			return err
		}
		org.Authorities = append(org.Authorities, der)
	}
	if _, err := orgca.Verify(signer.Certificate, org.Authorities, orgca.At{Now: time.Now()}); err != nil {
		return fmt.Errorf("%s : %w (une CA de -authority doit la certifier, à l’heure de cet ordinateur)", *certificateFile, err)
	}
	switch {
	case *origin != "" && *encryption != "" && *exchange != "" && *authority != "":
		m := &enrollmentv1.Mdm{Origin: *origin}
		if m.EncryptionKey, err = base64.StdEncoding.DecodeString(strings.TrimSpace(*encryption)); err != nil {
			return fmt.Errorf("-mdm-encryption-key: %w", err)
		}
		if m.ExchangeKey, err = base64.StdEncoding.DecodeString(strings.TrimSpace(*exchange)); err != nil {
			return fmt.Errorf("-mdm-exchange-key: %w", err)
		}
		if m.TlsAuthorityDer, err = readCertificate(*authority); err != nil {
			return err
		}
		org.Mdm = m
	case *origin != "" || *encryption != "" || *exchange != "" || *authority != "":
		return errors.New("Un MDM demande -mdm-origin, -mdm-encryption-key, -mdm-exchange-key et -mdm-tls-authority.")
	}
	if *export != "" {
		if org.Mdm != nil {
			return errors.New("Avec un MDM, les configurations sont les siennes : pas de -export.")
		}
		print, err := exportManifest(*export)
		if err != nil {
			return err
		}
		org.ExportManifest = print[:]
	}
	if *adminCode != "" {
		if org.Mdm != nil {
			return errors.New("Avec un MDM, pas de code administrateur initial.")
		}
		code, err := readSecret(*adminCode)
		if err != nil {
			return err
		}
		if org.AdministratorCode, err = orgfile.AdministratorCodePrint(code); err != nil {
			return fmt.Errorf("Choisissez un code administrateur de %d caractères au moins : il se cherche hors ligne depuis son empreinte.", orgfile.MinAdministratorCode)
		}
	}
	now := time.Now()
	raw, err := orgfile.Sign(org, signer, now)
	if err != nil {
		return fmt.Errorf("%w : vérifiez le MDM (origine HTTPS seule, clé de chiffrement, autorité TLS valide)", err)
	}
	if former != nil {
		if err := follows(raw, former, now); err != nil {
			return err
		}
	}
	return os.WriteFile(*out, raw, 0o644)
}

// follows checks that the computers that keep former take raw in its place
// (ARCHITECTURE.md 6.0, « Autorités »): signed by a key that a CA former
// names certifies, now, and not older. A file that names a new CA alone,
// signed under it, follows only a file that names it already: the first of
// the two files of a change of CA.
func follows(raw []byte, former *orgfile.File, now time.Time) error {
	f, err := orgfile.Accept(raw, now)
	if err != nil {
		return err
	}
	switch err := f.Follows(former.Authorities, former.SignedUnix, orgca.At{Now: now}); {
	case errors.Is(err, orgfile.ErrOtherOrganization):
		return errors.New("Les postes refuseraient ce fichier : sa clé n’est certifiée par aucune CA que nomme -previous. Pour changer de CA, donnez-leur d’abord un fichier signé sous l’ancienne qui nomme les deux.")
	case errors.Is(err, orgfile.ErrOlder):
		return errors.New("Les postes refuseraient ce fichier : -previous est plus récent que lui.")
	case err != nil:
		return fmt.Errorf("Les postes refuseraient ce fichier : %w", err)
	}
	return nil
}

// iso makes the organization's ISO from Osixia's: it seals the
// organization file, checked first, its catalogues and its export folder.
func iso(args []string) error {
	fs := flag.NewFlagSet("iso", flag.ExitOnError)
	in := fs.String("in", "", "ISO d’Osixia, vérifiée avant (empreinte et signature publiées)")
	orgFile := fs.String("file", "", "fichier d’organisation (file)")
	catalogs := fs.String("catalogs", "", "dossier au format d’une clé de catalogues")
	export := fs.String("export", "", "dossier d’export que désigne le fichier")
	out := fs.String("out", "", "ISO de l’organisation à écrire")
	fs.Parse(args)
	if *in == "" || *orgFile == "" || *out == "" || fs.NArg() != 0 {
		usage()
	}
	raw, err := os.ReadFile(*orgFile)
	if err != nil {
		return err
	}
	// As the installation takes it in: its certificate valid now.
	f, err := orgfile.Accept(raw, time.Now())
	if err != nil {
		return fmt.Errorf("%s : %w", *orgFile, err)
	}
	// The folder the file designates, no other: the first start refuses
	// another.
	switch {
	case len(f.ExportManifest) == 0 && *export != "":
		return errors.New("Ce fichier ne désigne pas de dossier d’export : refaites-le avec -export.")
	case len(f.ExportManifest) != 0 && *export == "":
		return errors.New("Ce fichier désigne un dossier d’export : donnez-le avec -export.")
	case *export != "":
		print, err := exportManifest(*export)
		if err != nil {
			return err
		}
		if !bytes.Equal(print[:], f.ExportManifest) {
			return fmt.Errorf("%s n’est pas le dossier d’export que désigne %s.", *export, *orgFile)
		}
	}
	return system.SealOrganization(context.Background(), *in, *out,
		system.Organization{File: raw, Catalogs: *catalogs, Export: *export}, os.Stderr)
}

// exportManifest gives the print of the manifest of the export folder dir,
// which must be without protection: the file's signature covers it, and
// the first start applies it without any question (ARCHITECTURE.md 8.6).
func exportManifest(dir string) ([sha256.Size]byte, error) {
	path := filepath.Join(dir, orgfile.ExportManifest)
	f, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, orgfile.MaxExportManifest+1))
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	var head struct {
		Protection string `json:"protection"`
	}
	if len(data) > orgfile.MaxExportManifest || json.Unmarshal(data, &head) != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%s n’est pas le manifeste d’un export d’Osixia Atoll.", path)
	}
	if head.Protection != "none" {
		return [sha256.Size]byte{}, fmt.Errorf("%s est protégé : refaites l’export sans protection.", dir)
	}
	return sha256.Sum256(data), nil
}

// readSecret reads the code in path, its first line, from a file of the
// person alone, never from the command line where others see it.
func readSecret(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s est lisible par d’autres : réservez-le à votre compte (chmod 600).", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSuffix(line, "\r"), nil
}

func readKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s est lisible par d’autres : réservez-la à votre compte (chmod 600).", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s n’est pas une clé lisible (osixia-atoll-org keygen).", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// readSigner reads a signing key (keygen) and its certificate (certify).
func readSigner(keyFile, certificateFile string) (orgca.Signer, error) {
	key, err := readKey(keyFile)
	if err != nil {
		return orgca.Signer{}, err
	}
	der, err := readCertificate(certificateFile)
	if err != nil {
		return orgca.Signer{}, err
	}
	s := orgca.Signer{Key: key, Certificate: der}
	if s.Check() != nil {
		return orgca.Signer{}, fmt.Errorf("%s n’est pas le certificat de la clé %s (certify).", certificateFile, keyFile)
	}
	return s, nil
}

// files are paths given by a repeated flag.
type files []string

func (f *files) String() string     { return strings.Join(*f, ",") }
func (f *files) Set(v string) error { *f = append(*f, v); return nil }

func readCertificate(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(b); block != nil {
		b = block.Bytes
	}
	if _, err := x509.ParseCertificate(b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}
