// Command osixia-atoll-org is the tool of an organization that prepares its
// computers (ARCHITECTURE.md 6.0, « Fichier d’organisation »), apart from
// osixia-atoll-islet, that of the publishers of islets: it makes the
// organization's key and writes its organization file, signed by it, with
// or without an MDM, and makes its ISO, which seals it. It never runs on the computers it prepares.
//
//	osixia-atoll-org keygen FICHIER
//	osixia-atoll-org file -key FICHIER [-former-key FICHIER] [-mdm-origin URL -mdm-encryption-key B64 -mdm-tls-authority FICHIER]
//	                      [-organization FICHIER] [-computer FICHIER] -out FICHIER
//	osixia-atoll-org iso -in ISO -file FICHIER [-catalogs DOSSIER] [-export DOSSIER] -out ISO
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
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
	case "keygen":
		err = keygen(os.Args[2:])
	case "file":
		err = file(os.Args[2:])
	case "iso":
		err = iso(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Utilisation :
  osixia-atoll-org keygen FICHIER   crée la clé de l’organisation et sa partie publique (.pub)
  osixia-atoll-org file -key FICHIER [-former-key FICHIER]
                        [-mdm-origin URL -mdm-encryption-key B64 -mdm-tls-authority FICHIER]
                        [-organization FICHIER] [-computer FICHIER] -out FICHIER
                                    écrit le fichier d’organisation signé
  osixia-atoll-org iso -in ISO -file FICHIER [-catalogs DOSSIER] [-export DOSSIER] -out ISO
                                    fait l’ISO de l’organisation depuis celle d’Osixia, qui scelle
                                    son fichier, ses catalogues et son dossier d’export`)
	os.Exit(2)
}

// keygen makes the organization's key, without an MDM: never the one that
// signs its catalogues. With an MDM, the file is signed by the MDM's key.
// As osixia-atoll-islet keygen does: the seed in hex, readable by the person
// alone, its public part beside it (organization.key or organization gives
// organization.pub), printed too.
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
	keyFile := fs.String("key", "", "clé de l’organisation (keygen), celle de son MDM s’il y en a un")
	formerFile := fs.String("former-key", "", "ancienne clé, pour un changement de clé")
	origin := fs.String("mdm-origin", "", "origine HTTPS du MDM")
	encryption := fs.String("mdm-encryption-key", "", "clé publique de chiffrement du MDM, en base64")
	authority := fs.String("mdm-tls-authority", "", "autorité du certificat TLS du MDM, PEM ou DER")
	organization := fs.String("organization", "", "configuration de l’organisation (JSON, contracts/policy)")
	computer := fs.String("computer", "", "configuration de l’ordinateur (JSON, contracts/policy)")
	out := fs.String("out", "", "fichier d’organisation à écrire, "+orgfile.Name+" sur une clé")
	fs.Parse(args)
	if *keyFile == "" || *out == "" || fs.NArg() != 0 {
		usage()
	}
	key, err := readKey(*keyFile)
	if err != nil {
		return err
	}
	var former ed25519.PrivateKey
	if *formerFile != "" {
		if former, err = readKey(*formerFile); err != nil {
			return err
		}
	}
	org := &enrollmentv1.Organization{SigningKey: key.Public().(ed25519.PublicKey)}
	switch {
	case *origin != "" && *encryption != "" && *authority != "":
		m := &enrollmentv1.Mdm{Origin: *origin}
		if m.EncryptionKey, err = base64.StdEncoding.DecodeString(strings.TrimSpace(*encryption)); err != nil {
			return fmt.Errorf("-mdm-encryption-key: %w", err)
		}
		if m.TlsAuthorityDer, err = readCertificate(*authority); err != nil {
			return err
		}
		org.Mdm = m
	case *origin != "" || *encryption != "" || *authority != "":
		return errors.New("Un MDM demande -mdm-origin, -mdm-encryption-key et -mdm-tls-authority.")
	}
	for _, c := range []struct {
		path string
		dst  *[]byte
	}{{*organization, &org.OrganizationConfiguration}, {*computer, &org.ComputerConfiguration}} {
		if c.path == "" {
			continue
		}
		b, err := os.ReadFile(c.path)
		if err != nil {
			return err
		}
		*c.dst = b
	}
	raw, err := orgfile.Sign(org, key, former, time.Now())
	if err != nil {
		return fmt.Errorf("%w : vérifiez le MDM (origine HTTPS seule, clé de chiffrement, autorité TLS valide) et les configurations", err)
	}
	return os.WriteFile(*out, raw, 0o644)
}

// iso makes the organization's ISO from Osixia's: it seals the
// organization file, checked first, its catalogues and its export folder.
func iso(args []string) error {
	fs := flag.NewFlagSet("iso", flag.ExitOnError)
	in := fs.String("in", "", "ISO d’Osixia, vérifiée avant (empreinte et signature publiées)")
	orgFile := fs.String("file", "", "fichier d’organisation (file)")
	catalogs := fs.String("catalogs", "", "dossier au format d’une clé de catalogues")
	export := fs.String("export", "", "dossier d’export (Administration, « Préparer un modèle »)")
	out := fs.String("out", "", "ISO de l’organisation à écrire")
	fs.Parse(args)
	if *in == "" || *orgFile == "" || *out == "" || fs.NArg() != 0 {
		usage()
	}
	raw, err := os.ReadFile(*orgFile)
	if err != nil {
		return err
	}
	if _, err := orgfile.Read(raw, time.Now()); err != nil {
		return fmt.Errorf("%s : %w", *orgFile, err)
	}
	return system.SealOrganization(context.Background(), *in, *out,
		system.Organization{File: raw, Catalogs: *catalogs, Export: *export}, os.Stderr)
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
