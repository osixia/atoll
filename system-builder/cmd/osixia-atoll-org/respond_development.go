//go:build development

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	"github.com/osixia/atoll/contracts/orgfile"
)

// respond plays the MDM of an offline enrollment for a trial (ARCHITECTURE.md
// 6.0, « Inscription hors ligne par clé USB »), the MDM not existing yet: it
// approves a request written by a computer on a key and signs its response
// with a TEST key, that of an organization file made with it for the trial.
// Only in a development build (-tags development):
//
//	go build -tags development -o bin/osixia-atoll-org ./system-builder/cmd/osixia-atoll-org
//	osixia-atoll-org respond -key FICHIER -file osixia-atoll.atollorg -request X.atollreq
//	                         -inventory ID -configuration FICHIER [-revision N] -out X.atollrsp
func init() { developmentCommands["respond"] = respond }

func respond(args []string) error {
	fs := flag.NewFlagSet("respond", flag.ExitOnError)
	keyFile := fs.String("key", "", "clé d’essai de l’organisation, celle qui a signé son fichier (keygen)")
	orgFile := fs.String("file", "", "fichier d’organisation donné au poste, "+orgfile.Name)
	requestFile := fs.String("request", "", "demande écrite par le poste sur la clé ("+enrollment.RequestExtension+")")
	inventory := fs.String("inventory", "", "identifiant d’inventaire attribué au poste")
	configuration := fs.String("configuration", "", "configuration initiale, chiffrée pour le poste")
	revision := fs.Uint64("revision", 1, "révision de la configuration")
	out := fs.String("out", "", "réponse à écrire ("+enrollment.ResponseExtension+")")
	fs.Parse(args)
	if *keyFile == "" || *orgFile == "" || *requestFile == "" || *inventory == "" || *configuration == "" || *out == "" || fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	key, err := readKey(*keyFile)
	if err != nil {
		return err
	}
	now := time.Now()
	org, err := readBounded(*orgFile, orgfile.Max)
	if err != nil {
		return err
	}
	file, err := orgfile.Read(org, now)
	if err != nil {
		return fmt.Errorf("%s : %w", *orgFile, err)
	}
	if file.Mdm == nil {
		return errors.New("Ce fichier d’organisation ne nomme pas de MDM : il ne sert pas à une inscription.")
	}
	if !bytes.Equal(key.Public().(ed25519.PublicKey), file.SigningKey) {
		return errors.New("Cette clé n’est pas celle qui a signé le fichier d’organisation.")
	}
	raw, err := readBounded(*requestFile, enrollment.MaxRequest)
	if err != nil {
		return err
	}
	request, err := enrollment.VerifyRequest(raw, sha256.Sum256(org), now)
	if err != nil {
		return fmt.Errorf("%s : demande invalide, expirée ou pour un autre fichier d’organisation.", *requestFile)
	}
	config, err := readBounded(*configuration, enrollment.MaxConfiguration)
	if err != nil {
		return err
	}
	response, err := enrollment.NewResponse(raw, sha256.Sum256(org), key, *revision, *inventory, config, now, time.Unix(request.ExpiresUnix, 0))
	if err != nil {
		return err
	}
	if err := writeNew(*out, string(response), 0o644); err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	fmt.Printf("demande %x approuvée, inventaire %s\n", digest, *inventory)
	return nil
}

// readBounded reads a file of at most max bytes.
func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("%s est trop gros.", path)
	}
	return b, nil
}
