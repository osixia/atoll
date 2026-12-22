//go:build development

package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	"github.com/osixia/atoll/contracts/orgfile"
)

// request checks a request written by a computer on a key and shows its
// code (ARCHITECTURE.md 6.0, « Inscription hors ligne par clé USB »): the
// service of the organization compares it with the one the computer shows
// before approving it (respond). Only in a development build, as respond:
//
//	osixia-atoll-org request -file osixia-atoll.atollorg -request X.atollreq
func init() { developmentCommands["request"] = request }

func request(args []string) error {
	fs := flag.NewFlagSet("request", flag.ExitOnError)
	orgFile := fs.String("file", "", "fichier d’organisation donné au poste, "+orgfile.Name)
	requestFile := fs.String("request", "", "demande écrite par le poste sur la clé ("+enrollment.RequestExtension+")")
	fs.Parse(args)
	if *orgFile == "" || *requestFile == "" || fs.NArg() != 0 {
		fs.Usage()
		os.Exit(2)
	}
	now := time.Now()
	org, err := readBounded(*orgFile, orgfile.Max)
	if err != nil {
		return err
	}
	if _, err := orgfile.Read(org, now); err != nil {
		return fmt.Errorf("%s : %w", *orgFile, err)
	}
	raw, err := readBounded(*requestFile, enrollment.MaxRequest)
	if err != nil {
		return err
	}
	req, err := enrollment.VerifyRequest(raw, sha256.Sum256(org), now)
	if err != nil {
		return errors.New(*requestFile + " : demande invalide, expirée ou pour un autre fichier d’organisation.")
	}
	fmt.Printf("code à comparer : %s\nvalable jusqu’au %s\n", spacedCode(raw), time.Unix(req.ExpiresUnix, 0).Format("02/01/2006 à 15:04"))
	fmt.Print(describeFacts(req.Facts))
	return nil
}

// spacedCode is the code of the request raw as the computer shows it: two
// groups of four characters.
func spacedCode(raw []byte) string {
	code := enrollment.Code(sha256.Sum256(raw))
	return code[:4] + " " + code[4:]
}
