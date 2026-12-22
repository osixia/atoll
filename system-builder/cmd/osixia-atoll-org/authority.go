package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
)

// The CA of the organization (ARCHITECTURE.md 6.0, « Autorités »): its key
// and its certificate in one file, PEM, readable by the person alone, to
// keep offline (a key put away, a computer without network), never on a
// computer it prepares nor beside the MDM; its certificate alone beside it
// (.crt), which the organization file names. It certifies the signing key
// of the MDM, and revokes it by a new list.

const (
	authorityKeyBlock  = "PRIVATE KEY"
	certificateBlock   = "CERTIFICATE"
	revocationBlock    = "X509 CRL"
	defaultCAYears     = 20
	defaultSigningDays = 2 * 365
)

// newAuthority makes the CA of the organization.
func newAuthority(args []string) error {
	fs := flag.NewFlagSet("ca", flag.ExitOnError)
	name := fs.String("name", "", "nom de l’organisation, dans le certificat de la CA")
	years := fs.Int("years", defaultCAYears, "années de validité de la CA")
	fs.Parse(args)
	if *name == "" || *years <= 0 || fs.NArg() != 1 {
		usage()
	}
	path := fs.Arg(0)
	crt := strings.TrimSuffix(path, ".key") + ".crt"
	if _, err := os.Lstat(crt); err == nil {
		return fmt.Errorf("%s existe déjà.", crt)
	}
	now := time.Now()
	a, err := orgca.NewAuthority(*name, now.Add(-time.Hour), now.AddDate(*years, 0, 0))
	if err != nil {
		return err
	}
	key, err := x509.MarshalPKCS8PrivateKey(a.Key)
	if err != nil {
		return err
	}
	both := append(pem.EncodeToMemory(&pem.Block{Type: authorityKeyBlock, Bytes: key}), pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: a.Certificate})...)
	if err := writeNew(path, string(both), 0o600); err != nil {
		return err
	}
	if err := writeNew(crt, string(pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: a.Certificate})), 0o644); err != nil {
		os.Remove(path)
		return err
	}
	fmt.Printf("CA de l’organisation dans %s : gardez ce fichier hors ligne, sur une clé rangée ou un ordinateur sans réseau, jamais à côté du MDM ni sur un poste.\n", path)
	fmt.Printf("Son certificat, que nomme le fichier d’organisation (-authority) : %s\n", crt)
	return nil
}

// readAuthority reads the file of a CA (ca), of the person alone.
func readAuthority(path string) (orgca.Authority, error) {
	info, err := os.Stat(path)
	if err != nil {
		return orgca.Authority{}, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return orgca.Authority{}, fmt.Errorf("%s est lisible par d’autres : réservez-le à votre compte (chmod 600).", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return orgca.Authority{}, err
	}
	invalid := fmt.Errorf("%s n’est pas la CA d’une organisation (osixia-atoll-org ca).", path)
	var a orgca.Authority
	for len(bytes.TrimSpace(data)) != 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			return orgca.Authority{}, invalid
		}
		data = rest
		switch {
		case block.Type == authorityKeyBlock && a.Key == nil:
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return orgca.Authority{}, invalid
			}
			k, ok := key.(ed25519.PrivateKey)
			if !ok {
				return orgca.Authority{}, invalid
			}
			a.Key = k
		case block.Type == certificateBlock && a.Certificate == nil:
			a.Certificate = block.Bytes
		default:
			return orgca.Authority{}, invalid
		}
	}
	if _, err := a.Check(); err != nil {
		return orgca.Authority{}, invalid
	}
	return a, nil
}

// certify certifies a signing key (keygen) by the CA: that of the MDM, or
// a new one in place of a key lost or stolen, which the computers take
// without a new enrollment, the former revoked (revoke).
func certify(args []string) error {
	fs := flag.NewFlagSet("certify", flag.ExitOnError)
	caFile := fs.String("ca", "", "CA de l’organisation (ca), gardée hors ligne")
	pubFile := fs.String("pub", "", "partie publique de la clé à certifier (.pub de keygen)")
	name := fs.String("name", "MDM", "nom de la clé, dans son certificat")
	days := fs.Int("days", defaultSigningDays, "jours de validité du certificat, au plus ceux de la CA")
	out := fs.String("out", "", "certificat à écrire (.crt)")
	fs.Parse(args)
	if *caFile == "" || *pubFile == "" || *name == "" || *days <= 0 || *out == "" || fs.NArg() != 0 {
		usage()
	}
	a, err := readAuthority(*caFile)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*pubFile)
	if err != nil {
		return err
	}
	public, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("%s n’est pas la partie publique d’une clé (osixia-atoll-org keygen).", *pubFile)
	}
	ca, _ := a.Check()
	now := time.Now()
	until := now.AddDate(0, 0, *days)
	if until.After(ca.NotAfter) {
		until = ca.NotAfter
	}
	der, err := a.Certify(public, *name, now.Add(-time.Hour), until)
	if err != nil {
		return fmt.Errorf("certification refusée : %w", err)
	}
	return writeNew(*out, string(pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: der})), 0o644)
}

// revoke writes the revocation list of the CA: every certificate the list
// before it (-list) revoked, and those given, at a number higher than its
// and than any before (the time, in seconds), for the computers to take
// it in place of the one they keep.
func revoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	caFile := fs.String("ca", "", "CA de l’organisation (ca), gardée hors ligne")
	var certificates files
	fs.Var(&certificates, "certificate", "certificat à révoquer (certify), répétable")
	former := fs.String("list", "", "liste de révocation précédente de cette CA, dont les certificats restent révoqués")
	out := fs.String("out", "", "liste de révocation à écrire (.crl)")
	fs.Parse(args)
	if *caFile == "" || *out == "" || fs.NArg() != 0 || len(certificates) == 0 && *former == "" {
		usage()
	}
	a, err := readAuthority(*caFile)
	if err != nil {
		return err
	}
	now := time.Now()
	number := big.NewInt(now.Unix())
	var serials []*big.Int
	if *former != "" {
		der, err := readPEMOrDER(*former, revocationBlock)
		if err != nil {
			return err
		}
		previous, revoked, err := a.Revoked(der)
		if err != nil {
			return fmt.Errorf("%s n’est pas une liste de révocation de cette CA.", *former)
		}
		if next := new(big.Int).Add(previous, big.NewInt(1)); next.Cmp(number) > 0 {
			number = next
		}
		serials = revoked
	}
	for _, path := range certificates {
		der, err := readCertificate(path)
		if err != nil {
			return err
		}
		if !orgca.Certifies([][]byte{a.Certificate}, der) {
			return fmt.Errorf("%s n’est pas certifié par cette CA.", path)
		}
		serial, err := orgca.SerialNumber(der)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(serials, func(s *big.Int) bool { return s.Cmp(serial) == 0 }) {
			serials = append(serials, serial)
		}
	}
	der, err := a.Revoke(number, serials, now)
	if err != nil {
		return err
	}
	if err := writeNew(*out, string(pem.EncodeToMemory(&pem.Block{Type: revocationBlock, Bytes: der})), 0o644); err != nil {
		return err
	}
	fmt.Printf("liste n° %s, %d certificat(s) révoqué(s) : donnez-la au MDM, et mettez-la sur la clé d’une inscription hors ligne.\n", number, len(serials))
	return nil
}

// readPEMOrDER reads a file in DER, or in PEM of the block kind.
func readPEMOrDER(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > 2*orgca.MaxRevocationList {
		return nil, fmt.Errorf("%s est trop gros.", path)
	}
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != kind {
			return nil, errors.New(path + " : " + block.Type + " inattendu")
		}
		return block.Bytes, nil
	}
	return data, nil
}
