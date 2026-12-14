// Package bootchain is what root and data are bound to on our ISO, apart
// from the TPM (ARCHITECTURE.md 6.0.1, « Récupération »): the Secure Boot
// variables that PCR 7 measures, kept by osixia-atoll-agent in a token of
// the header of root when it binds root to PCR 7, and the TPM's storage
// root key that systemd keeps in its own token. osixia-atoll-install reads
// both to tell whether re-enrolling the product's keys, public, brings
// PCR 7 back, without any secret.
package bootchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// Token is the type of the token of Keys in the LUKS2 header of root.
const Token = "osixia-atoll-chain"

const (
	EFIGlobal  = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	EFIImageDB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
	// SealPCR is the one PCR root and data are bound to.
	SealPCR = 7
	// MaxHeader bounds the LUKS2 metadata read.
	MaxHeader = 1 << 20
)

// Keys are the SHA-256, in hexadecimal, of the values of PK, KEK, db and
// dbx, without their attributes; an absent variable, of nothing.
type Keys struct {
	PK  string `json:"pk"`
	KEK string `json:"kek"`
	DB  string `json:"db"`
	DBX string `json:"dbx"`
}

// SameKeys tells whether PK, KEK and db are the same, dbx aside.
func (k Keys) SameKeys(o Keys) bool { return k.PK == o.PK && k.KEK == o.KEK && k.DB == o.DB }

// Digest is the SHA-256 of a value, in hexadecimal.
func Digest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

// Read reads the keys of the firmware from efivarfs.
func Read(efivars string) (Keys, error) {
	var k Keys
	for _, v := range []struct {
		name, guid string
		to         *string
	}{{"PK", EFIGlobal, &k.PK}, {"KEK", EFIGlobal, &k.KEK}, {"db", EFIImageDB, &k.DB}, {"dbx", EFIImageDB, &k.DBX}} {
		value, err := Var(efivars, v.name, v.guid)
		if errors.Is(err, os.ErrNotExist) {
			value, err = nil, nil
		}
		if err != nil {
			return Keys{}, fmt.Errorf("%s: %w", v.name, err)
		}
		*v.to = Digest(value)
	}
	return k, nil
}

// Var is a variable's value, without its attributes.
func Var(efivars, name, guid string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(efivars, name+"-"+guid))
	if err != nil {
		return nil, err
	}
	if len(b) < 4 {
		return nil, errors.New("short variable")
	}
	return b[4:], nil
}

// EnrolledList is the signature list an enrollment file (system-builder)
// writes: after the EFI_TIME (16 bytes) and the WIN_CERTIFICATE, whose
// length it carries.
func EnrolledList(auth []byte) ([]byte, error) {
	if len(auth) < 16+8 {
		return nil, errors.New("short")
	}
	n := int(binary.LittleEndian.Uint32(auth[16:]))
	if n < 8 || 16+n > len(auth) {
		return nil, errors.New("certificate length")
	}
	return auth[16+n:], nil
}

// Product are the keys the enrollment files of dir write, dbx that of the
// firmware, which they leave as it is.
func Product(dir string, dbx string) (Keys, error) {
	k := Keys{DBX: dbx}
	for _, v := range []struct {
		name string
		to   *string
	}{{"PK", &k.PK}, {"KEK", &k.KEK}, {"db", &k.DB}} {
		b, err := os.ReadFile(filepath.Join(dir, v.name+".auth"))
		if err != nil {
			return Keys{}, err
		}
		list, err := EnrolledList(b)
		if err != nil {
			return Keys{}, fmt.Errorf("%s.auth: %w", v.name, err)
		}
		*v.to = Digest(list)
	}
	return k, nil
}

// TokenJSON is the token of k, bound to no key slot, for cryptsetup token
// import.
func TokenJSON(k Keys) []byte {
	b, _ := json.Marshal(struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
		Keys
	}{Token, []string{}, k})
	return b
}

// Header is what a LUKS2 header of root says of its TPM locks.
type Header struct {
	// Chain: the keys of its token, nil without; ChainTokens, the ids of
	// its tokens.
	Chain       *Keys
	ChainTokens []int
	// Sealed: a TPM lock bound to PCR 7 alone; SRK, the storage root key
	// of its TPM, as systemd keeps it (tpm2_srk).
	Sealed bool
	SRK    []byte
	// Provisional: the key slots of the TPM locks bound to no PCR.
	Provisional []int
}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseHeader reads the tokens of the metadata of cryptsetup luksDump
// --dump-json-metadata, bounded and checked: a header of a disk is not
// trusted.
func ParseHeader(b []byte) (Header, error) {
	if len(b) > MaxHeader {
		return Header{}, errors.New("LUKS2 metadata too large")
	}
	var meta struct {
		Tokens map[string]struct {
			Type     string   `json:"type"`
			Keyslots []string `json:"keyslots"`
			PCRs     *[]int   `json:"tpm2-pcrs"`
			SRK      []byte   `json:"tpm2_srk"`
			Keys
		} `json:"tokens"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return Header{}, fmt.Errorf("LUKS2 metadata: %w", err)
	}
	var h Header
	for id, t := range meta.Tokens {
		switch t.Type {
		case Token:
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 31 {
				return Header{}, fmt.Errorf("token %q", id)
			}
			h.ChainTokens = append(h.ChainTokens, n)
			for _, d := range []string{t.PK, t.KEK, t.DB, t.DBX} {
				if !hexDigest.MatchString(d) {
					return Header{}, errors.New("chain token: not a digest")
				}
			}
			keys := t.Keys
			h.Chain = &keys
		case "systemd-tpm2":
			if t.PCRs == nil {
				continue
			}
			switch {
			case len(*t.PCRs) == 0:
				for _, k := range t.Keyslots {
					n, err := strconv.Atoi(k)
					if err != nil || n < 0 || n > 31 {
						return Header{}, fmt.Errorf("key slot %q", k)
					}
					h.Provisional = append(h.Provisional, n)
				}
			case len(*t.PCRs) == 1 && (*t.PCRs)[0] == SealPCR:
				h.Sealed, h.SRK = true, t.SRK
			}
		}
	}
	if len(h.ChainTokens) > 1 {
		h.Chain = nil // several: none trusted, made again
	}
	return h, nil
}

// SameTPM tells whether srk, the storage root key of the TPM here as
// systemd-analyze srk gives it (TPM2B_PUBLIC), is the one systemd kept
// with the lock: the TPM that sealed it, not cleared since.
func (h Header) SameTPM(srk []byte) bool {
	return len(srk) >= 32 && len(h.SRK) != 0 && bytes.Contains(h.SRK, srk)
}
