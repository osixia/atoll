// Package bootchain is what root is bound to on our ISO, apart from the
// TPM, data opening by its key kept in root (ARCHITECTURE.md 6.0.1,
// « Récupération »): the Secure Boot
// variables that PCR 7 measures, kept by osixia-atoll-agent in a token of
// the header of root when it binds root to PCR 7 (and to the signed policy
// of PCR 11, which depends on the UKI alone), and the TPM's storage root
// key that systemd keeps in its own token. osixia-atoll-install reads both
// to tell whether re-enrolling the product's keys, public, brings PCR 7
// back, without any secret.
package bootchain

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Token is the type of the token of Keys in the LUKS2 header of root.
const Token = "osixia-atoll-chain"

const (
	EFIGlobal  = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	EFIImageDB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
	// SealPCR is the PCR root is bound to by its value.
	SealPCR = 7
	// PolicyPCR is the PCR root is bound to by a policy the UKI signs
	// (ARCHITECTURE.md 6.0.1, « Liaison au TPM »): its values in the
	// initramfs of a signed UKI, signed by the key of the PCR 11 policy.
	PolicyPCR = 11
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
	// Sealed: a TPM lock bound to PCR 7, with or without the signed
	// policy of PCR 11; Signed: one with it. SRK, the storage root key of
	// its TPM, as systemd keeps it (tpm2_srk).
	Sealed bool
	Signed bool
	SRK    []byte
	// Provisional: the key slots of the TPM locks bound to no PCR and no
	// policy.
	Provisional []int
	// Bare: the key slots of the TPM locks bound to PCR 7 alone, without
	// the signed policy, BareTokens their tokens: that of root while its
	// volume key is renewed (StartKey).
	Bare       []int
	BareTokens []int
	// StartKeys: the digest of the volume key the installation drew, kept
	// in a token until the first start has renewed it (ARCHITECTURE.md
	// 6.0.1, « Premier démarrage »), one but for a power cut;
	// StartKeyTokens, the ids of their tokens.
	StartKeys      []KeyDigest
	StartKeyTokens []int
	// Digests: those of the volume keys the header has, two while it is
	// reencrypted; Reencrypting: a reencryption begun and not finished.
	Digests      []KeyDigest
	Reencrypting bool
	// Keyslots: the key slots of the header, those of the tokens with the
	// others (the key of data, ARCHITECTURE.md 6.0.1).
	Keyslots []int
	// SignedLocks: the TPM locks bound to PCR 7 and to the signed policy
	// of PCR 11, with the public key of that policy.
	SignedLocks []SignedLock
	// Next: the locks bound beforehand to the PCR 7 a change of dbx will
	// give (NextToken), NextTokens their tokens.
	Next       []NextLock
	NextTokens []int
}

// SignedLock is a TPM lock bound to PCR 7 and to the signed policy of PCR
// 11: its key slot and the public key of the policy, in DER.
type SignedLock struct {
	Slot int
	Key  []byte
}

// NextToken is the type of the token of a NextLock.
const NextToken = "osixia-atoll-next-pcr7"

// NextLock is a lock of root bound beforehand to the value PCR 7 will
// have once dbx changes (ARCHITECTURE.md 6.0.1, « Liaison au TPM »): its
// key slot, that value and the digest of that dbx, in hexadecimal.
type NextLock struct {
	Slot int    `json:"slot"`
	PCR7 string `json:"pcr7"`
	DBX  string `json:"dbx"`
}

// NextJSON is the token of l, bound to no key slot, for cryptsetup token
// import.
func NextJSON(l NextLock) []byte {
	b, _ := json.Marshal(struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
		NextLock
	}{NextToken, []string{}, l})
	return b
}

// PublicKeyDER is a public key of the PCR 11 policy in DER, as systemd
// keeps it (the PEM file it was given) or as a UKI carries it (.pcrpkey);
// nil when it is neither one PEM public key nor DER.
func PublicKeyDER(b []byte) []byte {
	b = bytes.TrimRight(b, "\x00")
	if block, rest := pem.Decode(b); block != nil {
		if block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil
		}
		b = block.Bytes
	}
	if _, err := x509.ParsePKIXPublicKey(b); err != nil {
		return nil
	}
	return b
}

// StartKeyToken is the type of the token of Header.StartKey.
const StartKeyToken = "osixia-atoll-start-key"

// KeyDigest is the digest LUKS2 keeps of a volume key, and its salt, in
// base64 as the header has them: enough to tell one key from another,
// nothing to find it.
type KeyDigest struct {
	Salt   string `json:"salt"`
	Digest string `json:"digest"`
}

var base64Digest = regexp.MustCompile(`^[A-Za-z0-9+/]{1,128}={0,2}$`)

// Renewed tells whether the volume key the installation drew is gone: a
// token says which it was, no reencryption is going on and no key of the
// header is it any more.
func (h Header) Renewed() bool {
	if len(h.StartKeys) == 0 || h.Reencrypting {
		return false
	}
	for _, d := range h.Digests {
		for _, k := range h.StartKeys {
			if d == k {
				return false
			}
		}
	}
	return true
}

// StartKeyJSON is the token of the digest of the volume key d, bound to no
// key slot, for cryptsetup token import.
func StartKeyJSON(d KeyDigest) []byte {
	b, _ := json.Marshal(struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
		KeyDigest
	}{StartKeyToken, []string{}, d})
	return b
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
			// The signed policy: the PCRs it covers and its public key.
			PolicyPCRs []int  `json:"tpm2_pubkey_pcrs"`
			PolicyKey  []byte `json:"tpm2_pubkey"`
			SRK        []byte `json:"tpm2_srk"`
			Keys
			KeyDigest
			// Of a NextLock (its dbx is Keys.DBX).
			Slot *int   `json:"slot"`
			PCR7 string `json:"pcr7"`
		} `json:"tokens"`
		Digests  map[string]KeyDigest       `json:"digests"`
		Keyslots map[string]json.RawMessage `json:"keyslots"`
		Config   struct {
			Requirements struct {
				Mandatory []string `json:"mandatory"`
			} `json:"requirements"`
		} `json:"config"`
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
		case StartKeyToken:
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 31 {
				return Header{}, fmt.Errorf("token %q", id)
			}
			if !base64Digest.MatchString(t.Salt) || !base64Digest.MatchString(t.Digest) {
				return Header{}, errors.New("start key token: not a digest")
			}
			h.StartKeyTokens = append(h.StartKeyTokens, n)
			h.StartKeys = append(h.StartKeys, t.KeyDigest)
		case NextToken:
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 31 {
				return Header{}, fmt.Errorf("token %q", id)
			}
			if t.Slot == nil || *t.Slot < 0 || *t.Slot > 31 || !hexDigest.MatchString(t.PCR7) || !hexDigest.MatchString(t.DBX) {
				return Header{}, errors.New("next PCR 7 token: not a key slot and digests")
			}
			h.NextTokens = append(h.NextTokens, n)
			h.Next = append(h.Next, NextLock{Slot: *t.Slot, PCR7: t.PCR7, DBX: t.DBX})
		case "systemd-tpm2":
			if t.PCRs == nil {
				continue
			}
			signed := len(t.PolicyPCRs) == 1 && t.PolicyPCRs[0] == PolicyPCR && len(t.PolicyKey) != 0
			switch {
			case len(*t.PCRs) == 0 && len(t.PolicyPCRs) == 0 && len(t.PolicyKey) == 0:
				for _, k := range t.Keyslots {
					n, err := strconv.Atoi(k)
					if err != nil || n < 0 || n > 31 {
						return Header{}, fmt.Errorf("key slot %q", k)
					}
					h.Provisional = append(h.Provisional, n)
				}
			case len(*t.PCRs) == 1 && (*t.PCRs)[0] == SealPCR && (signed || len(t.PolicyPCRs) == 0 && len(t.PolicyKey) == 0):
				if signed || !h.Signed {
					h.SRK = t.SRK
				}
				h.Sealed, h.Signed = true, h.Signed || signed
				if signed {
					for _, k := range t.Keyslots {
						slot, err := strconv.Atoi(k)
						if err != nil || slot < 0 || slot > 31 {
							return Header{}, fmt.Errorf("key slot %q", k)
						}
						h.SignedLocks = append(h.SignedLocks, SignedLock{Slot: slot, Key: PublicKeyDER(t.PolicyKey)})
					}
				}
				if !signed {
					n, err := strconv.Atoi(id)
					if err != nil || n < 0 || n > 31 {
						return Header{}, fmt.Errorf("token %q", id)
					}
					for _, k := range t.Keyslots {
						slot, err := strconv.Atoi(k)
						if err != nil || slot < 0 || slot > 31 {
							return Header{}, fmt.Errorf("key slot %q", k)
						}
						h.Bare = append(h.Bare, slot)
					}
					h.BareTokens = append(h.BareTokens, n)
				}
			}
		}
	}
	if len(h.ChainTokens) > 1 {
		h.Chain = nil // several: none trusted, made again
	}
	if len(meta.Digests) > 32 {
		return Header{}, errors.New("LUKS2 metadata: too many digests")
	}
	for _, d := range meta.Digests {
		h.Digests = append(h.Digests, d)
	}
	if len(meta.Keyslots) > 32 {
		return Header{}, errors.New("LUKS2 metadata: too many key slots")
	}
	for id := range meta.Keyslots {
		n, err := strconv.Atoi(id)
		if err != nil || n < 0 || n > 31 {
			return Header{}, fmt.Errorf("key slot %q", id)
		}
		h.Keyslots = append(h.Keyslots, n)
	}
	slices.Sort(h.Keyslots)
	for _, r := range meta.Config.Requirements.Mandatory {
		if strings.HasPrefix(r, "online-reencrypt") {
			h.Reencrypting = true
		}
	}
	return h, nil
}

// SameTPM tells whether srk, the storage root key of the TPM here as
// systemd-analyze srk gives it (TPM2B_PUBLIC), is the one systemd kept
// with the lock: the TPM that sealed it, not cleared since.
func (h Header) SameTPM(srk []byte) bool {
	return len(srk) >= 32 && len(h.SRK) != 0 && bytes.Contains(h.SRK, srk)
}
