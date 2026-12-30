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
		list, err := readEnrolled(filepath.Join(dir, v.name+".auth"))
		if err != nil {
			return Keys{}, err
		}
		*v.to = Digest(list)
	}
	return k, nil
}

func readEnrolled(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	list, err := EnrolledList(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return list, nil
}

// DBWrite is a signed write of db of the enrollment files: its file and its
// list.
type DBWrite struct {
	File string
	List []byte
}

// maxDBWrites bounds them (system-builder, MaxDBLists).
const maxDBWrites = 8

// DBWrites are the writes of db of the enrollment files of dir: the lists
// the product had before, the oldest first (db-1.auth…), then db.auth, the
// one of this version. A computer has one of them, whatever the versions it
// went through (ARCHITECTURE.md 6.0.1, « Remplacement de db »).
func DBWrites(dir string) ([]DBWrite, error) {
	var writes []DBWrite
	for n := 1; ; n++ {
		file := filepath.Join(dir, "db-"+strconv.Itoa(n)+".auth")
		list, err := readEnrolled(file)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		if n >= maxDBWrites {
			return nil, errors.New("too many lists of db")
		}
		writes = append(writes, DBWrite{file, list})
	}
	file := filepath.Join(dir, "db.auth")
	list, err := readEnrolled(file)
	if err != nil {
		return nil, err
	}
	return append(writes, DBWrite{file, list}), nil
}

// certX509 is EFI_CERT_X509_GUID.
var certX509 = []byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

// DBEntries are the entries (EFI_SIGNATURE_DATA: an owner, then a
// certificate) of a value of db, which holds certificates alone.
func DBEntries(db []byte) ([][]byte, error) {
	var entries [][]byte
	for len(db) > 0 {
		if len(db) < 28 {
			return nil, errors.New("db: short list")
		}
		size, header, entry := binary.LittleEndian.Uint32(db[16:]), binary.LittleEndian.Uint32(db[20:]), binary.LittleEndian.Uint32(db[24:])
		if !bytes.Equal(db[:16], certX509) || header != 0 || entry <= 16 || size < 28+entry || uint64(size) > uint64(len(db)) || (size-28)%entry != 0 {
			return nil, errors.New("db: not a list of certificates")
		}
		for at := uint32(28); at < size; at += entry {
			if _, err := x509.ParseCertificate(db[at+16 : at+entry]); err != nil {
				return nil, fmt.Errorf("db: %w", err)
			}
			entries = append(entries, db[at:at+entry])
		}
		db = db[size:]
	}
	return entries, nil
}

// HasEntry tells whether entry is one of entries.
func HasEntry(entries [][]byte, entry []byte) bool {
	return slices.ContainsFunc(entries, func(e []byte) bool { return bytes.Equal(e, entry) })
}

// EntryCert is the certificate of an entry of db.
func EntryCert(entry []byte) (*x509.Certificate, error) {
	if len(entry) <= 16 {
		return nil, errors.New("db: short entry")
	}
	return x509.ParseCertificate(entry[16:])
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
	// Sealed and Signed: a TPM lock bound to PCR 7 and to the signed
	// policy of PCR 11 (the two always go together, a lock bound to PCR 7
	// alone being none of ours). SRK, the storage root key of its TPM, as
	// systemd keeps it (tpm2_srk).
	Sealed bool
	Signed bool
	SRK    []byte
	// Provisional: the key slots of the TPM locks bound to no PCR and no
	// policy.
	Provisional []int
	// Cleared: the note that the first start cleared the TPM (ClearedLock)
	// and the key slot of the provisional lock it sealed then, nil without
	// (ARCHITECTURE.md 6.0.1, « Premier démarrage »); ClearedTokens, the
	// ids of its tokens, one but for a power cut.
	Cleared       *ClearedLock
	ClearedTokens []int
	// Keyslots: the key slots of the header, those of the tokens with the
	// others (the key of data, ARCHITECTURE.md 6.0.1).
	Keyslots []int
	// SignedLocks: the TPM locks bound to PCR 7 and to the signed policy
	// of PCR 11, with the public key of that policy.
	SignedLocks []SignedLock
	// Next: the locks bound beforehand to the PCR 7 a change of db, of dbx
	// or of the loader will give (NextToken), NextTokens their tokens.
	Next       []NextLock
	NextTokens []int
	// Signers: while UKIs signed by two keys are there, what each signed
	// lock opens for (SignerToken), SignerTokens their tokens.
	Signers      []SignerLock
	SignerTokens []int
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
// have once db, dbx or the loader changes (ARCHITECTURE.md 6.0.1, « Liaison
// au TPM »): its key slot, that value and the digests of the db and dbx of
// then, in hexadecimal.
type NextLock struct {
	Slot int    `json:"slot"`
	PCR7 string `json:"pcr7"`
	DB   string `json:"db"`
	DBX  string `json:"dbx"`
}

// SignerToken is the type of the token of a SignerLock.
const SignerToken = "osixia-atoll-signer-pcr7"

// SignerLock notes, while the EFI partition has UKIs signed by two db keys,
// whose PCR 7 differs, for which a signed lock of root is bound: its key
// slot, that value, and the digest of the entry of db that allows the UKI,
// in hexadecimal.
type SignerLock struct {
	Slot   int    `json:"slot"`
	PCR7   string `json:"pcr7"`
	Signer string `json:"signer"`
}

// SignerJSON is the token of l, bound to no key slot, for cryptsetup token
// import.
func SignerJSON(l SignerLock) []byte {
	b, _ := json.Marshal(struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
		SignerLock
	}{SignerToken, []string{}, l})
	return b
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

// ClearedToken is the type of the token of a ClearedLock.
const ClearedToken = "osixia-atoll-tpm-cleared"

// ClearedLock is the note the first start leaves in the header of root
// when it cleared the TPM without Secure Boot active under the product's
// keys alone (ARCHITECTURE.md 6.0.1, « Premier démarrage »): the TPM is
// never cleared again, and Slot is the key slot of the provisional lock
// sealed after the clear, the only one that opens; any other provisional
// lock was sealed before and opens nothing.
type ClearedLock struct {
	Slot int `json:"slot"`
}

// ClearedJSON is the token of l, bound to no key slot, for cryptsetup
// token import.
func ClearedJSON(l ClearedLock) []byte {
	b, _ := json.Marshal(struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
		ClearedLock
	}{ClearedToken, []string{}, l})
	return b
}

// deadPolicy is no policy systemd-cryptenroll seals under: that of a lock
// without any is all zeros.
const deadPolicy = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

// DeadTokens are the tokens, by id, of the provisional locks of metadata
// (as ParseHeader reads it), for cryptsetup token import, under a policy
// that is none: systemd-cryptenroll adds no lock whose policy one of the
// header has already, even when the TPM that sealed that one was cleared.
func DeadTokens(metadata []byte) (map[int][]byte, error) {
	if _, err := ParseHeader(metadata); err != nil {
		return nil, err
	}
	var meta struct {
		Tokens map[string]map[string]json.RawMessage `json:"tokens"`
	}
	if err := json.Unmarshal(metadata, &meta); err != nil {
		return nil, fmt.Errorf("LUKS2 metadata: %w", err)
	}
	dead := map[int][]byte{}
	for id, t := range meta.Tokens {
		one, err := json.Marshal(map[string]any{"tokens": map[string]any{id: t}})
		if err != nil {
			return nil, err
		}
		if h, err := ParseHeader(one); err != nil || len(h.Provisional) == 0 {
			continue
		}
		n, err := strconv.Atoi(id)
		if err != nil || n < 0 || n > 31 {
			return nil, fmt.Errorf("token %q", id)
		}
		t["tpm2-policy-hash"], _ = json.Marshal(deadPolicy)
		if dead[n], err = json.Marshal(t); err != nil {
			return nil, err
		}
	}
	return dead, nil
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
			// Of a NextLock (its db and dbx are those of Keys), a SignerLock
			// or a ClearedLock.
			Slot   *int   `json:"slot"`
			PCR7   string `json:"pcr7"`
			Signer string `json:"signer"`
		} `json:"tokens"`
		Keyslots map[string]json.RawMessage `json:"keyslots"`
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
		case ClearedToken:
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 31 {
				return Header{}, fmt.Errorf("token %q", id)
			}
			if t.Slot == nil || *t.Slot < 0 || *t.Slot > 31 {
				return Header{}, errors.New("cleared TPM token: not a key slot")
			}
			if h.Cleared != nil && h.Cleared.Slot != *t.Slot {
				return Header{}, errors.New("cleared TPM tokens: two key slots")
			}
			h.ClearedTokens = append(h.ClearedTokens, n)
			h.Cleared = &ClearedLock{Slot: *t.Slot}
		case NextToken:
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 31 {
				return Header{}, fmt.Errorf("token %q", id)
			}
			if t.Slot == nil || *t.Slot < 0 || *t.Slot > 31 || !hexDigest.MatchString(t.PCR7) || !hexDigest.MatchString(t.DB) || !hexDigest.MatchString(t.DBX) {
				return Header{}, errors.New("next PCR 7 token: not a key slot and digests")
			}
			h.NextTokens = append(h.NextTokens, n)
			h.Next = append(h.Next, NextLock{Slot: *t.Slot, PCR7: t.PCR7, DB: t.DB, DBX: t.DBX})
		case SignerToken:
			n, err := strconv.Atoi(id)
			if err != nil || n < 0 || n > 31 {
				return Header{}, fmt.Errorf("token %q", id)
			}
			if t.Slot == nil || *t.Slot < 0 || *t.Slot > 31 || !hexDigest.MatchString(t.PCR7) || !hexDigest.MatchString(t.Signer) {
				return Header{}, errors.New("signer token: not a key slot and digests")
			}
			h.SignerTokens = append(h.SignerTokens, n)
			h.Signers = append(h.Signers, SignerLock{Slot: *t.Slot, PCR7: t.PCR7, Signer: t.Signer})
		case "systemd-tpm2":
			if t.PCRs == nil {
				continue
			}
			signed := len(t.PolicyPCRs) == 1 && t.PolicyPCRs[0] == PolicyPCR && len(t.PolicyKey) != 0
			var slots []int
			for _, k := range t.Keyslots {
				n, err := strconv.Atoi(k)
				if err != nil || n < 0 || n > 31 {
					return Header{}, fmt.Errorf("key slot %q", k)
				}
				slots = append(slots, n)
			}
			switch {
			case len(*t.PCRs) == 0 && len(t.PolicyPCRs) == 0 && len(t.PolicyKey) == 0:
				h.Provisional = append(h.Provisional, slots...)
			case len(*t.PCRs) == 1 && (*t.PCRs)[0] == SealPCR && signed:
				h.SRK = t.SRK
				h.Sealed, h.Signed = true, true
				for _, slot := range slots {
					h.SignedLocks = append(h.SignedLocks, SignedLock{Slot: slot, Key: PublicKeyDER(t.PolicyKey)})
				}
			}
		}
	}
	if len(h.ChainTokens) > 1 {
		h.Chain = nil // several: none trusted, made again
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
	slices.Sort(h.Provisional)
	return h, nil
}

// SameTPM tells whether srk, the storage root key of the TPM here as
// systemd-analyze srk gives it (TPM2B_PUBLIC), is the one systemd kept
// with the lock: the TPM that sealed it, not cleared since.
func (h Header) SameTPM(srk []byte) bool {
	return len(srk) >= 32 && len(h.SRK) != 0 && bytes.Contains(h.SRK, srk)
}
