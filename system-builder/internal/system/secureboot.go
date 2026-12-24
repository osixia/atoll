package system

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// The Secure Boot keys of the product (ARCHITECTURE.md 6.0.1, « Chaîne
// renforcée »): PK, KEK and db, enrolled by the installation in a firmware
// in Setup mode, without Microsoft's keys. db signs systemd-boot and the
// UKIs (systemd-sbsign, through ukify); PK signs the lists of PK and KEK,
// KEK the list of db. keygen makes development ones; Osixia's and an
// organization's are kept in hardware modules (section 6.3), the build
// only reads the files it is given.
var SecureBootKeys = []string{"PK", "KEK", "db"}

// SecureBootDir is the directory of the Secure Boot keys beside system.key.
const SecureBootDir = "secureboot"

// SecureBootBits is the size of the keys PK, KEK and db: enrolled at the
// installation and hard to change after, they must hold beyond 2030, to
// which RSA 2048 is admitted (ANSSI-PG-083).
const SecureBootBits = 3072

// NewSecureBootKeys writes NAME.key (PEM, 0600) and NAME.crt (PEM) for PK,
// KEK and db in dir, which must not hold them yet. RSA 3072
// (SecureBootBits); valid twenty years: firmwares do not check the dates.
func NewSecureBootKeys(dir, owner string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range SecureBootKeys {
		key, err := rsa.GenerateKey(rand.Reader, SecureBootBits)
		if err != nil {
			return err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		if err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Hour)
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: owner + " " + name},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(20, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, name+".key"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)})
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// TrialOwner is the name keygen puts in the certificates unless told
// another: that of keys for tests.
const TrialOwner = "Osixia Atoll development"

// RefuseTrialKeys refuses the Secure Boot keys of dir that keygen made for
// tests, told by the names of their certificates.
func RefuseTrialKeys(dir string) error {
	keys, err := LoadSecureBootKeys(dir)
	if err != nil {
		return err
	}
	for _, name := range SecureBootKeys {
		if strings.HasPrefix(keys[name].Cert.Subject.CommonName, TrialOwner) {
			return fmt.Errorf("%s is a key for tests (%s): a version to publish needs its own (keygen -owner NAME), a test -development", name, TrialOwner)
		}
	}
	return nil
}

func mustPKCS8(key *rsa.PrivateKey) []byte {
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return b
}

// SecureBootKey is one key of the product: its certificate and, to sign
// with it, its private key.
type SecureBootKey struct {
	Cert *x509.Certificate
	Key  *rsa.PrivateKey
}

// LoadSecureBootKeys reads PK, KEK and db from dir; keys shorter than
// SecureBootBits are refused, an installation keeping them for years.
func LoadSecureBootKeys(dir string) (map[string]SecureBootKey, error) {
	keys := map[string]SecureBootKey{}
	for _, name := range SecureBootKeys {
		certPEM, err := os.ReadFile(filepath.Join(dir, name+".crt"))
		if err != nil {
			return nil, err
		}
		keyPEM, err := os.ReadFile(filepath.Join(dir, name+".key"))
		if err != nil {
			return nil, err
		}
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, fmt.Errorf("%s: not PEM", name)
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s.crt: %w", name, err)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s.key: %w", name, err)
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok || !key.PublicKey.Equal(cert.PublicKey) {
			return nil, fmt.Errorf("%s: the key is not the certificate's RSA key", name)
		}
		if bits := key.N.BitLen(); bits < SecureBootBits {
			return nil, fmt.Errorf("%s: RSA %d, at least %d is needed: make new Secure Boot keys (osixia-atoll-system keygen -out NEWDIR)", name, bits, SecureBootBits)
		}
		keys[name] = SecureBootKey{Cert: cert, Key: key}
	}
	return keys, nil
}

// GUIDs of UEFI, in their textual form.
const (
	efiGlobalVariable  = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	efiImageSecurityDB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
	efiCertX509        = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
	efiCertTypePKCS7   = "4aafd29d-68df-49ee-8aa9-347d375665a7"
	efiCertSHA256      = "c1c41626-504c-4092-aca9-41f936934328"
	// signatureOwner names Osixia Atoll as the owner of its entries.
	signatureOwner = "4f534941-5841-544f-4c4c-000000000001"
)

// EnrollmentAttributes are those of PK, KEK, db and dbx: non-volatile, boot and
// runtime access, time-based authenticated writes.
const EnrollmentAttributes = 0x01 | 0x02 | 0x04 | 0x20

// guidBytes is a GUID in the mixed-endian layout of UEFI.
func guidBytes(s string) []byte {
	var raw [16]byte
	var a uint32
	var b, c uint16
	var d [8]byte
	if _, err := fmt.Sscanf(s, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", &a, &b, &c,
		&d[0], &d[1], &d[2], &d[3], &d[4], &d[5], &d[6], &d[7]); err != nil {
		panic("guid " + s)
	}
	binary.LittleEndian.PutUint32(raw[0:], a)
	binary.LittleEndian.PutUint16(raw[4:], b)
	binary.LittleEndian.PutUint16(raw[6:], c)
	copy(raw[8:], d[:])
	return raw[:]
}

// signatureList is an EFI_SIGNATURE_LIST holding one X.509 certificate.
func signatureList(cert *x509.Certificate) []byte {
	var b bytes.Buffer
	b.Write(guidBytes(efiCertX509))
	size := 16 + len(cert.Raw)
	binary.Write(&b, binary.LittleEndian, uint32(28+size))
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, uint32(size))
	b.Write(guidBytes(signatureOwner))
	b.Write(cert.Raw)
	return b.Bytes()
}

// efiTime is an EFI_TIME of a time-based authenticated write: nanoseconds,
// time zone and daylight zero.
func efiTime(t time.Time) []byte {
	t = t.UTC()
	var b [16]byte
	binary.LittleEndian.PutUint16(b[0:], uint16(t.Year()))
	b[2], b[3], b[4], b[5], b[6] = byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second())
	return b[:]
}

// Enrollment is what writes one variable in a firmware in Setup mode: its
// name and GUID for efivarfs, and the payload after the attributes, an
// EFI_VARIABLE_AUTHENTICATION_2 then the signature list.
type Enrollment struct {
	Name    string
	GUID    string
	Payload []byte
}

// File is its name in efivarfs.
func (e Enrollment) File() string { return e.Name + "-" + e.GUID }

// Enrollments are db, KEK then PK, in the order they are written: PK last,
// since writing it leaves Setup mode. PK and KEK are signed by PK, db by
// KEK; at one time, which must not be older than the firmware's last write.
func Enrollments(keys map[string]SecureBootKey, at time.Time) ([]Enrollment, error) {
	var out []Enrollment
	for _, v := range []struct{ name, guid, signer string }{
		{"db", efiImageSecurityDB, "KEK"},
		{"KEK", efiGlobalVariable, "PK"},
		{"PK", efiGlobalVariable, "PK"},
	} {
		e, err := authenticated(v.name, v.guid, signatureList(keys[v.name].Cert), keys[v.signer], at)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// authenticated is the write of list in the variable name: an
// EFI_VARIABLE_AUTHENTICATION_2 at the time at, signed by signer over the
// name, the GUID, the attributes, the time and the list, then the list.
func authenticated(name, guid string, list []byte, signer SecureBootKey, at time.Time) (Enrollment, error) {
	stamp := efiTime(at)
	var signed bytes.Buffer
	for _, u := range utf16.Encode([]rune(name)) {
		binary.Write(&signed, binary.LittleEndian, u)
	}
	signed.Write(guidBytes(guid))
	binary.Write(&signed, binary.LittleEndian, uint32(EnrollmentAttributes))
	signed.Write(stamp)
	signed.Write(list)
	p7, err := pkcs7Detached(signed.Bytes(), signer)
	if err != nil {
		return Enrollment{}, err
	}
	var payload bytes.Buffer
	payload.Write(stamp)
	// WIN_CERTIFICATE_UEFI_GUID: length, revision 2.0, type EFI_GUID.
	binary.Write(&payload, binary.LittleEndian, uint32(8+16+len(p7)))
	binary.Write(&payload, binary.LittleEndian, uint16(0x0200))
	binary.Write(&payload, binary.LittleEndian, uint16(0x0EF1))
	payload.Write(guidBytes(efiCertTypePKCS7))
	payload.Write(p7)
	payload.Write(list)
	return Enrollment{Name: name, GUID: guid, Payload: payload.Bytes()}, nil
}

// The dbx of a version (ARCHITECTURE.md 6.0.1, « Changement de dbx »):
// the UKIs it revokes, by the SHA-256 the firmware computes of a signed
// program (its Authenticode digest), given to the build; written whole
// by osixia-atoll-agent at the first confirmed start of the version, never
// appended, so the list must hold every UKI revoked so far.

// MaxRevokedUKIs bounds the list, for the variable to stay within what
// firmwares keep (osixia-atoll-agent refuses a file beyond 64 KiB).
const MaxRevokedUKIs = 1024

// ParseRevokedUKIs reads the list of the UKIs revoked: one SHA-256 in
// hexadecimal per line, blank lines and lines starting with # aside.
// Sorted and without duplicates, as the variable holds them.
func ParseRevokedUKIs(b []byte) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.ToLower(line)
		if v, err := hex.DecodeString(line); err != nil || len(v) != sha256.Size {
			return nil, fmt.Errorf("line %d: not a SHA-256 in hexadecimal", i+1)
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	if len(out) > MaxRevokedUKIs {
		return nil, fmt.Errorf("%d UKIs revoked, at most %d", len(out), MaxRevokedUKIs)
	}
	slices.Sort(out)
	return out, nil
}

// dbxList is an EFI_SIGNATURE_LIST of SHA-256, one entry per digest, in
// the order given.
func dbxList(digests []string) ([]byte, error) {
	var b bytes.Buffer
	b.Write(guidBytes(efiCertSHA256))
	size := 16 + sha256.Size
	binary.Write(&b, binary.LittleEndian, uint32(28+size*len(digests)))
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, uint32(size))
	for _, d := range digests {
		v, err := hex.DecodeString(d)
		if err != nil || len(v) != sha256.Size {
			return nil, fmt.Errorf("%q: not a SHA-256", d)
		}
		b.Write(guidBytes(signatureOwner))
		b.Write(v)
	}
	return b.Bytes(), nil
}

// DBX is the write of dbx with the UKIs revoked, signed by KEK; none when
// no UKI is revoked: an empty write would delete the variable, and the
// list the firmware came with stays as it is.
func DBX(keys map[string]SecureBootKey, revoked []string, at time.Time) (*Enrollment, error) {
	revoked, err := ParseRevokedUKIs([]byte(strings.Join(revoked, "\n")))
	if err != nil || len(revoked) == 0 {
		return nil, err
	}
	list, err := dbxList(revoked)
	if err != nil {
		return nil, err
	}
	e, err := authenticated("dbx", efiImageSecurityDB, list, keys["KEK"], at)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type signerInfo struct {
	Version         int
	IssuerAndSerial issuerAndSerial
	Digest          algorithm
	Encryption      algorithm
	Signature       []byte
}

type contentInfo struct {
	Type asn1.ObjectIdentifier
}

type signedData struct {
	Version      int
	Digests      []algorithm `asn1:"set"`
	Content      contentInfo
	Certificates asn1.RawValue // [0] IMPLICIT, its FullBytes
	Signers      []signerInfo  `asn1:"set"`
}

type pkcs7 struct {
	Type    asn1.ObjectIdentifier
	Content signedData `asn1:"explicit,tag:0"`
}

// pkcs7Detached is a PKCS #7 SignedData of data, detached, without
// authenticated attributes, SHA-256 and RSA: what the firmware checks in
// an authenticated write (as sign-efi-sig-list makes it).
func pkcs7Detached(data []byte, signer SecureBootKey) ([]byte, error) {
	if signer.Key == nil || signer.Cert == nil {
		return nil, errors.New("no signing key")
	}
	digest := sha256.Sum256(data)
	sig, err := rsa.SignPKCS1v15(rand.Reader, signer.Key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	null := asn1.RawValue{Tag: asn1.TagNull}
	certificates, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signer.Cert.Raw})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pkcs7{
		Type: oidSignedData,
		Content: signedData{
			Version:      1,
			Digests:      []algorithm{{Algorithm: oidSHA256, Parameters: null}},
			Content:      contentInfo{Type: oidData},
			Certificates: asn1.RawValue{FullBytes: certificates},
			Signers: []signerInfo{{
				Version:         1,
				IssuerAndSerial: issuerAndSerial{Issuer: asn1.RawValue{FullBytes: signer.Cert.RawIssuer}, Serial: signer.Cert.SerialNumber},
				Digest:          algorithm{Algorithm: oidSHA256, Parameters: null},
				Encryption:      algorithm{Algorithm: oidRSAEncryption, Parameters: null},
				Signature:       sig,
			}},
		},
	})
}

// Inside the build tree: the db key and certificate while the build signs,
// removed after.
const (
	inDBKey  = InKeys + "/db.key"
	inDBCert = InKeys + "/db.crt"
)

// systemdBootEFI is systemd-boot in the tree; its signed copy, beside it
// with .signed, is what the installation puts on the EFI partition with
// the chain (bootctl's convention).
const systemdBootEFI = "usr/lib/systemd/boot/efi/systemd-bootx64.efi"

// EnrollDir holds, in the tree, the files that enroll the product's keys,
// and dbx.auth, the dbx of the version, when it revokes UKIs: NAME.auth,
// the payload of the variable after its attributes.
const EnrollDir = "usr/lib/osixia-atoll/secureboot"

func enrollmentFiles(enrollments []Enrollment) []treeFile {
	var files []treeFile
	for _, e := range enrollments {
		files = append(files, treeFile{Path: EnrollDir + "/" + e.Name + ".auth", Content: string(e.Payload)})
	}
	return files
}

// installSigningKey puts db's key and certificate where the build tree's
// systemd-sbsign reads them, and the key of the PCR 11 policy where its
// ukify does (pcrpolicy.go).
func installSigningKey(ctx context.Context, r *Runner, w Work, dir string) error {
	for _, f := range [][3]string{{"db.key", inDBKey, "600"}, {"db.crt", inDBCert, "644"},
		{PCRKeyName, inPCRKey, "600"}, {PCRPublicName, inPCRPublic, "644"}} {
		b, err := os.ReadFile(filepath.Join(dir, f[0]))
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if f[2] == "600" {
			mode = 0o600
		}
		if err := r.install(ctx, w, f[1], b, mode); err != nil {
			return err
		}
	}
	return nil
}

// signCommand signs an EFI program with db, by systemd-sbsign.
func signCommand(in, out string) []string {
	return []string{"/usr/lib/systemd/systemd-sbsign", "sign", "--private-key=" + inDBKey,
		"--certificate=" + inDBCert, "--output=" + out, in}
}

// tpmLibraries are the TPM libraries systemd loads, in the tree, by their
// paths inside it: those of tpm2-tss that systemd-cryptsetup opens and
// the TCTI of the kernel's device.
func tpmLibraries(tree string) ([]string, error) {
	const dir = "usr/lib/x86_64-linux-gnu"
	var libs []string
	for _, name := range []string{"esys", "rc", "mu", "tctildr", "tcti-device", "sys"} {
		found, err := filepath.Glob(filepath.Join(tree, dir, "libtss2-"+name+".so.*"))
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("libtss2-%s not in the tree", name)
		}
		for _, f := range found {
			libs = append(libs, "/"+dir+"/"+filepath.Base(f))
		}
	}
	return libs, nil
}
