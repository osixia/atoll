package system

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// The enrollments of PK, KEK and db: each signed by its signer over what
// the firmware checks (name, GUID, attributes, time, list), the list
// holding the certificate.
func TestEnrollments(t *testing.T) {
	dir := t.TempDir()
	if err := NewSecureBootKeys(dir, "Test"); err != nil {
		t.Fatal(err)
	}
	if err := NewSecureBootKeys(dir, "Test"); err == nil {
		t.Fatal("keys made over existing ones")
	}
	keys := loadKeys(t, dir)
	at := time.Date(2026, 12, 13, 10, 11, 12, 0, time.UTC)
	if _, err := Enroll(EnrollOptions{Dir: dir, Keys: dir, At: at}); err != nil {
		t.Fatal(err)
	}
	enr, err := LoadSignedWrites(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	signers := map[string]string{"db": "KEK", "KEK": "PK", "PK": "PK"}
	for i, want := range []string{"db", "KEK", "PK"} {
		e := enr[i]
		if e.Name != want {
			t.Fatalf("order: %s at %d", e.Name, i)
		}
		p := e.Payload
		stamp := p[:16]
		if binary.LittleEndian.Uint16(stamp) != 2026 || stamp[2] != 12 || stamp[3] != 13 {
			t.Fatalf("%s: time %x", e.Name, stamp)
		}
		length := binary.LittleEndian.Uint32(p[16:])
		if binary.LittleEndian.Uint16(p[20:]) != 0x0200 || binary.LittleEndian.Uint16(p[22:]) != 0x0EF1 || !bytes.Equal(p[24:40], guidBytes(efiCertTypePKCS7)) {
			t.Fatalf("%s: certificate header", e.Name)
		}
		p7 := p[40 : 16+length]
		list := p[16+length:]
		if !bytes.Equal(list, signatureList(keys[e.Name].Cert)) || binary.LittleEndian.Uint32(list[16:]) != uint32(len(list)) {
			t.Fatalf("%s: signature list", e.Name)
		}
		var signed bytes.Buffer
		for _, u := range utf16.Encode([]rune(e.Name)) {
			binary.Write(&signed, binary.LittleEndian, u)
		}
		signed.Write(guidBytes(e.GUID))
		binary.Write(&signed, binary.LittleEndian, uint32(EnrollmentAttributes))
		signed.Write(stamp)
		signed.Write(list)
		var parsed pkcs7
		if rest, err := asn1.Unmarshal(p7, &parsed); err != nil || len(rest) != 0 {
			t.Fatalf("%s: PKCS #7: %v", e.Name, err)
		}
		digest := sha256.Sum256(signed.Bytes())
		signer := keys[signers[e.Name]]
		if err := rsa.VerifyPKCS1v15(&signer.Key.PublicKey, crypto.SHA256, digest[:], parsed.Content.Signers[0].Signature); err != nil {
			t.Fatalf("%s: signature: %v", e.Name, err)
		}
		if parsed.Content.Signers[0].IssuerAndSerial.Serial.Cmp(signer.Cert.SerialNumber) != 0 {
			t.Fatalf("%s: signer", e.Name)
		}
		// openssl, when there, reads it as any PKCS #7 detached signature.
		if openssl, err := exec.LookPath("openssl"); err == nil {
			d := t.TempDir()
			os.WriteFile(filepath.Join(d, "data"), signed.Bytes(), 0o600)
			os.WriteFile(filepath.Join(d, "p7"), p7, 0o600)
			out, err := exec.Command(openssl, "smime", "-verify", "-binary", "-inform", "DER", "-in", filepath.Join(d, "p7"),
				"-content", filepath.Join(d, "data"), "-noverify", "-out", os.DevNull).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: openssl: %v %s", e.Name, err, out)
			}
		}
	}
	if enr[0].GUID != "d719b2cb-3d3a-4596-a3bc-dad00e67656f" {
		t.Fatal(enr[0].GUID)
	}
}

// The keys made are RSA 3072; shorter ones are refused.
func TestSecureBootKeySize(t *testing.T) {
	dir := t.TempDir()
	if err := NewSecureBootKeys(dir, "Test"); err != nil {
		t.Fatal(err)
	}
	keys := loadKeys(t, dir)
	for _, name := range SecureBootKeys {
		if bits := keys[name].Key.N.BitLen(); bits != 3072 {
			t.Fatalf("%s: RSA %d", name, bits)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "db.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)}), 0o600)
	os.WriteFile(filepath.Join(dir, "db.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	if _, err := LoadSecureBootKey(dir, "db"); err == nil || !strings.Contains(err.Error(), "db: RSA 2048") {
		t.Fatalf("short key: %v", err)
	}
}

func loadKeys(t *testing.T, dir string) map[string]SecureBootKey {
	t.Helper()
	keys := map[string]SecureBootKey{}
	for _, name := range SecureBootKeys {
		k, err := LoadSecureBootKey(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = k
	}
	return keys
}

func TestGUIDBytes(t *testing.T) {
	// EFI_GLOBAL_VARIABLE as it lies in memory.
	want := []byte{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
	if !bytes.Equal(guidBytes(efiGlobalVariable), want) {
		t.Fatalf("%x", guidBytes(efiGlobalVariable))
	}
}

// The dbx of a version: the UKIs revoked, sorted and once each, in one
// list of SHA-256, signed by KEK over what the firmware checks; none
// without a UKI revoked.
func TestDBX(t *testing.T) {
	dir := t.TempDir()
	if err := NewSecureBootKeys(dir, "Test"); err != nil {
		t.Fatal(err)
	}
	keys := loadKeys(t, dir)
	at := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	if _, err := dbxWrite(nil, keys["KEK"], at); err == nil {
		t.Fatal("an empty dbx written")
	}
	a, b := strings.Repeat("ab", 32), strings.Repeat("01", 32)
	revoked, err := ParseRevokedUKIs([]byte("# revoked\n" + strings.ToUpper(a) + "\n\n " + b + "\n" + a + "\n"))
	if err != nil || len(revoked) != 2 || revoked[0] != b || revoked[1] != a {
		t.Fatalf("%v %v", revoked, err)
	}
	for _, bad := range []string{"abcd\n", strings.Repeat("zz", 32) + "\n", a + " " + b + "\n"} {
		if _, err := ParseRevokedUKIs([]byte(bad)); err == nil {
			t.Fatalf("%q read", bad)
		}
	}
	if _, err := ParseRevokedUKIs([]byte(strings.Repeat(b+"\n", MaxRevokedUKIs+1))); err != nil {
		t.Fatal("duplicates counted against the bound")
	}
	e, err := dbxWrite([]string{a, b, a}, keys["KEK"], at)
	if err != nil {
		t.Fatal(err)
	}
	if e.Name != "dbx" || e.GUID != "d719b2cb-3d3a-4596-a3bc-dad00e67656f" {
		t.Fatal(e.Name, e.GUID)
	}
	p := e.Payload
	length := binary.LittleEndian.Uint32(p[16:])
	p7, list := p[40:16+length], p[16+length:]
	if !bytes.Equal(list[:16], guidBytes(efiCertSHA256)) || binary.LittleEndian.Uint32(list[16:]) != uint32(len(list)) ||
		binary.LittleEndian.Uint32(list[20:]) != 0 || binary.LittleEndian.Uint32(list[24:]) != 48 || len(list) != 28+2*48 {
		t.Fatalf("list %x", list)
	}
	if !bytes.Equal(list[28:44], guidBytes(signatureOwner)) || hex.EncodeToString(list[44:76]) != b || hex.EncodeToString(list[92:124]) != a {
		t.Fatalf("entries %x", list[28:])
	}
	var signed bytes.Buffer
	for _, u := range utf16.Encode([]rune("dbx")) {
		binary.Write(&signed, binary.LittleEndian, u)
	}
	signed.Write(guidBytes(efiImageSecurityDB))
	binary.Write(&signed, binary.LittleEndian, uint32(EnrollmentAttributes))
	signed.Write(p[:16])
	signed.Write(list)
	var parsed pkcs7
	if rest, err := asn1.Unmarshal(p7, &parsed); err != nil || len(rest) != 0 {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed.Bytes())
	if err := rsa.VerifyPKCS1v15(&keys["KEK"].Key.PublicKey, crypto.SHA256, digest[:], parsed.Content.Signers[0].Signature); err != nil {
		t.Fatal(err)
	}
	if files := enrollmentFiles([]Enrollment{e}); files[0].Path != EnrollDir+"/dbx.auth" {
		t.Fatal(files[0].Path)
	}
}

// A version to publish is never signed with the keys keygen makes for tests.
func TestRefuseTrialKeys(t *testing.T) {
	for _, c := range []struct {
		owner string
		trial bool
	}{{TrialOwner, true}, {"Example", false}} {
		dir := t.TempDir()
		if err := NewSecureBootKeys(dir, c.owner); err != nil {
			t.Fatal(err)
		}
		if _, err := Enroll(EnrollOptions{Dir: dir, Keys: dir, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := RefuseTrialKeys(dir); (err != nil) != c.trial {
			t.Errorf("%s: %v", c.owner, err)
		}
	}
	if RefuseTrialKeys(t.TempDir()) == nil {
		t.Error("no keys accepted")
	}
}
