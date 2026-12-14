package system

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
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
	keys, err := LoadSecureBootKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 13, 10, 11, 12, 0, time.UTC)
	enr, err := Enrollments(keys, at)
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
	if enr[0].File() != "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f" {
		t.Fatal(enr[0].File())
	}
}

func TestGUIDBytes(t *testing.T) {
	// EFI_GLOBAL_VARIABLE as it lies in memory.
	want := []byte{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
	if !bytes.Equal(guidBytes(efiGlobalVariable), want) {
		t.Fatalf("%x", guidBytes(efiGlobalVariable))
	}
}
