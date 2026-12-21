package bootchain

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// testPE is a PE32+ image of two sections, the second placed first in the
// file, then data after them, as an EFI program; its size a multiple of 8,
// for sbsign to sign it as it is.
func testPE() []byte {
	const peAt, fileAlign = 0x40, 0x200
	b := make([]byte, 0x200+2*fileAlign+16)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], peAt)
	copy(b[peAt:], "PE\x00\x00")
	coff := peAt + 4
	binary.LittleEndian.PutUint16(b[coff:], 0x8664)
	binary.LittleEndian.PutUint16(b[coff+2:], 2)
	binary.LittleEndian.PutUint16(b[coff+16:], 240)
	binary.LittleEndian.PutUint16(b[coff+18:], 0x2022)
	opt := coff + 20
	binary.LittleEndian.PutUint16(b[opt:], 0x20b)
	binary.LittleEndian.PutUint32(b[opt+16:], 0x1000) // entry point
	binary.LittleEndian.PutUint32(b[opt+32:], 0x1000) // section alignment
	binary.LittleEndian.PutUint32(b[opt+36:], fileAlign)
	binary.LittleEndian.PutUint32(b[opt+56:], 0x3000)  // size of image
	binary.LittleEndian.PutUint32(b[opt+60:], 0x200)   // size of headers
	binary.LittleEndian.PutUint32(b[opt+64:], 0x12345) // checksum, not hashed
	binary.LittleEndian.PutUint16(b[opt+68:], 10)      // EFI application
	binary.LittleEndian.PutUint32(b[opt+108:], 16)     // data directories
	sec := opt + 240
	for i, s := range []struct {
		name   string
		rva    uint32
		offset uint32
	}{{".text", 0x1000, 0x200 + fileAlign}, {".data", 0x2000, 0x200}} {
		at := sec + 40*i
		copy(b[at:], s.name)
		binary.LittleEndian.PutUint32(b[at+8:], fileAlign)
		binary.LittleEndian.PutUint32(b[at+12:], s.rva)
		binary.LittleEndian.PutUint32(b[at+16:], fileAlign)
		binary.LittleEndian.PutUint32(b[at+20:], s.offset)
		binary.LittleEndian.PutUint32(b[at+36:], 0x60000020)
		for j := uint32(0); j < fileAlign; j++ {
			b[s.offset+j] = byte(i*7 + int(j))
		}
	}
	copy(b[len(b)-16:], "after the end...")
	return b
}

// testPEAuthenticode is the digest of testPE that sbsign signs (read in the
// SpcIndirectDataContent of its signature), apart from this code.
const testPEAuthenticode = "afc00df74183b9a46e00544ef9ecc1701446d0d130237736b6d3d16add22df0d"

func TestAuthenticode(t *testing.T) {
	image := testPE()
	d, err := Authenticode(image)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(d) != testPEAuthenticode {
		t.Fatalf("%x", d)
	}
	// Neither the checksum nor the entry of the certificate table count.
	other := bytes.Clone(image)
	binary.LittleEndian.PutUint32(other[0x40+4+20+64:], 0)
	if d2, _ := Authenticode(other); !bytes.Equal(d, d2) {
		t.Fatal("checksum hashed")
	}
	other[0x200] ^= 1
	if d2, _ := Authenticode(other); bytes.Equal(d, d2) {
		t.Fatal("section not hashed")
	}
	other = bytes.Clone(image)
	other[len(other)-1] ^= 1
	if d2, _ := Authenticode(other); bytes.Equal(d, d2) {
		t.Fatal("data after the sections not hashed")
	}
	// A certificate table that is not at the end.
	other = bytes.Clone(image)
	binary.LittleEndian.PutUint32(other[0x40+4+20+112+32:], 0x200)
	binary.LittleEndian.PutUint32(other[0x40+4+20+112+36:], 8)
	if _, err := Authenticode(other); err == nil {
		t.Fatal("read")
	}
	if _, err := Authenticode(image[:0x100]); err == nil {
		t.Fatal("short image read")
	}
}

// Signed by sbsign, when it is there: the digest it signs is the one
// computed of the signed image, its certificate table aside; on testPE and
// on systemd-boot, a real EFI program.
func TestAuthenticodeAsSbsign(t *testing.T) {
	sbsign, err := exec.LookPath("sbsign")
	if err != nil {
		t.Skip("no sbsign")
	}
	dir := t.TempDir()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	os.WriteFile(filepath.Join(dir, "k"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	os.WriteFile(filepath.Join(dir, "c"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	images := map[string][]byte{"testPE": testPE()}
	if b, err := os.ReadFile("/usr/lib/systemd/boot/efi/systemd-bootx64.efi"); err == nil {
		images["systemd-boot"] = b
	}
	for name, image := range images {
		in, out := filepath.Join(dir, name), filepath.Join(dir, name+".signed")
		os.WriteFile(in, image, 0o644)
		if b, err := exec.Command(sbsign, "--key", filepath.Join(dir, "k"), "--cert", filepath.Join(dir, "c"), "--output", out, in).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, b)
		}
		signed, _ := os.ReadFile(out)
		want := signedDigest(t, signed)
		got, err := Authenticode(signed)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %x, sbsign %x (%v)", name, got, want, err)
		}
		if name == "testPE" {
			unsigned, _ := Authenticode(image)
			if !bytes.Equal(unsigned, want) {
				t.Fatalf("testPE unsigned: %x, sbsign %x", unsigned, want)
			}
		}
	}
}

// signedDigest is the digest the Authenticode signature of a signed image
// carries: SpcIndirectDataContent { data, DigestInfo { algorithm, digest } }.
func signedDigest(t *testing.T, image []byte) []byte {
	opt := int(binary.LittleEndian.Uint32(image[0x3c:])) + 4 + 20
	at := int(binary.LittleEndian.Uint32(image[opt+112+32:]))
	cert := image[at+8:]
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(cert, &ci); err != nil {
		t.Fatal(err)
	}
	var sd struct {
		Version int
		Digests asn1.RawValue
		Content struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue `asn1:"explicit,tag:0"`
		}
		Rest asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	var spc struct {
		Data   asn1.RawValue
		Digest struct {
			Algorithm asn1.RawValue
			Digest    []byte
		}
	}
	if _, err := asn1.Unmarshal(sd.Content.Content.Bytes, &spc); err != nil {
		t.Fatal(err)
	}
	return spc.Digest.Digest
}
