package guestpackage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"testing"

	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"google.golang.org/protobuf/proto"
)

func signed(t *testing.T) (*updatev1.Header, *updatev1.Manifest, ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := []byte("signed native executable")
	sum := sha256.Sum256(b)
	m := &updatev1.Manifest{Product: Product, System: "linux", Architecture: "amd64", Sequence: 1, Version: "1.0", Size: uint64(len(b)), Sha256: sum[:], UpdaterProtocol: Protocol}
	h, err := Sign(m, key)
	if err != nil {
		t.Fatal(err)
	}
	return h, m, pub, key, b
}
func TestSignedPackageAndExactBody(t *testing.T) {
	h, m, pub, _, b := signed(t)
	var wire bytes.Buffer
	if err := frame.Write(&wire, h, MaxHeader); err != nil {
		t.Fatal(err)
	}
	wire.Write(b)
	_, got, err := ReadHeader(&wire, pub)
	if err != nil || !proto.Equal(m, got) {
		t.Fatal("wrong manifest", err)
	}
	var out bytes.Buffer
	if err := CopyBody(&out, &wire, got); err != nil || !bytes.Equal(out.Bytes(), b) {
		t.Fatal("wrong body", err)
	}
	for _, body := range [][]byte{b[:len(b)-1], append(bytes.Clone(b), 0), []byte("tampered executable")} {
		if CopyBody(io.Discard, bytes.NewReader(body), m) == nil {
			t.Fatal("accepted altered/trailing/truncated data")
		}
	}
}
func TestSignatureAndClosedManifest(t *testing.T) {
	h, m, pub, key, _ := signed(t)
	for _, change := range []func(*updatev1.Manifest){
		func(m *updatev1.Manifest) { m.Product = "other" }, func(m *updatev1.Manifest) { m.System = "other" }, func(m *updatev1.Manifest) { m.Architecture = "other" }, func(m *updatev1.Manifest) { m.Sequence = 0 }, func(m *updatev1.Manifest) { m.Size = MaxBinary + 1 }, func(m *updatev1.Manifest) { m.Size = 0 }, func(m *updatev1.Manifest) { m.Sha256 = nil }, func(m *updatev1.Manifest) { m.UpdaterProtocol = 2 }, func(m *updatev1.Manifest) { m.Version = "bad\nversion" },
	} {
		next := proto.Clone(m).(*updatev1.Manifest)
		change(next)
		if _, err := Sign(next, key); err == nil {
			t.Fatal("signed invalid metadata")
		}
	}
	bad := proto.Clone(h).(*updatev1.Header)
	bad.Signature[0] ^= 1
	if _, err := Verify(bad, pub); err == nil {
		t.Fatal("accepted bad signature")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(h, other); err == nil {
		t.Fatal("accepted unknown signer")
	}
	unknown := append(bytes.Clone(h.Manifest), 0x48, 0x01)
	if _, err := Verify(&updatev1.Header{Manifest: unknown, Signature: ed25519.Sign(key, append(bytes.Clone(domain), unknown...))}, pub); err == nil {
		t.Fatal("accepted signed unknown field")
	}
}

// An announcement of another mechanism keeps its form; a package of one is
// refused, by the computer as by the islet.
func TestCapabilityOfAnotherMechanism(t *testing.T) {
	for protocol, valid := range map[uint32]bool{0: false, 1: true, 2: true, 255: true, 256: false, 1 << 31: false} {
		c := &updatev1.Capability{System: "linux", Architecture: "amd64", Sequence: 1, Sha256: make([]byte, 32), UpdaterProtocol: protocol}
		if (CheckCapability(c) == nil) != valid {
			t.Fatal("mechanism", protocol)
		}
	}
	_, m, pub, key, _ := signed(t)
	m.UpdaterProtocol = 2
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(&updatev1.Header{Manifest: b, Signature: ed25519.Sign(key, append(bytes.Clone(domain), b...))}, pub); err == nil {
		t.Fatal("accepted a signed package of another mechanism")
	}
}

func FuzzHeader(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = ReadHeader(bytes.NewReader(b), make([]byte, ed25519.PublicKeySize))
	})
}

func TestSignedARMGuestPackage(t *testing.T) {
	_, m, pub, key, _ := signed(t)
	m.Architecture = "arm64"
	h, err := Sign(m, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(h, pub)
	if err != nil || got.Architecture != "arm64" {
		t.Fatalf("ARM package: %v", err)
	}
	m.System = "windows"
	if _, err := Sign(m, key); err == nil {
		t.Fatal("Windows ARM package accepted")
	}
}
