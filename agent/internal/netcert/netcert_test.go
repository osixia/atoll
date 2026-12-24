package netcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/agent/internal/tpmkey/tpmkeytest"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

func write(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }

func computer(t *testing.T, tpm *tpmkey.TPM) *Computer {
	return &Computer{Path: filepath.Join(t.TempDir(), "network-certificate.json"), TPM: tpm, Write: write}
}

// public reads the key of a request, as who signs it.
func public(t *testing.T, request []byte) *ecdsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode(request)
	r, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || r.CheckSignature() != nil {
		t.Fatalf("request: %v", err)
	}
	return r.PublicKey.(*ecdsa.PublicKey)
}

func otherKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func asPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func state(t *testing.T, c *Computer, want State) {
	t.Helper()
	if got, _, _ := c.Status(); got != want {
		t.Fatalf("state %d, not %d", got, want)
	}
}

func TestInstalledCertificate(t *testing.T) {
	tpm := tpmkeytest.Emulator(t)
	now := time.Now()
	c := computer(t, &tpm)
	c.Now = func() time.Time { return now }
	state(t, c, Unused)
	if err := c.Install(authoritytest.Client(t, now, &otherKey(t).PublicKey, nil)); err != errNoKey {
		t.Fatalf("installed without a key: %v", err)
	}
	name, request, err := c.Request()
	if err != nil || !strings.HasPrefix(name, "osixia-atoll-") || !strings.HasSuffix(name, ".csr") {
		t.Fatalf("%s: %v", name, err)
	}
	if _, again, _ := c.Request(); string(again) != string(request) {
		t.Fatal("another request for the same key")
	}
	key := public(t, request)
	digest := sha256.Sum256([]byte("poignée de main"))
	state(t, c, Missing)
	if _, err := c.Sign(digest[:]); err != ErrNotReady {
		t.Fatalf("signed without a certificate: %v", err)
	}
	if err := c.Install(authoritytest.Client(t, now, &otherKey(t).PublicKey, nil)); err != errOtherKey {
		t.Fatalf("certificate of another key: %v", err)
	}
	if c.Install(authoritytest.Client(t, now, key, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) })) == nil {
		t.Fatal("ended certificate installed")
	}
	cert := authoritytest.Client(t, now, key, nil)
	if err := c.Install(cert); err != nil {
		t.Fatal(err)
	}
	der, identity := c.Certificate()
	if string(der) != string(cert) || identity != "poste.example.org" {
		t.Fatalf("certificate of %q", identity)
	}
	signature, err := c.Sign(digest[:])
	if err != nil || !ecdsa.VerifyASN1(key, digest[:], signature) {
		t.Fatalf("signature: %v", err)
	}
	if _, err := c.Sign(digest[:20]); err == nil {
		t.Fatal("a digest of another size signed")
	}
	// Read again after a restart, the key only by this TPM.
	again := &Computer{Path: c.Path, TPM: &tpm, Write: write, Now: c.Now}
	state(t, again, Ready)
	if signature, err = again.Sign(digest[:]); err != nil || !ecdsa.VerifyASN1(key, digest[:], signature) {
		t.Fatalf("after a restart: %v", err)
	}
	// The end of the certificate stops the signatures by itself.
	now = now.Add(2 * time.Hour)
	state(t, c, Expired)
	if der, _ := c.Certificate(); der != nil {
		t.Fatal("ended certificate given")
	}
	if _, err := c.Sign(digest[:]); err != ErrNotReady {
		t.Fatalf("signed after the end: %v", err)
	}
	// Another key: neither the former nor its certificate serves any more.
	now = now.Add(-2 * time.Hour)
	if err := c.Change(); err != nil {
		t.Fatal(err)
	}
	state(t, c, Missing)
	_, request, _ = c.Request()
	if key.Equal(public(t, request)) {
		t.Fatal("same key")
	}
	if c.Install(cert) != errOtherKey {
		t.Fatal("certificate of the former key")
	}
}

func TestConfiguredCertificate(t *testing.T) {
	tpm := tpmkeytest.Emulator(t)
	now := time.Now()
	configured := ""
	c := computer(t, &tpm)
	c.Now, c.Configured = func() time.Time { return now }, func() string { return configured }
	_, request, err := c.Request()
	if err != nil {
		t.Fatal(err)
	}
	key := public(t, request)
	configured = asPEM(authoritytest.Client(t, now, &otherKey(t).PublicKey, nil))
	state(t, c, OtherKey)
	configured = asPEM(authoritytest.Client(t, now, key, nil))
	state(t, c, Ready)
	// Of the two, the one that ends last serves, whatever gives it.
	later := authoritytest.Client(t, now, key, func(c *x509.Certificate) { c.NotAfter = now.Add(3 * time.Hour) })
	if err := c.Install(later); err != nil {
		t.Fatal(err)
	}
	if der, _ := c.Certificate(); string(der) != string(later) {
		t.Fatal("not the one that ends last")
	}
	// Not one still to come, though it ends later.
	configured = asPEM(authoritytest.Client(t, now, key, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(time.Hour), now.Add(9*time.Hour) }))
	if der, _ := c.Certificate(); string(der) != string(later) {
		t.Fatal("one still to come used")
	}
	// Removed from the configuration, it no longer serves.
	c = &Computer{Path: filepath.Join(t.TempDir(), "k"), TPM: &tpm, Write: write, Now: c.Now, Configured: c.Configured}
	if _, request, err = c.Request(); err != nil {
		t.Fatal(err)
	}
	configured = asPEM(authoritytest.Client(t, now, public(t, request), nil))
	state(t, c, Ready)
	configured = ""
	state(t, c, Missing)
}

func TestWithoutTPM(t *testing.T) {
	c := computer(t, nil)
	state(t, c, Unsupported)
	if _, _, err := c.Request(); err != errUnsupported {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.Path); err == nil {
		t.Fatal("a key kept without a TPM")
	}
	if der, _ := c.Certificate(); der != nil {
		t.Fatal("certificate given")
	}
	tpm := tpmkeytest.Emulator(t)
	tpmkeytest.ProtectOwner(t, tpm)
	c = computer(t, &tpm)
	if _, _, err := c.Request(); err != errUnsupported {
		t.Fatal(err)
	}
	state(t, c, Unsupported)
	// Nothing written before the end of the first start.
	other := tpmkeytest.Emulator(t)
	c = computer(t, &other)
	c.Held = true
	if _, _, err := c.Request(); err != errBusy {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.Path); err == nil {
		t.Fatal("a key made during the first start")
	}
}

func TestTPMThatFails(t *testing.T) {
	now := time.Now()
	missing := tpmkey.TPM{Path: filepath.Join(t.TempDir(), "none")}
	c := computer(t, &missing)
	c.Now = func() time.Time { return now }
	told := make(chan struct{}, 4)
	c.Changed = func() { told <- struct{}{} }
	c.Certificate()
	<-told
	state(t, c, Busy)
	tpm := tpmkeytest.Emulator(t)
	c.TPM = &tpm
	// Not before a minute, then by itself.
	c.Certificate()
	state(t, c, Busy)
	now = now.Add(retryEvery)
	c.Certificate()
	<-told
	state(t, c, Missing)
}

func TestKeyOfAnotherTPM(t *testing.T) {
	first, second := tpmkeytest.Emulator(t), tpmkeytest.Emulator(t)
	c := computer(t, &first)
	_, request, err := c.Request()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Install(authoritytest.Client(t, time.Now(), public(t, request), nil)); err != nil {
		t.Fatal(err)
	}
	moved := &Computer{Path: c.Path, TPM: &second, Write: write}
	digest := sha256.Sum256(nil)
	if _, err := moved.Sign(digest[:]); err == nil {
		t.Fatal("signed by another TPM")
	}
	state(t, moved, KeyLost)
	if _, _, err := moved.Request(); err != errKeyLost {
		t.Fatal(err)
	}
	if err := moved.Change(); err != nil {
		t.Fatal(err)
	}
	state(t, moved, Missing)
	// A damaged file is a lost key, never a reason to make one silently.
	if err := write(c.Path, []byte(`{"version":1,"autre":true}`)); err != nil {
		t.Fatal(err)
	}
	damaged := &Computer{Path: c.Path, TPM: &second, Write: write}
	damaged.Certificate()
	state(t, damaged, KeyLost)
}

// A change that cannot be kept leaves the former key and its certificate.
func TestChangeNotKept(t *testing.T) {
	tpm := tpmkeytest.Emulator(t)
	c := computer(t, &tpm)
	_, request, err := c.Request()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Install(authoritytest.Client(t, time.Now(), public(t, request), nil)); err != nil {
		t.Fatal(err)
	}
	c.Write = func(string, []byte) error { return errors.New("full") }
	if err := c.Change(); err != errNotKept {
		t.Fatal(err)
	}
	state(t, c, Ready)
	digest := sha256.Sum256(nil)
	if s, err := c.Sign(digest[:]); err != nil || !ecdsa.VerifyASN1(public(t, request), digest[:], s) {
		t.Fatalf("former key: %v", err)
	}
	if c.Install(authoritytest.Client(t, time.Now(), public(t, request), nil)) != errNotKept {
		t.Fatal("certificate not kept said installed")
	}
}
