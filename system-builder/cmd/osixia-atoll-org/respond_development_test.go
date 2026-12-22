//go:build development

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The response respond makes from trial files opens on the computer whose
// request it answers, with every document for it.
func TestRespondMakesACompleteResponse(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if err != nil {
		t.Fatal(err)
	}
	org, err := orgfile.Sign(&enrollmentv1.Organization{SigningKey: public, Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, key, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := enrollment.NewRequest(sha256.Sum256(org), signing, enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM, device.PublicKey(), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	out := filepath.Join(dir, "poste.atollrsp")
	if err := respond([]string{
		"-key", write("key", []byte(hex.EncodeToString(key.Seed())+"\n"), 0o600),
		"-file", write(orgfile.Name, org, 0o644),
		"-request", write("poste.atollreq", request, 0o644),
		"-inventory", "ATOLL-1",
		"-computer", "poste-01",
		"-organization", write("organization.json", []byte(`{}`), 0o644),
		"-computer-configuration", write("computer.json", []byte(`{"publicName":{"value":"Accueil"}}`), 0o644),
		"-person", "p1=" + write("p1.json", []byte(`{"usb":{"value":false}}`), 0o644),
		"-person", "p2=" + write("p2.json", []byte(`{}`), 0o644),
		"-out", out,
	}); err != nil {
		t.Fatal(err)
	}
	response, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := enrollment.OpenResponse(response, request, sha256.Sum256(org), public, device, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	config, err := enrollment.ReadConfiguration(raw, public)
	if err != nil || config.Anchor.Computer != "poste-01" || len(config.Documents) != 4 {
		t.Fatalf("configuration: %v", err)
	}
	c, err := policy.ReadMDM(config.Documents[1], config.Anchor)
	if err != nil || c.Kind != policy.MDMComputer || c.Computer.PublicName.Value != "Accueil" {
		t.Fatalf("configuration of the computer: %v", err)
	}
}
