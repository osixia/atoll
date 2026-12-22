//go:build development

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// The service of the organization sees the code the computer shows: that
// of the exact request, in two groups of four.
func TestRequestShowsCode(t *testing.T) {
	now := time.Now()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	org, err := orgfile.Sign(&enrollmentv1.Organization{SigningKey: public}, key, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := enrollment.NewRequest(sha256.Sum256(org), device, enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM, encryption.PublicKey(), nil, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	orgPath, requestPath := filepath.Join(dir, orgfile.Name), filepath.Join(dir, "x"+enrollment.RequestExtension)
	if err := os.WriteFile(orgPath, org, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(requestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code := enrollment.Code(sha256.Sum256(raw))
	if got := spacedCode(raw); got != code[:4]+" "+code[4:] {
		t.Fatalf("code %q", got)
	}
	out, err := os.CreateTemp(dir, "out")
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = out
	err = request([]string{"-file", orgPath, "-request", requestPath})
	os.Stdout = stdout
	if err != nil {
		t.Fatal(err)
	}
	printed, _ := os.ReadFile(out.Name())
	if !strings.Contains(string(printed), "code à comparer : "+spacedCode(raw)) {
		t.Fatalf("printed %q", printed)
	}
	if err := os.WriteFile(requestPath, append(raw, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := request([]string{"-file", orgPath, "-request", requestPath}); err == nil {
		t.Fatal("an altered request shown")
	}
}
