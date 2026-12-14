package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

func keptFile(t *testing.T, dir string, org *enrollmentv1.Organization, key ed25519.PrivateKey) {
	t.Helper()
	org.SigningKey = key.Public().(ed25519.PublicKey)
	raw, err := orgfile.Sign(org, key, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApplyKeptOrganization(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	policies, err := policystore.Open(filepath.Join(agent, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// No file: nothing.
	if applied, err := applyKeptOrganization(dir, policies, true, now); applied || err != nil {
		t.Fatal(applied, err)
	}
	keptFile(t, dir, &enrollmentv1.Organization{
		OrganizationConfiguration: []byte(`{"name":"Orga"}`),
		ComputerConfiguration:     []byte(`{"export":{"value":false,"imposed":true}}`),
	}, key)

	// A computer someone came to: nothing.
	if applied, err := applyKeptOrganization(dir, policies, false, now); applied || err != nil || policies.Organization().Name != "" {
		t.Fatal(applied, err)
	}
	if applied, err := applyKeptOrganization(dir, policies, true, now); !applied || err != nil {
		t.Fatal(applied, err)
	}
	if policies.Organization().Name != "Orga" || policies.Computer().Export == nil || policies.Computer().Export.Value {
		t.Fatal(policies.Organization(), policies.Computer())
	}
	// Once per file: not again over what came after.
	if applied, err := applyKeptOrganization(dir, policies, true, now); applied || err != nil {
		t.Fatal(applied, err)
	}
	// A file that replaces it sets its own; without configuration, the
	// defaults.
	time.Sleep(1100 * time.Millisecond)
	keptFile(t, dir, &enrollmentv1.Organization{}, key)
	if applied, err := applyKeptOrganization(dir, policies, true, now); !applied || err != nil {
		t.Fatal(applied, err)
	}
	if policies.Organization().Name != "" || policies.Computer().Export != nil {
		t.Fatal(policies.Organization(), policies.Computer())
	}
	// Readable by others, or altered: refused, nothing changed.
	if err := os.Chmod(filepath.Join(dir, orgfile.Name), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := applyKeptOrganization(dir, policies, true, now); err == nil {
		t.Fatal("file readable by others read")
	}
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := applyKeptOrganization(dir, policies, true, now); err == nil {
		t.Fatal("altered file read")
	}
}

func TestUseOrganizationFile(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	policies, err := policystore.Open(filepath.Join(agent, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(k ed25519.PrivateKey, name string, at time.Time) []byte {
		org := &enrollmentv1.Organization{SigningKey: k.Public().(ed25519.PublicKey), OrganizationConfiguration: []byte(`{"name":"` + name + `"}`)}
		raw, err := orgfile.Sign(org, k, nil, at)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Now()
	// Without a kept file: the first one brought is taken.
	if err := useOrganizationFile(dir, sign(key, "A", now.Add(-time.Hour)), policies, true, now); err != nil || policies.Organization().Name != "A" {
		t.Fatal(err, policies.Organization())
	}
	// Then only one that continues it.
	for name, raw := range map[string][]byte{
		"other key": sign(other, "B", now),
		"older":     sign(key, "B", now.Add(-2*time.Hour)),
		"altered":   []byte("x"),
	} {
		if err := useOrganizationFile(dir, raw, policies, true, now); err == nil || policies.Organization().Name != "A" {
			t.Fatalf("%s: %v %v", name, err, policies.Organization())
		}
	}
	if err := useOrganizationFile(dir, sign(key, "C", now), policies, false, now); err == nil {
		t.Fatal("taken once someone came")
	}
	if err := useOrganizationFile(dir, sign(key, "C", now), policies, true, now); err != nil || policies.Organization().Name != "C" {
		t.Fatal(err, policies.Organization())
	}
	path := filepath.Join(dir, orgfile.Name)
	damaged := []byte("damaged organization file")
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := useOrganizationFile(dir, sign(key, "D", now), policies, true, now); err == nil {
		t.Fatal("replaced a file whose signing key could not be verified")
	}
	if kept, err := os.ReadFile(path); err != nil || !bytes.Equal(kept, damaged) || policies.Organization().Name != "C" {
		t.Fatalf("refusal changed the file or settings: %q, %v, %v", kept, err, policies.Organization())
	}
}
