package system

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPCRPolicyKey(t *testing.T) {
	dir := t.TempDir()
	if err := NewPCRPolicyKey(dir); err != nil {
		t.Fatal(err)
	}
	_, public, err := LoadPCRPolicyKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(public), "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("public key %q", public)
	}
	if fi, err := os.Stat(filepath.Join(dir, PCRKeyName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode: %v %v", fi, err)
	}
	// Made once: a second keygen keeps it.
	if err := NewPCRPolicyKey(dir); err != nil {
		t.Fatal(err)
	}
	_, again, err := LoadPCRPolicyKey(dir)
	if err != nil || string(again) != string(public) {
		t.Fatal("key made again")
	}
	// A public key of another pair is refused.
	other := t.TempDir()
	if err := NewPCRPolicyKey(other); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(other, PCRPublicName))
	if err := os.WriteFile(filepath.Join(dir, PCRPublicName), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPCRPolicyKey(dir); err == nil {
		t.Fatal("mismatched pair accepted")
	}
	if _, _, err := LoadPCRPolicyKey(t.TempDir()); err == nil {
		t.Fatal("missing key accepted")
	}
}

func TestPCRPolicyArgs(t *testing.T) {
	args := strings.Join(pcrPolicyArgs(), " ")
	for _, want := range []string{"--phases=enter-initrd", "--pcr-private-key=" + inPCRKey, "--pcrpkey=" + inPCRPublic} {
		if !strings.Contains(args, want) {
			t.Errorf("%s: no %s", args, want)
		}
	}
}

func TestCheckUKIPolicyNotPE(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uki.efi")
	if err := os.WriteFile(path, []byte("not a PE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkUKIPolicy(path, nil); err == nil {
		t.Fatal("not a PE accepted")
	}
}

func TestPCRPhaseFiles(t *testing.T) {
	paths := []string{
		"usr/lib/systemd/systemd-pcrextend",
		"usr/lib/systemd/system/systemd-pcrphase-initrd.service",
		"usr/lib/systemd/system/initrd.target.wants/systemd-pcrphase-initrd.service",
	}
	list := strings.Join(paths, "\n") + "\n"
	if err := checkPCRPhaseFiles(list); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		incomplete := strings.Replace(list, path, path+".bak", 1)
		if err := checkPCRPhaseFiles(incomplete); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("missing %s: got %v", path, err)
		}
	}
}

func TestTPMPackages(t *testing.T) {
	if !slices.Contains(builderPackages, "systemd-tpm") {
		t.Error("ukify needs systemd-measure in the builder")
	}
	if !slices.Contains(basePackages, "systemd-tpm") {
		t.Error("dracut needs systemd-pcrextend in the system tree")
	}
}
