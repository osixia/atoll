package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// fakeKeySealer seals by xor, only to tell a sealed file from a plain one.
type fakeKeySealer struct{ fail bool }

func (s fakeKeySealer) Seal(data, _ []byte) ([]byte, []byte, error) {
	if s.fail {
		return nil, nil, errors.New("TPM failed")
	}
	out := bytes.Clone(data)
	for i := range out {
		out[i] ^= 0x5a
	}
	return []byte("public"), out, nil
}

func (s fakeKeySealer) Unseal(public, private, _ []byte) ([]byte, error) {
	if s.fail || string(public) != "public" {
		return nil, errors.New("TPM failed")
	}
	_, data, err := s.Seal(private, nil)
	return data, err
}

// The key of the private network of the computer: sealed by the TPM, kept
// as long as a network is given, forgotten after, never made while the
// first start holds the TPM; in a plain file without a TPM.
func TestComputerVPNKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	k := &computerVPNKey{path: path, tpm: fakeKeySealer{}}
	key := k.get(true)
	if key == "" {
		t.Fatal("no key made")
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Contains(b, []byte(`"public"`)) || bytes.Contains(b, []byte(`"key"`)) {
		t.Fatalf("file %s %v", b, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	// Read again by another start: the same key.
	if again := (&computerVPNKey{path: path, tpm: fakeKeySealer{}}).get(true); again != key {
		t.Fatalf("key read again %q, made %q", again, key)
	}
	// Sealed, it does not read without the TPM.
	if (&computerVPNKey{path: path}).get(true) != "" {
		t.Fatal("a sealed key read without its TPM")
	}
	// No longer given: forgotten; the next network gets a new key.
	k.get(false)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key kept: %v", err)
	}
	if next := k.get(true); next == "" || next == key {
		t.Fatal("no new key")
	}
	k.get(false)

	// The first start not over: nothing made in the TPM.
	if (&computerVPNKey{path: path, tpm: fakeKeySealer{}, held: true}).get(true) != "" {
		t.Fatal("a key made while the TPM is held")
	}
	// A TPM that fails is tried again a minute later, not at each read.
	now := time.Unix(1000, 0)
	failing := &computerVPNKey{path: path, tpm: fakeKeySealer{fail: true}, now: func() time.Time { return now }}
	if failing.get(true) != "" {
		t.Fatal("a key without its TPM")
	}
	failing.tpm = fakeKeySealer{}
	if failing.get(true) != "" {
		t.Fatal("tried again at once")
	}
	now = now.Add(computerVPNKeyRetry)
	if failing.get(true) == "" {
		t.Fatal("not tried again")
	}
	failing.get(false)

	// Without a TPM, a plain file.
	plain := &computerVPNKey{path: path}
	if plain.get(true) == "" {
		t.Fatal("no key without a TPM")
	}
	if b, _ := os.ReadFile(path); !bytes.Contains(b, []byte(`"key"`)) {
		t.Fatalf("file without a TPM %s", b)
	}
}

// The network the configuration gives, with its key; none, the key
// forgotten.
func TestComputerNet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	k := &computerVPNKey{path: path}
	c := policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Value: policy.ComputerVPN{Name: "Siège",
		Endpoint: "vpn.example.org:51820", ServerKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", AllowedIPs: []string{"0.0.0.0/0"},
		Addresses: []string{"10.8.0.12/32"}, Keepalive: 25}}}
	n := computerNet(c, policy.SetByAdministrator, k)
	if n == nil || n.PrivateKey == "" || n.Keepalive != 25 || n.SetBy != policy.SetByAdministrator || len(n.Addresses) != 1 {
		t.Fatalf("network %+v", n)
	}
	if computerNet(policy.Computer{}, policy.SetByAdministrator, k) != nil {
		t.Fatal("a network without configuration")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key kept without network")
	}
}
