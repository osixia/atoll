package policystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

// later signs a document only a later version reads: a setting more.
func later(t *testing.T, signer orgca.Signer, kind, person string, revision uint64) []byte {
	t.Helper()
	payload, err := json.Marshal(policy.MDMDocument{Computer: testAnchor.Computer, Kind: kind, Person: person, Revision: revision, Document: json.RawMessage(`{"later":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string][]byte{
		"payload": payload, "certificate": signer.Certificate,
		"signature": ed25519.Sign(signer.Key, append([]byte("osixia-atoll mdm document v1\x00"), payload...)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mdmSet(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files, err := setFiles(filepath.Join(dir, mdmDir))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// putSet opens the store a return leaves.
func putSet(t *testing.T, r RestoredMDM) *Store {
	t.Helper()
	dir := t.TempDir()
	for name, data := range r.Files {
		path := filepath.Join(dir, mdmDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, mdmDir, peopleDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if r.Floors != nil {
		if err := os.WriteFile(filepath.Join(dir, FloorsFile), r.Floors, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRestoreMDM(t *testing.T) {
	s, dir := managedStore(t)
	before := mdmSet(t, dir)
	// Since: the person tightened, still read; the computer, with a setting
	// of a later version; a person added, whose document is not read.
	if _, err := s.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMPerson, "p1", 5, map[string]policy.Lock{"camera": policy.LockAll}, policy.Policy{Camera: off(false)})}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	left := mdmSet(t, dir)
	left[computerFile] = later(t, testMDMKey, policy.MDMComputer, "", 7)
	left[filepath.Join(peopleDir, "p2.json")] = later(t, testMDMKey, policy.MDMPerson, "p2", 3)
	got, err := RestoreMDM(t.TempDir(), before, left, nil)
	if err != nil || !got.Sure || len(got.Bare) != 1 || got.Bare[0] != "p2" {
		t.Fatal(got.Sure, got.Bare, err)
	}
	restored := putSet(t, got)
	if restored.MDMRevision(policy.MDMPerson, "p1") != 5 || restored.MDMRevision(policy.MDMComputer, "") != 1 || restored.Computer().ExportAllowed() {
		t.Fatal("not the most recent document read, or its locks lost")
	}
	// Neither the one taken back nor any older than the one left comes in.
	for _, revision := range []uint64{2, 6} {
		if _, err := restored.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMComputer, "", revision, nil, policy.Computer{})}, nil, time.Now()); !errors.Is(err, ErrMDMOlder) {
			t.Fatalf("revision %d: %v", revision, err)
		}
	}
	// The same given again in a form this version reads, or a newer one, does.
	if _, err := restored.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMComputer, "", 7, nil, policy.Computer{})}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A second return keeps the highest.
	again, err := RestoreMDM(t.TempDir(), before, left, []byte(`{"computer/":{"revision":9,"certificate":"`+"AA=="+`"}}`))
	if err != nil || !bytes.Contains(again.Floors, []byte(`"revision":9`)) {
		t.Fatal(string(again.Floors), err)
	}
	if _, err := RestoreMDM(t.TempDir(), nil, left, nil); err == nil {
		t.Fatal("managed since, the MDM lifted")
	}
	left[computerFile] = []byte("torn")
	if got, err := RestoreMDM(t.TempDir(), before, left, nil); err != nil || got.Sure {
		t.Fatal("a document unread taken as known", err)
	}
}

// A key revoked since stays so, and its document does not hold back those
// of the key that takes its place.
func TestRestoreMDMRevoked(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: testAnchor.Computer}
	sign := func(signer orgca.Signer, revision uint64) []byte {
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMComputer, Revision: revision, Document: json.RawMessage(`{}`)}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, [][]byte{sign(org.Signer, 1)}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	before := mdmSet(t, dir)
	serial, err := orgca.SerialNumber(org.Signer.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	list, err := org.Authority.Revoke(big.NewInt(1), []*big.Int{serial}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	next := org.NewSigner()
	if _, err := s.InstallMDM(anchor, [][]byte{sign(next, 2)}, [][]byte{list}, time.Now()); err != nil {
		t.Fatal(err)
	}
	left := mdmSet(t, dir)
	left[computerFile] = later(t, next, policy.MDMComputer, "", 3)
	got, err := RestoreMDM(t.TempDir(), before, left, nil)
	if err != nil || !got.Sure {
		t.Fatal(got.Sure, err)
	}
	restored := putSet(t, got)
	if _, err := restored.InstallMDM(anchor, [][]byte{sign(org.Signer, 9)}, nil, time.Now()); err == nil {
		t.Fatal("a revoked key signs again")
	}
	if _, err := restored.InstallMDM(anchor, [][]byte{sign(next, 2)}, nil, time.Now()); !errors.Is(err, ErrMDMOlder) {
		t.Fatal(err)
	}
	// The highest revision a thief signed does not hold for ever.
	left[computerFile] = later(t, org.Signer, policy.MDMComputer, "", ^uint64(0))
	if got, err = RestoreMDM(t.TempDir(), before, left, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := putSet(t, got).InstallMDM(anchor, [][]byte{sign(next, 2)}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreOrganization(t *testing.T) {
	key := func(b byte) string { return string(bytes.Repeat([]byte{b}, 64)) }
	before, err := json.Marshal(policy.Organization{RevokedKeys: []string{key('a')}})
	if err != nil {
		t.Fatal(err)
	}
	for name, from := range map[string][]byte{"with a file before": before, "without": nil} {
		data, sure, err := RestoreOrganization(from, []byte(`{"later":1,"revokedKeys":["`+key('b')+`"]}`))
		if err != nil || !sure {
			t.Fatal(name, sure, err)
		}
		if o, err := policy.ParseOrganization(data); err != nil || o.RevokedKeys[len(o.RevokedKeys)-1] != key('b') || from != nil && len(o.RevokedKeys) != 2 {
			t.Fatal(name, o, err)
		}
	}
	if _, sure, err := RestoreOrganization(before, []byte("torn")); err != nil || sure {
		t.Fatal(sure, err)
	}
}

func TestFloorsInvalid(t *testing.T) {
	for _, bad := range []string{"", "[]", `{"computer/":{"revision":0}}`, `{"computer/p1":{"revision":1}}`, `{"person/":{"revision":1}}`, `{"computer/":{"revision":1,"more":1}}`} {
		if _, err := parseFloors([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
