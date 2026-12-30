package policystore

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

// computer is the state of a computer, whose counter is not on its disk:
// each increment, and each moment around the writes of the store, may be
// where the power goes.
type computer struct {
	t     *testing.T
	dir   string
	n     uint64
	fails func() error
	cuts  []cut
}

type cut struct {
	step  string
	n     uint64
	files map[string][]byte
}

func (c *computer) Read() (uint64, error) { return c.n, nil }
func (c *computer) Increment() (uint64, error) {
	c.cut("before the counter")
	if c.fails != nil {
		if err := c.fails(); err != nil {
			return 0, err
		}
	}
	if c.n == 0 {
		c.n = 40
	}
	c.n++
	c.cut("after the counter")
	return c.n, nil
}

func (c *computer) cut(step string) {
	c.cuts = append(c.cuts, cut{step, c.n, c.copy()})
}

func (c *computer) copy() map[string][]byte {
	c.t.Helper()
	files := map[string][]byte{}
	if err := filepath.WalkDir(c.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, _ := filepath.Rel(c.dir, path)
		files[name], err = os.ReadFile(path)
		return err
	}); err != nil {
		c.t.Fatal(err)
	}
	return files
}

// restored is a computer whose disk holds files, its counter at n.
func restored(t *testing.T, files map[string][]byte, n uint64) *computer {
	t.Helper()
	c := &computer{t: t, dir: t.TempDir(), n: n}
	for name, data := range files {
		path := filepath.Join(c.dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(c.dir, "policy", mdmDir)); err == nil {
		// Without anyone, no file tells it.
		if err := os.MkdirAll(filepath.Join(c.dir, "policy", mdmDir, peopleDir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// anchored tells the moments between the writes of the store.
type anchored struct {
	*admin.Admin
	c *computer
}

func (a anchored) Lower(group string, from, to map[string]uint64) error {
	a.c.cut("before all")
	err := a.Admin.Lower(group, from, to)
	a.c.cut("lowered")
	return err
}

func (a anchored) Raise(group string, facts map[string]uint64) {
	a.c.cut("written")
	a.Admin.Raise(group, facts)
	a.c.cut("raised")
}

// start starts the agent: the administrator, then the policies.
func (c *computer) start() (*admin.Admin, *Store, error) {
	c.t.Helper()
	a, err := admin.OpenCounted(filepath.Join(c.dir, "admin.json"), c, nil)
	s, openErr := Open(filepath.Join(c.dir, "policy"))
	if openErr != nil {
		c.t.Fatal(openErr)
	}
	return a, s, errors.Join(err, s.Protect(anchored{a, c}))
}

func (c *computer) started() (*admin.Admin, *Store) {
	c.t.Helper()
	a, s, err := c.start()
	if err != nil || a.CheckGeneration() != nil || !a.Allowed() {
		c.t.Fatalf("closed: %v", err)
	}
	return a, s
}

func (c *computer) closed(what string) {
	c.t.Helper()
	a, _, err := c.start()
	if err == nil || a.CheckGeneration() == nil || a.Allowed() {
		c.t.Fatalf("%s: accepted", what)
	}
}

// The policies of the MDM, the revocation lists, the organization file and
// the publisher keys revoked follow the counter of the TPM (ARCHITECTURE.md
// 6.0.1, « Protection contre le retour arrière »). Whatever the moment of a
// cut, the computer opens again; whatever the older copy put back, whole or
// of the policies alone, it does not.
func TestPoliciesAnchored(t *testing.T) {
	now := time.Now()
	org, next := orgcatest.New(), orgcatest.New()
	stolen, replacement := org.Signer, org.NewSigner()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	serial, err := orgca.SerialNumber(stolen.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(number int64, serials ...*big.Int) []byte {
		list, err := org.Authority.Revoke(big.NewInt(number), serials, now)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	receive := func(r MDMReceived) func(*Store) error {
		r.Now = now
		return func(s *Store) error { _, _, err := s.ReceiveMDM(r); return err }
	}
	doc := func(signer orgca.Signer, revision uint64) [][]byte {
		return [][]byte{signedBy(t, signer, policy.MDMComputer, revision, policy.Computer{})}
	}
	both := append(org.Authorities(), next.Authorities()...)
	const origin = "https://mdm.example.org"
	c := &computer{t: t, dir: t.TempDir()}
	_, s := c.started()
	type copied struct {
		name  string
		files map[string][]byte
		n     uint64
	}
	older := []copied{{"fresh", c.copy(), c.n}}
	for _, step := range []struct {
		name string
		do   func(*Store) error
		// untold is the copy whose policies alone, put back, show nothing
		// lower: their document had the higher revision of a key revoked, or
		// of a CA gone. The whole disk is told still.
		untold string
	}{
		{name: "publisher key revoked", do: func(s *Store) error {
			_, err := s.SetOrganization(policy.Organization{RevokedKeys: []string{strings.Repeat("a", 64)}})
			return err
		}},
		{name: "enrolled", do: func(s *Store) error {
			_, err := s.InstallMDM(anchor, doc(stolen, 900), nil, now)
			return err
		}},
		{name: "organization", do: receive(MDMReceived{Documents: [][]byte{signedBy(t, org.Signer, policy.MDMOrganization, 1, policy.Organization{Name: "Orga"})}})},
		{name: "list", do: receive(MDMReceived{Lists: [][]byte{revoke(1)}})},
		{name: "key revoked", do: receive(MDMReceived{Lists: [][]byte{revoke(2, serial)}})},
		// Lower than the one of the revoked key.
		{name: "document of the new key", do: receive(MDMReceived{Documents: doc(replacement, 3)}), untold: "key revoked"},
		{name: "next document", do: receive(MDMReceived{Documents: doc(replacement, 4)}), untold: "key revoked"},
		{name: "organization file, a CA more", do: receive(MDMReceived{File: orgFile(t, both, replacement, origin, now.Add(-2*time.Hour))})},
		// Its list goes with the former CA.
		{name: "organization file, the former CA gone", do: receive(MDMReceived{File: orgFile(t, next.Authorities(), next.Signer, origin, now.Add(-time.Hour))})},
		{name: "document under the new CA", do: receive(MDMReceived{Documents: doc(next.Signer, 1)}), untold: "organization file, the former CA gone"},
	} {
		before := c.n
		c.cuts = nil
		if err := step.do(s); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if c.n == before {
			t.Fatalf("%s: nothing counted", step.name)
		}
		for _, cut := range c.cuts {
			again := restored(t, cut.files, cut.n)
			_, _, err := again.start()
			if err != nil {
				t.Fatalf("%s, cut %s: %v", step.name, cut.step, err)
			}
			// And at the start after, all settled.
			before := again.n
			if again.started(); again.n != before {
				t.Fatalf("%s, cut %s: not settled at once", step.name, cut.step)
			}
		}
		_, s = c.started()
		here := c.copy()
		for _, old := range older {
			restored(t, old.files, c.n).closed(step.name + ": older disk")
			// The policies alone, the administrator file as it is.
			mixed := map[string][]byte{}
			for name, data := range old.files {
				if filepath.Dir(name) != "." {
					mixed[name] = data
				}
			}
			for name, data := range here {
				if filepath.Dir(name) == "." {
					mixed[name] = data
				}
			}
			if alone := restored(t, mixed, c.n); old.name == step.untold {
				alone.started()
			} else {
				alone.closed(step.name + ": older policies")
			}
		}
		older = append(older, copied{step.name, here, c.n})
	}
	// The TPM cleared, or its counter defined again lower.
	for _, n := range []uint64{0, 1, c.n - 1} {
		restored(t, c.copy(), n).closed("counter gone back")
	}
}

// Without an answer of the TPM, a revision that goes up is applied, one that
// rightly goes down is not; the next start opens either way.
func TestPoliciesAnchorUnavailable(t *testing.T) {
	now := time.Now()
	org := orgcatest.New()
	replacement := org.NewSigner()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	doc := func(signer orgca.Signer, revision uint64) [][]byte {
		return [][]byte{signedBy(t, signer, policy.MDMComputer, revision, policy.Computer{})}
	}
	serial, err := orgca.SerialNumber(org.Signer.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	list, err := org.Authority.Revoke(big.NewInt(1), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	c := &computer{t: t, dir: t.TempDir()}
	_, s := c.started()
	if _, err := s.InstallMDM(anchor, doc(org.Signer, 5), nil, now); err != nil {
		t.Fatal(err)
	}
	mute := func() error { return os.ErrDeadlineExceeded }

	c.fails = mute
	if changed, err := s.InstallMDM(anchor, doc(org.Signer, 6), [][]byte{list}, now); err == nil || changed {
		t.Fatal("document of a revoked key accepted")
	}
	if changed, err := s.InstallMDM(anchor, nil, [][]byte{list}, now); err != nil || !changed {
		t.Fatalf("revocation held back by the TPM: %v %v", changed, err)
	}
	c.fails = nil
	a, s := c.started()
	if s.mdm.lists.Number(testKey(t, s)) == nil {
		t.Fatal("revocation lost")
	}
	c.fails = mute
	if changed, err := s.InstallMDM(anchor, doc(replacement, 2), nil, now); err == nil || changed {
		t.Fatal("lowered without the counter")
	}
	if a.CheckGeneration() == nil {
		t.Fatal("open after a write the TPM did not count")
	}
	// Closed already: refused still, the floors not to be written.
	if changed, err := s.InstallMDM(anchor, doc(replacement, 2), nil, now); err == nil || changed {
		t.Fatal("lowered while closed")
	}
	c.fails = nil
	_, s = c.started()
	if s.MDMRevision(policy.MDMComputer, "") != 5 {
		t.Fatal("document refused applied")
	}
	if changed, err := s.InstallMDM(anchor, doc(replacement, 2), nil, now); err != nil || !changed {
		t.Fatalf("replacement: %v %v", changed, err)
	}
	c.started()

	// A lowering whose document is then not written: the floor of before
	// comes back.
	full := restored(t, c.copy(), c.n)
	_, s = full.started()
	before := s.facts(s.mdm)
	if err := os.RemoveAll(filepath.Join(full.dir, "policy")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, doc(replacement, 3), nil, now); err == nil {
		t.Fatal("written nowhere")
	}
	if s.facts(s.mdm)["mdm/computer/"] != before["mdm/computer/"] {
		t.Fatal("not kept as it was")
	}
	full.closed("policies erased")
}

func testKey(t *testing.T, s *Store) []byte {
	t.Helper()
	ca, err := orgca.ParseAuthority(s.mdm.anchor.Authorities[0])
	if err != nil {
		t.Fatal(err)
	}
	return ca.PublicKey.(ed25519.PublicKey)
}

// An installation of before, whose administrator file knows no floor, takes
// those of what it holds at its first start, held back while the version is
// on trial; without a TPM, nothing is kept nor refused.
func TestPoliciesAnchorAdopted(t *testing.T) {
	now := time.Now()
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	doc := func(revision uint64) [][]byte {
		return [][]byte{signedBy(t, org.Signer, policy.MDMComputer, revision, policy.Computer{})}
	}
	c := &computer{t: t, dir: t.TempDir()}
	path := filepath.Join(c.dir, "admin.json")
	if _, err := admin.OpenCounted(path, c, nil); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(c.dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, doc(1), nil, now); err != nil {
		t.Fatal(err)
	}
	old := c.copy()
	if _, err := s.InstallMDM(anchor, doc(2), nil, now); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// On trial.
	a, err := admin.OpenCounted(path, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.HoldFloors()
	if s, err = Open(filepath.Join(c.dir, "policy")); err != nil {
		t.Fatal(err)
	}
	if err := s.Protect(a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, doc(3), nil, now); err != nil {
		t.Fatal(err)
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != string(written) {
		t.Fatal("administrator file changed on trial", err)
	}
	a.ReleaseFloors()
	if now, err := os.ReadFile(path); err != nil || string(now) == string(written) {
		t.Fatal("floors not kept once confirmed", err)
	}
	c.started()
	old["admin.json"] = c.copy()["admin.json"]
	restored(t, old, c.n).closed("policies of before")

	plain := t.TempDir()
	a, err = admin.OpenWithoutTPM(filepath.Join(plain, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s, err = Open(filepath.Join(plain, "policy")); err != nil {
		t.Fatal(err)
	}
	if err := s.Protect(a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, doc(1), nil, now); err != nil {
		t.Fatal(err)
	}
	if a, err = admin.OpenWithoutTPM(filepath.Join(plain, "admin.json")); err != nil || !a.Allowed() {
		t.Fatal("closed without a TPM", err)
	}
}
