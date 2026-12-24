package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	testDomainUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	resetByAdmin   = "La réinitialisation de cet îlot est interdite par l’administrateur."
	resetByOrg     = "La réinitialisation de cet îlot est interdite par votre organisation."
	resetByFile    = "Le fichier de cet îlot interdit de le réinitialiser."
	removalByAdmin = "Le retrait de cet îlot est interdit par l’administrateur."
	removalByOrg   = "Le retrait de cet îlot est interdit par votre organisation."
	removalByFile  = "Le fichier de cet îlot interdit de le retirer."
)

func limitedManifest(limits string) []byte {
	return []byte(strings.Replace(string(resetManifest), `"backups":true`, `"backups":true`+limits, 1))
}

func permission(allowed, imposed bool) *policy.Setting[policy.Permission] {
	return &policy.Setting[policy.Permission]{Value: policy.Permission(allowed), Imposed: imposed}
}

// bind gives the islet id a VM, as its creation does.
func bind(t *testing.T, s *islets, id string) {
	t.Helper()
	if err := s.trusted.BindDomain(id, s.person(), testDomainUUID, 64001); err != nil {
		t.Fatal(err)
	}
}

// Reset and removal are two rights: each is refused by the policy, or by the
// file of the islet unless the policy lifts it for this islet, to requests sent
// straight to osixia-atoll-agent, the administrator mode open, before
// anything is closed, erased or revoked (ARCHITECTURE.md 11.2).
func TestIsletRights(t *testing.T) {
	off := permission(false, true)
	one := func(i policy.Islet) policy.Policy {
		i.Image = "osixia/internet"
		return policy.Policy{Islets: map[string]policy.Islet{"travail": i}}
	}
	orgLock := func(p policy.Policy, key string) policy.Policy {
		p.Locked = map[string]policy.Lock{key: policy.LockAll}
		return p
	}
	for name, c := range map[string]struct {
		limits         string
		policy         policy.Policy
		reset, removal string
	}{
		"nothing": {},
		"proposed only": {policy: policy.Policy{IsletResets: permission(false, false), IsletRemovals: permission(false, false),
			Islets: map[string]policy.Islet{"travail": {Image: "osixia/internet", Resets: permission(false, false), Removals: permission(false, false)}}}},
		"policy, resets":           {policy: policy.Policy{IsletResets: off}, reset: resetByAdmin},
		"policy, removals":         {policy: policy.Policy{IsletRemovals: off}, removal: removalByAdmin},
		"MDM, resets":              {policy: orgLock(policy.Policy{IsletResets: off}, "isletResets"), reset: resetByOrg},
		"MDM, removals":            {policy: orgLock(policy.Policy{IsletRemovals: off}, "isletRemovals"), removal: removalByOrg},
		"policy, this islet reset": {policy: one(policy.Islet{Resets: off}), reset: resetByAdmin},
		"MDM, this islet removal":  {policy: orgLock(one(policy.Islet{Removals: off}), "islets"), removal: removalByOrg},
		"file, reset":              {limits: `,"noReset":true`, reset: resetByFile},
		"file, removal":            {limits: `,"noRemoval":true`, removal: removalByFile},
		// Only a yes imposed for this islet lifts what its file forbids, each
		// right apart; neither one given to every islet nor one proposed.
		"file lifted":          {limits: `,"noReset":true,"noRemoval":true`, policy: one(policy.Islet{Resets: permission(true, true), Removals: permission(true, true)})},
		"file, reset lifted":   {limits: `,"noReset":true,"noRemoval":true`, policy: one(policy.Islet{Resets: permission(true, true)}), removal: removalByFile},
		"file, removal lifted": {limits: `,"noReset":true,"noRemoval":true`, policy: one(policy.Islet{Removals: permission(true, true)}), reset: resetByFile},
		"file, all allowed": {limits: `,"noReset":true,"noRemoval":true`, reset: resetByFile, removal: removalByFile,
			policy: policy.Policy{IsletResets: permission(true, true), IsletRemovals: permission(true, true)}},
		"file, proposed": {limits: `,"noReset":true,"noRemoval":true`, reset: resetByFile, removal: removalByFile,
			policy: one(policy.Islet{Resets: permission(true, false), Removals: permission(true, false)})},
		"file, another lifted": {limits: `,"noReset":true,"noRemoval":true`, reset: resetByFile, removal: removalByFile,
			policy: policy.Policy{Islets: map[string]policy.Islet{"perso": {Image: "osixia/internet", Resets: permission(true, true), Removals: permission(true, true)}}}},
		"file lifted, all refused": {limits: `,"noReset":true,"noRemoval":true`, reset: resetByAdmin, removal: removalByAdmin,
			policy: policy.Policy{IsletResets: off, IsletRemovals: off, Islets: one(policy.Islet{Resets: permission(true, true), Removals: permission(true, true)}).Islets}},
		// The file, silent or allowing, lifts nothing the policy forbids.
		"policy against file":  {limits: `,"noReset":false,"noRemoval":false`, policy: policy.Policy{IsletResets: off, IsletRemovals: off}, reset: resetByAdmin, removal: removalByAdmin},
		"both":                 {limits: `,"noReset":true,"noRemoval":true`, policy: policy.Policy{IsletResets: off, IsletRemovals: off}, reset: resetByAdmin, removal: removalByAdmin},
		"one each":             {limits: `,"noReset":true`, policy: policy.Policy{IsletRemovals: off}, reset: resetByFile, removal: removalByAdmin},
		"all allowed, not one": {policy: policy.Policy{IsletResets: permission(true, true), Islets: one(policy.Islet{Resets: off}).Islets}, reset: resetByAdmin},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			public, key, _ := ed25519.GenerateKey(nil)
			// allowed: the administrator mode is open.
			s, _, deleted := testIslets(t, true)
			s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
			s.applied = func() policy.Policy { return one(policy.Islet{}) }
			raw := limitedManifest(c.limits)
			id, err := s.add(ctx, raw, isletfile.Sign(raw, key), "travail")
			if err != nil {
				t.Fatal(err)
			}
			bind(t, s, id)
			if err := s.trusted.SetManagedFresh(id, "p1", testDomainUUID, false); err != nil {
				t.Fatal(err)
			}
			if err := s.files.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{id}}); err != nil {
				t.Fatal(err)
			}
			s.applied = func() policy.Policy { return c.policy }
			erased := 0
			s.removeManaged = func(context.Context, envlist.Entry) error { erased++; return nil }
			call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
			send := func(action agentv1.Action, confirm bool) string {
				return call(ctx, &agentv1.Request{Action: action, Environment: id, ConfirmIsletReset: confirm}).Error
			}
			if got := send(agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, true); got != c.reset {
				t.Fatalf("reset asked: %q, want %q", got, c.reset)
			}
			if got := send(agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, false); got != c.removal {
				t.Fatalf("removal asked: %q, want %q", got, c.removal)
			}
			// The reset itself, its authorization skipped.
			d := &managedIslet{owner: s.person()}
			managed := withManagedIslets(call, &managedIslets{domains: map[string]*managedIslet{id: d}}, s.trusted, s.person, func() bool { return true },
				nil, managedUSBAccess{}, s.policyNow, s.authorizeReset)
			if c.reset != "" {
				d.ready.Store(true)
				r := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_RESET, Environment: id, ConfirmIsletReset: true}
				if got := managed(ctx, r).Error; got != c.reset {
					t.Fatalf("reset: %q, want %q", got, c.reset)
				}
			}
			if got := send(agentv1.Action_ACTION_COMPLETE_ISLET_RESET, false); got != c.reset {
				t.Fatalf("reset completed: %q, want %q", got, c.reset)
			}
			if e, _ := s.entry(id); e.InBaseState() {
				t.Fatal("the disk worked in taken as fresh")
			}
			if got := send(agentv1.Action_ACTION_REMOVE_ISLET, false); got != c.removal {
				t.Fatalf("removal: %q, want %q", got, c.removal)
			}
			rules, _ := s.files.snapshot()
			_, here := s.entry(id)
			if refused := c.removal != ""; here != refused || (erased == 0) != refused || (len(*deleted) == 0) != refused || (len(rules.NoSend) == 1) != refused {
				t.Fatalf("after the removal: here %v, erased %d, taps %v, rules %v", here, erased, *deleted, rules.NoSend)
			}
		})
	}
}

// An unsigned file, a copy of an islet and one more islet of its image keep
// what the manifest forbids; an addition whose VM was not made is taken back.
func TestIsletLimitsKept(t *testing.T) {
	s, _, _ := testIslets(t, true)
	raw := limitedManifest(`,"noReset":true,"noRemoval":true`)
	id, err := s.add(t.Context(), raw, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(id); !e.NoReset || !e.NoRemoval {
		t.Fatalf("limits lost: %+v", e)
	}
	failed, err := s.add(t.Context(), raw, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.remove(t.Context(), failed); err != nil {
		t.Fatalf("failed addition kept: %v", err)
	}
	bind(t, s, id)
	if err := s.remove(t.Context(), id); err == nil || err.Error() != removalByFile {
		t.Fatalf("removal: %v", err)
	}
	// An islet not here has nothing to protect.
	if err := s.remove(t.Context(), "islet-00000999"); err != nil || !agentipc.ValidIsletID("islet-00000999") {
		t.Fatal(err)
	}
}

// A person removed takes her islets with her, whatever keeps her from
// removing them herself.
func TestPersonRemovedDespiteLimits(t *testing.T) {
	s, _, _ := testIslets(t, true)
	raw := limitedManifest(`,"noRemoval":true`)
	id, err := s.add(t.Context(), raw, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	bind(t, s, id)
	s.applied = func() policy.Policy { return policy.Policy{IsletRemovals: permission(false, true)} }
	if err := s.removePerson(t.Context(), "p1"); err != nil {
		t.Fatal(err)
	}
	if _, here := s.entry(id); here {
		t.Fatal("islet kept")
	}
}

// What the policy withdraws goes, whatever keeps its person from removing it.
func TestWithdrawnDespiteLimits(t *testing.T) {
	c := newWithdrawnComputer(t)
	off := permission(false, true)
	c.set(t, imposed(false, "travail"))
	raw := limitedManifest(`,"noRemoval":true`)
	id, err := c.islets.add(t.Context(), raw, isletfile.Sign(raw, c.private), "travail")
	if err != nil {
		t.Fatal(err)
	}
	bind(t, c.islets, id)
	next := forbidding(false)
	next.IsletRemovals = off
	c.set(t, next)
	if !c.trusted.Withdrawing(id) || !c.pass(t.Context()) || c.here(id) {
		t.Fatalf("kept: %v", c.done)
	}
}

// liftComputer is an islet of an unsigned file which forbids its reset and
// its removal, its policy written through the local API.
func liftComputer(t *testing.T) (s *islets, store *policystore.Store, a *admin.Admin, id string, set func(value, imposed bool) string) {
	t.Helper()
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	if a, err = admin.Open(filepath.Join(dir, "admin.json")); err != nil {
		t.Fatal(err)
	}
	s, _, _ = testIslets(t, true)
	s.applied = func() policy.Policy { return store.Effective("p1") }
	raw := limitedManifest(`,"noReset":true,"noRemoval":true`)
	if id, err = s.add(t.Context(), raw, nil, ""); err != nil {
		t.Fatal(err)
	}
	bind(t, s, id)
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "p1" }, nil, nil, nil, nil), a)
	set = func(value, imposed bool) string {
		t.Helper()
		e, _ := s.entry(id)
		p := store.ShownPolicy("p1")
		p.Islets = map[string]policy.Islet{e.Instance: {Resets: permission(value, imposed), Removals: permission(value, imposed)}}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: data}).Error
	}
	return s, store, a, id, set
}

// The administrator lifts what the file of an islet, signed or not, forbids,
// for this islet: the mode closed, the same request is refused, and nothing
// is lifted. A copy and one more islet of its image keep what it forbids.
func TestIsletLimitsLiftedByAdministrator(t *testing.T) {
	s, _, a, id, set := liftComputer(t)
	if err := a.SetCode("un code administrateur"); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	if got := set(true, true); got != errReserved.Error() {
		t.Fatalf("lifted by the person: %q", got)
	}
	if err := s.remove(t.Context(), id); err == nil || err.Error() != removalByFile {
		t.Fatalf("removal: %v", err)
	}
	if err := a.Unlock("un code administrateur"); err != nil {
		t.Fatal(err)
	}
	if got := set(true, true); got != "" {
		t.Fatal(got)
	}
	if err := s.authorizeReset(id); err != nil {
		t.Fatalf("reset still refused: %v", err)
	}
	again, err := s.add(t.Context(), limitedManifest(`,"noReset":true,"noRemoval":true`), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.BindDomain(again, "p1", "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff", 64002); err != nil {
		t.Fatal(err)
	}
	if err := s.remove(t.Context(), again); err == nil || err.Error() != removalByFile {
		t.Fatalf("another islet of the same file: %v", err)
	}
	if err := s.remove(t.Context(), id); err != nil {
		t.Fatalf("removal still refused: %v", err)
	}
}

// The settings of the islets locked by the MDM for everyone, the
// administrator lifts nothing.
func TestIsletLimitsUnderMDM(t *testing.T) {
	s, store, _, id, set := liftComputer(t)
	document, _ := json.Marshal(policy.Policy{})
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMPerson, Person: "p1", Revision: 1, Locks: map[string]policy.Lock{"islets": policy.LockAll}, Document: document}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}, [][]byte{raw}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := set(true, true); !strings.Contains(got, policy.SetByOrganization) {
		t.Fatalf("lifted under the lock: %q", got)
	}
	if err := s.remove(t.Context(), id); err == nil || err.Error() != removalByFile {
		t.Fatalf("removal: %v", err)
	}
	if err := s.authorizeReset(id); err == nil || err.Error() != resetByFile {
		t.Fatalf("reset: %v", err)
	}
}
