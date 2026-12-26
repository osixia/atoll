package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// A preflight for the previous version cannot authorize a reset after the
// installed version changes. Check the managed path even when the interface
// bypasses preflight and requests a confirmed reset directly.
func TestManagedResetRechecksBackupsAfterVersionChange(t *testing.T) {
	s, _, _ := testIslets(t, true)
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	id, err := s.add(t.Context(), resetManifest, isletfile.Sign(resetManifest, key), "")
	if err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{owner: s.person()}
	d.ready.Store(true)
	domains := &managedIslets{domains: map[string]*managedIslet{id: d}}
	next := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	call := withManagedIslets(next, domains, s.trusted, s.person, func() bool { return true },
		nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, s.authorizeReset)
	r := &agentv1.Request{Action: agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, Environment: id, ConfirmIsletReset: true}
	if reply := call(t.Context(), r); reply.Error != "" {
		t.Fatal(reply.Error)
	}
	if err := s.trusted.Updated(id, "2", false, false, isletfile.Limits{}, strings.Repeat("b", 64), ""); err != nil {
		t.Fatal(err)
	}
	r.Action = agentv1.Action_ACTION_MANAGED_ISLET_RESET
	if reply := call(t.Context(), r); reply.Error != "Cet îlot ne peut pas être réinitialisé." {
		t.Fatalf("direct reset after losing backup support: %q", reply.Error)
	}
}

func TestResetAuthorizationDoesNotMakeUsedDiskReplaceable(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	id, err := s.add(ctx, resetManifest, isletfile.Sign(resetManifest, key), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.Opened([]string{id}); err != nil {
		t.Fatal(err)
	}
	if err := s.authorizeReset(id); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(id); e.InBaseState() {
		t.Fatal("authorization exposed existing work to replacement")
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_COMPLETE_ISLET_RESET, Environment: id}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if e, _ := s.entry(id); !e.InBaseState() {
		t.Fatal("successful reset not recorded")
	}
}

func TestRemovalRevokesUSBAndRulesBeforeReuse(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Devices: []*agentv1.UsbDevice{{BusId: "1-2", Environment: id, Interfaces: []*agentv1.UsbInterface{{Class: 8}}}}}}
	rules, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "devices.pb")), func(id string) bool { _, ok := s.trusted.Index(id); return ok })
	if err != nil {
		t.Fatal(err)
	}
	rules.rules.Islets = map[string]*agentv1.IsletDeviceRules{id: {UsbClosed: true}}
	s.devices = rules
	call := withIslets(enforceDeviceRules(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, usb, rules), s)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_ISLET, Environment: id}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if len(usb.detached) != 1 || usb.detached[0] != "1-2" {
		t.Fatal("USB not revoked", usb.detached)
	}
	if _, ok := rules.rules.Islets[id]; ok {
		t.Fatal("rules survived")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Environment: id, Id: "1-2"}); r.Error == "" {
		t.Fatal("retired identifier accepted")
	}
	next, err := s.add(ctx, testManifest, nil, "")
	if index, _ := s.trusted.Index(next); err != nil || next == id || index != 2 {
		t.Fatal(next, index, err)
	}
	loaded, err := openDeviceRules(rules.files, rules.known)
	if err != nil || loaded.rules.Islets[id] != nil || loaded.rules.Islets[next] != nil {
		t.Fatal("old rules returned", err)
	}
}

func TestPreparedUpdateSurvivesRestartWithoutPrematureCommit(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	path := filepath.Join(t.TempDir(), "updates.json")
	s.updates = &isletUpdates{state: isletupdate.OpenState(path)}
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, key), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.commitIsletUpdate(id, "2"); err == nil {
		t.Fatal("unprepared commit accepted")
	}
	if err := s.updates.state.Prepare(id, isletupdate.Prepared{From: "1", Version: "2", Backups: true}); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.entry(id); e.Version != "1" {
		t.Fatal("preparation changed version")
	}
	s.updates.state = isletupdate.OpenState(path)
	if err := s.commitIsletUpdate(id, "3"); err == nil {
		t.Fatal("wrong version accepted")
	}
	completeTestSwitch(t, s, id)
	if err := s.commitIsletUpdate(id, "2"); err != nil {
		t.Fatal(err)
	}
	if err := s.commitIsletUpdate(id, "2"); err != nil {
		t.Fatal("lost reply not repeatable", err)
	}
	if err := s.authorizeReset(id); err != nil {
		t.Fatal("lost backup permission across restart", err)
	}
	if _, ok := s.updates.state.Prepared(id); ok {
		t.Fatal("journal retained after completion")
	}
}

// A removal holds the list of the islets, then waits for the islet; a reset
// holds the islet, then asks whether it may: neither waits for the other.
func TestResetDuringRemoval(t *testing.T) {
	s, _, _ := testIslets(t, true)
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	id, err := s.add(t.Context(), resetManifest, isletfile.Sign(resetManifest, key), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.BeginDefine(id, s.person()); err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{owner: s.person()}
	d.ready.Store(true)
	domains := &managedIslets{domains: map[string]*managedIslet{id: d}}
	removing := make(chan struct{})
	s.removeManaged = func(context.Context, envlist.Entry) error { // as removeDomain
		close(removing)
		d.op.Lock()
		defer d.op.Unlock()
		domains.unregister(id, d)
		return nil
	}
	removed := make(chan error, 1)
	authorize := func(id string) error { // the islet held by the reset
		go func() { removed <- s.remove(context.Background(), id) }()
		<-removing
		if err := s.authorizeReset(id); err != nil {
			t.Error(err)
		}
		return errors.New("stopped here")
	}
	call := withManagedIslets(nil, domains, s.trusted, s.person, func() bool { return true },
		nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, authorize)
	r := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_RESET, Environment: id, ConfirmIsletReset: true}
	done := make(chan string, 1)
	go func() { done <- call(context.Background(), r).Error }()
	for range 2 {
		select {
		case message := <-done:
			if message != "stopped here" {
				t.Fatalf("reset: %q", message)
			}
		case err := <-removed:
			if err != nil {
				t.Fatalf("removal: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the reset and the removal wait for each other")
		}
	}
}

// A request that waited for the removal of its islet finds it gone.
func TestResetAfterRemoval(t *testing.T) {
	s, _, _ := testIslets(t, true)
	id, err := s.add(t.Context(), testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{owner: s.person()}
	d.ready.Store(true)
	domains := &managedIslets{domains: map[string]*managedIslet{id: d}}
	call := withManagedIslets(nil, domains, s.trusted, s.person, func() bool { return true },
		nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, s.authorizeReset)
	d.op.Lock()
	asked := make(chan struct{})
	done := make(chan string, 1)
	go func() {
		close(asked)
		done <- call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_RESET, Environment: id, ConfirmIsletReset: true}).Error
	}()
	<-asked
	time.Sleep(50 * time.Millisecond) // The request waits for the islet.
	domains.unregister(id, d)
	d.op.Unlock()
	if message := <-done; message != "Îlot inconnu." {
		t.Fatalf("%q", message)
	}
}
