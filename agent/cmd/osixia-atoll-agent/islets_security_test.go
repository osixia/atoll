package main

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

func TestResetAuthorizationDoesNotMakeUsedDiskReplaceable(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, key), "")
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
	if err := s.updates.state.Prepare(id, isletupdate.Prepared{From: "1", Version: "2", Ephemeral: false}); err != nil {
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
	if _, ok := s.updates.state.Prepared(id); ok {
		t.Fatal("journal retained after completion")
	}
}
