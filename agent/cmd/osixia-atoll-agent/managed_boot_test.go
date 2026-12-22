package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func bootIslet(t *testing.T) (*managedIslets, string, *managedIslet) {
	t.Helper()
	connected := serviceConnected
	serviceConnected = func(context.Context, *managedIslet) (bool, error) { return false, nil }
	t.Cleanup(func() { serviceConnected = connected })
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice", Publisher: "osixia", Islet: "debian", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := owners.BindDomain(entry.ID, "alice", uuid, 1001); err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{uuid: uuid, owner: "alice"}
	m := &managedIslets{owners: owners, domains: map[string]*managedIslet{entry.ID: d}}
	return m, entry.ID, d
}

// The USB devices of an islet whose service answered once wait for it at
// each start, bounded, and are forgotten once taken back; those of an
// islet without it, or whose service answered, are given at once.
func TestUSBWaitsForTheService(t *testing.T) {
	m, id, d := bootIslet(t)
	attach := &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2", Environment: id}
	host := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, Id: "3:4", Environment: id, Enabled: true}
	if m.usbWaits(context.Background(), id, d, attach) {
		t.Fatal("an islet that never had its service waits")
	}
	if err := m.owners.SetGuestService(id, "alice", d.uuid, true); err != nil {
		t.Fatal(err)
	}
	if !m.usbWaits(context.Background(), id, d, attach) || !m.usbWaits(context.Background(), id, d, host) {
		t.Fatal("given before its service answered")
	}
	if len(d.boot.waiting) != 2 || d.boot.waiting["usb:1-2"] == attach {
		t.Fatalf("waiting: %v", d.boot.waiting)
	}
	for i := range 2 * maxWaitingUSB {
		m.usbWaits(context.Background(), id, d, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: string(rune('a' + i))})
	}
	if len(d.boot.waiting) != maxWaitingUSB {
		t.Fatalf("unbounded: %d", len(d.boot.waiting))
	}
	m.usbTaken(usbKey(&agentv1.Request{Action: agentv1.Action_ACTION_USB_DETACH, Id: "1-2"}))
	if _, ok := d.boot.waiting["usb:1-2"]; ok {
		t.Fatal("a device taken back still waits")
	}
	d.boot.serviceUp.Store(true)
	if m.usbWaits(context.Background(), id, d, attach) {
		t.Fatal("waits once its service answered")
	}
	// Someone else's islet never has the service of another.
	d.owner = "bob"
	d.boot.serviceUp.Store(false)
	if m.hasGuestService(id, d) {
		t.Fatal("service of another person")
	}
}

// A start the interface asks is kept for a relaunch and begins a boot
// without devices; the relaunch's own start keeps the former one.
func TestColdStart(t *testing.T) {
	_, id, d := bootIslet(t)
	asked := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id, ManagedMemoryMib: 2048}
	d.boot.serviceUp.Store(true)
	d.boot.given = map[string]*agentv1.Request{"usb:1-2": {}}
	d.coldStart(context.Background(), asked)
	if d.boot.serviceUp.Load() || d.boot.given != nil || d.boot.start.Load().GetManagedMemoryMib() != 2048 {
		t.Fatal("boot not begun again")
	}
	d.coldStart(context.WithValue(context.Background(), relaunchKey{}, true), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id})
	if d.boot.start.Load().GetManagedMemoryMib() != 2048 {
		t.Fatal("the start asked replaced by the relaunch")
	}
}

// Only the events of QEMU it knows are read, bounded.
func TestGuestEventLine(t *testing.T) {
	for line, want := range map[string]bool{
		`event SHUTDOWN at 1797954067.998071 for domain 'osixia-atoll-islet-1': {"guest":true,"reason":"guest-reset"}`: true,
		`event VSERPORT_CHANGE at 1797954067.998071 for domain 'osixia-atoll-islet-1': {"open":true,"id":"channel0"}`:  true,
		`event STOP at 1797953727.713626 for domain 'osixia-atoll-islet-1': <null>`:                                    false,
		`event SHUTDOWN at 1797954067.998071 for domain 'osixia-atoll-islet-1': {"guest":true} trailing`:               false,
	} {
		if got := managedGuestEventLine.MatchString(line); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
	m, id, d := bootIslet(t)
	d.ready.Store(true)
	m.guestEvent(`event SHUTDOWN at 1.5 for domain 'osixia-atoll-`+id+`': {"guest":false,"reason":"host-signal"}`, func() string { return "alice" }, func() {})
	if d.boot.shutdownAt.Load() == 0 {
		t.Fatal("stop of QEMU not seen")
	}
	// Without the wiring of main, no relaunch.
	m.guestEvent(`event SHUTDOWN at 1.5 for domain 'osixia-atoll-`+id+`': {"guest":true,"reason":"guest-reset"}`, func() string { return "alice" }, func() {})
	if d.boot.restarting.Load() {
		t.Fatal("relaunched without its handler")
	}
}

// The template of the boot variables is the one the definition names.
func TestNVRAMTemplate(t *testing.T) {
	raw := `<os firmware='efi'><nvram template='/usr/share/OVMF/OVMF_VARS_4M.ms.fd' templateFormat='raw' format='raw'>/var/lib/x/uefi-vars.fd</nvram></os>`
	match := managedNVRAMTemplate.FindAllStringSubmatch(raw, -1)
	if len(match) != 1 || match[0][1] != "/usr/share/OVMF/OVMF_VARS_4M.ms.fd" {
		t.Fatalf("%v", match)
	}
	if !rebootStops([]byte(`<domain><on_reboot>destroy</on_reboot></domain>`)) || rebootStops([]byte(`<domain><on_reboot>restart</on_reboot></domain>`)) {
		t.Fatal("restart in place misread")
	}
}

// The check of the boot settings follows only Secure Boot the policy imposes.
func TestSecureBootImposed(t *testing.T) {
	m, id, _ := bootIslet(t)
	if m.secureBootImposed(id, m.owners, policy.Policy{}) {
		t.Fatal("imposed without a policy")
	}
	all := policy.Policy{IsletSecureBoot: &policy.Setting[bool]{Value: true, Imposed: true}}
	if !m.secureBootImposed(id, m.owners, all) {
		t.Fatal("not imposed for all")
	}
	proposed := policy.Policy{IsletSecureBoot: &policy.Setting[bool]{Value: true}}
	if m.secureBootImposed(id, m.owners, proposed) {
		t.Fatal("a proposal counted as imposed")
	}
}
