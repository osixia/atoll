package main

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func bootIslet(t *testing.T) (*managedIslets, string, *managedIslet) {
	t.Helper()
	read, runs, wait := readAnswer, isletRuns, answerTime
	readAnswer = func(context.Context, *managedIslet) (answer, error) { return answer{}, nil }
	isletRuns = func(context.Context, string, *managedIslet) bool { return true }
	t.Cleanup(func() { readAnswer, isletRuns, answerTime = read, runs, wait })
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
	attach := &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2@" + stickMark, Environment: id}
	host := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, Id: "3:4@" + camMark, Environment: id, Enabled: true}
	plugged := fakePlugged(t, map[string]string{"usb:1-2": stickMark, "host:3:4": camMark})
	for i := range 2 * maxWaitingUSB {
		plugged.set("usb:"+string(rune('a'+i)), stickMark)
	}
	waits := func(r *agentv1.Request) bool {
		t.Helper()
		w, err := m.usbWaits(context.Background(), id, d, r)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if waits(attach) {
		t.Fatal("an islet that never had its service waits")
	}
	if err := m.owners.SetGuestService(id, "alice", d.uuid, true); err != nil {
		t.Fatal(err)
	}
	if !waits(attach) || !waits(host) {
		t.Fatal("given before its service answered")
	}
	if len(d.boot.waiting) != 2 || d.boot.waiting["usb:1-2"].request == attach {
		t.Fatalf("waiting: %v", d.boot.waiting)
	}
	for i := range 2 * maxWaitingUSB {
		waits(&agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: string(rune('a'+i)) + "@" + stickMark})
	}
	if len(d.boot.waiting) != maxWaitingUSB {
		t.Fatalf("unbounded: %d", len(d.boot.waiting))
	}
	// Nothing plugged, or gone since it was asked: an error, nothing waits.
	for ref, want := range map[string]error{"9-9": usbvm.ErrOther, "9-9@" + stickMark: errUnplugged, "1-2": usbvm.ErrOther, "1-2@" + camMark: errUnplugged} {
		absent := &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: ref, Environment: id}
		if w, err := m.usbWaits(context.Background(), id, d, absent); !w || err != want {
			t.Fatalf("absent device: %v, %v", w, err)
		}
	}
	m.usbTaken(&agentv1.Request{Action: agentv1.Action_ACTION_USB_DETACH, Id: "1-2@" + camMark})
	if _, ok := d.boot.waiting["usb:1-2"]; !ok {
		t.Fatal("another device taken back forgot this one")
	}
	m.usbTaken(&agentv1.Request{Action: agentv1.Action_ACTION_USB_DETACH, Id: "1-2@" + stickMark})
	if _, ok := d.boot.waiting["usb:1-2"]; ok {
		t.Fatal("a device taken back still waits")
	}
	d.boot.serviceUp.Store(true)
	if waits(attach) {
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
	d.boot.given = map[string]usbAsk{"usb:1-2": {}}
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

// The system of an islet answers by its port of presence or the channel of
// its service, never by another port; a plugged network is no answer.
func TestParseAnswer(t *testing.T) {
	port := func(name, state string) string {
		return `<channel type='null'><target type='virtio' name='` + name + `' state='` + state + `'/></channel>`
	}
	link := func(state string) string {
		return `<interface type='ethernet'><link state='` + state + `'/></interface>`
	}
	for raw, want := range map[string]answer{
		port("net.osixia.atoll.presence", "connected") + link("down"):      {open: true},
		port("net.osixia.atoll.guest-agent", "connected") + link("down"):   {open: true},
		port("net.osixia.atoll.presence", "disconnected") + link("down"):   {},
		port("net.osixia.atoll.files", "connected") + link("down"):         {},
		port("com.redhat.spice.0", "connected") + link("up"):               {plugged: true},
		port("net.osixia.atoll.presence", "disconnected") + "<interface/>": {plugged: true},
	} {
		if got, err := parseAnswer([]byte("<domain><devices>" + raw + "</devices></domain>")); err != nil || got != want {
			t.Errorf("%s: %+v %v", raw, got, err)
		}
	}
	if _, err := parseAnswer([]byte("<domain>")); err == nil {
		t.Error("a broken definition read")
	}
}

// The network waits as the USB does; plugged already, it stays, even for an
// agent started again since; its state unreadable, it waits.
func TestNetworkWaitsForTheAnswer(t *testing.T) {
	m, id, d := bootIslet(t)
	ctx := context.Background()
	if m.waitsAnswer(ctx, id, d) {
		t.Fatal("an islet that never answered waits")
	}
	if err := m.owners.SetGuestService(id, "alice", d.uuid, true); err != nil {
		t.Fatal(err)
	}
	if !m.waitsAnswer(ctx, id, d) {
		t.Fatal("given before its answer")
	}
	readAnswer = func(context.Context, *managedIslet) (answer, error) { return answer{open: true}, context.Canceled }
	if !m.waitsAnswer(ctx, id, d) {
		t.Fatal("given without reading")
	}
	readAnswer = func(context.Context, *managedIslet) (answer, error) { return answer{plugged: true}, nil }
	if m.waitsAnswer(ctx, id, d) || !d.boot.serviceUp.Load() {
		t.Fatal("a network given is taken back")
	}
	// An answer read before a new start gives it nothing.
	readAnswer = func(context.Context, *managedIslet) (answer, error) {
		d.coldStart(ctx, &agentv1.Request{})
		return answer{open: true}, nil
	}
	d.boot.serviceUp.Store(false)
	if !m.waitsAnswer(ctx, id, d) || d.boot.serviceUp.Load() {
		t.Fatal("the answer of a former boot counts")
	}
	d.boot.serviceUp.Store(true)
	// Its service failing afterwards takes nothing back.
	readAnswer = func(context.Context, *managedIslet) (answer, error) { return answer{}, nil }
	if m.waitsAnswer(ctx, id, d) {
		t.Fatal("taken back after its answer")
	}
}

// An islet that has to answer and does not is told after the time, counted
// while it runs only; an answer, its stop or the administrator end it.
func TestSilentIslet(t *testing.T) {
	m, id, d := bootIslet(t)
	silent := func() bool { _, s := m.answers("alice"); return slices.Equal(s, []string{id}) }
	armed := func() bool { d.boot.mu.Lock(); defer d.boot.mu.Unlock(); return d.boot.silence != nil }
	m.followRun(id, d, "Started Booted")
	if armed() {
		t.Fatal("counts for an islet that never answered")
	}
	if err := m.owners.SetGuestService(id, "alice", d.uuid, true); err != nil {
		t.Fatal(err)
	}
	m.followRun(id, d, "Started Booted")
	if !armed() {
		t.Fatal("does not count")
	}
	m.followRun(id, d, "Suspended Paused")
	if armed() {
		t.Fatal("counts in pause")
	}
	answerTime = time.Millisecond
	m.followRun(id, d, "Resumed Unpaused")
	for range 500 {
		if silent() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !silent() {
		t.Fatal("silence not told")
	}
	if a, s := m.answers("bob"); a != nil || s != nil {
		t.Fatal("told to someone else")
	}
	m.serviceAnswered(id, d, d.boot.run.Load())
	if a, _ := m.answers("alice"); silent() || !slices.Equal(a, []string{id}) {
		t.Fatal("silent after its answer")
	}
	d.boot.serviceUp.Store(false)
	m.silenceOver(id, d)
	if !silent() {
		t.Fatal("silence not told again")
	}
	m.followRun(id, d, "Stopped Destroyed")
	if silent() {
		t.Fatal("silent once off")
	}
	isletRuns = func(context.Context, string, *managedIslet) bool { return false }
	m.silenceOver(id, d)
	if silent() {
		t.Fatal("silent while it does not run")
	}
	d.boot.silent.Store(true)
	if m.forgetGuestService(id, "bob") == nil {
		t.Fatal("forgotten by someone else")
	}
	if err := m.forgetGuestService(id, "alice"); err != nil || m.hasGuestService(id, d) || d.boot.silent.Load() || m.waitsAnswer(context.Background(), id, d) {
		t.Fatalf("not forgotten: %v", err)
	}
	// It answers again: noted again.
	m.serviceAnswered(id, d, d.boot.run.Load())
	if !m.hasGuestService(id, d) {
		t.Fatal("its new answer not noted")
	}
}
