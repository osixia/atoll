package hostbt

import (
	"bufio"
	"bytes"
	"context"
	"log"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
)

// started arms the pairing of device as Start does once BlueZ knows it and
// the rules accept it.
func started(a *Agent, device dbus.ObjectPath) {
	a.init()
	a.pairing[device] = &pairing{until: time.Now().Add(pairingFor)}
}

func ended(a *Agent, device dbus.ObjectPath) string {
	w := a.pairing[device]
	delete(a.pairing, device)
	if w == nil {
		return ""
	}
	return w.reason
}

// The agent accepts only the pairing the person started, for that device.
func TestAcceptsOnlyAskedPairing(t *testing.T) {
	a := &Agent{Enabled: func() bool { return true }}
	h := handler{a}
	a.init()
	speaker, other := dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"), dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF")
	if h.RequestAuthorization(speaker) == nil || h.AuthorizeService(speaker, "") == nil {
		t.Fatal("a pairing no one asked for was accepted")
	}
	started(a, speaker)
	if h.RequestAuthorization(speaker) != nil || h.AuthorizeService(speaker, "") != nil {
		t.Fatal("the pairing the person started was rejected")
	}
	if h.RequestAuthorization(other) == nil {
		t.Fatal("another device paired during the pairing of the first")
	}
	if reason := ended(a, speaker); reason != "" {
		t.Fatalf("reason %q for an accepted pairing", reason)
	}
	if h.RequestAuthorization(speaker) == nil {
		t.Fatal("the pairing was still accepted once ended")
	}
}

// A pairing the interface never ends stops being accepted.
func TestPairingExpires(t *testing.T) {
	a := &Agent{Enabled: func() bool { return true }}
	a.init()
	device := dbus.ObjectPath("/org/bluez/hci0/dev_11_22_33_44_55_66")
	a.pairing[device] = &pairing{until: time.Now().Add(-time.Second)}
	if (handler{a}).RequestAuthorization(device) == nil {
		t.Fatal("an expired pairing was accepted")
	}
}

// A code, compared or typed, rejects the pairing with its reason.
func TestRejectsCodes(t *testing.T) {
	a := &Agent{}
	h := handler{a}
	keyboard := dbus.ObjectPath("/org/bluez/hci0/dev_11_22_33_44_55_66")
	started(a, keyboard)
	if h.RequestConfirmation(keyboard, 123456) == nil {
		t.Fatal("a code to compare was accepted without the person")
	}
	if reason := ended(a, keyboard); reason != needsCode {
		t.Fatalf("reason %q, want the code", reason)
	}
	if _, err := h.RequestPasskey(keyboard); err == nil {
		t.Fatal("a code was given")
	}
}

// Start refuses a malformed address and an agent that does not serve.
func TestStartRefuses(t *testing.T) {
	a := &Agent{}
	if err := a.Start(t.Context(), "aa:bb:cc:dd:ee:01"); err != errAddress {
		t.Fatalf("lower case address: %v", err)
	}
	if err := a.Start(t.Context(), "AA:BB:CC:DD:EE:01"); err != errNotNow {
		t.Fatalf("not registered: %v", err)
	}
}

// A pairing already started cannot be approved after a ban.
func TestForbiddenPairing(t *testing.T) {
	a := &Agent{Enabled: func() bool { return true }, Forbidden: func() bool { return true }}
	device := dbus.ObjectPath("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01")
	started(a, device)
	if (handler{a}).RequestAuthorization(device) == nil || a.Start(t.Context(), "AA:BB:CC:DD:EE:01") != errRefused {
		t.Fatal("pairing accepted with Bluetooth forbidden")
	}
}

// privateBlueZ owns the name of BlueZ on a private bus, that of the system
// for the test.
func privateBlueZ(t *testing.T) *dbus.Conn {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon")
	}
	cmd := exec.CommandContext(t.Context(), daemon, "--session", "--nofork", "--print-address=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	address, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", strings.TrimSpace(address))
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if reply, err := c.RequestName(bluezName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("BlueZ: %v %v", reply, err)
	}
	return c
}

// Exercise the actual signal matches and calls without touching the
// computer's adapters. BlueZ is a service on a private bus.
func TestRadioPolicy(t *testing.T) {
	c := privateBlueZ(t)

	const path dbus.ObjectPath = "/org/bluez/hci0"
	var session, forbidden, on atomic.Bool
	session.Store(true)
	on.Store(true)
	events := make(chan string, 16)
	export := func(p dbus.ObjectPath, iface string, methods map[string]any) {
		t.Helper()
		if err := c.ExportMethodTable(methods, p, iface); err != nil {
			t.Fatal(err)
		}
	}
	export("/org/bluez", agentManager, map[string]any{
		"RegisterAgent":       func(dbus.ObjectPath, string) *dbus.Error { return nil },
		"RequestDefaultAgent": func(dbus.ObjectPath) *dbus.Error { events <- "registered"; return nil },
		"UnregisterAgent":     func(dbus.ObjectPath) *dbus.Error { events <- "withdrawn"; return nil },
	})
	export("/", objectManager, map[string]any{
		"GetManagedObjects": func() (map[dbus.ObjectPath]map[string]map[string]dbus.Variant, *dbus.Error) {
			return map[dbus.ObjectPath]map[string]map[string]dbus.Variant{
				path: {adapter: {"Powered": dbus.MakeVariant(on.Load())}},
			}, nil
		},
	})
	export(path, properties, map[string]any{
		"Set": func(iface, name string, value dbus.Variant) *dbus.Error {
			if iface != adapter || name != "Powered" || value.Value() != false || !on.Swap(false) {
				events <- "unexpected write"
			} else {
				events <- "off"
			}
			return nil
		},
	})
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missing %s", want)
		}
	}
	a := &Agent{Enabled: session.Load, Forbidden: forbidden.Load}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	expect("registered")
	forbidden.Store(true)
	a.Wake()
	expect("off")
	on.Store(true)
	if err := c.Emit(path, properties+".PropertiesChanged", adapter, map[string]dbus.Variant{"Powered": dbus.MakeVariant(true)}, []string{}); err != nil {
		t.Fatal(err)
	}
	expect("off")
	on.Store(true)
	if err := c.Emit("/", objectManager+".InterfacesAdded", path, map[string]map[string]dbus.Variant{adapter: {"Powered": dbus.MakeVariant(true)}}); err != nil {
		t.Fatal(err)
	}
	expect("off")
	session.Store(false)
	on.Store(true)
	a.Wake()
	expect("withdrawn")
	if !on.Load() {
		t.Fatal("Bluetooth changed outside the session")
	}
	session.Store(true)
	a.Wake()
	expect("off")
	expect("registered")
}

func TestLockCancelsPendingPairing(t *testing.T) {
	locked := false
	a := &Agent{Enabled: func() bool { return true }, Locked: func() bool { return locked }}
	const path dbus.ObjectPath = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"
	started(a, path)
	h := handler{a}
	if h.RequestAuthorization(path) != nil {
		t.Fatal("expected approval before lock")
	}
	locked = true
	if h.RequestAuthorization(path) == nil || h.AuthorizeService(path, "") == nil {
		t.Fatal("approval during lock")
	}
	a.Revoke()
	locked = false
	if h.RequestAuthorization(path) == nil || h.AuthorizeService(path, "") == nil {
		t.Fatal("approval restored after unlock")
	}
	started(a, path)
	if h.RequestAuthorization(path) != nil {
		t.Fatal("new pairing refused after unlock")
	}
}

// The decision on each pairing the person starts goes to the audit journal,
// with the kind of the device alone: accepted, refused by the rules, by the
// lock or for its code; grouped when asked again, nothing for a device BlueZ
// does not know.
func TestPairingAudit(t *testing.T) {
	c := privateBlueZ(t)
	const speaker, phone, keyboard = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"
	pathOf := func(address string) dbus.ObjectPath {
		return dbus.ObjectPath("/org/bluez/hci0/dev_" + strings.ReplaceAll(address, ":", "_"))
	}
	if err := c.ExportMethodTable(map[string]any{
		"GetManagedObjects": func() (map[dbus.ObjectPath]map[string]map[string]dbus.Variant, *dbus.Error) {
			out := map[dbus.ObjectPath]map[string]map[string]dbus.Variant{}
			for address, icon := range map[string]string{speaker: "audio-card", phone: "phone", keyboard: "input-keyboard"} {
				out[pathOf(address)] = map[string]map[string]dbus.Variant{bluezDevice: {
					"Address": dbus.MakeVariant(address), "Icon": dbus.MakeVariant(icon), "Alias": dbus.MakeVariant("Portable de Lucie")}}
			}
			return out, nil
		},
	}, "/", objectManager); err != nil {
		t.Fatal(err)
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	mdmjournal.FlushRepeated()
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	t.Cleanup(func() { mdmjournal.FlushRepeated(); log.SetOutput(writer); log.SetFlags(flags) })
	expect := func(when string, want ...string) {
		t.Helper()
		var got []string
		for l := range strings.Lines(out.String()) {
			got = append(got, strings.TrimSpace(l))
		}
		out.Reset()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", when, got, want)
		}
	}
	line := func(kind, decision, reason string) string {
		return "device bus=bluetooth kind=" + kind + ` target="computer" decision=` + decision + " reason=" + reason
	}
	enabled, locked, forbidden := true, false, false
	a := &Agent{Enabled: func() bool { return enabled }, Locked: func() bool { return locked }, Forbidden: func() bool { return forbidden },
		Refuse: func(_, icon string) bool { return icon == "phone" }, conn: conn, registered: true}
	start := func(address string, want error) {
		t.Helper()
		if err := a.Start(t.Context(), address); err != want {
			t.Fatalf("%s: %v, want %v", address, err, want)
		}
	}
	start(speaker, nil)
	expect("accepted", line("audio", "used", "person"))
	start(speaker, nil)
	expect("asked again")
	start(phone, errRefused)
	expect("rules", line("phone", "refused", "rules"))
	start("AA:BB:CC:DD:EE:09", errUnknown)
	expect("unknown device")

	// A code no one can see: accepted to pair, then refused, once.
	start(keyboard, nil)
	h := handler{a}
	h.RequestConfirmation(pathOf(keyboard), 123456)
	h.RequestPasskey(pathOf(keyboard))
	expect("code", line("keyboard", "used", "person"), line("keyboard", "refused", "failed"))

	locked = true
	start(speaker, errNotNow)
	expect("locked", line("unknown", "refused", "locked"))
	locked, forbidden = false, true
	start(speaker, errRefused)
	expect("Bluetooth off by the policy", line("unknown", "refused", "rules"))
	enabled = false
	start(speaker, errNotNow)
	expect("out of the session")
	mdmjournal.FlushRepeated()
	expect("counted", line("audio", "used", "person")+" repeated=1")
}
