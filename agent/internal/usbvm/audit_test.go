package usbvm

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Giving a device to an islet, refusing it and taking it back each write one
// audit line, with the kind and the serial number the device declares; the
// taking back keeps them once the device is gone.
func TestAttachAudit(t *testing.T) {
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(writer); log.SetFlags(flags) })

	m := &Manager{Passes: allPass, Config: Config{Sockets: filepath.Join(t.TempDir(), "usb"), UID: os.Getuid()}}
	m.runs = func(pid int, domain string) bool { return pid == os.Getpid() && domain == "osixia-atoll-debian" }
	stick := key()
	stick.Serial = "AB12CD34"
	m.set(true, []*usbvmv1.Device{stick})
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	// Given already: no new decision.
	if err := m.Attach("1-2", "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Attach("1-2", "ubuntu"); err == nil {
		t.Fatal("given to ubuntu")
	}
	m.set(true, nil)
	m.DetachBecause("1-2", "person")
	var lines []string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "device ") {
			lines = append(lines, l)
		}
	}
	want := []string{
		`device bus=usb kind=storage serial="AB12CD34" target="debian" decision=used reason=person`,
		`device bus=usb kind=storage serial="AB12CD34" target="ubuntu" decision=refused reason=islet-stopped`,
		`device bus=usb kind=storage serial="AB12CD34" target="debian" decision=removed reason=unplugged`,
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%q", lines)
	}
}

// deviceLines are the audit lines of the devices written until the test
// ends.
func deviceLines(t *testing.T) func() []string {
	t.Helper()
	mdmjournal.FlushRepeated()
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	t.Cleanup(func() { mdmjournal.FlushRepeated(); log.SetOutput(writer); log.SetFlags(flags) })
	return func() []string {
		var lines []string
		for l := range strings.SplitSeq(out.String(), "\n") {
			if strings.HasPrefix(l, "device ") {
				lines = append(lines, l)
			}
		}
		out.Reset()
		return lines
	}
}

// The keyboards and mice that serve without a question each write one line:
// present at the start, first keyboard, retained and plugged in again while
// locked, a mouse alone. One that waits writes none until the person
// answers, nor do its mice, announced first; one that comes and goes is
// grouped.
func TestAdmittedAudit(t *testing.T) {
	const keyboard, mouse = usbvmv1.InputKind_INPUT_KIND_KEYBOARD, usbvmv1.InputKind_INPUT_KIND_MOUSE
	line := func(kind, serial, reason string) string {
		return `device bus=usb kind=` + kind + ` serial="` + serial + `" target="computer" decision=used reason=` + reason
	}
	lines := deviceLines(t)
	expect := func(when string, want ...string) {
		t.Helper()
		if got := lines(); !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", when, got, want)
		}
	}
	replayed, locked := 0, false
	hid := func(busID, serial string) *usbvmv1.Device {
		d := usbKeyboard(busID, serial)
		protocol := uint32(1)
		if strings.HasPrefix(serial, "MOUSE") {
			protocol = 2
		}
		d.Interfaces = []*usbvmv1.Interface{{Class: 3, Subclass: 1, Protocol: protocol}}
		return d
	}
	m := &Manager{Passes: allPass, BootAdmits: func(id string) bool { return strings.HasSuffix(id, ":KEPT") },
		LockAdmits: func(id string) bool { return locked && strings.HasSuffix(id, ":KEPT") },
		newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
			return fakeReplay{&replayed}, nil
		}}
	wait := fakeClock(m)
	send := func(messages ...*usbvmv1.InputMessage) {
		t.Helper()
		for _, msg := range messages {
			if err := m.input(msg); err != nil {
				t.Fatal(err)
			}
		}
	}
	kept, other, alone := hid("1-1", "KEPT"), hid("1-2", "OTHER"), hid("1-3", "MOUSE1")

	// The input announced before the inventory, then the other way round.
	send(announce(1, "1-1", keyboard))
	expect("before the inventory")
	m.set(true, []*usbvmv1.Device{kept})
	expect("present at the start", line("keyboard", "KEPT", "automatic"))
	send(keys(1), keys(1))
	m.set(true, []*usbvmv1.Device{kept})
	expect("already written")

	// A new keyboard, its mouse first: nothing until the person answers.
	wait(time.Minute)
	m.set(true, []*usbvmv1.Device{kept})
	m.set(true, []*usbvmv1.Device{kept, other})
	send(announce(2, "1-2", mouse), announce(3, "1-2", keyboard), keys(2), keys(3))
	expect("waiting")
	if err := m.Accept(refOf(m, "1-2")); err != nil {
		t.Fatal(err)
	}
	send(keys(2), keys(3))
	expect("accepted", line("keyboard", "OTHER", "person"))

	// A mouse alone, at its first event.
	wait(time.Minute)
	m.set(true, []*usbvmv1.Device{kept, other, alone})
	send(announce(4, "1-3", mouse))
	expect("mouse announced")
	send(keys(4), keys(4))
	expect("mouse", line("mouse", "MOUSE1", "automatic"))

	// Retained, plugged in again while locked, again and again: the same
	// line, counted.
	locked = true
	for range 50 {
		m.set(true, []*usbvmv1.Device{other, alone})
		send(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Removed{Removed: &usbvmv1.InputRemoved{Id: 1}}})
		m.set(true, []*usbvmv1.Device{kept, other, alone})
		send(announce(1, "1-1", keyboard), keys(1))
	}
	expect("comes and goes")
	mdmjournal.FlushRepeated()
	expect("counted", line("keyboard", "KEPT", "automatic")+" repeated=50")
	m.set(true, []*usbvmv1.Device{other, alone})
	m.set(true, []*usbvmv1.Device{kept, other, alone})
	expect("retained, plugged in again", line("keyboard", "KEPT", "automatic"))
}

// The first keyboard of the start is written; one for an islet never is.
func TestFirstKeyboardAudit(t *testing.T) {
	const keyboard = usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	lines := deviceLines(t)
	m := &Manager{Passes: allPass, FirstKeyboard: func() bool { return true }, BootAdmits: func(string) bool { return false }}
	fakeClock(m)
	first, islet := usbKeyboard("1-1", "FIRST"), usbKeyboard("1-2", "STICK")
	first.Interfaces = []*usbvmv1.Interface{{Class: 3, Subclass: 1, Protocol: 1}}
	islet.Interfaces = []*usbvmv1.Interface{{Class: 3, Subclass: 1, Protocol: 1}, {Class: 8}}
	m.set(true, []*usbvmv1.Device{islet, first})
	for id, busID := range map[uint32]string{1: "1-2", 2: "1-1"} {
		if err := m.input(announce(id, busID, keyboard)); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{`device bus=usb kind=keyboard serial="FIRST" target="computer" decision=used reason=automatic`}
	if got := lines(); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
