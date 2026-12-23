package usbvm

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
