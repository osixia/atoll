package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
)

// A webcam takes the first port of the USB 2 controller left free, a hub
// holding its port; none without that controller or with its ports taken.
func TestFreeUSB2Port(t *testing.T) {
	const controllers = `<controller type='usb' index='0' model='qemu-xhci' ports='15'/><controller type='usb' index='1' model='ehci'/>`
	for name, c := range map[string]struct{ devices, want string }{
		"empty":         {controllers, "1"},
		"USB 3 taken":   {controllers + `<input type='tablet' bus='usb'><address type='usb' bus='0' port='1'/></input>`, "1"},
		"first taken":   {controllers + `<redirdev bus='usb' type='unix'><address type='usb' bus='1' port='1'/></redirdev>`, "2"},
		"behind a hub":  {controllers + `<hub type='usb'><address type='usb' bus='1' port='1'/></hub><redirdev><address type='usb' bus='1' port='1.1'/></redirdev>`, "2"},
		"all taken":     {controllers + `<a><address type='usb' bus='1' port='1'/></a><a><address type='usb' bus='1' port='2'/></a><a><address type='usb' bus='1' port='3'/></a><a><address type='usb' bus='1' port='4'/></a><a><address type='usb' bus='1' port='5'/></a><a><address type='usb' bus='1' port='6'/></a>`, ""},
		"no controller": {`<controller type='usb' index='0' model='qemu-xhci' ports='15'/>`, ""},
		"other model":   {`<controller type='usb' index='1' model='qemu-xhci'/>`, ""},
		"unreadable":    {`<controller type='usb' index='1' model='ehci'`, ""},
	} {
		if got := freeUSB2Port([]byte(`<domain><devices>` + c.devices + `</devices></domain>`)); got != c.want {
			t.Errorf("%s: port %q, want %q", name, got, c.want)
		}
	}
}

// A device behind a hub keeps an alias libvirt accepts, and its bus comes
// back from it; an alias of another device or form is not ours.
func TestUSBAlias(t *testing.T) {
	for _, bus := range []string{"1-6", "1-1.3.5", "2-1.4"} {
		alias := usbAlias(bus)
		if strings.Contains(alias, ".") {
			t.Errorf("alias %q of %s holds a dot", alias, bus)
		}
		if got, ok := aliasBus(alias); !ok || got != bus {
			t.Errorf("aliasBus(%q) = %q, %v, want %s", alias, got, ok, bus)
		}
	}
	for _, alias := range []string{"redir0", "ua-atoll-usb-", "ua-atoll-usb-1-1_", "ua-atoll-usb-../x", "ua-other-1-6"} {
		if bus, ok := aliasBus(alias); ok {
			t.Errorf("aliasBus(%q) = %q, accepted", alias, bus)
		}
	}
}

// fakeRelays stands for the USB VM: the device given, or not.
type fakeRelays struct{ given map[string]string }

func (f *fakeRelays) AttachToUID(busID, environment string, _ int) error {
	f.given[busID] = environment
	return nil
}
func (f *fakeRelays) Camera(string) bool            { return false }
func (f *fakeRelays) DetachBecause(busID, _ string) { delete(f.given, busID) }

// The lock that begins while libvirt gives the device to the islet takes it
// back: nothing is given while locked (ARCHITECTURE.md 11.1.3).
func TestAttachUSBTakenBackWhenLockedMeanwhile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("STATE", dir)
	t.Setenv("NAME", agentipc.EnvironmentDomain("debian"))
	t.Setenv("ALIAS", usbAlias("1-2"))
	t.Setenv("SOCKET", agentipc.USBSocket("1-2"))
	// attach-device is where the lock comes, when $STATE/lock-at-attach
	// exists.
	script := `#!/bin/bash
case "$4" in
domname) echo "$NAME" ;;
dumpxml)
	echo "<domain><devices>"
	[ -e "$STATE/redirected" ] && echo "<redirdev bus='usb' type='unix'><source mode='connect' path='$SOCKET'/><alias name='$ALIAS'/></redirdev>"
	echo "</devices></domain>" ;;
attach-device)
	touch "$STATE/redirected"
	[ -e "$STATE/lock-at-attach" ] && touch "$STATE/locked"
	true ;;
detach-device-alias) [ "$6" = "$ALIAS" ] && rm "$STATE/redirected" ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(dir, name)); return err == nil }
	locked := func() bool { return exists("locked") }
	d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", display: &isletPilotDisplay{hypervisorUID: 60001}}
	relays := &fakeRelays{given: map[string]string{}}

	if err := os.WriteFile(filepath.Join(dir, "lock-at-attach"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.attachUSB(t.Context(), relays, "debian", "1-2", locked); err != errComputerLocked {
		t.Fatalf("given while the lock began: %v", err)
	}
	if len(relays.given) != 0 || exists("redirected") {
		t.Fatalf("device left to the islet: %v, redirected %v", relays.given, exists("redirected"))
	}

	// Without the lock, it stays given.
	for _, f := range []string{"lock-at-attach", "locked"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.attachUSB(t.Context(), relays, "debian", "1-2", locked); err != nil {
		t.Fatal(err)
	}
	if relays.given["1-2"] != "debian" || !exists("redirected") {
		t.Fatalf("device not given: %v, redirected %v", relays.given, exists("redirected"))
	}
}
