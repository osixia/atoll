package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/policy"
)

func TestPortalSessionJournal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	var journal bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&journal)
	for _, result := range []string{"online", "closed", "locked", "forbidden", "expired", "network-changed"} {
		t.Run(result, func(t *testing.T) {
			journal.Reset()
			var online, refused atomic.Bool
			p := &portalVM{
				open: true, applied: func() policy.Policy { return policy.Policy{} },
				detected: func() bool { return !online.Load() }, refused: refused.Load,
				check: func(context.Context) {},
				network: func() netvm.PortalNetwork {
					n := netvm.PortalNetwork{Medium: netvm.WiFi, SSID: "Exemple\n\x1b\xff", Online: online.Load()}
					if n.Online && result == "network-changed" {
						n.SSID = "Autre"
					}
					return n
				},
			}
			p.startWatch()
			w := p.watch.Load()
			switch result {
			case "online", "network-changed":
				online.Store(true)
				p.networkChanged()
			case "forbidden":
				refused.Store(true)
				p.closeIfRefused()
			case "expired":
				w.cancel()
			default:
				p.close(result)
			}
			for deadline := time.Now().Add(time.Second); p.isOpen(); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("still open")
				}
			}
			// A late viewer close must not produce another audit entry.
			p.close("closed")
			got := journal.String()
			want := `portal: network="wifi" ssid="Exemple\n\x1b\xff" opened=` + w.opened.UTC().Format(time.RFC3339Nano) + " duration_ms="
			if strings.Count(got, "\n") != 1 || !strings.Contains(got, want) || !strings.HasSuffix(got, " result="+result+"\n") {
				t.Fatal(got)
			}
		})
	}
}

func TestPortalPolicyRevokesOpenPage(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "destroyed")
	virsh := `#!/bin/sh
case "$4" in
    domstats) printf "Domain: 'osixia-atoll-portal'\n  state.state=%s\n  state.reason=1\n" "$PORTAL_TEST_STATE" ;;
    destroy) touch "$PORTAL_TEST_MARKER" ;;
    *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(virsh), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("PORTAL_TEST_MARKER", marker)

	// A VM libvirt says is off is left alone.
	t.Setenv("PORTAL_TEST_STATE", "5")
	(&portalVM{}).close("closed")
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a stopped portal VM was destroyed")
	}
	t.Setenv("PORTAL_TEST_STATE", "1")

	refused := false
	p := &portalVM{open: true, display: &isletPilotDisplay{enabled: true}, refused: func() bool { return refused }}
	p.closeIfRefused()
	if !p.isOpen() || !p.display.enabled {
		t.Fatal("the allowed page was closed")
	}
	refused = true
	p.closeIfRefused()
	if p.isOpen() || p.display.enabled {
		t.Fatal("the forbidden page stayed open")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the portal VM was not stopped: %v", err)
	}
	if err := p.openPage(context.Background(), "http://example.test/"); err == nil {
		t.Fatal("the forbidden page reopened")
	}
}

// The page refused says who refused it: the administrator, or the
// organisation for a lock of its MDM, never its name (ARCHITECTURE.md 8.2).
func TestPortalRefusalSaysWho(t *testing.T) {
	for by, want := range map[string]string{
		policy.SetByAdministrator: "La page de connexion est interdite par l’administrateur.",
		policy.SetByOrganization:  "La page de connexion est interdite par votre organisation.",
	} {
		p := &portalVM{refused: func() bool { return true }, setBy: func() string { return by }}
		if err := p.openPage(t.Context(), "http://example.org/"); !errors.Is(err, errPortalForbidden) || err.Error() != want {
			t.Fatalf("%s: %v", by, err)
		}
	}
}

// The snapshot is found by its exact name, not inside another one.
func TestHasLine(t *testing.T) {
	if !hasLine([]byte("first\nready\n"), "ready") || !hasLine([]byte(" ready \n"), "ready") {
		t.Fatal("the line was not found")
	}
	if hasLine([]byte("not-ready\nready-old\n"), "ready") || hasLine(nil, "ready") {
		t.Fatal("a line that only contains the value matched")
	}
}

// The address goes to the VM as one line of its variables: only plain HTTP,
// bounded, without a line break that would add a variable.
func TestPortalAddress(t *testing.T) {
	for _, ok := range []string{"http://detectportal.firefox.com/success.txt", "http://a.example/test?x=1"} {
		if _, err := portalAddress(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://a.example/", "file:///etc/passwd", "http://", "http://a.example/\nprofile=x", "http://a.example/\r", "http://a.example/" + strings.Repeat("a", 600)} {
		if _, err := portalAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPortalOpening(t *testing.T) {
	entry, err := portalOpening("42", [][2]string{{"profile", "portal"}, {"start_url", "http://a.example/"}})
	if err != nil || len(entry) != portalVars || !bytes.HasPrefix(entry, []byte("42\nprofile=portal\nstart_url=http://a.example/\n\n")) {
		t.Fatalf("entry %q, %v", entry[:60], err)
	}
	if _, err := portalOpening("1", [][2]string{{"start_url", "a\nb"}}); err == nil {
		t.Fatal("a line break in a value accepted")
	}
}

func TestPortalClosesDuringCheck(t *testing.T) {
	// No real VM or network. Even a blocked check must be canceled
	// when the network reports that the page is no longer needed.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	var detected atomic.Bool
	detected.Store(true)
	checking, done := make(chan struct{}), make(chan struct{})
	p := &portalVM{applied: func() policy.Policy { return policy.Policy{} }, open: true, detected: detected.Load, refused: func() bool { return false }, check: func(ctx context.Context) {
		close(checking)
		<-ctx.Done()
		close(done)
	}}
	p.startWatch()
	p.checkNow()
	select {
	case <-checking:
	case <-time.After(time.Second):
		t.Fatal("no check")
	}
	detected.Store(false)
	p.networkChanged()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("check was not canceled")
	}
	if p.isOpen() || p.watch.Load() != nil {
		t.Fatal("page still open")
	}
	if err := p.openPage(t.Context(), "http://example.org/"); !errors.Is(err, errNoPortal) {
		t.Fatalf("opened after login: %v", err)
	}
}

// A new network rule is not the portal gone: the page stays open until
// the network answers the new configuration, then closes if it has none.
func TestPortalWaitsForNewConfiguration(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	var detected, pending atomic.Bool
	p := &portalVM{applied: func() policy.Policy { return policy.Policy{} }, open: true, detected: detected.Load, pending: pending.Load, refused: func() bool { return false }, check: func(context.Context) {}}
	pending.Store(true)
	p.startWatch()
	p.networkChanged()
	time.Sleep(100 * time.Millisecond)
	if !p.isOpen() {
		t.Fatal("closed before the network answered the new configuration")
	}
	pending.Store(false)
	p.networkChanged()
	for deadline := time.Now().Add(time.Second); p.isOpen(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("still open once the network reported no portal")
		}
	}
}

func TestPortalDeadlineFromOpening(t *testing.T) {
	minutes := 4
	p := &portalVM{applied: func() policy.Policy {
		return policy.Policy{PortalMinutes: &policy.Setting[int]{Value: minutes, Imposed: true}}
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &portalWatch{opened: time.Now().Add(-90 * time.Second), cancel: cancel}
	p.watch.Store(w)
	p.limitOpening()
	defer w.timer.Stop()
	if got := w.deadline.Sub(w.opened); got != 4*time.Minute {
		t.Fatalf("initial duration: %v", got)
	}
	minutes = 10
	p.limitOpening()
	if got := w.deadline.Sub(w.opened); got != 4*time.Minute {
		t.Fatalf("extended current opening: %v", got)
	}
	minutes = 1
	p.limitOpening()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("already expired page not cancelled")
	}
}

// Its console goes through virtlogd, which bounds it: written by QEMU to a
// file, a page that took the VM over would fill the disk.
func TestPortalConsoleBounded(t *testing.T) {
	definition := portalDefinition(1, 1)
	if !strings.Contains(definition, "<serial type='pty'><log file='"+filepath.Join(portalStore, "console.log")+"' append='off'/></serial>") || strings.Contains(definition, "type='file'><source path") || strings.Contains(definition, "<serial type='file'") {
		t.Fatal(definition)
	}
}

// An address the network VM should not have given is told in plain words.
func TestPortalAddressTellsNoTechnicalError(t *testing.T) {
	p := &portalVM{display: &isletPilotDisplay{enabled: true}, detected: func() bool { return true }, refused: func() bool { return false }}
	if err := p.openPage(t.Context(), "file:///etc/passwd"); err == nil || err.Error() != "La page de connexion n’a pas pu s’ouvrir." {
		t.Fatalf("address: %v", err)
	}
}

// The VM starts the kernel and the initramfs of its image, by the arguments
// of the system VMs; the disk of the image is read-only and out of the
// snapshot, which goes on the one disk the VM may write.
func TestPortalStartsItsImage(t *testing.T) {
	definition := portalDefinition(1, 1)
	var d struct {
		Kernel  string `xml:"os>kernel"`
		Initrd  string `xml:"os>initrd"`
		Cmdline string `xml:"os>cmdline"`
		Disks   []struct {
			Snapshot string `xml:"snapshot,attr"`
			Driver   struct {
				Type string `xml:"type,attr"`
			} `xml:"driver"`
			Source struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
			ReadOnly *struct{} `xml:"readonly"`
			Serial   string    `xml:"serial"`
		} `xml:"devices>disk"`
		USB []struct {
			Type  string `xml:"type,attr"`
			Model string `xml:"model,attr"`
		} `xml:"devices>controller"`
		Balloon struct {
			Model string `xml:"model,attr"`
		} `xml:"devices>memballoon"`
	}
	if err := xml.Unmarshal([]byte(definition), &d); err != nil {
		t.Fatal(err)
	}
	if d.Kernel != "/run/osixia-atoll/vm/portalvm/vmlinuz" || d.Initrd != "/run/osixia-atoll/vm/portalvm/initramfs.cpio" || d.Cmdline != sysvm.KernelArgs {
		t.Errorf("start: %+v", d)
	}
	if len(d.Disks) != 2 {
		t.Fatalf("disks: %+v", d.Disks)
	}
	system, state := d.Disks[0], d.Disks[1]
	if system.ReadOnly == nil || system.Snapshot != "no" || system.Driver.Type != "raw" || system.Serial != "atoll-system" || system.Source.File != "/run/osixia-atoll/vm/portalvm/system.erofs" {
		t.Errorf("system: %+v", system)
	}
	if state.ReadOnly != nil || state.Snapshot != "internal" || state.Driver.Type != "qcow2" || state.Source.File != "/var/lib/osixia-atoll/portal/state.qcow2" {
		t.Errorf("state: %+v", state)
	}
	if len(d.USB) != 1 || d.USB[0].Type != "usb" || d.USB[0].Model != "none" || d.Balloon.Model != "none" || strings.Contains(definition, "<channel") {
		t.Error(definition)
	}
}

func TestPortalPagesRefused(t *testing.T) {
	blocked := policy.Policy{PortalPages: &policy.Setting[policy.Permission]{Imposed: true}}
	for _, tc := range []struct {
		open  bool
		rules policy.Policy
		want  bool
	}{{true, policy.Policy{}, false}, {true, blocked, true}, {false, policy.Policy{}, true}, {false, blocked, true}} {
		if got := portalPagesRefused(func() bool { return tc.open }, func() policy.Policy { return tc.rules })(); got != tc.want {
			t.Errorf("space open %v, imposed %v: refused %v", tc.open, tc.rules.PortalPages != nil, got)
		}
	}
}
