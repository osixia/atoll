package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

// An opening is read strictly: what it gives chooses the restrictions of the
// browser and becomes one of its arguments.
func TestParseOpening(t *testing.T) {
	pad := strings.Repeat("\n", 100)
	for name, c := range map[string]struct {
		entry string
		want  opening
	}{
		"portal":          {"12\nprofile=portal\nstart_url=http://portal.example.org/?a=b" + pad, opening{"12", profilePortal, "http://portal.example.org/?a=b"}},
		"creation":        {"12\nprofile=creation\nstart_url=https://www.example.org/" + pad, opening{"12", profileCreation, "https://www.example.org/"}},
		"snapshot":        {"12\nprofile=portal" + pad, opening{"12", profilePortal, ""}},
		"unknown profile": {"12\nprofile=other" + pad, opening{"12", profilePortal, ""}},
		"no profile":      {"12" + pad, opening{"12", profilePortal, ""}},
		"unknown name":    {"12\nother=1\nstart_url=http://example.org" + pad, opening{"12", profilePortal, "http://example.org"}},
		"option":          {"12\nstart_url=--profile" + pad, opening{"12", profilePortal, ""}},
		"file":            {"12\nstart_url=file:///etc/passwd" + pad, opening{"12", profilePortal, ""}},
		"no host":         {"12\nstart_url=http:///x" + pad, opening{"12", profilePortal, ""}},
		"after the end":   {"12\n\nprofile=creation" + pad, opening{"12", profilePortal, ""}},
	} {
		if got, err := parseOpening([]byte(c.entry)); err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, bad := range map[string]string{"empty": "", "lines alone": pad, "no number": "profile=portal\n", "too long": "12\n" + strings.Repeat("\n", varsSize)} {
		if got, err := parseOpening([]byte(bad)); err == nil {
			t.Errorf("%s accepted: %+v", name, got)
		}
	}
}

// Each period reads the number of the opening, not the whole entry.
func TestOpeningStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vars")
	write(t, path, "42\nprofile=portal\n"+strings.Repeat("\n", varsSize))
	b, err := openingStart(path)
	if err != nil || len(b) != numberSize+1 || !strings.HasPrefix(string(b), "42\n") {
		t.Fatalf("%q %v", b, err)
	}
	write(t, path, "42\n")
	if b, err := openingStart(path); err != nil || string(b) != "42\n" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := openingStart(path + "-missing"); err == nil {
		t.Fatal("no entry accepted")
	}
}

// Both profiles have their policies, which Firefox would pass over whole if
// they were not valid.
func TestPolicies(t *testing.T) {
	for _, profile := range []string{profilePortal, profileCreation} {
		var p struct{ Policies map[string]any }
		if err := json.Unmarshal(policies[profile], &p); err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		if p.Policies["PasswordManagerEnabled"] != false || p.Policies["ExtensionSettings"] == nil {
			t.Errorf("%s: %v", profile, p.Policies)
		}
		// All the extensions are refused, but the one that is its French.
		if e, _ := json.Marshal(p.Policies["ExtensionSettings"]); string(e) != `{"*":{"installation_mode":"blocked"},"langpack-fr@firefox-esr.mozilla.org":{"installation_mode":"allowed"}}` {
			t.Errorf("%s: extensions %s", profile, e)
		}
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Only the screen, the keyboard and the pointer of the VM are given to
// libinput.
func TestDescribeDevices(t *testing.T) {
	sys, data := t.TempDir(), filepath.Join(t.TempDir(), "data")
	write(t, filepath.Join(sys, "class/drm/card0/dev"), "226:0\n")
	write(t, filepath.Join(sys, "class/drm/card0-Virtual-1/status"), "connected\n")
	for i, name := range []string{"Power Button", "QEMU Virtio Keyboard", "QEMU Virtio Tablet"} {
		event := filepath.Join(sys, "class/input", "event"+string(rune('0'+i)))
		write(t, filepath.Join(event, "device/name"), name+"\n")
		write(t, filepath.Join(event, "dev"), "13:6"+string(rune('4'+i))+"\n")
	}
	if err := describeDevices(sys, data); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"c226:0": "I:1\n",
		"c13:65": "I:1\nE:ID_INPUT=1\nE:ID_INPUT_KEY=1\nE:ID_INPUT_KEYBOARD=1\n",
		"c13:66": "I:1\nE:ID_INPUT=1\nE:ID_INPUT_MOUSE=1\n",
	}
	entries, _ := os.ReadDir(data)
	if len(entries) != len(want) {
		t.Errorf("%d devices", len(entries))
	}
	for name, text := range want {
		if b, _ := os.ReadFile(filepath.Join(data, name)); string(b) != text {
			t.Errorf("%s: %q", name, b)
		}
	}
	if err := os.RemoveAll(filepath.Join(sys, "class/input/event2")); err != nil {
		t.Fatal(err)
	}
	if err := describeDevices(sys, data); err == nil {
		t.Error("no pointer accepted")
	}
}

func ack(t *testing.T, modifiers ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	t.Helper()
	m, err := dhcpv4.New(modifiers...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestReadLease(t *testing.T) {
	address := dhcpv4.WithYourIP(net.IPv4(10, 0, 0, 2))
	mask := dhcpv4.WithNetmask(net.CIDRMask(30, 32))
	router := dhcpv4.WithRouter(net.IPv4(10, 0, 0, 1))
	l, err := readLease(ack(t, address, mask, router, dhcpv4.WithLeaseTime(3600)))
	if err != nil || l.address != netip.MustParsePrefix("10.0.0.2/30") || l.gateway != netip.MustParseAddr("10.0.0.1") || l.renew != 30*time.Minute {
		t.Fatalf("%+v, %v", l, err)
	}
	if text := resolvText(l); text != "nameserver 10.0.0.1\n" {
		t.Errorf("without DNS: %q", text)
	}
	four := dhcpv4.WithDNS(net.IPv4(192, 0, 2, 1), net.IPv4zero, net.IPv4(192, 0, 2, 2), net.IPv4(192, 0, 2, 3), net.IPv4(192, 0, 2, 4))
	l, err = readLease(ack(t, address, mask, router, four, dhcpv4.WithLeaseTime(1)))
	if err != nil || resolvText(l) != "nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n" || l.renew != renewMin {
		t.Errorf("%+v, %v", l, err)
	}
	for name, bad := range map[string]*dhcpv4.DHCPv4{
		"no address":       ack(t, mask, router),
		"loopback":         ack(t, dhcpv4.WithYourIP(net.IPv4(127, 0, 0, 1)), mask, router),
		"no mask":          ack(t, address, router),
		"no gateway":       ack(t, address, mask),
		"gateway not here": ack(t, address, mask, dhcpv4.WithRouter(net.IPv4(192, 0, 2, 1))),
	} {
		if l, err := readLease(bad); err == nil {
			t.Errorf("%s accepted: %+v", name, l)
		}
	}
}

func TestReady(t *testing.T) {
	proc := t.TempDir()
	write(t, filepath.Join(proc, "stat"), "cpu  10 0 20 60 10 0 0 0 0 0\ncpu0 1 1 1 1 1 1 1 1\n")
	total, idle, err := processors(proc)
	if err != nil || total != 100 || idle != 60 {
		t.Fatalf("%d %d %v", total, idle, err)
	}
	if b := busy(total, idle); b != 40 {
		t.Errorf("busy %d", b)
	}
	if busy(0, 0) != 0 || busy(1, 2) != 0 {
		t.Error("impossible times")
	}
	write(t, filepath.Join(proc, "10/comm"), "cage\n")
	if browserRuns(proc) {
		t.Error("cage taken for the browser")
	}
	write(t, filepath.Join(proc, "11/comm"), "firefox-esr\n")
	if !browserRuns(proc) {
		t.Error("browser not seen")
	}
}

// A download is taken once whole: neither the file Firefox writes, nor an
// empty one, nor what is not a file.
func TestWaitDownload(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.iso"), "")
	write(t, filepath.Join(dir, "b.iso"), "begin")
	write(t, filepath.Join(dir, "b.iso.part"), "begin")
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "c.iso")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if name, _ := waitDownload(ctx, dir, time.Millisecond, time.Millisecond); name != "" {
		t.Fatalf("%s taken", name)
	}
	if err := os.Remove(filepath.Join(dir, "b.iso.part")); err != nil {
		t.Fatal(err)
	}
	if name, size := waitDownload(context.Background(), dir, time.Millisecond, time.Millisecond); name != "b.iso" || size != 5 {
		t.Errorf("%s, %d", name, size)
	}
}

func TestCopyFile(t *testing.T) {
	dir := t.TempDir()
	text := strings.Repeat("0123456789", 1000)
	write(t, filepath.Join(dir, "file"), text)
	disk, err := os.Create(filepath.Join(dir, "disk"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := copyFile(disk, filepath.Join(dir, "file"), int64(len(text))); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(disk.Name()); string(b) != text {
		t.Error("copy differs")
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(disk, filepath.Join(dir, "link"), 1); err == nil {
		t.Error("link followed")
	}
}

func TestHeader(t *testing.T) {
	if got := plainName("système d’été 1.iso"); got != "syst-me-d--t--1.iso" {
		t.Errorf("name %q", got)
	}
	if got := plainName(strings.Repeat("a", 200) + "/../x\n.iso"); len(got) != 96 || !strings.HasSuffix(got, "-..-x-.iso") {
		t.Errorf("name %q", got)
	}
	b := headerBlock([]string{"size=5", "name=b.iso"})
	if len(b) != headerSize || !strings.HasPrefix(string(b), "osixia-atoll-file 1\nsize=5\nname=b.iso\n\x00") {
		t.Errorf("header %q", b[:60])
	}
}
