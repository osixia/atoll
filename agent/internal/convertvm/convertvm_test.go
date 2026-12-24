package convertvm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/osixia/atoll/agent/internal/convertrender"
	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/frame"
)

// The VM has no network card and no display: only its kernel, its
// initramfs, the disk of LibreOffice, read-only, and the port of
// osixia-atoll-agent.
func TestDomainXML(t *testing.T) {
	x := DomainXML(NamePrefix+"01", "/k", "/i", "/o&", sysvm.ConvertAccount(0))
	if strings.Count(x, "<disk") != 1 || !strings.Contains(x, "<source file='/o&amp;'/>\n      <target dev='vda' bus='virtio'/>\n      <readonly/>") {
		t.Errorf("disk of LibreOffice:\n%s", x)
	}
	for _, absent := range []string{"<interface", "<graphics", "<video", "<filesystem", "<hostdev", "<console", "<sound", "<input", "<smartcard", "<redirdev"} {
		if strings.Contains(x, absent) {
			t.Errorf("%s in the definition", absent)
		}
	}
	for _, present := range []string{"<serial type='null'/>", "name='" + convertrender.Port + "'", "<on_crash>destroy</on_crash>", "<on_reboot>destroy</on_reboot>"} {
		if !strings.Contains(x, present) {
			t.Errorf("%s missing", present)
		}
	}
}

// fakeLibvirt is libvirt: the domains running, their channel.
type fakeLibvirt struct {
	mu        sync.Mutex
	running   []string
	created   []string
	destroyed []string
	path      string
}

func (f *fakeLibvirt) virsh(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch args[0] {
	case "create":
		name := strings.SplitN(strings.SplitN(string(stdin), "<name>", 2)[1], "</name>", 2)[0]
		f.running, f.created = append(f.running, name), append(f.created, name)
	case "dumpxml":
		return fmt.Appendf(nil, "<domain><devices><channel type='unix'><source mode='bind' path='%s'/><target type='virtio' name='%s'/></channel></devices></domain>", f.path, convertrender.Port), nil
	case "list":
		return []byte(strings.Join(f.running, "\n")), nil
	case "destroy":
		f.running = slices.DeleteFunc(f.running, func(n string) bool { return n == args[1] })
		f.destroyed = append(f.destroyed, args[1])
	}
	return nil, nil
}

func image(t *testing.T) string {
	dir := t.TempDir()
	var sums []string
	for _, name := range []string{"vmlinuz", "initramfs.cpio"} {
		_ = os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600)
		s := sha256.Sum256([]byte(name))
		sums = append(sums, hex.EncodeToString(s[:])+"  "+name)
	}
	_ = os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, OfficeImage), []byte("erofs"), 0o600)
	return dir
}

// vm answers the dial as the VM would, with hello as its first message.
func vm(t *testing.T, hello *convertvmv1.VmMessage) func(context.Context, string) (net.Conn, error) {
	return func(context.Context, string) (net.Conn, error) {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			return nil, err
		}
		mine, theirs := os.NewFile(uintptr(fds[0]), "host"), os.NewFile(uintptr(fds[1]), "vm")
		defer mine.Close()
		c, err := net.FileConn(mine)
		if err != nil {
			return nil, err
		}
		go func() {
			defer theirs.Close()
			if hello != nil {
				_ = frame.Write(theirs, hello, convertrender.MaxFrame)
			}
		}()
		return c, nil
	}
}

func TestStart(t *testing.T) {
	good := &convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Hello{Hello: &convertvmv1.Hello{Kernel: "7.3.9+deb14-amd64"}}}
	lv := &fakeLibvirt{path: "/run/channel"}
	m := &Manager{Dir: image(t), Prepare: func(context.Context, sysvm.Account) error { return nil }, Virsh: lv.virsh, Dial: vm(t, good)}
	if !m.Available() {
		t.Fatal("image not available")
	}
	v, err := m.Start(t.Context())
	if err != nil || !strings.HasPrefix(v.Name, NamePrefix) {
		t.Fatal(v, err)
	}
	v.Stop()
	if len(lv.running) != 0 || len(lv.destroyed) != 1 {
		t.Fatalf("running %v, destroyed %v", lv.running, lv.destroyed)
	}
}

// A VM that does not start as it should is destroyed: no or a wrong hello,
// its port missing, an image changed.
func TestStartFailedDestroysTheVM(t *testing.T) {
	for name, hello := range map[string]*convertvmv1.VmMessage{
		"silent":       nil,
		"wrong hello":  {Body: &convertvmv1.VmMessage_Pages{Pages: &convertvmv1.Pages{Count: 1}}},
		"wrong kernel": {Body: &convertvmv1.VmMessage_Hello{Hello: &convertvmv1.Hello{Kernel: "7.3\n injected"}}},
	} {
		t.Run(name, func(t *testing.T) {
			lv := &fakeLibvirt{path: "/run/channel"}
			m := &Manager{Dir: image(t), Prepare: func(context.Context, sysvm.Account) error { return nil }, Virsh: lv.virsh, Dial: vm(t, hello)}
			if _, err := m.Start(t.Context()); err == nil {
				t.Fatal("started")
			}
			if len(lv.created) != 1 || len(lv.running) != 0 {
				t.Fatalf("created %v, running %v", lv.created, lv.running)
			}
		})
	}
	t.Run("no port", func(t *testing.T) {
		lv := &fakeLibvirt{path: "/run/channel"}
		ctx, cancel := context.WithCancel(t.Context())
		m := &Manager{Dir: image(t), Prepare: func(context.Context, sysvm.Account) error { return nil }, Virsh: lv.virsh, Dial: func(context.Context, string) (net.Conn, error) {
			cancel()
			return nil, errors.New("no port")
		}}
		if _, err := m.Start(ctx); err == nil {
			t.Fatal("started")
		}
		if len(lv.created) != 1 || len(lv.running) != 0 {
			t.Fatalf("created %v, running %v", lv.created, lv.running)
		}
	})
	t.Run("image changed", func(t *testing.T) {
		lv := &fakeLibvirt{}
		dir := image(t)
		_ = os.WriteFile(filepath.Join(dir, "initramfs.cpio"), []byte("other"), 0o600)
		m := &Manager{Dir: dir, Virsh: lv.virsh}
		if _, err := m.Start(t.Context()); err == nil || len(lv.created) != 0 {
			t.Fatal("started from a changed image", err)
		}
	})
}

// Without the disk of LibreOffice, the image is not there: a send to an
// islet that imposes « Rendre sûr » is refused, never made as it is.
func TestAvailableNeedsLibreOffice(t *testing.T) {
	dir := image(t)
	if err := os.Remove(filepath.Join(dir, OfficeImage)); err != nil {
		t.Fatal(err)
	}
	if (&Manager{Dir: dir}).Available() {
		t.Fatal("available without LibreOffice")
	}
}

// At the start of osixia-atoll-agent, the conversion VMs left by a stop
// are destroyed, the other domains left alone.
func TestCleanup(t *testing.T) {
	lv := &fakeLibvirt{running: []string{NamePrefix + "aa", "osixia-atoll-netvm", NamePrefix + "bb"}}
	if err := (&Manager{Virsh: lv.virsh}).Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(lv.running, []string{"osixia-atoll-netvm"}) {
		t.Fatalf("running %v", lv.running)
	}
}

// Conversions at once never share an account. One whose stop libvirt does
// not confirm keeps its own, and nothing starts while a VM of a previous
// agent may still run under one.
func TestAccounts(t *testing.T) {
	good := &convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Hello{Hello: &convertvmv1.Hello{Kernel: "7.3.9+deb14-amd64"}}}
	lv := &fakeLibvirt{path: "/run/channel"}
	var given []sysvm.Account
	refuse := errors.New("libvirt does not answer")
	var listed error = refuse
	m := &Manager{Dir: image(t), Dial: vm(t, good),
		Prepare: func(_ context.Context, a sysvm.Account) error { given = append(given, a); return nil },
		Virsh: func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			if args[0] == "list" && listed != nil {
				return nil, listed
			}
			return lv.virsh(ctx, stdin, args...)
		}}
	if _, err := m.Start(t.Context()); !errors.Is(err, refuse) || len(lv.created) != 0 {
		t.Fatalf("started beside VMs unknown: %v", err)
	}
	listed = nil
	first, err := m.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(given) != 2 || given[0] == given[1] {
		t.Fatalf("accounts %v", given)
	}
	first.Stop()
	first.Stop() // Twice: the account is given back once.
	third, err := m.Start(t.Context())
	if err != nil || given[2] != given[0] {
		t.Fatalf("account not given again once its VM stopped: %v, %v", given, err)
	}
	first.free()
	if fourth, err := m.Start(t.Context()); err != nil || given[3] == given[2] || given[3] == given[1] {
		t.Fatalf("account of a running VM given again: %v, %v", given, err)
	} else {
		fourth.Stop()
	}
	second.Stop()
	third.Stop()
	for slot := range m.used {
		m.used[slot] = true
	}
	if _, err := m.Start(t.Context()); err == nil {
		t.Fatal("started without an account left")
	}
}

func TestStopUnconfirmedKeepsTheAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Manager{Virsh: func(context.Context, []byte, ...string) ([]byte, error) { return nil, errors.New("offline") }}
		slot, _ := m.take()
		(&VM{Name: NamePrefix + "01", m: m, slot: slot}).Stop()
		if again, err := m.take(); err != nil || again == slot {
			t.Fatalf("account %d given again (%d): %v", slot, again, err)
		}
	})
}
