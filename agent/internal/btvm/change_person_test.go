package btvm

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/frame"
)

const (
	testKeyboard = "AA:BB:CC:DD:EE:01"
	headsetA     = "AA:BB:CC:DD:EE:02"
	headsetB     = "AA:BB:CC:DD:EE:03"
)

func stored(address, info string) *btvmv1.Stored {
	return &btvmv1.Stored{Address: address, Info: []byte(info)}
}

func testKeys(stored ...*btvmv1.Stored) *btvmv1.Keys {
	return &btvmv1.Keys{Address: "AA:BB:CC:DD:EE:00", Stored: stored}
}

// spaceWith is a space whose person paired the devices given.
func spaceWith(t *testing.T, devices ...*btvmv1.Stored) personaldir.Files {
	t.Helper()
	files := testSpace(t)
	b, err := proto.Marshal(&btvmv1.Kept{Keys: testKeys(devices...)})
	if err != nil {
		t.Fatal(err)
	}
	if err := files.Write(personalFile, b); err != nil {
		t.Fatal(err)
	}
	return files
}

func addresses(k *btvmv1.Keys) []string {
	var list []string
	for _, s := range k.GetStored() {
		list = append(list, s.Address)
	}
	return list
}

func keptIn(files personaldir.Files) []string { return addresses(readPersonal(files).GetKeys()) }

// bluetoothVMs answers for libvirt and, on the port, for the agent of the
// VM: each start is empty, takes the keys of the first Setup, before its
// adapter comes, and tells those it has at each one.
type bluetoothVMs struct {
	path   string
	mu     sync.Mutex
	starts int
	has    []string
	told   int
	conn   net.Conn
}

func (v *bluetoothVMs) virsh(_ context.Context, _ []byte, args ...string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch args[0] {
	case "create":
		v.starts++
		v.has, v.told = nil, 0
	case "destroy":
		if v.conn != nil {
			v.conn.Close()
		}
	case "dumpxml":
		return fmt.Appendf(nil, `<domain><devices><channel><source path="%s"/><target name="%s"/></channel><vsock><cid address="4000000000"/></vsock></devices></domain>`, v.path, Port), nil
	}
	return nil, nil
}

func (v *bluetoothVMs) serve(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		v.mu.Lock()
		v.conn = conn
		v.mu.Unlock()
		if frame.Write(conn, hello("7.0"), MaxFrame) != nil {
			continue
		}
		var keys *btvmv1.Keys
		for {
			var msg btvmv1.HostMessage
			if frame.Read(conn, &msg, MaxFrame, nil) != nil {
				break
			}
			s := msg.GetSetup()
			if s == nil {
				continue
			}
			if keys == nil {
				keys = &btvmv1.Keys{Address: "AA:BB:CC:DD:EE:00", Stored: s.Stored}
			}
			_ = frame.Write(conn, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Status{Status: &btvmv1.Status{Ready: true, Setup: s.Generation}}}, MaxFrame)
			_ = frame.Write(conn, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Keys{Keys: keys}}, MaxFrame)
			// Read once the keys were taken.
			_ = frame.Write(conn, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Status{Status: &btvmv1.Status{Ready: true, Setup: s.Generation}}}, MaxFrame)
			v.mu.Lock()
			v.has = addresses(keys)
			v.told++
			v.mu.Unlock()
		}
	}
}

// The part of the person is applied to the running VM when their space
// opens, leaves it when it closes, and never goes to the next person; a
// change of person without devices leaves the VM, and the keyboard in use,
// alone.
func TestSpaceChangesWhileVMRuns(t *testing.T) {
	dir := t.TempDir()
	var sums string
	for _, name := range []string{"vmlinuz", "initramfs.cpio"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(name)), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o600); err != nil {
		t.Fatal(err)
	}
	vms := &bluetoothVMs{path: filepath.Join(dir, "s")}
	l, err := net.Listen("unix", vms.path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go vms.serve(l)
	m := &Manager{Config: Config{Name: "test", Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")},
		Store: Store{Path: filepath.Join(dir, "bluetooth.pb")}, Virsh: vms.virsh,
		Prepare: func(context.Context, sysvm.Account) error { return nil }}
	if err := m.Store.save(&btvmv1.Kept{Keys: testKeys(stored(testKeyboard, keyboardInfo))}); err != nil {
		t.Fatal(err)
	}
	m.SetAdapter(true)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	// The VM started n times and has the devices given, told to the host.
	settled := func(step string, starts int, want ...string) {
		t.Helper()
		var has []string
		n := 0
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			vms.mu.Lock()
			has, n = vms.has, vms.starts
			told := vms.told > 0
			vms.mu.Unlock()
			if told && n == starts && slices.Equal(has, want) && m.State().Status != nil {
				time.Sleep(50 * time.Millisecond)
				return
			}
		}
		t.Fatalf("%s: started %d times with %v, want %d with %v", step, n, has, starts, want)
	}
	a, b := spaceWith(t, stored(headsetA, headsetInfo)), spaceWith(t, stored(headsetB, headsetInfo))
	kept := func(step string) {
		t.Helper()
		if got := keptIn(a); !slices.Equal(got, []string{headsetA}) {
			t.Fatalf("%s: kept for the first person: %v", step, got)
		}
		if got := keptIn(b); !slices.Equal(got, []string{headsetB}) {
			t.Fatalf("%s: kept for the second person: %v", step, got)
		}
	}
	settled("before the opening", 1, testKeyboard)
	m.Reload(a)
	settled("first person", 2, testKeyboard, headsetA)
	kept("first person")
	m.Reload(a) // Read again, unchanged.
	settled("read again", 2, testKeyboard, headsetA)
	m.Reload(personaldir.Closed{})
	settled("closed", 3, testKeyboard)
	m.Reload(b)
	settled("second person", 4, testKeyboard, headsetB)
	kept("second person")
	m.Reload(a)
	settled("from one to the other", 5, testKeyboard, headsetA)
	kept("from one to the other")
	m.Reload(personaldir.Closed{})
	settled("closed again", 6, testKeyboard)
	none := spaceWith(t)
	m.Reload(none)
	m.Reload(personaldir.Closed{})
	settled("person without devices", 6, testKeyboard)
}

// A VM that does not stop, or lies, says nothing of a person to the next.
func TestPreviousPersonNeverWrittenToNext(t *testing.T) {
	host, vm := net.Pipe()
	defer host.Close()
	defer vm.Close()
	ready := func() *btvmv1.Status { return &btvmv1.Status{Ready: true, Adapter: true} }
	open := func(t *testing.T, files personaldir.Files) *Manager {
		m := &Manager{Store: Store{Path: filepath.Join(t.TempDir(), "bluetooth.pb")}}
		m.Reload(files)
		m.conn, m.status = host, ready()
		return m
	}
	t.Run("late answer", func(t *testing.T) {
		a, b := spaceWith(t), spaceWith(t, stored(headsetB, headsetInfo))
		m := open(t, a)
		of := testKeys(stored(headsetA, headsetInfo))
		m.keep(of)
		if got := keptIn(a); !slices.Equal(got, []string{headsetA}) {
			t.Fatalf("kept: %v", got)
		}
		m.Reload(personaldir.Closed{})
		m.keep(of)
		m.Reload(b)
		m.keep(of)
		if got := keptIn(b); !slices.Equal(got, []string{headsetB}) {
			t.Fatalf("written to the next person: %v", got)
		}
		if m.State().Status != nil {
			t.Fatal("state of the previous person still shown")
		}
	})
	t.Run("device paired and hidden", func(t *testing.T) {
		m := open(t, spaceWith(t))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		go func() {
			var msg btvmv1.HostMessage
			_ = frame.Read(vm, &msg, MaxFrame, nil)
		}()
		_, _ = m.Command(ctx, &btvmv1.Command{Action: &btvmv1.Command_Pair{Pair: headsetA}})
		b := spaceWith(t)
		m.Reload(personaldir.Closed{})
		m.Reload(b)
		m.keep(testKeys(stored(headsetA, headsetInfo)))
		if got := keptIn(b); len(got) != 0 {
			t.Fatalf("written to the next person: %v", got)
		}
	})
	// What was to keep when the space changed goes to the space it was for.
	t.Run("late save", func(t *testing.T) {
		a, b := spaceWith(t, stored(headsetA, headsetInfo)), spaceWith(t, stored(headsetB, headsetInfo))
		m := open(t, a)
		kept, store := m.kept(), m.Store
		m.Reload(b)
		if err := store.save(kept); err != nil {
			t.Fatal(err)
		}
		if got := keptIn(b); !slices.Equal(got, []string{headsetB}) {
			t.Fatalf("written to the next person: %v", got)
		}
	})
}
