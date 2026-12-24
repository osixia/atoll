package btvm

import (
	"log"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// journal keeps what the log package writes.
type journal struct {
	mu  sync.Mutex
	out strings.Builder
}

func (j *journal) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.out.Write(b)
}

// devices are the audit lines of the devices.
func (j *journal) devices() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var lines []string
	for l := range strings.SplitSeq(j.out.String(), "\n") {
		if strings.HasPrefix(l, "device ") {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

func journalOf(t *testing.T) *journal {
	t.Helper()
	mdmjournal.FlushRepeated()
	j := &journal{}
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(j)
	log.SetFlags(0)
	t.Cleanup(func() { mdmjournal.FlushRepeated(); log.SetOutput(writer); log.SetFlags(flags) })
	return j
}

// A device the rules refuse that keeps connecting is disconnected each
// time, and written once then counted, without its address nor its name; a
// device they admit writes nothing.
func TestRefusedConnectionAudit(t *testing.T) {
	const phone, headset = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"
	j := journalOf(t)
	host, vm := net.Pipe()
	defer host.Close()
	defer vm.Close()
	s := &btvmv1.Status{Ready: true, Adapter: true, Devices: []*btvmv1.Device{
		{Address: phone, Name: "Portable de Lucie", Icon: "phone", Paired: true, Connected: true},
		{Address: headset, Name: "Casque", Icon: "audio-headset", Paired: true, Connected: true}}}
	m := &Manager{Refuse: func(_, icon string) bool { return icon == "phone" }, conn: host, status: s, waiting: map[uint64]chan btvmv1.Error{}}
	for range 3 {
		m.refuseConnected(s)
		vm.SetReadDeadline(time.Now().Add(3 * time.Second))
		var msg btvmv1.HostMessage
		if err := frame.Read(vm, &msg, MaxFrame, nil); err != nil {
			t.Fatal(err)
		}
		if msg.GetCommand().GetDisconnect() != phone {
			t.Fatalf("%v", &msg)
		}
		// Told again while it is being disconnected: the same refusal.
		m.refuseConnected(s)
		m.result(&btvmv1.Result{Id: msg.GetCommand().Id})
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
			m.mu.Lock()
			ended := !m.refusing[phone]
			m.mu.Unlock()
			if ended {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the disconnection did not end")
			}
		}
	}
	const line = `device bus=bluetooth kind=phone target="computer" decision=refused reason=rules`
	if got := j.devices(); got != line {
		t.Fatalf("%q", got)
	}
	mdmjournal.FlushRepeated()
	if got := j.devices(); got != line+"\n"+line+" repeated=2" {
		t.Fatalf("%q", got)
	}
}

// A keyboard accepted by its code is a decision of the person, written once.
func TestKeyboardCodeAudit(t *testing.T) {
	const kbd = "AA:BB:CC:DD:EE:01"
	j := journalOf(t)
	m := &Manager{Store: Store{Path: filepath.Join(t.TempDir(), "bluetooth.pb")}}
	t.Cleanup(m.saving.Wait)
	m.load()
	m.status = &btvmv1.Status{Devices: []*btvmv1.Device{{Address: kbd, Icon: "input-keyboard", Paired: true, Connected: true}}}
	if err := m.input(inputDevice(1, kbd, usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
		t.Fatal(err)
	}
	_, code, _, _ := m.Input(kbd)
	if got := j.devices(); got != "" {
		t.Fatalf("waiting: %q", got)
	}
	if err := m.input(inputEvents(1, digits(code)...)); err != nil {
		t.Fatal(err)
	}
	if got := j.devices(); got != `device bus=bluetooth kind=keyboard target="computer" decision=used reason=person` {
		t.Fatalf("%q", got)
	}
}
