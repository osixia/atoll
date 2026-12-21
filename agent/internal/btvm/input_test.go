package btvm

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type fakeReplay struct{ events *int }

func (f fakeReplay) Replay(e []*usbvmv1.InputEvent) error { *f.events += len(e); return nil }
func (f fakeReplay) Close()                               {}

func inputDevice(id uint32, address string, kind usbvmv1.InputKind) *usbvmv1.InputMessage {
	return &usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Device{Device: &usbvmv1.InputDevice{Id: id, BusId: address, Kind: kind}}}
}

func inputEvents(id uint32, e ...*usbvmv1.InputEvent) *usbvmv1.InputMessage {
	return &usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Events{Events: &usbvmv1.InputEvents{Id: id, Events: e}}}
}

func digits(code string) []*usbvmv1.InputEvent {
	keys := map[rune]uint32{'1': 2, '2': 3, '3': 4, '4': 5, '5': 6, '6': 7, '7': 8, '8': 9, '9': 10, '0': 11}
	var e []*usbvmv1.InputEvent
	for _, d := range code {
		e = append(e, &usbvmv1.InputEvent{Type: 1, Code: keys[d], Value: 1})
	}
	return e
}

func TestBluetoothKeyboardWaitsForItsCode(t *testing.T) {
	const kbd, mouse, stranger = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"
	replayed := 0
	m := &Manager{Store: Store{Path: filepath.Join(t.TempDir(), "bluetooth.pb")}}
	// The states kept in the background end before the folder goes.
	t.Cleanup(m.saving.Wait)
	m.load()
	m.newInput = func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (usbvm.Replayer, error) {
		return fakeReplay{&replayed}, nil
	}
	m.status = &btvmv1.Status{Devices: []*btvmv1.Device{{Address: kbd, Paired: true, Connected: true}, {Address: mouse, Paired: true}, {Address: stranger}}}
	key := &usbvmv1.InputEvent{Type: 1, Code: 30, Value: 1}
	for _, msg := range []*usbvmv1.InputMessage{
		inputDevice(1, kbd, usbvmv1.InputKind_INPUT_KIND_KEYBOARD),
		inputDevice(2, mouse, usbvmv1.InputKind_INPUT_KIND_MOUSE),
		inputDevice(3, stranger, usbvmv1.InputKind_INPUT_KIND_KEYBOARD),
		inputEvents(1, key), inputEvents(3, key),
	} {
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	if replayed != 0 || m.KeyboardAvailable() {
		t.Fatal("a waiting or unpaired keyboard typed")
	}
	state, code, _, _ := m.Input(kbd)
	if state != agentv1.InputState_INPUT_STATE_WAITING || len(code) != 6 {
		t.Fatalf("keyboard %v %q", state, code)
	}
	if s, _, _, _ := m.Input(stranger); s != agentv1.InputState_INPUT_STATE_UNSPECIFIED {
		t.Fatalf("unpaired device %v", s)
	}
	// The mouse alone passes.
	if err := m.input(inputEvents(2, &usbvmv1.InputEvent{Type: 2, Code: 0, Value: 3})); err != nil || replayed != 1 {
		t.Fatalf("mouse: %v %d", err, replayed)
	}
	// Its code typed on it, it is accepted, kept, and types.
	if err := m.input(inputEvents(1, digits(code)...)); err != nil {
		t.Fatal(err)
	}
	if s, _, _, _ := m.Input(kbd); s != agentv1.InputState_INPUT_STATE_ACCEPTED {
		t.Fatalf("after its code: %v", s)
	}
	if !m.KeyboardAvailable() {
		t.Fatal("connected keyboard unavailable")
	}
	m.status.Devices[0].Connected = false
	if m.KeyboardAvailable() {
		t.Fatal("disconnected keyboard available")
	}
	m.status.Devices[0].Connected = true
	if err := m.input(inputEvents(1, key)); err != nil || replayed != 2 {
		t.Fatalf("accepted keyboard: %v %d", err, replayed)
	}
	if kept := m.kept(); len(kept.AcceptedKeyboards) != 1 || kept.AcceptedKeyboards[0] != kbd {
		t.Fatalf("not kept: %v", kept.AcceptedKeyboards)
	}
	// Refused, it types nothing.
	if err := m.AnswerKeyboard(kbd, false); err != nil {
		t.Fatal(err)
	}
	if err := m.input(inputEvents(1, key)); err != nil || replayed != 2 {
		t.Fatalf("refused keyboard typed: %d", replayed)
	}
	if err := m.input(inputDevice(4, "not an address", usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err == nil {
		t.Fatal("invalid address accepted")
	}
}

// A code to show while a device pairs: digits only, its typed digits
// within it; anything else from the VM is refused.
func TestStatusPairingCode(t *testing.T) {
	ok := &btvmv1.Status{Devices: []*btvmv1.Device{{Address: "AA:BB:CC:DD:EE:01", Icon: "input-keyboard", PairingCode: "012345", PairingEntered: 3}, {Address: "AA:BB:CC:DD:EE:02", Icon: "phone", PairingCode: "123456", PairingConfirm: true}}}
	if err := checkStatus(ok); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*btvmv1.Device{
		{Address: "AA:BB:CC:DD:EE:01", Icon: "input-keyboard", PairingCode: "12a456"},
		{Address: "AA:BB:CC:DD:EE:01", Icon: "input-keyboard", PairingCode: "123456", PairingEntered: 7},
		{Address: "AA:BB:CC:DD:EE:01", Icon: "input-keyboard", PairingCode: "12345678901234567"},
		{Address: "AA:BB:CC:DD:EE:01", Icon: "phone", PairingConfirm: true},
		{Address: "AA:BB:CC:DD:EE:01", Icon: "phone", PairingCode: "1234", PairingConfirm: true},
	} {
		if checkStatus(&btvmv1.Status{Devices: []*btvmv1.Device{d}}) == nil {
			t.Fatalf("accepted %v", d)
		}
	}
}

type fakeStream struct {
	written *int
	closed  *int
}

func (f fakeStream) Write(p []byte) (int, error) { *f.written += len(p); return len(p), nil }
func (f fakeStream) Close() error                { *f.closed++; return nil }

// Silence long enough closes the stream to the VM; sound opens another.
func TestRelaySoundRestsOnSilence(t *testing.T) {
	sound := bytes.Repeat([]byte{1, 0}, 4096)
	quiet := make([]byte, 8192)
	var input []byte
	input = append(input, sound...)
	for range 10 {
		input = append(input, quiet...) // well over the limit below
	}
	input = append(input, sound...)
	opened, written, closed := 0, 0, 0
	open := func() (io.WriteCloser, error) { opened++; return fakeStream{&written, &closed}, nil }
	// 20 ms of silence is about 3840 bytes at 48 kHz, stereo, 16 bits.
	if err := relaySound(bytes.NewReader(input), open, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if opened != 2 || closed != 2 {
		t.Fatalf("opened %d, closed %d", opened, closed)
	}
	if written >= len(input) || written < 2*len(sound) {
		t.Fatalf("written %d of %d", written, len(input))
	}
}

// A keyboard forgotten, or no longer paired, loses its answer and its code:
// paired again, by itself or by a device that takes its address, it waits
// for the person again.
func TestForgottenKeyboardLosesItsAnswer(t *testing.T) {
	const kbd, refused, other = "AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"
	m := &Manager{Store: Store{Path: filepath.Join(t.TempDir(), "bluetooth.pb")}}
	t.Cleanup(m.saving.Wait)
	m.load()
	m.setAccepted(kbd, true)
	m.setAccepted(other, true)
	m.setAccepted(refused, false)
	m.code(kbd)
	// Unpaired in the VM: only those it still keeps keep their answer.
	m.keep(&btvmv1.Keys{Address: "AA:BB:CC:DD:EE:F0", Stored: []*btvmv1.Stored{{Address: other, Info: []byte("[LinkKey]")}}})
	if !slices.Equal(m.acceptedKeyboards, []string{other}) || m.refusedKeyboards[refused] || m.codes[kbd] != nil {
		t.Fatalf("accepted %v, refused %v, codes %v", m.acceptedKeyboards, m.refusedKeyboards, m.codes)
	}
	if kept, err := m.Store.load(); err != nil || !slices.Equal(kept.AcceptedKeyboards, []string{other}) {
		t.Fatalf("kept %v %v", kept.GetAcceptedKeyboards(), err)
	}
	// Forgotten by a command that succeeds.
	vm, host := net.Pipe()
	t.Cleanup(func() { vm.Close(); host.Close() })
	m.conn = host
	m.status = &btvmv1.Status{Ready: true, Adapter: true}
	go func() {
		var msg btvmv1.HostMessage
		if err := frame.Read(vm, &msg, MaxFrame, nil); err == nil {
			m.result(&btvmv1.Result{Id: msg.GetCommand().GetId()})
		}
	}()
	if e, err := m.Command(t.Context(), &btvmv1.Command{Action: &btvmv1.Command_Forget{Forget: other}}); err != nil || e != btvmv1.Error_ERROR_UNSPECIFIED {
		t.Fatalf("forget: %v %v", e, err)
	}
	if len(m.acceptedKeyboards) != 0 {
		t.Fatalf("accepted after forget: %v", m.acceptedKeyboards)
	}
	if kept, err := m.Store.load(); err != nil || len(kept.AcceptedKeyboards) != 0 {
		t.Fatalf("kept after forget %v %v", kept.GetAcceptedKeyboards(), err)
	}
}
