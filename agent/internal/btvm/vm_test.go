package btvm

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func frames(t *testing.T, messages ...proto.Message) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	for _, m := range messages {
		if err := frame.Write(&b, m, MaxFrame); err != nil {
			t.Fatal(err)
		}
	}
	return &b
}

func hello(kernel string) *btvmv1.VmMessage {
	return &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Hello{Hello: &btvmv1.Hello{Kernel: kernel}}}
}

func status(ready bool) *btvmv1.VmMessage {
	return &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Status{Status: &btvmv1.Status{Ready: ready}}}
}

// The VM says hello first, once, then its states; anything else ends the
// connection.
func TestReadIsStrict(t *testing.T) {
	var got []bool
	err := Read(frames(t, hello("7.0.0-43-generic"), status(false), status(true)), func(*btvmv1.Hello) {}, func(s *btvmv1.Status) { got = append(got, s.Ready) }, func(*btvmv1.Result) {}, func(*btvmv1.Keys) {})
	if err == nil || len(got) != 2 || !got[1] {
		t.Fatalf("states %v, end %v", got, err)
	}
	for name, input := range map[string]*bytes.Buffer{
		"status before hello": frames(t, status(true)),
		"second hello":        frames(t, hello("7.0"), hello("7.0")),
		"control character":   frames(t, hello("7.0\n")),
		"long kernel":         frames(t, hello(strings.Repeat("7", 65))),
		"garbage":             bytes.NewBuffer([]byte{0, 0, 0, 3, 0xff, 0xff, 0xff}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := Read(input, func(*btvmv1.Hello) {}, func(*btvmv1.Status) {}, func(*btvmv1.Result) {}, func(*btvmv1.Keys) {}); err == nil || err.Error() == "EOF" {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

func device(address, name string) *btvmv1.Device {
	return &btvmv1.Device{Address: address, Name: name, Icon: "audio-card", Rssi: -60}
}

// The devices around name themselves: their names are checked, as their
// addresses and their number.
func TestCheckStatus(t *testing.T) {
	ok := &btvmv1.Status{Address: "AA:BB:CC:DD:EE:02", Devices: []*btvmv1.Device{device("AA:BB:CC:DD:EE:01", "Enceinte du salon")}}
	if err := checkStatus(ok); err != nil {
		t.Fatal(err)
	}
	many := &btvmv1.Status{}
	for i := range maxDevices + 1 {
		many.Devices = append(many.Devices, device(fmt.Sprintf("00:00:00:00:%02X:%02X", i/256, i%256), "x"))
	}
	for name, s := range map[string]*btvmv1.Status{
		"adapter address":  {Address: "../../etc"},
		"device address":   {Devices: []*btvmv1.Device{device("aa:bb:cc:dd:ee:01", "x")}},
		"twice":            {Devices: []*btvmv1.Device{device("AA:BB:CC:DD:EE:01", "x"), device("AA:BB:CC:DD:EE:01", "y")}},
		"control in name":  {Devices: []*btvmv1.Device{device("AA:BB:CC:DD:EE:01", "a\nb")}},
		"long name":        {Devices: []*btvmv1.Device{device("AA:BB:CC:DD:EE:01", strings.Repeat("é", 125))}},
		"icon":             {Devices: []*btvmv1.Device{{Address: "AA:BB:CC:DD:EE:01", Icon: "../x"}}},
		"too many devices": many,
	} {
		if checkStatus(s) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const speakerInfo = "[General]\nName=Enceinte du salon\nTrusted=true\n\n[LinkKey]\nKey=00112233445566778899AABBCCDDEEFF\nType=4\nPINLength=0\n"

// The keys come from the VM: lines of sections and keys only, bounded,
// before osixia-atoll-agent keeps them.
func TestCheckKeys(t *testing.T) {
	good := &btvmv1.Keys{Address: "AA:BB:CC:DD:EE:02", Stored: []*btvmv1.Stored{{Address: "AA:BB:CC:DD:EE:01", Info: []byte(speakerInfo)}}}
	if err := checkKeys(good); err != nil {
		t.Fatal(err)
	}
	for name, info := range map[string]string{
		"empty":       "",
		"not a key":   "[General]\nrm -rf /\n",
		"control":     "[General]\nName=a\x01b\n",
		"too long":    "[General]\nName=" + strings.Repeat("a", maxInfo) + "\n",
		"bad section": "[Gen eral]\n",
	} {
		k := &btvmv1.Keys{Address: good.Address, Stored: []*btvmv1.Stored{{Address: "AA:BB:CC:DD:EE:01", Info: []byte(info)}}}
		if checkKeys(k) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if checkKeys(&btvmv1.Keys{Address: good.Address, Stored: []*btvmv1.Stored{{Address: "../evil", Info: []byte(speakerInfo)}}}) == nil {
		t.Error("device address accepted")
	}
}

// What osixia-atoll-agent keeps comes back as it was: off, and the keys.
func TestStoreRoundTrip(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "bluetooth.pb"), personal: testSpace(t)}
	kept, err := s.load()
	if err != nil || kept.Off || kept.Keys != nil {
		t.Fatalf("nothing kept: %v %v", kept, err)
	}
	want := &btvmv1.Keys{Address: "AA:BB:CC:DD:EE:02", Stored: []*btvmv1.Stored{{Address: "AA:BB:CC:DD:EE:01", Info: []byte(speakerInfo)}}}
	wantKept := &btvmv1.Kept{Off: true, Keys: want, Connected: []string{"AA:BB:CC:DD:EE:01"}}
	if err := s.save(wantKept); err != nil {
		t.Fatal(err)
	}
	kept, err = s.load()
	if err != nil || !proto.Equal(kept, wantKept) {
		t.Fatalf("kept: %v %v", kept, err)
	}
	// A device address that is not one is not connected again.
	if err := s.save(&btvmv1.Kept{Connected: []string{"../x"}}); err != nil {
		t.Fatal(err)
	}
	if kept, err = s.load(); err != nil || kept.Connected != nil {
		t.Fatalf("bad address kept: %v %v", kept, err)
	}
	if info, err := os.Stat(s.Path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", info, err)
	}
}
