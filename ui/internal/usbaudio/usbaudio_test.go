package usbaudio

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	headset := config(Card{BusID: "1-3", Name: `Casque "USB"`, Playback: true, Capture: true}, "/run/a/1-3")
	for _, want := range []string{`tunnel.mode = sink`, `tunnel.mode = source`, `pipe.filename = "/run/a/1-3.play.fifo"`, `pipe.filename = "/run/a/1-3.record.fifo"`,
		`audio.channels = 2`, `audio.channels = 1`, `node.description = "Casque USB"`, `node.name = "osixia-atoll-usb-1-3-play"`} {
		if !strings.Contains(headset, want) {
			t.Errorf("missing %s in\n%s", want, headset)
		}
	}
	if speaker := config(Card{BusID: "1-4", Playback: true}, "/run/a/1-4"); strings.Contains(speaker, "source") || !strings.Contains(speaker, "Prise audio USB") {
		t.Errorf("speaker:\n%s", speaker)
	}
	if got := displayName("USB Audio"); got != "Prise audio USB" {
		t.Errorf("generic name: %q", got)
	}
	if got := displayName("Jabra UC VOICE 750"); got != "Jabra UC VOICE 750" {
		t.Errorf("own name: %q", got)
	}
	for _, bad := range []string{"", "../x", "1-2/3", "1-2\n", strings.Repeat("1", 40)} {
		if validBusID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReducedUSBPriorityCoversSinkAndSource(t *testing.T) {
	got := config(Card{BusID: "1-3", Playback: true, Capture: true, SessionPriority: 100}, "/run/a/1-3")
	if strings.Count(got, `node.group = "pipewire.dummy"`) != 2 {
		t.Errorf("a tunnel without the timer of PipeWire:\n%s", got)
	}
	if strings.Count(got, "priority.session = 100") != 2 || strings.Contains(got, "priority.driver") {
		t.Fatal(got)
	}
	if baseline := config(Card{BusID: "1-3", Playback: true, Capture: true}, "/run/a/1-3"); strings.Contains(baseline, "priority.session") {
		t.Fatal("default priority altered")
	}
}

// With the PipeWire of the session: the speaker and the microphone of a
// card show among those of the computer. OSIXIA_ATOLL_USBAUDIO_TEST=1.
func TestBridgeNodes(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_USBAUDIO_TEST") == "" {
		t.Skip("set OSIXIA_ATOLL_USBAUDIO_TEST=1 to run PipeWire")
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &Bridges{Dir: t.TempDir()}
	b.Sync(ctx, []Card{{BusID: "9-9", Name: "Casque d’essai", Playback: true, Capture: true}})
	defer func() { cancel(); b.Stop() }()
	for start := time.Now(); ; time.Sleep(200 * time.Millisecond) {
		out, _ := exec.Command("pw-dump", "-N").Output()
		if strings.Count(string(out), `"Casque d’essai"`) >= 2 {
			return
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("speaker and microphone not shown")
		}
	}
}

func TestBridgeProcess(t *testing.T) {
	for cmdline, want := range map[string]bool{
		pipewire + "\x00-c\x00/run/a/1-1.2.conf\x00": true,
		pipewire + "\x00-c\x00filter-chain.conf\x00": false,
		pipewire + "\x00-c\x00/run/b/1-1.2.conf\x00": false,
		pipewire + "\x00-c\x00/run/a/sub/x.conf\x00": false,
		pipewire + "\x00": false,
		"/bin/sleep\x00-c\x00/run/a/1-1.2.conf\x00": false,
		"": false,
	} {
		if got := bridgeProcess([]byte(cmdline), "/run/a"); got != want {
			t.Errorf("%q: %v", cmdline, got)
		}
	}
}
