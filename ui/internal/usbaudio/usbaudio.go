// Package usbaudio makes the sound cards of the USB system VM, such as a USB
// headset, speakers and microphones of the computer (ARCHITECTURE.md 10.1,
// 11.6.1): the islets use them as the others, with their permissions applied
// on the host. For each card, a PipeWire process of the session holds a
// speaker and a microphone fed by FIFOs (module pipe-tunnel), which a bridge
// copies to and from the sockets osixia-atoll-agent relays to the VM. The sound is
// raw, in a format the host sets: nothing of the VM is decoded here.
package usbaudio

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/oscommand"
)

// The raw sound of osixia-atoll-agent (usbvm.Audio* of osixia-atoll-agent).
const (
	rate           = 48000
	playChannels   = 2
	recordChannels = 1
	pipewire       = "/usr/bin/pipewire"
	retry          = time.Second
)

// Card is a sound card of the USB VM: the device it belongs to, by its bus
// identifier in the VM, its name, and whether it plays and records.
type Card struct {
	BusID             string
	Name              string
	Playback, Capture bool
	SessionPriority   int
	// Bluetooth is the address of a device of the Bluetooth VM
	// (ARCHITECTURE.md 11.6.4), whose BusID is "bt-" and its address without
	// colons: its speaker carries the address, as BlueZ would, so that the
	// sound of the islet it is given to goes there only (environments.Sound).
	Bluetooth string
}

// Bridges keeps a bridge for each sound card of the USB VM.
type Bridges struct {
	// Dir holds the configurations and FIFOs, the session's alone.
	Dir string

	mu sync.Mutex
	by map[string]*bridge
	// cleaned: the processes an interface left behind are gone.
	cleaned bool
}

type bridge struct {
	card Card
	stop context.CancelFunc
	done chan struct{}
}

// Sync starts the bridges of the cards that came and stops those of the
// cards that left or changed.
func (b *Bridges) Sync(ctx context.Context, cards []Card) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.by == nil {
		b.by = map[string]*bridge{}
	}
	if !b.cleaned {
		b.cleaned = true
		b.stopLeftBehind()
	}
	wanted := map[string]Card{}
	for _, c := range cards {
		if (c.Playback || c.Capture) && validBusID(c.BusID) && (c.Bluetooth == "" || bluetoothAddress.MatchString(c.Bluetooth)) {
			wanted[c.BusID] = c
		}
	}
	for busID, br := range b.by {
		if c, ok := wanted[busID]; !ok || c != br.card {
			br.stop()
			<-br.done
			delete(b.by, busID)
		}
	}
	for busID, c := range wanted {
		if b.by[busID] != nil {
			continue
		}
		bctx, stop := context.WithCancel(ctx)
		br := &bridge{card: c, stop: stop, done: make(chan struct{})}
		b.by[busID] = br
		go func() {
			defer close(br.done)
			if err := b.run(bctx, c); err != nil && bctx.Err() == nil {
				log.Printf("usbaudio: %s: %v", c.BusID, err)
			}
		}()
	}
}

// stopLeftBehind stops the PipeWire processes of the bridges of this account
// that an earlier interface left behind.
func (b *Bridges) stopLeftBehind() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			continue
		}
		// A process may end between the listing and its reading.
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || !bridgeProcess(cmdline, b.Dir) {
			continue
		}
		log.Printf("usbaudio: stopping process %d, left behind", pid)
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
}

// bridgeProcess tells whether cmdline is that of the PipeWire of a bridge of
// dir: exactly its program, and a configuration directly in dir.
func bridgeProcess(cmdline []byte, dir string) bool {
	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	return len(args) == 3 && args[0] == pipewire && args[1] == "-c" && filepath.Dir(args[2]) == dir && strings.HasSuffix(args[2], ".conf")
}

// Stop stops every bridge.
func (b *Bridges) Stop() {
	b.Sync(context.Background(), nil)
}

// validBusID keeps the names of the files of a card to those of a USB device.
func validBusID(s string) bool {
	if hex, ok := strings.CutPrefix(s, "bt-"); ok {
		return len(hex) == 12 && strings.Trim(hex, "0123456789ABCDEF") == ""
	}
	return s != "" && len(s) <= 32 && strings.Trim(s, "0123456789-.") == ""
}

// run holds the speaker and the microphone of the card c until ctx ends.
func (b *Bridges) run(ctx context.Context, c Card) error {
	if err := os.MkdirAll(b.Dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(b.Dir, 0700); err != nil {
		return err
	}
	base := filepath.Join(b.Dir, c.BusID)
	conf := base + ".conf"
	if err := os.WriteFile(conf, []byte(config(c, base)), 0600); err != nil {
		return err
	}
	defer os.Remove(conf)
	var wg sync.WaitGroup
	for _, d := range []struct {
		on        bool
		direction string
	}{{c.Playback, "play"}, {c.Capture, "record"}} {
		if !d.on {
			continue
		}
		fifo := base + "." + d.direction + ".fifo"
		_ = os.Remove(fifo)
		if err := syscall.Mkfifo(fifo, 0600); err != nil {
			return err
		}
		defer os.Remove(fifo)
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.copy(ctx, c.BusID, d.direction, fifo)
		}()
	}
	cmd := oscommand.Command(ctx, pipewire, "-c", conf)
	// It ends with this interface, however it ends: left behind, its speaker
	// and microphone would stay listed, silent, beside those of the next one.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	err := cmd.Run()
	wg.Wait()
	return err
}

// copy copies the sound between the FIFO of PipeWire and the socket of
// osixia-atoll-agent, again after each failure, until ctx ends.
func (b *Bridges) copy(ctx context.Context, busID, direction, fifo string) {
	for ctx.Err() == nil {
		if err := copyOnce(ctx, busID, direction, fifo); err != nil && ctx.Err() == nil {
			log.Printf("usbaudio: %s %s: %v", busID, direction, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}

func copyOnce(ctx context.Context, busID, direction, fifo string) error {
	// Read and write, the FIFO opens without waiting for PipeWire.
	f, err := os.OpenFile(fifo, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	conn, err := net.Dial("unix", agentipc.AudioSocket(busID, direction))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close(); f.Close() })
	defer stop()
	if direction == "play" {
		_, err = io.Copy(conn, f)
	} else {
		_, err = io.Copy(f, conn)
	}
	return err
}

// config is the configuration of the PipeWire process of the card c: a
// client of the PipeWire of the session holding its speaker and microphone.
func config(c Card, base string) string {
	name := displayName(c.Name)
	if c.Bluetooth != "" {
		if name = strings.TrimSpace(strings.NewReplacer(`"`, "", `\`, "").Replace(c.Name)); name == "" {
			name = "Périphérique Bluetooth"
		}
	}
	var b strings.Builder
	priority := ""
	if c.SessionPriority > 0 && c.SessionPriority <= 1000 {
		priority = fmt.Sprintf(" priority.session = %d", c.SessionPriority)
	}
	b.WriteString(`context.properties = { log.level = 1 }
context.spa-libs = {
  audio.convert.* = audioconvert/libspa-audioconvert
  support.*       = support/libspa-support
}
context.modules = [
  { name = libpipewire-module-protocol-native }
  { name = libpipewire-module-client-node }
  { name = libpipewire-module-adapter }
`)
	// A device of the Bluetooth VM carries its address, as BlueZ would.
	node, bus := "osixia-atoll-usb-"+c.BusID, `device.bus = "usb"`
	if c.Bluetooth != "" {
		node, bus = "osixia-atoll-"+c.BusID, fmt.Sprintf(`device.bus = "bluetooth" api.bluez5.address = "%s"`, c.Bluetooth)
	}
	// A tunnel has no clock: PipeWire would give it that of any device
	// already running, such as the microphone of a dock lent, whose
	// stalls stopped the sound of the islets on a Bluetooth speaker
	// (18 novembre 2026). Its group joins it to the timer of PipeWire
	// (Dummy-Driver), running only while it plays or records.
	tunnel := func(mode, direction string, channels int, description string) {
		fmt.Fprintf(&b, `  { name = libpipewire-module-pipe-tunnel
    args = {
      tunnel.mode = %s
      pipe.filename = "%s.%s.fifo"
      audio.format = S16LE
      audio.rate = %d
      audio.channels = %d
      stream.props = { node.name = "%s-%s" node.description = "%s" node.group = "pipewire.dummy" %s%s }
    }
  }
`, mode, base, direction, rate, channels, node, direction, description, bus, priority)
	}
	if c.Playback {
		tunnel("sink", "play", playChannels, name)
	}
	if c.Capture {
		tunnel("source", "record", recordChannels, name)
	}
	b.WriteString("]\n")
	return b.String()
}

// genericNames are names sound cards declare that tell the person nothing,
// such as that of the audio jack of a dock.
var genericNames = []string{"usb audio", "usb audio device", "usb pnp sound device", "usb sound device", "usb2.0 device", "usb audio codec"}

// displayName is the name of a card for the person: its own, or "Prise audio
// USB" when it says nothing.
func displayName(name string) string {
	name = strings.TrimSpace(strings.NewReplacer(`"`, "", `\`, "").Replace(name))
	if name == "" || strings.HasPrefix(name, "Périphérique USB ") || slices.Contains(genericNames, strings.ToLower(name)) {
		return "Prise audio USB"
	}
	return name
}

// bluetoothAddress is an address of a device of the Bluetooth VM, written in
// the configuration of its speaker.
var bluetoothAddress = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)
