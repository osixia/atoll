// Command osixia-atoll-btvm-agent is the init of the Bluetooth system VM (ARCHITECTURE.md
// 11.6.4), started by package vminit. It starts the D-Bus bus of the VM,
// BlueZ and bluealsa, which encodes and decodes the sound of the audio
// devices, makes the stream of the adapter osixia-atoll-agent brings a virtual
// adapter BlueZ drives (adapter.go), and reports to osixia-atoll-agent, over the
// virtio-serial port btvm.Port, whether they answer; osixia-atoll-agent drives
// BlueZ through it, with the sound (audio.go) and the input (input.go).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/btvm"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/frame"
)

// The tools of the image (scripts/build-btvm.sh).
const (
	dbusDaemon = "/usr/bin/dbus-daemon"
	bluetoothd = "/usr/libexec/bluetooth/bluetoothd"
	bluealsa   = "/usr/bin/bluealsa"
	busSocket  = "/run/dbus/system_bus_socket"
)

// The state is read every second and sent when it changes, and at least
// every heartbeat so that osixia-atoll-agent knows the VM is alive. A service is
// given startWait to appear on the bus.
const (
	statePeriod = time.Second
	heartbeat   = 2 * time.Second
	startWait   = 10 * time.Second
)

// busConfig is the bus of the VM: root only, the only account of the VM,
// on a socket nothing outside the VM reaches.
const busConfig = `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=` + busSocket + `</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <deny own="*"/>
    <deny send_type="method_call"/>
  </policy>
  <policy user="root">
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
  </policy>
</busconfig>
`

// mainConf keeps BlueZ from pairing again by itself a device that lost its
// key; the adapter turns on as soon as it appears, the VM running only
// while the Bluetooth is on. A pairing no one asked for is rejected by the
// agent (bluez.go).
const mainConf = `[General]
JustWorksRepairing = never
DiscoverableTimeout = 180

[Policy]
AutoEnable = true
`

// plugins are the BlueZ plugins left out: the network over Bluetooth
// (network), which would get around the network profile of the
// environments, the SIM access (sap), and devices Osixia Atoll does not
// admit (midi, wiimote, neard). The file transfer (obexd) is not in the
// image.
const plugins = "network,sap,midi,wiimote,neard"

// profiles are what bluealsa serves: the sound of speakers and headsets
// (a2dp-source) and the microphone of headsets (hfp-ag, hsp-ag).
var profiles = []string{"-p", "a2dp-source", "-p", "hfp-ag", "-p", "hsp-ag"}

func main() {
	kernel := vminit.Start("osixia-atoll-btvm-agent: ")
	// A new identity at each start: nothing of the VM follows the computer
	// from one start to the next.
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		log.Fatal(err)
	}
	for _, f := range []struct{ path, content string }{
		{"/etc/passwd", "root:x:0:0:root:/:/nonexistent\n"},
		{"/etc/group", "root:x:0:\n"},
		{"/etc/machine-id", hex.EncodeToString(id) + "\n"},
		{"/etc/osixia-atoll/bus.conf", busConfig},
		{"/etc/bluetooth/main.conf", mainConf},
	} {
		if err := write(f.path, f.content); err != nil {
			log.Fatal(err)
		}
	}
	for _, d := range []string{"/run/dbus", "/var/lib/bluetooth", "/tmp"} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			log.Fatal(err)
		}
	}
	start(dbusDaemon, "--config-file=/etc/osixia-atoll/bus.conf", "--nofork", "--nopidfile")
	bus := connect()
	start(bluetoothd, "--nodetach", "--noplugin="+plugins)
	waitName(bus, "org.bluez")
	start(bluealsa, profiles...)
	waitName(bus, "org.bluealsa")
	b, err := newBlue(bus)
	if err != nil {
		log.Fatalf("BlueZ: %v", err)
	}
	log.Print("BlueZ and bluealsa ready")
	go serveAdapter()
	go serveAudio(b)
	// The keyboards and mice of the devices, relayed as those of the USB VM.
	go serveInput()
	// The commands, one at a time, in their order, for the whole life of the
	// VM; a result whose connection is gone is lost, osixia-atoll-agent gives up on
	// it.
	commands := make(chan queuedCommand, 8)
	results := make(chan *btvmv1.Result, 8)
	go func() {
		for c := range commands {
			r := &btvmv1.Result{Id: c.Id, Error: b.command(c.ctx, c.Command)}
			select {
			case results <- r:
			default:
			}
		}
	}()
	hello := &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Hello{Hello: &btvmv1.Hello{Kernel: kernel}}}
	for {
		if err := serve(hello, bus, b, commands, results); err != nil {
			log.Print(err)
		}
		time.Sleep(time.Second)
	}
}

// connect waits for the bus of the VM and connects to it.
func connect() *dbus.Conn {
	deadline := time.Now().Add(startWait)
	for {
		bus, err := dbus.Connect("unix:path=" + busSocket)
		if err == nil {
			return bus
		}
		if time.Now().After(deadline) {
			log.Fatalf("bus: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitName waits for a service on the bus; without it, the VM ends and
// osixia-atoll-agent starts it again.
func waitName(bus *dbus.Conn, name string) {
	for deadline := time.Now().Add(startWait); !hasOwner(bus, name); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			log.Fatalf("%s did not appear on the bus", name)
		}
	}
}

func hasOwner(bus *dbus.Conn, name string) bool {
	var has bool
	return bus.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, name).Store(&has) == nil && has
}

// serve opens the port, says hello, then sends the state after each change
// of BlueZ and at least every heartbeat, the keys when they change and the
// results of the commands, and takes the messages of osixia-atoll-agent, until the
// port fails, for instance when osixia-atoll-agent goes away.
func serve(hello *btvmv1.VmMessage, bus *dbus.Conn, b *blue, commands chan<- queuedCommand, results <-chan *btvmv1.Result) error {
	port, err := vminit.OpenPort(btvm.Port)
	if err != nil {
		return err
	}
	defer port.Close()
	if err := frame.Write(port, hello, btvm.MaxFrame); err != nil {
		return err
	}
	failed := make(chan error, 1)
	answered := make(chan *btvmv1.Result, 4)
	go func() {
		// Invalidate queued commands as well as the active one, including
		// when the connection to the agent is lost.
		batch, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); b.revoke() }()
		for {
			var m btvmv1.HostMessage
			if err := frame.Read(port, &m, btvm.MaxFrame, nil); err != nil {
				failed <- err
				return
			}
			switch body := m.Body.(type) {
			case *btvmv1.HostMessage_Setup:
				b.apply(body.Setup)
			case *btvmv1.HostMessage_Clock:
				vminit.SetClock(body.Clock)
			case *btvmv1.HostMessage_Command:
				if body.Command.GetRevoke() {
					cancel()
					b.revoke()
					// The deferred call cancels the batch of then.
					var next context.CancelFunc
					batch, next = context.WithCancel(context.Background())
					cancel = next
					continue
				}
				// The answer to a code to compare, at once: the pairing in the
				// commands waits for it.
				if c, ok := body.Command.Action.(*btvmv1.Command_Confirm); ok {
					select {
					case answered <- &btvmv1.Result{Id: body.Command.Id, Error: b.confirm(c.Confirm)}:
					default:
					}
					continue
				}
				select {
				case commands <- queuedCommand{batch, body.Command}:
				default:
					// Too many at once: osixia-atoll-agent waits for no answer.
					log.Print("command dropped")
				}
			}
		}
	}()
	// A new connection gets the keys again.
	b.mu.Lock()
	b.keysDirty = true
	b.mu.Unlock()
	var sent *btvmv1.Status
	last := time.Time{}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case err := <-failed:
			return err
		case r := <-answered:
			if err := frame.Write(port, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Result{Result: r}}, btvm.MaxFrame); err != nil {
				return err
			}
			continue
		case r := <-results:
			if err := frame.Write(port, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Result{Result: r}}, btvm.MaxFrame); err != nil {
				return err
			}
			continue
		case <-b.changed:
			// A change comes as a burst of signals, many during a search.
			time.Sleep(statePeriod)
			select {
			case <-b.changed:
			default:
			}
		case <-timer.C:
		}
		current := b.status()
		current.Ready = hasOwner(bus, "org.bluez") && hasOwner(bus, "org.bluealsa")
		if sent == nil || !proto.Equal(current, sent) || time.Since(last) >= heartbeat {
			if err := frame.Write(port, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Status{Status: current}}, btvm.MaxFrame); err != nil {
				return err
			}
			sent, last = current, time.Now()
		}
		if k := b.keys(current.Address); k != nil {
			if err := frame.Write(port, &btvmv1.VmMessage{Body: &btvmv1.VmMessage_Keys{Keys: k}}, btvm.MaxFrame); err != nil {
				return err
			}
		}
		timer.Reset(heartbeat)
	}
}

func write(path, content string) error {
	if err := os.MkdirAll(path[:strings.LastIndex(path, "/")], 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// start starts a tool of the image, whose output goes to the console; if it
// stops, the VM ends and osixia-atoll-agent starts it again.
func start(path string, args ...string) {
	cmd := exec.Command(path, args...)
	cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
	if err := cmd.Start(); err != nil {
		log.Fatalf("%s: %v", path, err)
	}
	go func() {
		err := cmd.Wait()
		vminit.Stopped(path, err)
	}()
}
