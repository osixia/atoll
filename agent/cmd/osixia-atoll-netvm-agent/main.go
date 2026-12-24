// Command osixia-atoll-netvm-agent is the init of the network system VM (ARCHITECTURE.md
// 11.6.3), started by package vminit. It sets up the link of the VM to the
// firewall VM, masked toward the cards, then starts the
// D-Bus bus of the VM, wpa_supplicant and NetworkManager, which manages the
// cards and their connections. It gives NetworkManager the configuration
// osixia-atoll-agent sends over the virtio-serial port netvm.Port, and the secret
// of a network when it joins it (secrets.go), carries out its commands, and
// reports the state of the cards and of the connection.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/p11relay"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/frame"
)

// The tools of the image (scripts/build-netvm.sh).
const (
	dbusDaemon     = "/usr/bin/dbus-daemon"
	wpaSupplicant  = "/usr/sbin/wpa_supplicant"
	networkManager = "/usr/sbin/NetworkManager"
	busSocket      = "/run/dbus/system_bus_socket"
)

// The state of the VM is sent at least every heartbeat, so that osixia-atoll-agent
// knows the VM is alive.
const heartbeat = 2 * time.Second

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

// nmConfig keeps NetworkManager to the cards and their connections: the
// connections osixia-atoll-agent gives, kept in memory, no authorization asked of
// polkit, absent from the VM, and the link to the firewall VM left to
// osixia-atoll-netvm-agent. The resolvers of the network go to
// /etc/resolv.conf of the VM, for its captive portal test alone, which
// resolves its name: nothing else of the VM asks names.
var nmConfig = fmt.Sprintf(`[main]
plugins=keyfile
auth-polkit=false
dns=default
rc-manager=file
dhcp=internal

[keyfile]
path=/run/NetworkManager/system-connections
unmanaged-devices=mac:%s;interface-name:at-clat

[connectivity]
enabled=false

[logging]
level=INFO
`, netvm.FirewallMAC)

func main() {
	kernel := vminit.Start("osixia-atoll-netvm-agent: ")
	// A new identity at each start, which NetworkManager derives the DHCP
	// identifier of the cards from: the networks cannot follow the
	// computer by it.
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		log.Fatal(err)
	}
	for _, f := range []struct{ path, content string }{
		{"/etc/passwd", "root:x:0:0:root:/:/nonexistent\n"},
		{"/etc/group", "root:x:0:\n"},
		{"/etc/machine-id", hex.EncodeToString(id) + "\n"},
		{"/etc/osixia-atoll/bus.conf", busConfig},
		{"/etc/NetworkManager/NetworkManager.conf", nmConfig},
		{sslConfig, p11relay.OpenSSLConfig(pkcs11Provider, pkcs11Module)},
	} {
		if err := write(f.path, f.content); err != nil {
			log.Fatal(err)
		}
	}
	for _, d := range []string{"/run/dbus", "/run/NetworkManager/system-connections", "/etc/NetworkManager/conf.d", "/var/lib/NetworkManager", "/tmp"} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			log.Fatal(err)
		}
	}
	if err := setUp(); err != nil {
		// Without its links, the VM carries nothing: osixia-atoll-agent starts it
		// again.
		log.Fatalf("links: %v", err)
	}
	// Without udev, NetworkManager takes the links as they are only when it
	// cannot write /sys, as in a container.
	if err := syscall.Mount("sysfs", "/sys", "sysfs", syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NOEXEC, ""); err != nil {
		log.Fatalf("/sys: %v", err)
	}
	start(nil, dbusDaemon, "--config-file=/etc/osixia-atoll/bus.conf", "--nofork", "--nopidfile", "--nosyslog")
	if err := waitFor(busSocket); err != nil {
		log.Fatal(err)
	}
	// To the console, root only: the VM has no syslog, and a failed sign-in
	// could not be explained without these messages.
	signs := &signer{}
	if err := signs.listen(); err != nil {
		log.Fatal(err)
	}
	start(signEnvironment, wpaSupplicant, "-u")
	pref64 := &pref64Cache{}
	go pref64.run(context.Background())
	start(nil, networkManager, "--debug", "--config=/etc/NetworkManager/NetworkManager.conf")
	conn, err := dbus.Connect("unix:path=" + busSocket)
	if err != nil {
		log.Fatalf("bus: %v", err)
	}
	if err := waitForNM(conn); err != nil {
		log.Fatal(err)
	}
	m := newManager(conn)
	m.pref64, m.signs = pref64, signs
	// Before any connection, whose secrets it gives.
	if err := m.agent.register(); err != nil {
		log.Fatalf("secret agent: %v", err)
	}
	go logDisconnects(m)
	go logKernel()
	hello := &netvmv1.VmMessage{Body: &netvmv1.VmMessage_Hello{Hello: &netvmv1.Hello{Kernel: kernel}}}
	for {
		if err := serve(hello, m); err != nil {
			log.Print(err)
		}
		time.Sleep(time.Second)
	}
}

// waitForNM waits for NetworkManager on the bus.
func waitForNM(conn *dbus.Conn) error {
	for range 250 {
		var paths []dbus.ObjectPath
		if conn.Object(nmName, nmPath).Call(nmName+".GetDevices", 0).Store(&paths) == nil {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	return errors.New("NetworkManager: not on the bus")
}

// serve opens the port, says hello, applies each configuration osixia-atoll-agent
// sends, carries out its commands, and reports the state, until the port
// fails, for instance when osixia-atoll-agent goes away; the latest configuration
// stays applied meanwhile.
func serve(hello *netvmv1.VmMessage, m *manager) error {
	port, err := vminit.OpenPort(netvm.Port)
	if err != nil {
		return err
	}
	defer port.Close()
	var write sync.Mutex
	send := func(msg *netvmv1.VmMessage) error {
		write.Lock()
		defer write.Unlock()
		return frame.Write(port, msg, netvm.MaxFrame)
	}
	status := func() error {
		return send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: m.status()}})
	}
	if err := send(hello); err != nil {
		return err
	}
	m.agent.attach(send, status)
	defer m.agent.detach()
	m.signs.attach(send, status)
	defer m.signs.detach()
	failed := make(chan error, 1)
	go func() {
		for {
			var msg netvmv1.HostMessage
			if err := frame.Read(port, &msg, netvm.MaxFrame, nil); err != nil {
				failed <- err
				return
			}
			switch b := msg.Body.(type) {
			case *netvmv1.HostMessage_Config:
				if err := netvm.ValidateGiven(b.Config); err != nil {
					// The former configuration stays: osixia-atoll-agent sees that
					// this generation is not applied.
					log.Printf("configuration %d: %v", b.Config.Generation, err)
				} else if err := m.apply(b.Config); err != nil {
					log.Printf("configuration %d: %v", b.Config.Generation, err)
				}
				if err := status(); err != nil {
					failed <- err
					return
				}
			case *netvmv1.HostMessage_Secret:
				m.agent.answer(b.Secret)
			case *netvmv1.HostMessage_Signature:
				m.signs.answer(b.Signature)
			case *netvmv1.HostMessage_Clock:
				vminit.SetClock(b.Clock)
			case *netvmv1.HostMessage_Command:
				// A connection takes time: the other messages go on
				// meanwhile.
				go func() {
					failure := m.run(b.Command)
					if err := send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Result{Result: &netvmv1.Result{Command: b.Command.Id, Failure: failure}}}); err == nil {
						_ = status()
					}
				}()
			default:
				failed <- errors.New("empty message")
				return
			}
		}
	}()
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	// A card that joins or leaves a network is reported at once, not at the
	// next heartbeat: the page follows what the person just did.
	changes := make(chan *dbus.Signal, 64)
	match := []dbus.MatchOption{dbus.WithMatchInterface(nmDevice), dbus.WithMatchMember("StateChanged")}
	_ = m.conn.AddMatchSignal(match...)
	m.conn.Signal(changes)
	defer func() { m.conn.RemoveSignal(changes); _ = m.conn.RemoveMatchSignal(match...) }()
	for {
		select {
		case err := <-failed:
			return err
		case <-changes:
			// A change comes as a burst of states.
			time.Sleep(changeDebounce)
			for len(changes) > 0 {
				<-changes
			}
			if err := status(); err != nil {
				return err
			}
		case <-ticker.C:
			if err := status(); err != nil {
				return err
			}
		}
	}
}

// changeDebounce gathers the states of one change of a card.
const changeDebounce = 150 * time.Millisecond

func write(path, content string) error {
	if err := os.MkdirAll(path[:strings.LastIndex(path, "/")], 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// start starts a tool of the image, env added to its environment, whose output goes to the console; if it
// stops, the VM ends and osixia-atoll-agent starts it again.
func start(env []string, path string, args ...string) {
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
	if err := cmd.Start(); err != nil {
		log.Fatalf("%s: %v", path, err)
	}
	go func() {
		err := cmd.Wait()
		vminit.Stopped(path, err)
	}()
}
