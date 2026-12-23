// Command osixia-atoll-vpnvm-agent is the init of the VPN system VM (ARCHITECTURE.md
// 11.6.3), started by package vminit. It sets up the two links of the VM,
// then mounts the WireGuard tunnels osixia-atoll-agent sends over the virtio-serial
// port vpnvm.Port, routes the traffic of each environment to the tunnels it
// uses only (tunnels.go), and reports their state.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// ip, wg and nft, of iproute2, wireguard-tools and nftables
// (scripts/build-vpnvm.sh).
const (
	ip  = "/usr/bin/ip"
	wg  = "/usr/bin/wg"
	nft = "/usr/sbin/nft"
)

// masking hides the environments behind the address of each tunnel, the
// only one its server accepts from this client, as the host did when it
// carried the tunnels. It also cuts the TCP segments of both ends to what a
// tunnel carries (MTU 1380, tunnels.go): the message that a packet is too
// big comes from this VM, which the firewall VM does not let through to an
// environment, so without it a connection whose packets are full, such as
// LDAP over TLS, hung while ping and DNS went through (essai du 3 novembre
// 2026). What enters by a tunnel is forwarded to the clear link only, the
// replies to the environments and to the DNS of the tunnels: a server never
// has this VM carry a packet of its own to the encrypted side, outside any
// tunnel and unmasked, nor into another tunnel. The probes are sent by the
// VM itself (chain output), not forwarded.
func masking(clear string) (string, error) {
	if !validLink(clear) {
		return "", fmt.Errorf("clear link %q", clear)
	}
	return `table ip vpnvm {
	chain output {
		type filter hook output priority -10; policy accept;
		meta skuid 64001 oifname "aw*" accept
		meta skuid 64001 meta mark 0x41544f4c meta l4proto udp accept
		meta skuid 64001 drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "aw*" masquerade
	}
	chain forward {
		type filter hook forward priority mangle; policy accept;
		oifname "aw*" tcp flags & (syn | rst) == syn tcp option maxseg size 1341-65535 tcp option maxseg size set 1340
		iifname "aw*" tcp flags & (syn | rst) == syn tcp option maxseg size 1341-65535 tcp option maxseg size set 1340
		iifname "aw*" oifname != "` + clear + `" drop
	}
}
`, nil
}

// validLink tells whether name, read from sysfs, is a name of link that
// can be written as is in the table of nft: at most 15 characters, letters,
// digits, '.', '_' and '-', and never a name of tunnel.
func validLink(name string) bool {
	if name == "" || len(name) > 15 || strings.HasPrefix(name, "aw") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// The state of the tunnels is sent at least every heartbeat, so that
// osixia-atoll-agent knows the VM is alive.
const heartbeat = 2 * time.Second

// Tables of the routing of the VM: noForward refuses what comes from the
// encrypted side and is not for the VM, noTunnel what comes from the clear
// side and no tunnel takes.
const (
	noForward = "998"
	noTunnel  = "999"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == probeMode {
		if err := serveProbeWorker(); err != nil {
			log.Fatal(err)
		}
		return
	}
	kernel := vminit.Start("osixia-atoll-vpnvm-agent: ")
	clear, err := setUp()
	if err != nil {
		// Without its links, the VM carries nothing: osixia-atoll-agent starts it
		// again.
		log.Fatalf("links: %v", err)
	}
	t := &tunnels{changed: make(chan struct{}, 1), clear: clear}
	go t.probes.run(t)
	hello := &vpnvmv1.VmMessage{Body: &vpnvmv1.VmMessage_Hello{Hello: &vpnvmv1.Hello{Kernel: kernel}}}
	for {
		if err := serve(hello, t); err != nil {
			log.Print(err)
		}
		time.Sleep(time.Second)
	}
}

// setUp brings up the clear and encrypted links and the routing that does
// not depend on the tunnels: replies to the environments, and to the
// addresses the DNS of the tunnels is asked from, go back by the
// clear side, the encrypted side leads to the servers, and nothing is
// forwarded from it nor, without tunnel, from the clear side; what enters a
// tunnel is masked behind its address. Forwarding starts last, once all of
// this is in place, so that nothing from the clear side ever leaves by the
// encrypted side outside a tunnel. It returns the clear link, the only one
// the rules of the tunnels take the environments and the DNS from.
func setUp() (string, error) {
	clear, err1 := byMAC(vpnvm.ClearMAC)
	encrypted, err2 := byMAC(vpnvm.EncryptedMAC)
	if err := errors.Join(err1, err2); err != nil {
		return "", err
	}
	bits := fmt.Sprintf("/%d", vpnvm.LinkBits)
	steps := [][]string{
		{"address", "add", vpnvm.ClearVM + bits, "dev", clear},
		{"address", "add", vpnvm.EncryptedVM + bits, "dev", encrypted},
		{"link", "set", "dev", clear, "up"},
		{"link", "set", "dev", encrypted, "up"},
		{"route", "add", "default", "via", vpnvm.EncryptedHost, "dev", encrypted, "src", vpnvm.EncryptedVM},
		{"route", "add", vpnvm.Environments.String(), "via", vpnvm.ClearHost, "dev", clear},
		{"route", "add", vpnvm.DNSSources.String(), "via", vpnvm.ClearHost, "dev", clear},
		{"route", "add", "unreachable", "default", "table", noForward},
		{"rule", "add", "priority", "100", "iif", encrypted, "lookup", noForward},
		{"route", "add", "unreachable", "default", "table", noTunnel},
		{"rule", "add", "priority", "30000", "iif", clear, "lookup", noTunnel},
	}
	// The addresses the tunnels of IKEv2 go out from, one per tunnel;
	// WireGuard keeps that of the link (src, above).
	for slot := range vpnvm.MaxTunnels {
		steps = append(steps, []string{"address", "add", vpnvm.EncryptedSource(slot) + "/32", "dev", encrypted})
	}
	for _, args := range steps {
		if _, err := run(ip, "", args...); err != nil {
			return "", err
		}
	}
	table, err := masking(clear)
	if err != nil {
		return "", err
	}
	// Without udev, /dev has no stdin link.
	if _, err := run(nft, table, "-f", "/proc/self/fd/0"); err != nil {
		return "", err
	}
	return clear, os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0)
}

// byMAC finds the interface of address mac.
func byMAC(mac string) (string, error) {
	names, _ := filepath.Glob("/sys/class/net/*/address")
	for _, n := range names {
		if b, err := os.ReadFile(n); err == nil && strings.TrimSpace(string(b)) == mac {
			return filepath.Base(filepath.Dir(n)), nil
		}
	}
	return "", fmt.Errorf("no interface %s", mac)
}

// commandOutput bounds every tool's output before it reaches a decoder.
type commandOutput struct{ bytes.Buffer }

func (b *commandOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 64<<10 {
		return 0, errors.New("command output exceeds limit")
	}
	return b.Buffer.Write(p)
}

// run runs a tool of the image with input as its standard input.
func run(path, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = strings.NewReader(input)
	var out, stderr commandOutput
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", fmt.Errorf("%s %s: %s", filepath.Base(path), strings.Join(args, " "), strings.TrimSpace(stderr.String()))
		}
		return "", err
	}
	return out.String(), nil
}

// serve opens the port, says hello, applies each configuration osixia-atoll-agent
// sends and reports the state of the tunnels, until the port fails, for
// instance when osixia-atoll-agent goes away.
func serve(hello *vpnvmv1.VmMessage, t *tunnels) error {
	port, err := vminit.OpenPort(vpnvm.Port)
	if err != nil {
		return err
	}
	defer port.Close()
	var write sync.Mutex
	send := func(m *vpnvmv1.VmMessage) error {
		write.Lock()
		defer write.Unlock()
		return frame.Write(port, m, vpnvm.MaxFrame)
	}
	if err := send(hello); err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() {
		for {
			var m vpnvmv1.HostMessage
			if err := frame.Read(port, &m, vpnvm.MaxFrame, nil); err != nil {
				failed <- err
				return
			}
			if c := m.GetChallenge(); c != nil {
				t.challenge(c)
				continue
			}
			if c, ok := m.Body.(*vpnvmv1.HostMessage_Clock); ok {
				t.clockMoved(vminit.SetClock(c.Clock))
				continue
			}
			config := m.GetConfig()
			if config == nil {
				failed <- errors.New("empty message")
				return
			}
			if err := vpnvm.Validate(config); err != nil {
				log.Printf("configuration refused: %v", err)
				if err := send(&vpnvmv1.VmMessage{Body: &vpnvmv1.VmMessage_Status{Status: &vpnvmv1.Status{Generation: config.Generation, Failed: true}}}); err != nil {
					failed <- err
					return
				}
				continue
			}
			if err := t.apply(config); err != nil {
				log.Printf("configuration: %v", err)
			}
			if err := send(t.status()); err != nil {
				failed <- err
				return
			}
		}
	}()
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	for {
		select {
		case err := <-failed:
			return err
		case <-ticker.C:
			if err := send(t.status()); err != nil {
				return err
			}
		}
	}
}
