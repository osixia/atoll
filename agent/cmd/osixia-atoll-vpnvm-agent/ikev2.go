package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// IPsec/IKEv2 by strongSwan (ARCHITECTURE.md 9): charon reads the IKE of
// the Internet, in this VM only. It runs while a tunnel of IKEv2 is
// configured, and not otherwise. Each tunnel is a VTI interface, as one of
// WireGuard: its routing, the rules of the islets and their masking stay
// those of this agent; charon installs neither routes nor the address the
// server gives (strongswan.conf, scripts/sysvm-image.sh), which this agent
// reads and puts on the interface. VTI rather than XFRM, decided on 17
// November 2026: xfrm_interface asks for xfrm6_tunnel, which the kernel of
// the system VMs, without IPv6, refuses; ip_vti needs IPv4 alone. Its key
// marks the policies of the tunnel (mark_in, mark_out); the kernel finds an
// incoming tunnel by the address of its server, one tunnel per server
// (vpnvm.Validate).

const (
	charonPath  = "/usr/lib/ipsec/charon"
	swanctlPath = "/usr/sbin/swanctl"
	viciSocket  = "/var/run/charon.vici"
)

// swanctlDir is where the configuration of strongSwan is written; tests
// move it.
var swanctlDir = "/etc/swanctl"

// ikeKind tells a tunnel of IKEv2.
func ikeKind(t *vpnvmv1.Tunnel) bool { return t.Kind == vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 }

// computer tells a tunnel of IKEv2 by the certificate of this computer,
// rather than by the account of the person.
func computer(t *vpnvmv1.Tunnel) bool { return len(t.Ikev2.GetCertificate()) > 0 }

// ikeName is the name of the connection of the tunnel in strongSwan.
func ikeName(t *vpnvmv1.Tunnel) string { return "t" + t.Id }

// swanctlConf writes the configuration of the tunnels of IKEv2, each with
// the key of its VTI interface key[tunnel], and their authorities by name.
func swanctlConf(tunnels []*vpnvmv1.Tunnel, key map[string]int) (string, map[string][]byte) {
	var b strings.Builder
	cas := map[string][]byte{}
	b.WriteString("connections {\n")
	for _, t := range tunnels {
		if !ikeKind(t) {
			continue
		}
		endpoint := netip.MustParseAddrPort(t.Endpoint)
		id := strconv.Itoa(key[t.Id])
		cas[t.Id+".pem"] = t.Ikev2.Ca
		// keyingtries: a server that does not answer is tried again and
		// again; refused, never (essai du 18 novembre 2026).
		fmt.Fprintf(&b, "\t%s {\n\t\tversion = 2\n\t\tremote_addrs = %s\n\t\tremote_port = %d\n\t\tencap = yes\n\t\tvips = 0.0.0.0\n\t\tdpd_delay = 30s\n\t\tkeyingtries = 0\n", ikeName(t), endpoint.Addr(), endpoint.Port())
		if computer(t) {
			// By its certificate, which names it to the server, sent even
			// to a server that does not ask for it (essai du 18 novembre
			// 2026: refused otherwise).
			fmt.Fprintf(&b, "\t\tsend_cert = always\n\t\tlocal {\n\t\t\tauth = pubkey\n\t\t\tcerts = %s.pem\n\t\t}\n", t.Id)
		} else {
			fmt.Fprintf(&b, "\t\tlocal {\n\t\t\tauth = eap-mschapv2\n\t\t\teap_id = %s\n\t\t}\n", t.Ikev2.Identity)
		}
		fmt.Fprintf(&b, "\t\tremote {\n\t\t\tauth = pubkey\n\t\t\tid = %s\n\t\t\tcacerts = %s.pem\n\t\t}\n", t.Ikev2.ServerId, t.Id)
		fmt.Fprintf(&b, "\t\tchildren {\n\t\t\t%s {\n\t\t\t\tremote_ts = %s\n\t\t\t\tmark_in = %s\n\t\t\t\tmark_out = %s\n\t\t\t\tdpd_action = restart\n\t\t\t\tclose_action = start\n\t\t\t}\n\t\t}\n\t}\n", ikeName(t), strings.Join(t.AllowedIps, ","), id, id)
	}
	b.WriteString("}\nsecrets {\n")
	for _, t := range tunnels {
		if ikeKind(t) && computer(t) {
			fmt.Fprintf(&b, "\tprivate-%s {\n\t\tfile = %s.pem\n\t}\n", t.Id, t.Id)
		} else if ikeKind(t) {
			// In base64: nothing of the password reaches the syntax.
			fmt.Fprintf(&b, "\teap-%s {\n\t\tid = %s\n\t\tsecret = 0s%s\n\t}\n", t.Id, t.Ikev2.Identity, base64.StdEncoding.EncodeToString(t.Ikev2.Password))
		}
	}
	b.WriteString("}\n")
	return b.String(), cas
}

// mountIKE sets up the VTI interface of the tunnel, toward its server, and
// its routing table, as mount does for WireGuard. The policies of IPsec are
// those of charon, marked with key: the interface checks none of its own
// (disable_policy), and sends none of its packets elsewhere.
func mountIKE(tunnel *vpnvmv1.Tunnel, table string, key int, run func(string, string, ...string) (string, error), sysctl func(path, value string) error) error {
	dev := vpnvm.Interface(tunnel.Id)
	server := netip.MustParseAddrPort(tunnel.Endpoint).Addr().String()
	k := strconv.Itoa(key)
	if _, err := run(ip, "", "link", "show", "dev", dev); err != nil {
		if _, err := run(ip, "", "link", "add", "dev", dev, "type", "vti", "key", k, "remote", server); err != nil {
			return err
		}
	} else if _, err := run(ip, "", "link", "set", "dev", dev, "type", "vti", "key", k, "remote", server); err != nil {
		return err
	}
	if err := sysctl("/proc/sys/net/ipv4/conf/"+dev+"/disable_policy", "1"); err != nil {
		return err
	}
	if _, err := run(ip, "", "link", "set", "dev", dev, "mtu", "1380", "up"); err != nil {
		return err
	}
	if _, err := run(ip, "", "route", "replace", "unreachable", "default", "table", table, "metric", "32760"); err != nil {
		return err
	}
	if _, err := run(ip, "", "route", "flush", "table", table); err != nil {
		return err
	}
	for _, p := range tunnel.AllowedIps {
		if _, err := run(ip, "", "route", "add", p, "dev", dev, "table", table); err != nil {
			return err
		}
	}
	return nil
}

// loadIKE writes the configuration of the tunnels of IKEv2 and has charon
// take it, started if needed; without any, charon stops. The caller holds
// t.mu.
func (t *tunnels) loadIKE(tunnels []*vpnvmv1.Tunnel, key map[string]int) error {
	any := false
	for _, tunnel := range tunnels {
		any = any || ikeKind(tunnel)
	}
	if !any {
		t.stopCharon()
		// Started again, charon knows none: each tunnel will be started.
		t.loaded, t.up, t.vips = nil, nil, nil
		t.failuresMu.Lock()
		t.failures = nil
		t.failuresMu.Unlock()
		return nil
	}
	conf, cas := swanctlConf(tunnels, key)
	// The certificate and the key of this computer, for the tunnels by it.
	certs, keys := map[string][]byte{}, map[string][]byte{}
	for _, tunnel := range tunnels {
		if ikeKind(tunnel) && computer(tunnel) {
			certs[tunnel.Id+".pem"], keys[tunnel.Id+".pem"] = tunnel.Ikev2.Certificate, tunnel.Ikev2.PrivateKey
		}
	}
	for dir, files := range map[string]map[string][]byte{"x509ca": cas, "x509": certs, "private": keys} {
		if err := writeDir(filepath.Join(swanctlDir, dir), files); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(swanctlDir, "swanctl.conf"), []byte(conf), 0o600); err != nil {
		return err
	}
	if err := t.startCharon(); err != nil {
		return err
	}
	if _, err := t.run(swanctlPath, "", "--load-all", "--noprompt"); err != nil {
		return err
	}
	t.startIKE(tunnels, key)
	return nil
}

// writeDir makes dir hold files alone, each 0600.
func writeDir(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if _, ok := files[e.Name()]; !ok {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// loadedIKE is what charon was given of a tunnel of IKEv2: what it needs to
// be connected again.
type loadedIKE struct {
	endpoint, allowed string
	key               int
	ikev2             *vpnvmv1.Ikev2
}

func loadedOf(t *vpnvmv1.Tunnel, key int) loadedIKE {
	return loadedIKE{t.Endpoint, strings.Join(t.AllowedIps, ","), key, proto.Clone(t.Ikev2).(*vpnvmv1.Ikev2)}
}

func (l loadedIKE) same(o loadedIKE) bool {
	return l.endpoint == o.endpoint && l.allowed == o.allowed && l.key == o.key && proto.Equal(l.ikev2, o.ikev2)
}

// startIKE connects the tunnels of IKEv2 charon just took: charon starts
// none itself (no start_action), for a connection only updated, such as a
// new password, would stay down (essai du 18 novembre 2026). A tunnel that
// changed starts again, its failure forgotten; one refused waits for
// another configuration, trying the same account again could lock it; one
// already connecting or up stays as it is. The caller holds t.mu; the
// commands run after, each waiting a second at most.
func (t *tunnels) startIKE(tunnels []*vpnvmv1.Tunnel, key map[string]int) {
	sas, err := t.listSAs()
	if err != nil {
		log.Printf("IKEv2: %v", err)
		sas = map[string]ikeSA{}
	}
	loaded := map[string]loadedIKE{}
	var commands [][]string
	t.failuresMu.Lock()
	for _, tunnel := range tunnels {
		if !ikeKind(tunnel) {
			continue
		}
		now := loadedOf(tunnel, key[tunnel.Id])
		loaded[tunnel.Id] = now
		before, known := t.loaded[tunnel.Id]
		changed := !known || !before.same(now)
		if changed {
			// Its interface may be new: its address is put again.
			delete(t.failures, tunnel.Id)
			delete(t.vips, tunnel.Id)
		} else if refused(t.failures[tunnel.Id]) {
			continue
		}
		name := ikeName(tunnel)
		if _, there := sas[name]; there {
			if !changed {
				continue
			}
			commands = append(commands, []string{"--terminate", "--ike", name, "--timeout", "1"})
		}
		commands = append(commands, []string{"--initiate", "--child", name, "--ike", name, "--timeout", "1"})
	}
	for id := range t.failures {
		if _, ok := loaded[id]; !ok {
			delete(t.failures, id)
		}
	}
	for id := range t.vips {
		if _, ok := loaded[id]; !ok {
			delete(t.vips, id)
		}
	}
	t.failuresMu.Unlock()
	t.loaded = loaded
	start := func() {
		for _, c := range commands {
			// Waited a second at most: charon goes on trying.
			if _, err := t.run(swanctlPath, "", c...); err != nil {
				log.Printf("IKEv2: %s %s: %v", c[0], c[2], err)
			}
		}
	}
	if t.command != nil {
		start()
		return
	}
	go start()
}

// probeView is tunnel as its probe sees it: of IKEv2, with the address its
// server gave, once up; the caller holds t.mu.
func (t *tunnels) probeView(tunnel *vpnvmv1.Tunnel) *vpnvmv1.Tunnel {
	vip, ok := t.vips[tunnel.Id]
	if !ikeKind(tunnel) || !ok {
		return tunnel
	}
	view := proto.Clone(tunnel).(*vpnvmv1.Tunnel)
	view.Addresses = []string{vip + "/32"}
	return view
}

// refused tells a failure that trying again with the same configuration
// would not mend.
func refused(f vpnvmv1.TunnelFailure) bool {
	return f != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED && f != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER
}

// failure is why the tunnel id of IKEv2 is down, unspecified when it is not
// known or the tunnel is up.
func (t *tunnels) failure(id string) vpnvmv1.TunnelFailure {
	t.failuresMu.Lock()
	defer t.failuresMu.Unlock()
	return t.failures[id]
}

func (t *tunnels) setFailure(id string, f vpnvmv1.TunnelFailure) {
	t.failuresMu.Lock()
	defer t.failuresMu.Unlock()
	if t.failures == nil {
		t.failures = map[string]vpnvmv1.TunnelFailure{}
	}
	if f == vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED {
		delete(t.failures, id)
		return
	}
	t.failures[id] = f
}

// startCharon runs charon, once, waits for its control socket and
// subscribes to its messages of failure (notify.go), one subscription for
// each charon, before any tunnel is started.
func (t *tunnels) startCharon() error {
	if t.charon != nil && t.charon.ProcessState == nil {
		return nil
	}
	if t.command != nil {
		// Tests: no process.
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(viciSocket), 0o755); err != nil {
		return err
	}
	t.closeNotify()
	cmd := exec.Command(charonPath)
	cmd.Env, cmd.Dir = []string{}, "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// Its journal goes to the console, unread.
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	t.charon = cmd
	// A new charon knows none of the tunnels: each is started.
	t.loaded = nil
	go func() {
		err := cmd.Wait()
		log.Printf("charon: stopped: %v", err)
	}()
	// Its sockets come with its plugins, while it starts: waited for, five
	// seconds at most, then never asked again.
	for range 50 {
		if _, err := os.Stat(viciSocket); err == nil {
			if conn, err := net.DialTimeout("unix", notifySocket, time.Second); err == nil {
				t.notify = conn
				go t.watchNotify(conn)
				log.Printf("charon: started")
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(viciSocket); err == nil {
		// Its tunnels work; only why one fails will not be told.
		log.Printf("charon: started, without error-notify")
		return nil
	}
	return errors.New("charon: no control socket")
}

// closeNotify ends the subscription to the messages of charon.
func (t *tunnels) closeNotify() {
	if t.notify != nil {
		_ = t.notify.Close()
		t.notify = nil
	}
}

// stopCharon ends charon and its tunnels.
func (t *tunnels) stopCharon() {
	if t.charon == nil || t.charon.ProcessState != nil {
		t.charon = nil
		t.closeNotify()
		return
	}
	_ = t.charon.Process.Signal(syscall.SIGTERM)
	t.charon = nil
	t.closeNotify()
}

// ikeSA is what charon says of the connection of a tunnel: up, with its
// tunnel installed, and the address the server gave.
type ikeSA struct {
	up  bool
	vip string
}

// listSAs asks charon the connections it holds, by vici (vici.go); in
// tests, the socket is the one given, none without.
func (t *tunnels) listSAs() (map[string]ikeSA, error) {
	socket := viciSocket
	if t.command != nil {
		if socket = t.vici; socket == "" {
			return map[string]ikeSA{}, nil
		}
	}
	return viciListSAs(socket)
}

// ikeStatuses gives the state of the tunnels of IKEv2 and puts on each
// interface the address its server gave; the caller holds t.mu.
func (t *tunnels) ikeStatuses(tunnels []*vpnvmv1.Tunnel) map[string]int64 {
	latest := map[string]int64{}
	before := t.vips
	t.up, t.vips = map[string]int64{}, map[string]string{}
	if t.charon == nil && t.command == nil {
		return latest
	}
	sas, err := t.listSAs()
	if err != nil {
		return latest
	}
	for _, tunnel := range tunnels {
		sa, ok := sas[ikeName(tunnel)]
		if !ikeKind(tunnel) || !ok || !sa.up || sa.vip == "" {
			continue
		}
		t.up[tunnel.Id], t.vips[tunnel.Id] = time.Now().Unix(), sa.vip
		// Up now: charon's dead peer detection takes down one that no
		// longer answers.
		latest[tunnel.Id] = time.Now().Unix()
		t.setFailure(tunnel.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED)
		// Put once, not at each status: its interface keeps it.
		if before[tunnel.Id] == sa.vip {
			continue
		}
		dev := vpnvm.Interface(tunnel.Id)
		if _, err := t.run(ip, "", "address", "replace", sa.vip+"/32", "dev", dev); err != nil {
			log.Printf("tunnel %s: address %s: %v", tunnel.Id, sa.vip, err)
			delete(t.vips, tunnel.Id)
		}
	}
	return latest
}
