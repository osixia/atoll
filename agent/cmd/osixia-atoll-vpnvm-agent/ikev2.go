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
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/vminit"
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
// incoming tunnel by the address of its server and the local one, each
// tunnel having its own (vpnvm.EncryptedSource): several tunnels to one
// server stay apart. The key follows that address, not the order of the
// configuration, so that a tunnel removed leaves the others connected.

const (
	charonPath  = "/usr/lib/ipsec/charon"
	swanctlPath = "/usr/sbin/swanctl"
	// charonDir is where the strongSwan of Debian keeps its sockets.
	charonDir  = "/run/strongswan"
	viciSocket = charonDir + "/charon.vici"
	// firstKey is the key of the VTI interface of the first slot (ikeKey).
	firstKey = 2000
)

// swanctlDir is where the configuration of strongSwan is written; tests
// move it.
var swanctlDir = "/etc/swanctl"

// ikeKind tells a tunnel of IKEv2.
func ikeKind(t *vpnvmv1.Tunnel) bool { return t.Kind == vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 }

// computer tells a tunnel of IKEv2 by the certificate of this computer,
// rather than by the account of the person.
func computer(t *vpnvmv1.Tunnel) bool { return len(t.Ikev2.GetCertificate()) > 0 }

// ikeKey is the key of the VTI interface of the tunnel, that of its local
// address, checked by vpnvm.Validate.
func ikeKey(t *vpnvmv1.Tunnel) int {
	slot, _ := vpnvm.EncryptedSlot(t.LocalAddress)
	return firstKey + slot
}

// ikeName is the name of the connection of the tunnel in strongSwan.
func ikeName(t *vpnvmv1.Tunnel) string { return "t" + t.Id }

// swanctlConf writes the configuration of the tunnels of IKEv2, each from
// its local address with the key of its VTI interface, and their
// authorities by name. Without MOBIKE, which would tell each server the
// addresses of the other tunnels and could move a tunnel to one of them; a
// change of the network outside is followed by the NAT traversal. Its
// algorithms, when it keeps to some, replace those of strongSwan, for its
// renewals too; they come from the closed list of ikealgo alone
// (vpnvm.Validate).
func swanctlConf(tunnels []*vpnvmv1.Tunnel) (string, map[string][]byte) {
	var b strings.Builder
	cas := map[string][]byte{}
	b.WriteString("connections {\n")
	for _, t := range tunnels {
		if !ikeKind(t) {
			continue
		}
		endpoint := netip.MustParseAddrPort(t.Endpoint)
		id := strconv.Itoa(ikeKey(t))
		cas[t.Id+".pem"] = t.Ikev2.Ca
		// keyingtries: a server that does not answer is tried again and
		// again; refused, never (essai du 18 novembre 2026).
		fmt.Fprintf(&b, "\t%s {\n\t\tversion = 2\n\t\tmobike = no\n\t\tlocal_addrs = %s\n\t\tremote_addrs = %s\n\t\tremote_port = %d\n\t\tencap = yes\n\t\tvips = 0.0.0.0\n\t\tdpd_delay = 30s\n\t\tkeyingtries = 0\n", ikeName(t), t.LocalAddress, endpoint.Addr(), endpoint.Port())
		if a := t.Ikev2.IkeAlgorithms; len(a) > 0 {
			fmt.Fprintf(&b, "\t\tproposals = %s\n", strings.Join(a, ","))
		}
		if computer(t) {
			// By its certificate, which names it to the server, sent even
			// to a server that does not ask for it (essai du 18 novembre
			// 2026: refused otherwise).
			fmt.Fprintf(&b, "\t\tsend_cert = always\n\t\tlocal {\n\t\t\tauth = pubkey\n\t\t\tcerts = %s.pem\n\t\t}\n", t.Id)
		} else {
			fmt.Fprintf(&b, "\t\tlocal {\n\t\t\tauth = eap-mschapv2\n\t\t\teap_id = %s\n\t\t}\n", t.Ikev2.Identity)
		}
		// The signatures accepted of the server hold for the certificates that
		// prove it as well.
		server := "pubkey"
		if a := t.Ikev2.Signatures; len(a) > 0 {
			server = strings.Join(a, "-")
		}
		esp := ""
		if a := t.Ikev2.EspAlgorithms; len(a) > 0 {
			esp = "\t\t\t\tesp_proposals = " + strings.Join(a, ",") + "\n"
		}
		fmt.Fprintf(&b, "\t\tremote {\n\t\t\tauth = %s\n\t\t\tid = %s\n\t\t\tcacerts = %s.pem\n\t\t}\n", server, t.Ikev2.ServerId, t.Id)
		fmt.Fprintf(&b, "\t\tchildren {\n\t\t\t%s {\n%s\t\t\t\tremote_ts = %s\n\t\t\t\tmark_in = %s\n\t\t\t\tmark_out = %s\n\t\t\t\tdpd_action = restart\n\t\t\t\tclose_action = start\n\t\t\t}\n\t\t}\n\t}\n", ikeName(t), esp, strings.Join(t.AllowedIps, ","), id, id)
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

// mountIKE sets up the VTI interface of the tunnel, from its local address
// toward its server, and
// its routing table, as mount does for WireGuard. The policies of IPsec are
// those of charon, marked with key: the interface checks none of its own
// (disable_policy), and sends none of its packets elsewhere. Its
// destinations are unreachable unless open, its address being on it
// (address.go).
func mountIKE(tunnel *vpnvmv1.Tunnel, table string, open bool, run func(string, string, ...string) (string, error), sysctl func(path, value string) error) error {
	dev := vpnvm.Interface(tunnel.Id)
	server := netip.MustParseAddrPort(tunnel.Endpoint).Addr().String()
	k := strconv.Itoa(ikeKey(tunnel))
	if _, err := run(ip, "", "link", "show", "dev", dev); err != nil {
		if _, err := run(ip, "", "link", "add", "dev", dev, "type", "vti", "key", k, "local", tunnel.LocalAddress, "remote", server); err != nil {
			return err
		}
	} else if _, err := run(ip, "", "link", "set", "dev", dev, "type", "vti", "key", k, "local", tunnel.LocalAddress, "remote", server); err != nil {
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
	return routeIKE(tunnel, table, open, run)
}

// loadIKE writes the configuration of the tunnels of IKEv2 and has charon
// take it, started if needed; without any, charon stops. The caller holds
// t.mu.
func (t *tunnels) loadIKE(tunnels []*vpnvmv1.Tunnel) error {
	any := false
	for _, tunnel := range tunnels {
		any = any || ikeKind(tunnel)
	}
	if !any {
		t.stopCharon()
		// Started again, charon knows none: each tunnel will be started.
		t.loaded, t.up, t.vips, t.given = nil, nil, nil, nil
		t.failuresMu.Lock()
		t.failures = nil
		t.failuresMu.Unlock()
		return nil
	}
	conf, cas := swanctlConf(tunnels)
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
	return t.startIKE(tunnels)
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
	local, endpoint, allowed string
	ikev2                    *vpnvmv1.Ikev2
}

func loadedOf(t *vpnvmv1.Tunnel) loadedIKE {
	return loadedIKE{t.LocalAddress, t.Endpoint, strings.Join(t.AllowedIps, ","), proto.Clone(t.Ikev2).(*vpnvmv1.Ikev2)}
}

func (l loadedIKE) same(o loadedIKE) bool {
	return l.local == o.local && l.endpoint == o.endpoint && l.allowed == o.allowed && proto.Equal(l.ikev2, o.ikev2)
}

// endIKE ends, before their interfaces go, the connections of the tunnels
// next no longer has at the same local address: charon keeps those whose
// configuration is only removed, and the tunnel that takes the address next
// must find no association of theirs. Ended at once even if the server does
// not answer; an error leaves the configuration failed, nothing opening. The
// caller holds t.mu.
func (t *tunnels) endIKE(next []*vpnvmv1.Tunnel) error {
	var gone []string
	kept := false
	for id, before := range t.loaded {
		if slices.ContainsFunc(next, func(n *vpnvmv1.Tunnel) bool {
			return n.Id == id && ikeKind(n) && n.LocalAddress == before.local
		}) {
			kept = true
		} else {
			gone = append(gone, id)
		}
	}
	// None left: a new charon starts without any association, if there is
	// one (startCharon).
	if len(gone) == 0 || !kept && !slices.ContainsFunc(next, ikeKind) || t.charonStopped() {
		return nil
	}
	sas, err := t.listSAs()
	if err != nil {
		return err
	}
	// Together: each waits a second at most for its server. Without answer,
	// swanctl fails although the connection ends: only the list tells.
	listed := func(sas map[string]ikeSA) bool {
		return slices.ContainsFunc(gone, func(id string) bool { _, there := sas["t"+id]; return there })
	}
	var wait sync.WaitGroup
	for _, id := range gone {
		if _, there := sas["t"+id]; there {
			wait.Go(func() { _, _ = t.run(swanctlPath, "", terminate("t"+id)...) })
		}
	}
	wait.Wait()
	for try := 0; listed(sas); try++ {
		if try == 10 {
			return errors.New("IKEv2: a connection removed does not end")
		}
		if try > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		if sas, err = t.listSAs(); err != nil {
			return err
		}
	}
	for _, id := range gone {
		delete(t.loaded, id)
	}
	return nil
}

// terminate are the arguments of swanctl that end the connection name, after
// a second without answer of its server.
func terminate(name string) []string {
	return []string{"--terminate", "--ike", name, "--force", "--timeout", "1"}
}

// startIKE connects the tunnels of IKEv2 charon just took: charon starts
// none itself (no start_action), for a connection only updated, such as a
// new password, would stay down (essai du 18 novembre 2026). A tunnel that
// changed starts again, its failure forgotten; one refused waits for
// another configuration, trying the same account again could lock it; one
// already connecting or up stays as it is, unless its address was refused.
// The destinations of one that starts again are closed until it has an
// address, and an error tells one that could not be. The caller holds t.mu; the
// commands run after, each waiting a second at most.
func (t *tunnels) startIKE(tunnels []*vpnvmv1.Tunnel) error {
	sas, err := t.listSAs()
	if err != nil {
		log.Printf("IKEv2: %v", err)
		sas = map[string]ikeSA{}
	}
	loaded := map[string]loadedIKE{}
	var commands [][]string
	var failed error
	t.failuresMu.Lock()
	for i, tunnel := range tunnels {
		if !ikeKind(tunnel) {
			continue
		}
		now := loadedOf(tunnel)
		loaded[tunnel.Id] = now
		before, known := t.loaded[tunnel.Id]
		changed := !known || !before.same(now)
		if changed {
			// Its interface may be new: its address is put again.
			delete(t.failures, tunnel.Id)
			delete(t.vips, tunnel.Id)
			if _, open := t.given[tunnel.Id]; open {
				if err := t.closeIKE(tunnel, i); err != nil {
					failed = err
				}
			}
		} else if refused(t.failures[tunnel.Id]) {
			continue
		}
		name := ikeName(tunnel)
		if sa, there := sas[name]; there {
			// Without algorithms in common for its traffic, the connection
			// stays, of no use.
			failure := t.failures[tunnel.Id]
			if !changed && failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS && (sa.up || failure != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS) {
				continue
			}
			commands = append(commands, terminate(name))
		}
		if t.retried == nil {
			t.retried = map[string]time.Time{}
		}
		t.retried[tunnel.Id] = time.Now()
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
	for id := range t.given {
		if _, ok := loaded[id]; !ok {
			delete(t.given, id)
		}
	}
	for id := range t.retried {
		if _, ok := loaded[id]; !ok {
			delete(t.retried, id)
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
		return failed
	}
	go start()
	return failed
}

// recheckAfter is the least the clock moves by for the certificates to be
// judged again: less changes nothing to dates given in days, and would cut
// tunnels that work.
const recheckAfter = time.Minute

// clockMoved has the certificates of the tunnels of IKEv2 judged again, the
// clock of the VM moved by moved (ARCHITECTURE.md 9): charon reads their
// dates only as it connects. Each connects again, up or refused for its
// certificate, that of the server or of this computer; one whose account was
// refused waits for another configuration, trying it again could lock it.
func (t *tunnels) clockMoved(moved time.Duration) {
	if moved.Abs() < recheckAfter {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.config == nil || t.charonStopped() {
		return
	}
	for _, tunnel := range t.config.Tunnels {
		if ikeKind(tunnel) && (computer(tunnel) || t.failure(tunnel.Id) != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED) {
			// Unknown to startIKE, it is ended if it is there, then started.
			delete(t.loaded, tunnel.Id)
		}
	}
	if err := t.startIKE(t.config.Tunnels); err != nil {
		log.Printf("IKEv2: %v", err)
	}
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

// algorithmsRetry is how long a tunnel without algorithms in common with its
// server waits before it is started again.
const algorithmsRetry = time.Minute

// retryAlgorithms starts again, each minute, the tunnels whose server had no
// algorithms in common with them: charon gives up at that answer, which
// anyone on the path can forge before the server proves itself, and the
// server may be mended; and those ended for the address it gave. The caller holds t.mu.
func (t *tunnels) retryAlgorithms(tunnels []*vpnvmv1.Tunnel) {
	due := slices.ContainsFunc(tunnels, func(n *vpnvmv1.Tunnel) bool {
		f := t.failure(n.Id)
		return ikeKind(n) && (f == vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS || f == vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS) && time.Since(t.retried[n.Id]) >= algorithmsRetry
	})
	if due && !t.failed {
		if err := t.startIKE(tunnels); err != nil {
			log.Printf("IKEv2: %v", err)
		}
	}
}

// refused tells a failure that trying again with the same configuration
// would not mend. Algorithms are not of them: said before the server proves
// itself.
func refused(f vpnvmv1.TunnelFailure) bool {
	switch f {
	case vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS:
		return false
	}
	return true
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
	if t.command != nil {
		// Tests: no process.
		return nil
	}
	if !t.charonStopped() {
		return nil
	}
	if err := os.MkdirAll(charonDir, 0o755); err != nil {
		return err
	}
	// Nothing left in the kernel of a charon killed or failed: this one takes
	// the same addresses and keys.
	for _, what := range []string{"state", "policy"} {
		if _, err := t.run(ip, "", "xfrm", what, "flush"); err != nil {
			return err
		}
	}
	t.closeNotify()
	cmd := exec.Command(charonPath)
	cmd.Env, cmd.Dir = []string{}, "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// Its journal goes to the console, unread.
	cmd.Stdout, cmd.Stderr = vminit.Console(), vminit.Console()
	if err := cmd.Start(); err != nil {
		return err
	}
	t.charon, t.charonEnded = cmd, make(chan struct{})
	ended := t.charonEnded
	// A new charon knows none of the tunnels: each is started.
	t.loaded = nil
	go func() {
		err := cmd.Wait()
		close(ended)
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

// charonStopped tells that charon does not run.
func (t *tunnels) charonStopped() bool {
	if t.command != nil {
		// Tests: no process, but its socket when one is given.
		return t.vici == ""
	}
	if t.charon == nil {
		return true
	}
	select {
	case <-t.charonEnded:
		return true
	default:
		return false
	}
}

// stopCharon ends charon and its tunnels, and waits for its end, three
// seconds at most before killing it: the next one refuses to start beside
// it.
func (t *tunnels) stopCharon() {
	if t.charon != nil && !t.charonStopped() {
		_ = t.charon.Process.Signal(syscall.SIGTERM)
		select {
		case <-t.charonEnded:
		case <-time.After(3 * time.Second):
			_ = t.charon.Process.Kill()
			<-t.charonEnded
		}
	}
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

// ikeStatuses gives the state of the tunnels of IKEv2 and has each stand on
// the address its server gave (address.go), up only then; the caller holds
// t.mu.
func (t *tunnels) ikeStatuses(tunnels []*vpnvmv1.Tunnel) map[string]int64 {
	latest := map[string]int64{}
	t.up, t.vips = map[string]int64{}, map[string]string{}
	if t.charon == nil && t.command == nil {
		return latest
	}
	sas, err := t.listSAs()
	if err != nil {
		return latest
	}
	// A tunnel down keeps its address, to find it again; not once the server
	// gives it to another.
	taken := map[string]bool{}
	for _, tunnel := range tunnels {
		if sa := sas[ikeName(tunnel)]; ikeKind(tunnel) && sa.up {
			taken[sa.vip] = true
		}
	}
	for i, tunnel := range tunnels {
		if given := t.given[tunnel.Id]; ikeKind(tunnel) && given != "" && !sas[ikeName(tunnel)].up && taken[given] {
			if err := t.closeIKE(tunnel, i); err != nil {
				log.Printf("tunnel %s: address %s not taken off: %v", tunnel.Id, given, err)
			}
		}
	}
	for i, tunnel := range tunnels {
		sa, ok := sas[ikeName(tunnel)]
		if !ikeKind(tunnel) || !ok || !sa.up || sa.vip == "" {
			continue
		}
		if err := t.addressIKE(tunnel, i, sa.vip); err != nil {
			log.Printf("tunnel %s: address %s: %v", tunnel.Id, sa.vip, err)
			continue
		}
		t.up[tunnel.Id], t.vips[tunnel.Id] = time.Now().Unix(), sa.vip
		// Up now: charon's dead peer detection takes down one that no
		// longer answers.
		latest[tunnel.Id] = time.Now().Unix()
		t.setFailure(tunnel.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_UNSPECIFIED)
	}
	return latest
}
