package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/osixia/atoll/agent/internal/vmtest"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

func TestProbeWorkerPeer(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_WORKER_KERNEL_TEST") != "1" {
		t.Skip("isolated kernel test only")
	}
	// This test is selected only by vmtest.Peer, inside its own namespace.
	if _, err := net.InterfaceByName("peerwg"); err != nil {
		t.Skip("peer namespace only")
	}
	var clearPackets atomic.Int64
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int((unix.ETH_P_IP<<8)&0xffff|unix.ETH_P_IP>>8))
	if err != nil {
		t.Fatal(err)
	}
	remote, _ := net.InterfaceByName("remote")
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: remote.Index, Protocol: uint16((unix.ETH_P_IP<<8)&0xffff | unix.ETH_P_IP>>8)}); err != nil {
		t.Fatal(err)
	}
	go func() {
		packet := make([]byte, 65536)
		for {
			n, err := unix.Read(fd, packet)
			if err != nil {
				return
			}
			if bytes.Contains(packet[:n], []byte("ATOLL-WORKER-CLEAR-TEST")) {
				clearPackets.Add(1)
			}
		}
	}()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/packets" {
			_, _ = fmt.Fprint(w, clearPackets.Load())
			return
		}
		_, _ = io.WriteString(w, "intranet")
	})
	for _, secure := range []bool{false, true} {
		port := "8080"
		if secure {
			port = "8443"
		}
		listener, err := net.Listen("tcp4", "0.0.0.0:"+port)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(handler)
		_ = s.Listener.Close()
		s.Listener = listener
		if secure {
			s.StartTLS()
		} else {
			s.Start()
		}
		defer s.Close()
	}
	packet, err := net.ListenPacket("udp4", "10.8.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeA {
			a, _ := dns.NewRR(q.Question[0].Name + " 1 IN A 10.8.0.1")
			r.Answer = []dns.RR{a}
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = server.ActivateAndServe() }()
	fmt.Println("PEER READY")
	select {}
}

func TestProbeWorkerKernel(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_WORKER_KERNEL_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_WORKER_KERNEL_TEST=1 in an isolated container")
	}
	vmtest.Namespace(t, "vpn-peer")
	vmtest.IP(t, "link", "add", "outer", "type", "veth", "peer", "name", "remote")
	vmtest.IP(t, "link", "set", "remote", "netns", "vpn-peer")
	vmtest.IP(t, "addr", "add", "10.200.0.1/30", "dev", "outer")
	vmtest.IP(t, "link", "set", "outer", "up")
	vmtest.IP(t, "-n", "vpn-peer", "addr", "add", "10.200.0.2/30", "dev", "remote")
	vmtest.IP(t, "-n", "vpn-peer", "link", "set", "remote", "up")
	key := func() (string, string) {
		private := vmtest.Run(t, wg, "genkey")
		cmd := exec.Command(wg, "pubkey")
		cmd.Stdin = strings.NewReader(private)
		b, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return private, strings.TrimSpace(string(b))
	}
	private, public := key()
	peerPrivate, peerPublic := key()
	vmtest.IP(t, "-n", "vpn-peer", "link", "add", "peerwg", "type", "wireguard")
	peer := exec.Command("/usr/bin/ip", "netns", "exec", "vpn-peer", wg, "set", "peerwg", "listen-port", "51820", "private-key", "/proc/self/fd/0", "peer", public, "allowed-ips", "10.8.0.2/32")
	peer.Stdin = strings.NewReader(peerPrivate)
	if b, err := peer.CombinedOutput(); err != nil {
		t.Fatalf("peer WireGuard: %v: %s", err, b)
	}
	vmtest.IP(t, "-n", "vpn-peer", "addr", "add", "10.8.0.1/24", "dev", "peerwg")
	vmtest.IP(t, "-n", "vpn-peer", "link", "set", "peerwg", "up")
	tunnel := &vpnvmv1.Tunnel{Id: "a123456789ab", Addresses: []string{"10.8.0.2/24"}, Dns: []string{"10.8.0.1"}, Probe: "http://intranet.example:8080/", ProbeText: "intranet"}
	dev := vpnvm.Interface(tunnel.Id)
	vmtest.IP(t, "link", "add", dev, "type", "wireguard")
	if _, err := run(wg, private, "set", dev, "fwmark", "0x41544f4c", "private-key", "/proc/self/fd/0", "peer", peerPublic, "allowed-ips", "10.8.0.0/24", "endpoint", "10.200.0.2:51820"); err != nil {
		t.Fatal(err)
	}
	vmtest.IP(t, "addr", "add", "10.8.0.2/24", "dev", dev)
	vmtest.IP(t, "link", "set", dev, "up")
	vmtest.Peer(t, "vpn-peer", "TestProbeWorkerPeer")
	if _, _, _, err := ask(tunnel, nil); err != nil {
		t.Fatalf("root probe fixture: %v", err)
	}
	table, err := masking("clear0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run(nft, table, "-f", "/proc/self/fd/0"); err != nil {
		t.Fatal(err)
	}
	p := &probeWorker{}
	t.Cleanup(func() { _ = p.reset(1) })
	_, _, reached, err := p.ask(0, tunnel, nil)
	if err != nil || reached != "10.8.0.1" {
		t.Log(vmtest.Run(t, wg, "show", dev, "latest-handshakes"))
		t.Log(vmtest.Run(t, wg, "show", dev, "transfer"))
		t.Fatalf("probe through WireGuard and DNS: %s, %v", reached, err)
	}
	p.mu.Lock()
	w := p.worker
	p.mu.Unlock()
	vmtest.CheckWorker(t, w.PID())
	// A long-lived application stream survives the death/replacement of
	// the HTTP parser. No tunnel or interface is recreated.
	conn, err := net.DialTimeout("tcp4", "10.8.0.1:8080", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	before, _ := net.InterfaceByName(dev)
	w.Stop()
	_, _, reached, err = p.ask(0, tunnel, nil)
	if err != nil || reached != "10.8.0.1" {
		t.Fatalf("worker restart: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: intranet\r\n\r\n")
	body, err := io.ReadAll(conn)
	if err != nil || !bytes.Contains(body, []byte("intranet")) {
		t.Fatalf("application interrupted by parser restart: %v, %q", err, body)
	}
	after, _ := net.InterfaceByName(dev)
	if before.Index != after.Index {
		t.Fatal("tunnel recreated")
	}
	tunnel.Probe = "https://intranet.example:8443/"
	keyHash, _, _, err := p.ask(0, tunnel, nil)
	if err != nil || len(keyHash) != sha256.Size {
		t.Fatalf("TLS probe: %x %v", keyHash, err)
	}
	// Simulate arbitrary code running as the worker, even outside its jail
	// and without seccomp. It still cannot put plaintext on the outer link
	// to the very UDP endpoint which the VPN VM is authorised to reach.
	cmd := exec.Command("/test", "-test.run=^TestProbeWorkerClearOutputDenied$")
	cmd.Env = append(os.Environ(), "OSIXIA_ATOLL_WORKER_CLEAR_HELPER=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 64001, Gid: 64001, Groups: []uint32{}}}
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clear output: %v: %s", err, b)
	}
	count := func() string {
		r, err := http.Get("http://10.200.0.2:8080/packets")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	time.Sleep(50 * time.Millisecond)
	if got := count(); got != "0" {
		t.Fatalf("worker leaked plaintext: %s packets", got)
	}
	control, err := net.Dial("udp4", "10.200.0.2:51820")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(control, "ATOLL-WORKER-CLEAR-TEST")
	_ = control.Close()
	time.Sleep(50 * time.Millisecond)
	if got := count(); got != "1" {
		t.Fatalf("observer positive control: %s", got)
	}
	// The worker is idle between requests; no heartbeat, timer or polling.
	p.mu.Lock()
	pid := p.worker.PID()
	p.mu.Unlock()
	ticks := func() int64 {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(b))
		u, _ := strconv.ParseInt(f[13], 10, 64)
		s, _ := strconv.ParseInt(f[14], 10, 64)
		return u + s
	}
	first := ticks()
	time.Sleep(2 * time.Second)
	t.Logf("worker idle CPU ticks over 2 s: %d", ticks()-first)
}

func TestProbeWorkerClearOutputDenied(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_WORKER_CLEAR_HELPER") != "1" {
		t.Skip("isolated helper only")
	}
	conn, err := net.Dial("udp4", "10.200.0.2:51820")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var markErr error
	if err := raw.Control(func(fd uintptr) { markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x41544f4c) }); err != nil {
		t.Fatal(err)
	}
	if markErr != unix.EPERM {
		t.Fatalf("worker could forge encrypted packet mark: %v", markErr)
	}
	_, _ = io.WriteString(conn, "ATOLL-WORKER-CLEAR-TEST")
	tcp, err := net.DialTimeout("tcp4", "10.200.0.2:8080", 200*time.Millisecond)
	if err == nil {
		tcp.Close()
		t.Fatal("worker reached the outer web server")
	}
}
