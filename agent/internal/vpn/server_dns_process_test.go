package vpn

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// Run only in a disposable, offline system with its only resolver on
// loopback. The agent and this test are both built with CGO_ENABLED=0.
func TestServerDNSProcess(t *testing.T) {
	binary := os.Getenv("ATOLL_TEST_DNS_WORKER")
	if binary == "" {
		t.Skip("requires a disposable system")
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || strings.TrimSpace(string(b)) != "nameserver 127.0.0.1" {
		t.Fatal("expected only the test resolver on loopback")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	asWorker := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	for _, attr := range []*syscall.SysProcAttr{nil, asWorker} {
		cmd := exec.CommandContext(ctx, binary, "--resolve-servers")
		cmd.SysProcAttr = attr
		if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
			t.Fatalf("ordinary launch should be refused: %v", err)
		}
	}
	stub, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	srv := &dns.Server{PacketConn: stub, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if len(req.Question) != 1 || req.Question[0].Qtype != dns.TypeA {
			t.Error("unexpected DNS question")
			return
		}
		q := req.Question[0]
		if q.Name != "vpn.example.org." && q.Name != "clock.example.org." {
			t.Error("unintended DNS query reached the stub")
			return
		}
		m := new(dns.Msg).SetReply(req)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)}}
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := os.NewFile(uintptr(pair[0]), "agent"), os.NewFile(uintptr(pair[1]), "worker")
	defer remote.Close()
	conn, err := net.FileConn(local)
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	s := serverDNS{conn: conn}
	defer s.close()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, binary, "--resolve-servers")
	cmd.SysProcAttr = asWorker
	cmd.Stdin, cmd.Stdout, cmd.Stderr = remote, remote, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	remote.Close()
	defer func() {
		s.close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("%v: %s", err, stderr.String())
		}
	}()
	for _, name := range []string{"vpn.example.org", "clock.example.org"} {
		got, err := s.lookup(ctx, name)
		if err != nil || len(got) != 1 || got[0].String() != "192.0.2.7" {
			t.Fatal(got, err)
		}
	}
	s.firewall = true
	if got, err := s.lookup(ctx, "outside.example.org"); err == nil {
		t.Fatal("bypassed firewall", got)
	}
}
