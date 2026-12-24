package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/mdmfetch"
)

// Opt-in only, on a disposable system: osixia-atoll-fetch and its units
// (osixia-atoll-mdm-fetch.socket and @.service) installed,
// osixia-atoll-agent.service active, any program of its own, and a kernel
// without the addresses 192.0.2.0/24. An MDM in another network namespace,
// its name given by a DNS server beside it, /etc/resolv.conf replaced for
// the test: systemd starts the transport for each exchange, under its
// account and its confinement.
func TestMDMTransportRealSystemd(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("OSIXIA_ATOLL_TEST_SYSTEMD") != "1" {
		t.Skip("requires explicit systemd integration run as root")
	}
	const (
		namespace = "atoll-mdm-test"
		address   = "192.0.2.2"
		name      = "mdm.example.org"
		port      = "8443"
		origin    = "https://" + name + ":" + port
	)
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return string(out)
	}
	run("ip", "netns", "add", namespace)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "delete", namespace).Run() })
	run("ip", "link", "add", "atoll-mdm0", "type", "veth", "peer", "name", "atoll-mdm1", "netns", namespace)
	run("ip", "address", "add", "192.0.2.1/24", "dev", "atoll-mdm0")
	run("ip", "link", "set", "atoll-mdm0", "up")
	run("ip", "-n", namespace, "address", "add", address+"/24", "dev", "atoll-mdm1")
	run("ip", "-n", namespace, "link", "set", "atoll-mdm1", "up")
	resolver, err := os.ReadFile("/etc/resolv.conf")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile("/etc/resolv.conf", resolver, 0o644) })
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+address+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var secure net.Listener
	var names net.PacketConn
	inNamespace(t, namespace, func() {
		if secure, err = net.Listen("tcp4", address+":"+port); err == nil {
			names, err = net.ListenPacket("udp4", address+":53")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secure.Close(); names.Close() })
	go answerNames(names, net.ParseIP(address).To4())

	now := time.Now()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	authority := func(of *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
		c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, c, c, &of.PublicKey, of)
		if err != nil {
			t.Fatal(err)
		}
		return c, der
	}
	caKey, serverKey, device := key(), key(), key()
	ca, caDER := authority(caKey)
	_, otherCA := authority(key())
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	link := mdmexchange.Link{Origin: origin, Computer: "pc-1"}
	message := bytes.Repeat([]byte{7}, mdmexchange.Max)
	// The transports that wait for an answer, as the kernel sees them.
	waiting, answer := make(chan string, 8), make(chan struct{})
	server := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l, err := mdmexchange.CheckCertificate(r.TLS.PeerCertificates[0].Raw, time.Now(), func(mdmexchange.Link) (*ecdsa.PublicKey, error) { return &device.PublicKey, nil }); err != nil || l != link {
			t.Error("certificate of the computer", l, err)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if string(body) == "wait" {
			pid := strings.TrimSpace(run("pgrep", "-n", "-f", "^/usr/libexec/osixia-atoll/osixia-atoll-fetch --mdm$"))
			status, _ := os.ReadFile("/proc/" + pid + "/status")
			waiting <- "Pid: " + pid + "\n" + string(status)
			select {
			case <-answer:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	})}
	go server.Serve(tls.NewListener(secure, &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: serverKey}}}))
	t.Cleanup(func() { server.Close() })

	exchange := func(ctx context.Context, origin string, authority, sealed []byte) ([]byte, error) {
		return fetchMDMTransport{}.Exchange(ctx, origin, authority, func(k *ecdsa.PublicKey) ([]byte, error) {
			return mdmexchange.Certificate(link, device, k, time.Now())
		}, sealed)
	}
	start := time.Now()
	if got, err := exchange(t.Context(), origin, caDER, message); err != nil || !bytes.Equal(got, message) {
		t.Fatalf("largest message: %d bytes, %v; %s", len(got), err, run("journalctl", "-b", "-o", "cat", "--no-pager", "-n", "20"))
	}
	t.Logf("largest message and answer (%d bytes each) in %v", len(message), time.Since(start).Round(time.Millisecond))
	if _, err := exchange(t.Context(), origin, otherCA, message); !errors.Is(err, errMDMServer) {
		t.Errorf("another authority: %v", err)
	}
	if _, err := exchange(t.Context(), "https://"+name+":8444", caDER, message); !errors.Is(err, errMDMUnreachable) {
		t.Errorf("closed port: %v", err)
	}
	if _, err := exchange(t.Context(), "https://127.0.0.1:"+port, caDER, message); !errors.Is(err, errMDMUnreachable) {
		t.Errorf("address of this computer: %v", err)
	}

	// Two at once, and no more.
	type outcome struct {
		answer []byte
		err    error
	}
	ended := make(chan outcome, 3)
	field := func(status, name string) string {
		for line := range strings.Lines(status) {
			if v, ok := strings.CutPrefix(line, name+":"); ok {
				return strings.Join(strings.Fields(v), " ")
			}
		}
		return ""
	}
	gone := func(pid string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Stat("/proc/" + pid); err != nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("transport %s still runs", pid)
			}
		}
	}
	var pids []string
	for range 2 {
		go func() {
			b, err := exchange(t.Context(), origin, caDER, []byte("wait"))
			ended <- outcome{b, err}
		}()
		select {
		case status := <-waiting:
			uid := strings.Fields(field(status, "Uid"))[0]
			n, _ := strconv.Atoi(uid)
			if n < 61184 || n > 65519 || field(status, "Groups") != uid && field(status, "Groups") != "" || field(status, "CapEff") != "0000000000000000" ||
				field(status, "CapBnd") != "0000000000000000" || field(status, "NoNewPrivs") != "1" || field(status, "Seccomp") != "2" {
				t.Errorf("transport: %s", status)
			}
			t.Logf("transport under %s, %s", uid, field(status, "VmHWM"))
			pids = append(pids, strings.Fields(field(status, "Pid"))[0])
		case <-time.After(20 * time.Second):
			t.Fatal("no exchange")
		}
	}
	if pids[0] == pids[1] {
		t.Fatal("one transport for two exchanges")
	}
	if _, err := exchange(t.Context(), origin, caDER, []byte("third")); !errors.Is(err, errMDMUnreachable) {
		t.Errorf("third at once: %v", err)
	}
	close(answer)
	for range 2 {
		if o := <-ended; o.err != nil || string(o.answer) != "wait" {
			t.Errorf("%q, %v", o.answer, o.err)
		}
	}

	// Given up by the agent, the transport ends. The two before are first,
	// for systemd to take another.
	for _, pid := range pids {
		gone(pid)
	}
	answer = make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		b, err := exchange(ctx, origin, caDER, []byte("wait"))
		ended <- outcome{b, err}
	}()
	select {
	case status := <-waiting:
		cancel()
		if o := <-ended; !errors.Is(o.err, context.Canceled) {
			t.Error(o.err)
		}
		gone(strings.Fields(field(status, "Pid"))[0])
	case o := <-ended:
		t.Fatalf("no exchange: %v", o.err)
	}

	// The socket is the agent's alone.
	other := exec.Command("/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "/usr/bin/test", "-w", mdmfetch.Socket)
	if err := other.Run(); err == nil {
		t.Error("socket open to another account")
	}
}

// inNamespace runs f on a thread of the network namespace, then gives the
// thread back to its own.
func inNamespace(t *testing.T, namespace string, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	other, err := os.Open("/run/netns/" + namespace)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Setns(int(other.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	f()
	if err := unix.Setns(int(own.Fd()), unix.CLONE_NEWNET); err != nil {
		panic("network namespace: " + err.Error())
	}
}

// answerNames gives address for every name, and no IPv6 one.
func answerNames(c net.PacketConn, address net.IP) {
	b := make([]byte, 512)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		// The header, then one question: labels, a zero, its type and class.
		end := 12
		for end < n && b[end] != 0 {
			end += int(b[end]) + 1
		}
		if end+5 > n {
			continue
		}
		question := b[12 : end+5]
		kind := binary.BigEndian.Uint16(b[end+1:])
		reply := append([]byte{b[0], b[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
		if kind == 1 {
			reply[7] = 1
			reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			reply = append(reply, address...)
		}
		_, _ = c.WriteTo(reply, from)
	}
}
