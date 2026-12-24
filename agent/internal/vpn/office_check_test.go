package vpn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	officecheckv1 "github.com/osixia/atoll/agent/internal/officecheckproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/probesign"
	"golang.org/x/sys/unix"
)

// played is the task played by task, whose end of the channel closes once it
// returns.
func played(task func(net.Conn)) officeCheck {
	return officeCheck{dial: func(context.Context) (net.Conn, error) {
		agent, worker, err := socketPair()
		if err != nil {
			return nil, err
		}
		go func() {
			defer worker.Close()
			task(worker)
		}()
		return agent, nil
	}}
}

// socketPair is a channel as that of systemd, which buffers what net.Pipe
// would not.
func socketPair() (a, b net.Conn, err error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	first, second := os.NewFile(uintptr(fds[0]), "agent"), os.NewFile(uintptr(fds[1]), "task")
	defer first.Close()
	defer second.Close()
	if a, err = net.FileConn(first); err != nil {
		return nil, nil, err
	}
	if b, err = net.FileConn(second); err != nil {
		a.Close()
		return nil, nil, err
	}
	return a, b, nil
}

// localTask is the real task, in this process: a page may be on loopback,
// and nothing is sealed.
func localTask() officeCheck {
	return played(func(c net.Conn) {
		_ = officeTask{page: func(netip.Addr) bool { return true }, seal: func() error { return nil }}.serve(c)
	})
}

// signedProof is the proof of a signed page at address, and what signs it.
func signedProof(address string) (proof, func(host string, challenge []byte) []byte) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	return proof{url: "http://" + address + "/", address: address, host: address, signer: public},
		func(host string, challenge []byte) []byte {
			return probesign.Answer(ed25519.Sign(private, probesign.Message(host, challenge)))
		}
}

// asked reads what the agent asks of the task.
func asked(c net.Conn) *officecheckv1.Request {
	r := &officecheckv1.Request{}
	_ = frame.Read(c, r, officeCheckFrame, nil)
	return r
}

// A task that lies proves nothing: the agent checks the signature of its own
// challenge, for the address it chose.
func TestOfficeCheckLies(t *testing.T) {
	pr, sign := signedProof("10.1.2.3:8080")
	_, stranger := signedProof("10.1.2.3:8080")
	answer := func(a *officecheckv1.Answer) func(net.Conn) {
		return func(c net.Conn) { _ = frame.Write(c, a, 4096) }
	}
	var former []byte
	honest := func(c net.Conn) {
		p := asked(c).GetPage()
		if a, _ := netip.AddrFromSlice(p.GetAddress()); a.String() != "10.1.2.3" || p.Port != 8080 || p.Https {
			t.Errorf("asked %v", p)
		}
		if bytes.Equal(former, p.Challenge) {
			t.Error("the same challenge twice")
		}
		former = p.Challenge
		answer(&officecheckv1.Answer{Page: sign(pr.host, p.Challenge)})(c)
	}
	for range 2 {
		if !played(honest).proves(t.Context(), pr) {
			t.Fatal("a signed answer does not prove")
		}
	}
	old := sign(pr.host, former)
	for name, task := range map[string]func(net.Conn){
		"nothing": func(c net.Conn) { asked(c) },
		"a claim": func(c net.Conn) { asked(c); answer(&officecheckv1.Answer{Page: []byte("yes")})(c) },
		"replay":  func(c net.Conn) { asked(c); answer(&officecheckv1.Answer{Page: old})(c) },
		"another key": func(c net.Conn) {
			answer(&officecheckv1.Answer{Page: stranger(pr.host, asked(c).GetPage().Challenge)})(c)
		},
		"another page": func(c net.Conn) {
			answer(&officecheckv1.Answer{Page: sign("10.1.2.4:8080", asked(c).GetPage().Challenge)})(c)
		},
		"too long": func(c net.Conn) {
			answer(&officecheckv1.Answer{Page: append(sign(pr.host, asked(c).GetPage().Challenge), make([]byte, 1000)...)})(c)
		},
		"two answers": func(c net.Conn) {
			answer(&officecheckv1.Answer{Page: sign(pr.host, asked(c).GetPage().Challenge), Ipv4: [][]byte{{10, 1, 2, 3}}})(c)
		},
		"not a message": func(c net.Conn) { asked(c); _, _ = c.Write([]byte{0, 0, 0, 2, 0xff, 0xff}) },
		"a huge frame":  func(c net.Conn) { asked(c); _, _ = c.Write([]byte{0xff, 0xff, 0xff, 0xff}) },
	} {
		if played(task).proves(t.Context(), pr) {
			t.Errorf("%s proves", name)
		}
	}
}

// An address the task gives is a private one or none.
func TestOfficeCheckResolve(t *testing.T) {
	pr := proof{name: "intranet.example", resolver: "10.9.0.1:53"}
	for name, c := range map[string]struct {
		ipv4 [][]byte
		want string
	}{
		"private":        {[][]byte{{10, 9, 0, 20}}, "10.9.0.20"},
		"public first":   {[][]byte{{192, 0, 2, 7}, {10, 9, 0, 20}}, "10.9.0.20"},
		"public":         {[][]byte{{192, 0, 2, 7}}, ""},
		"loopback":       {[][]byte{{127, 0, 0, 1}}, ""},
		"not an address": {[][]byte{{10, 9}}, ""},
		"IPv6":           {[][]byte{make([]byte, 16)}, ""},
		"too many":       {slicesOf(officeCheckAddresses+1, []byte{10, 9, 0, 20}), ""},
	} {
		got, err := played(func(conn net.Conn) {
			l := asked(conn).GetLookup()
			if l.GetName() != "intranet.example" || !bytes.Equal(l.Server, []byte{10, 9, 0, 1}) {
				t.Errorf("asked %v", l)
			}
			_ = frame.Write(conn, &officecheckv1.Answer{Ipv4: c.ipv4}, officeCheckFrame)
		}).resolve(t.Context(), pr)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func slicesOf(n int, b []byte) (out [][]byte) {
	for range n {
		out = append(out, b)
	}
	return out
}

// Without its task, a page is not joined by the agent itself.
func TestOfficeCheckNoFallback(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	joined := make(chan struct{})
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
			close(joined)
		}
	}()
	signed, _ := signedProof(l.Addr().String())
	keyed := proof{url: "https://intranet.example/", address: signed.address, host: "intranet.example", https: true, pin: make([]byte, sha256.Size)}
	for _, pr := range []proof{signed, keyed} {
		none := officeCheck{dial: func(context.Context) (net.Conn, error) { return nil, errors.New("no task") }}
		if none.proves(t.Context(), pr) {
			t.Fatal("proved without a task")
		}
	}
	select {
	case <-joined:
		t.Fatal("the agent joins the page itself")
	case <-time.After(50 * time.Millisecond):
	}
}

// keyedPage is a page in TLS and its proof, by the key of its certificate.
func keyedPage(t *testing.T, handler http.HandlerFunc) (*httptest.Server, proof) {
	t.Helper()
	page := httptest.NewUnstartedServer(handler)
	page.Config.ErrorLog = log.New(io.Discard, "", 0)
	page.StartTLS()
	t.Cleanup(page.Close)
	sum := sha256.Sum256(page.Certificate().RawSubjectPublicKeyInfo)
	return page, proof{url: "https://intranet.example/", address: strings.TrimPrefix(page.URL, "https://"), host: "intranet.example", https: true, pin: sum[:]}
}

// The agent holds the TLS session whose bytes the task passes: only a
// session of its own, with the server that has the key, proves.
func TestOfficeRelayLies(t *testing.T) {
	page, pr := keyedPage(t, func(http.ResponseWriter, *http.Request) {})
	// An honest task, that also keeps what the server said.
	var said bytes.Buffer
	kept := make(chan struct{})
	record := played(func(c net.Conn) {
		defer close(kept)
		r := asked(c).GetRelay()
		if a, _ := netip.AddrFromSlice(r.GetAddress()); netip.AddrPortFrom(a, uint16(r.GetPort())).String() != pr.address {
			t.Errorf("asked %v", r)
		}
		server, err := net.Dial("tcp4", pr.address)
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(server, c); server.Close() }()
		_, _ = io.Copy(io.MultiWriter(&said, c), server)
	})
	if !record.proves(t.Context(), pr) {
		t.Fatal("an honest relay does not prove")
	}
	<-kept
	if said.Len() == 0 {
		t.Fatal("nothing recorded")
	}
	stranger, err := selfSigned()
	if err != nil {
		t.Fatal(err)
	}
	// The certificate of the page, which is public, with another key.
	stolen := tls.Certificate{Certificate: page.TLS.Certificates[0].Certificate, PrivateKey: stranger.PrivateKey}
	say := func(b []byte) func(net.Conn) {
		return func(c net.Conn) {
			asked(c)
			go io.Copy(io.Discard, c)
			_, _ = c.Write(b)
		}
	}
	serve := func(certificate tls.Certificate) func(net.Conn) {
		return func(c net.Conn) {
			asked(c)
			_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{certificate}}).HandshakeContext(t.Context())
		}
	}
	through := func(pass int64) func(net.Conn) {
		return func(c net.Conn) {
			asked(c)
			server, err := net.Dial("tcp4", pr.address)
			if err != nil {
				return
			}
			defer server.Close()
			go io.Copy(server, c)
			_, _ = io.Copy(c, io.LimitReader(server, pass))
		}
	}
	for name, task := range map[string]func(net.Conn){
		"nothing":                func(c net.Conn) { asked(c) },
		"an answer":              func(c net.Conn) { asked(c); _ = frame.Write(c, &officecheckv1.Answer{Page: []byte("yes")}, 4096) },
		"a page in clear":        say([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
		"a session replayed":     say(said.Bytes()),
		"another key":            serve(stranger),
		"the certificate stolen": serve(stolen),
		"cut in the handshake":   through(200),
		"cut before the page":    through(int64(said.Len()) - 100),
	} {
		ctx, cancel := context.WithTimeout(t.Context(), presenceTime)
		if played(task).proves(ctx, pr) {
			t.Errorf("%s proves", name)
		}
		cancel()
	}
}

// selfSigned is a certificate of its own key.
func selfSigned() (tls.Certificate, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, err
}

// A flow without end stops at the bound, in the agent as in the task; what
// the channel buffers was never read.
func TestOfficeRelayBounds(t *testing.T) {
	_, pr := keyedPage(t, func(http.ResponseWriter, *http.Request) {})
	var passed atomic.Int64
	endless := played(func(c net.Conn) {
		asked(c)
		go io.Copy(io.Discard, c)
		// Handshake records, each complete, that never make a message.
		record := append([]byte{22, 3, 3, 0x10, 0}, make([]byte, 0x1000)...)
		for {
			n, err := c.Write(record)
			passed.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	if endless.proves(t.Context(), pr) || passed.Load() > officeCheckReceived+4<<20 {
		t.Fatalf("%d bytes read", passed.Load())
	}
	raw := &boundedConn{Conn: endlessConn{}, left: officeCheckReceived}
	if n, err := io.Copy(io.Discard, raw); n != officeCheckReceived || !errors.Is(err, errOfficeCheck) {
		t.Fatalf("%d bytes, %v", n, err)
	}
	// A page of the right key whose headers never end.
	_, pr = keyedPage(t, func(w http.ResponseWriter, _ *http.Request) {
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = b.WriteString("HTTP/1.1 200 OK\r\n")
		for err == nil {
			_, err = b.WriteString("X-More: " + strings.Repeat("a", 1000) + "\r\n")
		}
	})
	if localTask().proves(t.Context(), pr) {
		t.Fatal("endless headers prove")
	}

	// The task: a server that says too much, an agent too.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	received := make(chan int64, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, io.LimitReader(endlessConn{}, officeCheckReceived+4096))
				n, _ := io.Copy(io.Discard, c)
				received <- n
			}()
		}
	}()
	address := l.Addr().(*net.TCPAddr).AddrPort()
	conn, err := localTask().start(t.Context(), &officecheckv1.Request{Exchange: &officecheckv1.Request_Relay{Relay: &officecheckv1.Relay{
		Address: address.Addr().AsSlice(), Port: uint32(address.Port())}}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if n, _ := io.Copy(io.Discard, conn); n != officeCheckReceived {
		t.Fatalf("the task passes %d bytes", n)
	}
	select {
	case <-received:
	case <-time.After(3 * time.Second):
		t.Fatal("the server is not hung up on")
	}
}

// endlessConn reads zeros without end.
type endlessConn struct{ net.Conn }

func (endlessConn) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// A change of network during the handshake cuts it, the task with it, and
// nothing of it counts.
func TestOfficeRelayMoved(t *testing.T) {
	page, pr := keyedPage(t, func(http.ResponseWriter, *http.Request) {})
	started, left := make(chan struct{}), make(chan struct{})
	p := &presence{office: played(func(c net.Conn) {
		defer close(left)
		asked(c)
		server, err := net.Dial("tcp4", pr.address)
		if err != nil {
			return
		}
		defer server.Close()
		// The first message of the agent passed, the answer held.
		b := make([]byte, 16<<10)
		n, _ := c.Read(b)
		_, _ = server.Write(b[:n])
		close(started)
		_, _ = c.Read(b)
	})}
	p.follow(map[string]proof{"a": pr}, true, nil, nil)
	<-started
	p.moved()
	select {
	case <-left:
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake of the former network goes on")
	}
	settled := func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.states["a"].checking
	}
	for deadline := time.Now().Add(3 * time.Second); !settled(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("check never ends")
		}
	}
	if p.verified("a") {
		t.Fatal("proved on the former network")
	}
	p.office = localTask()
	p.follow(map[string]proof{"a": pr}, true, nil, nil)
	for deadline := time.Now().Add(3 * time.Second); !p.verified("a"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not proved on the new network", page.URL)
		}
	}
}

// A task that never answers is hung up on at the end of the time given.
func TestOfficeCheckDeadline(t *testing.T) {
	pr, _ := signedProof("10.1.2.3:80")
	left := make(chan struct{})
	silent := played(func(c net.Conn) {
		asked(c)
		_, _ = c.Read(make([]byte, 1))
		close(left)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if silent.proves(ctx, pr) || time.Since(began) > 3*time.Second {
		t.Fatal("a silent task proves or is waited for")
	}
	select {
	case <-left:
	case <-time.After(3 * time.Second):
		t.Fatal("the task is left running")
	}
}

// A change of network during a check ends its task at once, and its answer,
// signed as it may be, does not count for the new network.
func TestOfficeCheckMoved(t *testing.T) {
	pr, sign := signedProof("10.1.2.3:80")
	started, left := make(chan struct{}), make(chan struct{})
	p := &presence{office: played(func(c net.Conn) {
		challenge := asked(c).GetPage().Challenge
		close(started)
		_, _ = c.Read(make([]byte, 1))
		_ = frame.Write(c, &officecheckv1.Answer{Page: sign(pr.host, challenge)}, officeCheckFrame)
		close(left)
	})}
	p.follow(map[string]proof{"a": pr}, true, nil, nil)
	<-started
	p.moved()
	select {
	case <-left:
	case <-time.After(3 * time.Second):
		t.Fatal("the task of the former network runs on")
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		p.mu.Lock()
		checking := p.states["a"].checking
		p.mu.Unlock()
		if !checking {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("check never ends")
		}
	}
	if p.verified("a") {
		t.Fatal("proved on the former network")
	}
	// Tried again on the new one, by another task.
	p.office = played(func(c net.Conn) {
		_ = frame.Write(c, &officecheckv1.Answer{Page: sign(pr.host, asked(c).GetPage().Challenge)}, officeCheckFrame)
	})
	p.follow(map[string]proof{"a": pr}, true, nil, nil)
	for deadline := time.Now().Add(3 * time.Second); !p.verified("a"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not proved on the new network")
		}
	}
}

// The task refuses what the agent never asks, before any connection.
func TestOfficeTaskRefuses(t *testing.T) {
	challenge := make([]byte, probesign.ChallengeSize)
	page := func(edit func(*officecheckv1.Page)) *officecheckv1.Request {
		p := &officecheckv1.Page{Address: []byte{10, 1, 2, 3}, Port: 80, Challenge: challenge}
		edit(p)
		return &officecheckv1.Request{Exchange: &officecheckv1.Request_Page{Page: p}}
	}
	lookup := func(name string, server ...byte) *officecheckv1.Request {
		return &officecheckv1.Request{Exchange: &officecheckv1.Request_Lookup{Lookup: &officecheckv1.Lookup{Server: server, Name: name}}}
	}
	relay := func(port uint32, address ...byte) *officecheckv1.Request {
		return &officecheckv1.Request{Exchange: &officecheckv1.Request_Relay{Relay: &officecheckv1.Relay{Address: address, Port: port}}}
	}
	for name, request := range map[string]*officecheckv1.Request{
		"public relay":      relay(443, 192, 0, 2, 1),
		"relay, no port":    relay(0, 10, 1, 2, 3),
		"relay, no address": relay(443),
		"public page":       page(func(p *officecheckv1.Page) { p.Address = []byte{192, 0, 2, 1} }),
		"loopback page":     page(func(p *officecheckv1.Page) { p.Address = []byte{127, 0, 0, 1} }),
		"no address":        page(func(p *officecheckv1.Page) { p.Address = nil }),
		"IPv6 page":         page(func(p *officecheckv1.Page) { p.Address = make([]byte, 16) }),
		"no port":           page(func(p *officecheckv1.Page) { p.Port = 0 }),
		"port too high":     page(func(p *officecheckv1.Page) { p.Port = 65536 + 80 }),
		"short challenge":   page(func(p *officecheckv1.Page) { p.Challenge = challenge[1:] }),
		"link-local DNS":    lookup("intranet.example", 169, 254, 1, 1),
		"no DNS":            lookup("intranet.example"),
		"not a name":        lookup("intranet example", 10, 9, 0, 1),
		"an address, name":  lookup("", 10, 9, 0, 1),
	} {
		agent, worker := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- officeTask{page: privatePage, seal: func() error { t.Errorf("%s: joined", name); return nil }}.serve(worker)
			worker.Close()
		}()
		if err := frame.Write(agent, request, officeCheckFrame); err != nil {
			t.Fatal(err)
		}
		if err := frame.Read(agent, &officecheckv1.Answer{}, officeCheckFrame, nil); err == nil {
			t.Errorf("%s: answered", name)
		}
		if err := <-done; !errors.Is(err, errOfficeCheck) {
			t.Errorf("%s: %v", name, err)
		}
		agent.Close()
	}
}

// The task gives nothing of a page that is not a signed one, and nothing
// without the kernel holding it.
func TestOfficeTaskPages(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"error":    func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusNotFound) },
		"redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", http.StatusFound) },
		"too long": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, probesign.MaxAnswer+1)) },
		"empty":    func(http.ResponseWriter, *http.Request) {},
	} {
		page := httptest.NewServer(handler)
		pr, _ := signedProof(strings.TrimPrefix(page.URL, "http://"))
		if localTask().proves(t.Context(), pr) {
			t.Errorf("%s proves", name)
		}
		page.Close()
	}
	var reached atomic.Bool
	page := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer page.Close()
	pr, _ := signedProof(strings.TrimPrefix(page.URL, "http://"))
	failed := make(chan error, 1)
	loose := played(func(c net.Conn) {
		failed <- officeTask{page: func(netip.Addr) bool { return true }, seal: func() error { return unix.ENOSYS }}.serve(c)
	})
	if loose.proves(t.Context(), pr) || reached.Load() || !errors.Is(<-failed, errOfficeCheck) {
		t.Fatal("a page asked without confinement")
	}
}

// The task keeps the answer to its own question only.
func TestOfficeTaskName(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		b := make([]byte, 1500)
		n, from, err := server.ReadFrom(b)
		if err != nil {
			return
		}
		question := new(dns.Msg)
		_ = question.Unpack(b[:n])
		send := func(edit func(*dns.Msg), last byte) {
			m := new(dns.Msg).SetReply(question)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(10, 9, 0, last)}}
			edit(m)
			b, _ := m.Pack()
			_, _ = server.WriteTo(b, from)
		}
		send(func(m *dns.Msg) { m.Id++ }, 1)
		send(func(m *dns.Msg) { m.Question[0].Name = "other.example." }, 2)
		send(func(m *dns.Msg) { m.Response = false }, 3)
		send(func(*dns.Msg) {}, 4)
	}()
	conn, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	answer, err := askName(conn, "intranet.example")
	if err != nil || len(answer.Ipv4) != 1 || !bytes.Equal(answer.Ipv4[0], []byte{10, 9, 0, 4}) {
		t.Fatal(answer, err)
	}
}

// Sealed, a process keeps the connection it has and opens no other, by any
// thread: run again in a process of its own, sealed for good.
func TestKeepConnections(t *testing.T) {
	const address = "OSIXIA_ATOLL_TEST_SEALED"
	if to := os.Getenv(address); to != "" {
		sealed(t, to)
		return
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 4)
		if n, _ := c.Read(b); string(b[:n]) == "ping" {
			_, _ = c.Write([]byte("pong"))
		}
	}()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestKeepConnections$", "-test.v")
	cmd.Env = append(os.Environ(), address+"="+l.Addr().String())
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func sealed(t *testing.T, to string) {
	tcp, err := net.Dial("tcp4", to)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := keepConnections(); err != nil {
		t.Fatal(err)
	}
	other := func() unix.Sockaddr { return &unix.SockaddrInet4{Port: 53, Addr: [4]byte{127, 0, 0, 1}} }
	// On threads of their own.
	failed := make(chan string, 16)
	calls := map[string]func() error{
		"socket":  func() error { _, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); return err },
		"connect": func() error { return unix.Connect(udp, other()) },
		"sendto":  func() error { return unix.Sendto(udp, []byte("x"), 0, other()) },
		"sendmsg": func() error { return unix.Sendmsg(udp, []byte("x"), nil, other(), 0) },
		"bind":    func() error { return unix.Bind(udp, other()) },
		"execve":  func() error { return unix.Exec("/bin/true", nil, nil) },
		"io_uring": func() error {
			if _, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0); errno != 0 {
				return errno
			}
			return nil
		},
	}
	for name, call := range calls {
		go func() {
			if err := call(); err != unix.EPERM {
				failed <- name + ": " + errText(err)
				return
			}
			failed <- ""
		}()
	}
	for range calls {
		if f := <-failed; f != "" {
			t.Error("not refused:", f)
		}
	}
	if _, err := tcp.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := tcp.Read(b); err != nil || string(b) != "pong" {
		t.Fatalf("the connection open is lost: %q, %v", b, err)
	}
}

func errText(err error) string {
	if err == nil {
		return "allowed"
	}
	return err.Error()
}

// The socket the agent joins is the one of the unit, under its profile and
// installed with it.
func TestOfficeCheckUnit(t *testing.T) {
	for path, want := range map[string]string{
		"../../deploy/osixia-atoll-office-check.socket":   "ListenStream=" + officeCheckSocket + "\n",
		"../../deploy/osixia-atoll-office-check@.service": "ExecStart=/usr/libexec/osixia-atoll/osixia-atoll-agent --check-office\n",
		"../../deploy/osixia-atoll-agent.service":         "Wants=osixia-atoll-office-check.socket\n",
		"../../deploy/apparmor/osixia-atoll-agent":        officeCheckSocket + " rw,\n",
		"../../deploy/apparmor/osixia-atoll-office-check": "profile osixia-atoll-office-check ",
		"../../../debian/osixia-atoll-agent.install":      "agent/deploy/osixia-atoll-office-check.socket usr/lib/systemd/system/\nagent/deploy/osixia-atoll-office-check@.service usr/lib/systemd/system/\n",
	} {
		b, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s: %q absent, %v", path, want, err)
		}
	}
}

// The real task, under its unit: run only as root in a disposable system
// where osixia-atoll-office-check.socket listens and 10.77.0.2 is an address
// of the system, which holds the page and the DNS.
func TestOfficeCheckUnitRuns(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_TEST_OFFICE_CHECK") != "1" {
		t.Skip("requires a disposable system")
	}
	const address = "10.77.0.2"
	pr, sign := signedProof(address + ":8080")
	l, err := net.Listen("tcp4", pr.address)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	page := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		challenge, _ := probesign.Challenge(r.URL.Query())
		_, _ = w.Write(sign(r.Host, challenge))
	})}
	go page.Serve(l)
	defer page.Close()
	server, err := net.ListenPacket("udp4", address+":53")
	if err != nil {
		t.Fatal(err)
	}
	names := &dns.Server{PacketConn: server, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(address)}}
		_ = w.WriteMsg(m)
	})}
	go names.ActivateAndServe()
	defer names.Shutdown()

	const tries = 10
	began := time.Now()
	for range tries {
		if !(officeCheck{}).proves(t.Context(), pr) {
			t.Fatal("the signed page does not prove through the unit")
		}
	}
	t.Logf("%v for each check", time.Since(began)/tries)
	if asked.Load() != tries {
		t.Fatalf("%d requests", asked.Load())
	}
	if got, err := (officeCheck{}).resolve(t.Context(), proof{name: "intranet.example", resolver: address + ":53"}); got != address {
		t.Fatal(got, err)
	}
	tcp, err := net.Listen("tcp4", address+":8443")
	if err != nil {
		t.Fatal(err)
	}
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	secure.Listener.Close()
	secure.Listener = tcp
	secure.StartTLS()
	defer secure.Close()
	sum := sha256.Sum256(secure.Certificate().RawSubjectPublicKeyInfo)
	keyed := proof{url: "https://intranet.example/", address: address + ":8443", host: "intranet.example", https: true, pin: sum[:]}
	began = time.Now()
	for range tries {
		if !(officeCheck{}).proves(t.Context(), keyed) {
			t.Fatal("the key of the page does not prove through the unit")
		}
	}
	t.Logf("%v for each check of a key", time.Since(began)/tries)
	keyed.pin = make([]byte, sha256.Size)
	if (officeCheck{}).proves(t.Context(), keyed) {
		t.Fatal("another key of the page proves")
	}
	other, _ := signedProof(pr.address)
	if (officeCheck{}).proves(t.Context(), other) {
		t.Fatal("another key proves")
	}
	closed, _ := signedProof(address + ":8081")
	if (officeCheck{}).proves(t.Context(), closed) {
		t.Fatal("no page proves")
	}
}
