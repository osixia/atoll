package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmfetch/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/mdmfetch"
	"github.com/osixia/atoll/ui/internal/fetch"
	"golang.org/x/sys/unix"
)

const mdmChild = "OSIXIA_ATOLL_TEST_MDM"

// The exchange runs as shipped, static and confined, in this same test
// program built without cgo: only the user of the agent, root, and the
// refusal of the addresses of this computer are left out of it.
func TestMain(m *testing.M) {
	mode := os.Getenv(mdmChild)
	if mode == "" {
		os.Exit(m.Run())
	}
	log.SetFlags(0)
	conn, err := net.FileConn(os.NewFile(3, "agent"))
	if err != nil {
		log.Fatal(err)
	}
	l := mdmLimits{total: 3 * time.Second, step: time.Second, answer: time.Second, reachable: func(netip.Addr) error { return nil }}
	switch mode {
	case "shipped":
		l.reachable = fetch.Reachable
	case "slow":
		l.total = time.Second
	case "patient":
		l = mdmLimits{total: time.Minute, step: time.Minute, answer: time.Minute, reachable: l.reachable}
	case "confined":
		l.reachable = func(netip.Addr) error {
			if _, err := net.DialTimeout("tcp", "127.0.0.1:443", time.Second); !errors.Is(err, unix.EACCES) {
				log.Print("another port: ", err)
			}
			if _, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_MPTCP); err != unix.EPROTONOSUPPORT {
				log.Print("MPTCP: ", err)
			}
			if _, err := os.ReadFile("/etc/passwd"); !errors.Is(err, unix.EACCES) {
				log.Print("file: ", err)
			}
			return nil
		}
	}
	err = exchangeMDM(conn, l)
	if mode == "confined" {
		if _, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0); err != unix.EPERM {
			log.Print("socket once connected: ", err)
		}
		if err := unix.Connect(3, &unix.SockaddrInet4{Port: 53}); err != unix.EPERM {
			log.Print("connect once connected: ", err)
		}
		if err := unix.Sendto(3, []byte("x"), 0, &unix.SockaddrInet4{Port: 53}); err != unix.EPERM {
			log.Print("sendto once connected: ", err)
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	os.Exit(0)
}

type testMDM struct {
	*httptest.Server
	authority []byte
	device    *ecdsa.PrivateKey
	connected chan struct{}
}

func (m *testMDM) origin() string { return "https://localhost:" + m.port() }
func (m *testMDM) port() string   { return m.URL[strings.LastIndex(m.URL, ":")+1:] }

func newTestMDM(t *testing.T, handler http.HandlerFunc, change func(*tls.Config)) *testMDM {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	caKey, key := newKey(), newKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	authority, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	m := &testMDM{Server: httptest.NewUnstartedServer(handler), authority: authority, device: newKey(), connected: make(chan struct{}, 10)}
	m.Config.ErrorLog = log.New(io.Discard, "", 0)
	m.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			m.connected <- struct{}{}
		}
	}
	m.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: key}}}
	if change != nil {
		change(m.TLS)
	}
	m.StartTLS()
	t.Cleanup(m.Close)
	return m
}

// mdmProgram builds this test program without cgo, as osixia-atoll-fetch.
func mdmProgram(t *testing.T) string {
	if testing.Short() {
		t.Skip("builds osixia-atoll-fetch")
	}
	exe := filepath.Join(t.TempDir(), "fetch.test")
	build := exec.Command("go", "test", "-c", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return exe
}

// startMDM gives the end of the agent, and the end of the program with what
// it said.
func startMDM(t *testing.T, exe, mode string) (net.Conn, func() (string, error)) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := os.NewFile(uintptr(pair[0]), "agent"), os.NewFile(uintptr(pair[1]), "fetch")
	conn, err := net.FileConn(ours)
	ours.Close()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	cmd := exec.Command(exe)
	cmd.Env = []string{mdmChild + "=" + mode, "HTTPS_PROXY=http://127.0.0.1:1", "SSL_CERT_FILE=/dev/null"}
	cmd.ExtraFiles = []*os.File{theirs}
	var said bytes.Buffer
	cmd.Stderr = &said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	theirs.Close()
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() { conn.Close(); cmd.Process.Kill() })
	return conn, func() (string, error) {
		select {
		case err := <-ended:
			return said.String(), err
		case <-time.After(10 * time.Second):
			return "", errors.New("still running")
		}
	}
}

func (m *testMDM) certificate(t *testing.T, transport *ecdsa.PublicKey) []byte {
	t.Helper()
	der, err := mdmexchange.Certificate(mdmexchange.Link{Origin: m.origin(), Computer: "pc-1"}, m.device, transport, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (m *testMDM) exchange(t *testing.T, exe, mode, origin string, authority, sealed []byte) *pb.Result {
	t.Helper()
	conn, ended := startMDM(t, exe, mode)
	key, err := mdmfetch.Begin(conn, origin, authority)
	if err != nil {
		said, _ := ended()
		t.Fatal(err, said)
	}
	r, err := mdmfetch.Carry(conn, m.certificate(t, key), sealed)
	said, end := ended()
	if err != nil || end != nil || said != "" {
		t.Fatal(err, end, said)
	}
	return r
}

func TestMDMExchange(t *testing.T) {
	exe := mdmProgram(t)
	large := bytes.Repeat([]byte{7}, mdmexchange.Max)
	answer := func(status int, header map[string]string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/octet-stream")
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			w.Write(body)
		}
	}

	t.Run("answered", func(t *testing.T) {
		var m *testMDM
		m = newTestMDM(t, func(w http.ResponseWriter, r *http.Request) {
			l, err := mdmexchange.CheckCertificate(r.TLS.PeerCertificates[0].Raw, time.Now(), func(mdmexchange.Link) (*ecdsa.PublicKey, error) { return &m.device.PublicKey, nil })
			if err != nil || l.Origin != m.origin() || l.Computer != "pc-1" {
				t.Error("certificate of the computer", l, err)
			}
			if r.Method != "POST" || r.URL.Path != mdmexchange.Path || r.Host != "localhost:"+m.port() || r.TLS.Version != tls.VersionTLS13 ||
				r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("User-Agent") != "" {
				t.Error(r.Method, r.URL, r.Host, r.Header)
			}
			if body, err := io.ReadAll(r.Body); err != nil || !bytes.Equal(body, large) {
				t.Error("message", len(body), err)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(large)
		}, func(c *tls.Config) {
			// A server that names authorities still gets the certificate.
			c.ClientCAs = x509.NewCertPool()
			c.ClientCAs.AddCert(&x509.Certificate{Raw: []byte("other"), RawSubject: []byte{0x30, 0}})
		})
		if r := m.exchange(t, exe, "confined", m.origin(), m.authority, large); r.Outcome != pb.Outcome_OUTCOME_ANSWERED || !bytes.Equal(r.Answer, large) {
			t.Error(r.Outcome, len(r.Answer))
		}
		if len(m.connected) != 1 {
			t.Error("connections", len(m.connected))
		}
	})

	other := newTestMDM(t, func(http.ResponseWriter, *http.Request) { t.Error("message given to another server") }, nil)
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		tls     func(*tls.Config)
		mode    string
		want    *pb.Result
	}{
		{"wrong clock", answer(401, nil, []byte("text")), nil, "", ended(pb.Outcome_OUTCOME_CLOCK)},
		{"busy", answer(503, map[string]string{"Retry-After": "30"}, []byte("text")), nil, "", &pb.Result{Outcome: pb.Outcome_OUTCOME_BUSY, AfterSeconds: 30}},
		{"busy before the message", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, nil, "", ended(pb.Outcome_OUTCOME_BUSY)},
		{"busy for long", answer(503, map[string]string{"Retry-After": "4000000000"}, nil), nil, "", &pb.Result{Outcome: pb.Outcome_OUTCOME_BUSY, AfterSeconds: 3600}},
		{"busy until a date", answer(503, map[string]string{"Retry-After": "Fri, 31 Dec 2027 23:59:59 GMT"}, nil), nil, "", ended(pb.Outcome_OUTCOME_BUSY)},
		{"message too large", answer(413, nil, nil), nil, "", ended(pb.Outcome_OUTCOME_TOO_LARGE)},
		{"answer too large", answer(200, nil, make([]byte, mdmexchange.Max+1)), nil, "", ended(pb.Outcome_OUTCOME_TOO_LARGE)},
		{"answer without end", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			for {
				if _, err := w.Write(make([]byte, 64<<10)); err != nil {
					return
				}
			}
		}, nil, "", ended(pb.Outcome_OUTCOME_TOO_LARGE)},
		{"empty answer", answer(200, nil, nil), nil, "", ended(pb.Outcome_OUTCOME_REFUSED)},
		{"page", answer(200, map[string]string{"Content-Type": "text/html"}, []byte("<p>")), nil, "", ended(pb.Outcome_OUTCOME_REFUSED)},
		{"refused", answer(400, nil, []byte("text")), nil, "", ended(pb.Outcome_OUTCOME_REFUSED)},
		{"redirect", answer(307, map[string]string{"Location": other.origin() + mdmexchange.Path}, nil), nil, "", ended(pb.Outcome_OUTCOME_REFUSED)},
		{"answer cut", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", "10")
			w.Write([]byte("half"))
		}, nil, "", ended(pb.Outcome_OUTCOME_UNREACHABLE)},
		{"no answer", func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); <-r.Context().Done() }, nil, "", ended(pb.Outcome_OUTCOME_UNREACHABLE)},
		{"slow answer", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			for w.(http.Flusher).Flush(); r.Context().Err() == nil; time.Sleep(50 * time.Millisecond) {
				w.Write([]byte("x"))
				w.(http.Flusher).Flush()
			}
		}, nil, "slow", ended(pb.Outcome_OUTCOME_UNREACHABLE)},
		{"TLS 1.2", answer(200, nil, []byte("x")), func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, "", ended(pb.Outcome_OUTCOME_REFUSED)},
		{"computer refused", answer(200, nil, []byte("x")), func(c *tls.Config) {
			c.VerifyConnection = func(tls.ConnectionState) error { return errors.New("unknown computer") }
		}, "", ended(pb.Outcome_OUTCOME_REFUSED)},
		{"this computer", answer(200, nil, []byte("x")), nil, "shipped", ended(pb.Outcome_OUTCOME_UNREACHABLE)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestMDM(t, tc.handler, tc.tls)
			mode := tc.mode
			if mode == "" {
				mode = "ordinary"
			}
			r := m.exchange(t, exe, mode, m.origin(), m.authority, large)
			if r.Outcome != tc.want.Outcome || r.AfterSeconds != tc.want.AfterSeconds || len(r.Answer) != 0 {
				t.Error(r.Outcome, r.AfterSeconds, len(r.Answer))
			}
		})
	}

	unread := func(http.ResponseWriter, *http.Request) { t.Error("message given") }
	t.Run("server refused", func(t *testing.T) {
		m := newTestMDM(t, unread, nil)
		if r := m.exchange(t, exe, "ordinary", m.origin(), other.authority, large); r.Outcome != pb.Outcome_OUTCOME_SERVER {
			t.Error("authority", r.Outcome)
		}
		if r := m.exchange(t, exe, "ordinary", "https://127.0.0.1:"+m.port(), m.authority, large); r.Outcome != pb.Outcome_OUTCOME_SERVER {
			t.Error("name", r.Outcome)
		}
	})
	t.Run("clock", func(t *testing.T) {
		m := newTestMDM(t, unread, nil)
		dated := func(from, to time.Time) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: from, NotAfter: to,
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			if m.authority, err = x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key); err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: from, NotAfter: to,
				DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			m.TLS.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: key}}
		}
		// The clock of the computer went back before the certificates.
		dated(time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour))
		if r := m.exchange(t, exe, "ordinary", m.origin(), m.authority, large); r.Outcome != pb.Outcome_OUTCOME_CLOCK {
			t.Error("not valid yet", r.Outcome)
		}
		// Dates alone say nothing of a server not vouched for.
		if r := m.exchange(t, exe, "ordinary", m.origin(), other.authority, large); r.Outcome != pb.Outcome_OUTCOME_SERVER {
			t.Error("another authority", r.Outcome)
		}
		dated(time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
		if r := m.exchange(t, exe, "ordinary", m.origin(), m.authority, large); r.Outcome != pb.Outcome_OUTCOME_SERVER {
			t.Error("expired", r.Outcome)
		}
	})
	t.Run("nobody", func(t *testing.T) {
		m := newTestMDM(t, unread, nil)
		m.Close()
		if r := m.exchange(t, exe, "ordinary", m.origin(), m.authority, large); r.Outcome != pb.Outcome_OUTCOME_UNREACHABLE {
			t.Error(r.Outcome)
		}
	})

	t.Run("agent gone", func(t *testing.T) {
		arrived, gone := make(chan struct{}), make(chan struct{})
		m := newTestMDM(t, func(_ http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			close(arrived)
			<-r.Context().Done()
			close(gone)
		}, nil)
		conn, ended := startMDM(t, exe, "patient")
		key, err := mdmfetch.Begin(conn, m.origin(), m.authority)
		if err != nil {
			t.Fatal(err)
		}
		if err := frame.Write(conn, &pb.Message{Certificate: m.certificate(t, key), Sealed: large}, mdmfetch.MessageSize); err != nil {
			t.Fatal(err)
		}
		<-arrived
		conn.Close()
		if _, err := ended(); err == nil || err.Error() == "still running" {
			t.Error(err)
		}
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Error("the connection to the MDM stays")
		}
	})

	t.Run("malformed", func(t *testing.T) {
		m := newTestMDM(t, unread, nil)
		stops := func(name string, conn net.Conn, ended func() (string, error)) {
			t.Helper()
			if b, _ := io.ReadAll(conn); len(b) != 0 {
				t.Error(name, "answered")
			}
			if _, err := ended(); err == nil || err.Error() == "still running" {
				t.Error(name, err)
			}
		}
		for name, raw := range map[string][]byte{"nothing": nil, "size": {0xff, 0xff, 0xff, 0xff}, "cut": {0, 0, 0, 9, 1}, "unknown field": {0, 0, 0, 2, 0x78, 1}} {
			conn, ended := startMDM(t, exe, "ordinary")
			conn.Write(raw)
			conn.(*net.UnixConn).CloseWrite()
			stops(name, conn, ended)
		}
		for name, s := range map[string]*pb.Start{
			"address":   {Origin: "http://localhost:" + m.port(), Authority: m.authority},
			"path":      {Origin: m.origin() + "/x", Authority: m.authority},
			"authority": {Origin: m.origin(), Authority: []byte("x")},
			"none":      {Origin: m.origin()},
		} {
			conn, ended := startMDM(t, exe, "ordinary")
			if err := frame.Write(conn, s, mdmfetch.StartSize); err != nil {
				t.Fatal(err)
			}
			stops(name, conn, ended)
		}
		for name, change := range map[string]func(*pb.Message){
			"no message":          func(p *pb.Message) { p.Sealed = nil },
			"no certificate":      func(p *pb.Message) { p.Certificate = nil },
			"certificate":         func(p *pb.Message) { p.Certificate = []byte("x") },
			"another certificate": func(p *pb.Message) { p.Certificate = m.certificate(t, &m.device.PublicKey) },
			"large message":       func(p *pb.Message) { p.Sealed = make([]byte, mdmexchange.Max+1) },
		} {
			conn, ended := startMDM(t, exe, "ordinary")
			key, err := mdmfetch.Begin(conn, m.origin(), m.authority)
			if err != nil {
				t.Fatal(err)
			}
			p := &pb.Message{Certificate: m.certificate(t, key), Sealed: []byte("m")}
			change(p)
			if err := frame.Write(conn, p, mdmfetch.MessageSize); err != nil {
				t.Fatal(err)
			}
			stops(name, conn, ended)
		}
		if len(m.connected) != 0 {
			t.Error("the MDM was reached")
		}
	})
}
