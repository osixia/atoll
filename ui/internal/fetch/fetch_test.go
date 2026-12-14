package fetch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func init() { waits = [rounds - 1]time.Duration{} }

// server serves files by name, as a mirror: Range followed unless
// noRange, the bytes of wrong changed.
type server struct {
	files   map[string][]byte
	noRange bool
	wrong   string
	asked   atomic.Int32
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.asked.Add(1)
	name := strings.TrimPrefix(r.URL.Path, "/")
	b, ok := s.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if name == s.wrong {
		b = bytes.ToUpper(b)
	}
	if rng := r.Header.Get("Range"); rng != "" && !s.noRange {
		from, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-"))
		w.Header().Set("Content-Range", "bytes "+strconv.Itoa(from)+"-"+strconv.Itoa(len(b)-1)+"/"+strconv.Itoa(len(b)))
		w.Header().Set("Content-Length", strconv.Itoa(len(b)-from))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(b[from:])
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// file gives a file of n parts of size each, as a catalog would describe
// them, served by s at base.
func file(t *testing.T, s *server, base string, parts, size int) ([]byte, Request) {
	t.Helper()
	whole := make([]byte, parts*size)
	rand.Read(whole)
	for i := range whole {
		whole[i] = 'a' + whole[i]%26 // lower case: wrong changes every byte
	}
	var r Request
	for i := 0; i < parts; i++ {
		b := whole[i*size : (i+1)*size]
		name := "f." + strconv.Itoa(i)
		s.files[name] = b
		r.Parts = append(r.Parts, Part{Size: int64(size), SHA256: sha(b), URLs: []string{base + "/" + name}})
	}
	return whole, r
}

func run(t *testing.T, client *http.Client, path string, r Request) error {
	t.Helper()
	out, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	return Run(context.Background(), client, out, r, func(Report) {}, t.Logf)
}

func newServer(t *testing.T) (*server, *httptest.Server) {
	s := &server{files: map[string][]byte{}}
	h := httptest.NewTLSServer(s)
	t.Cleanup(h.Close)
	return s, h
}

// A file in parts is downloaded whole.
func TestRun(t *testing.T) {
	s, h := newServer(t)
	whole, r := file(t, s, h.URL, 3, 100<<10)
	path := filepath.Join(t.TempDir(), "f")
	if err := run(t, h.Client(), path, r); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, whole) {
		t.Fatal("not the file")
	}
}

// What an earlier download left is checked and continued: parts whole
// are not asked again, a part begun asked from where it stopped, also by a
// server that sends it again whole.
func TestRunResumes(t *testing.T) {
	for _, noRange := range []bool{false, true} {
		s, h := newServer(t)
		s.noRange = noRange
		whole, r := file(t, s, h.URL, 3, 100<<10)
		path := filepath.Join(t.TempDir(), "f")
		os.WriteFile(path, whole[:150<<10], 0o600)
		if err := run(t, h.Client(), path, r); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, whole) {
			t.Fatalf("noRange %v: not the file", noRange)
		}
		if n := s.asked.Load(); n != 2 {
			t.Errorf("noRange %v: %d requests, the first part was whole", noRange, n)
		}
	}
}

// A part kept but wrong, or a file longer than it should be, is corrected.
func TestRunCorrectsWhatWasKept(t *testing.T) {
	s, h := newServer(t)
	whole, r := file(t, s, h.URL, 2, 100<<10)
	path := filepath.Join(t.TempDir(), "f")
	kept := append(bytes.ToUpper(whole[:100<<10]), whole[100<<10:]...)
	os.WriteFile(path, append(kept, "de trop"...), 0o600)
	if err := run(t, h.Client(), path, r); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, whole) {
		t.Fatal("not the file")
	}
}

// An address that does not answer, or sends what does not match, gives
// way to the next; the wrong one is not asked again.
func TestRunTriesTheNextAddress(t *testing.T) {
	s, h := newServer(t)
	whole, r := file(t, s, h.URL, 1, 100<<10)
	s.files["miroir"] = s.files["f.0"]
	s.wrong = "f.0"
	r.Parts[0].URLs = []string{h.URL + "/absent", h.URL + "/f.0", h.URL + "/miroir"}
	path := filepath.Join(t.TempDir(), "f")
	if err := run(t, h.Client(), path, r); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, whole) {
		t.Fatal("not the file")
	}
	// Only wrong: refused after one request.
	s.asked.Store(0)
	r.Parts[0].URLs = []string{h.URL + "/f.0"}
	os.Remove(path)
	if err := run(t, h.Client(), path, r); !isReason(err, ReasonRefused) {
		t.Fatalf("wrong: %v", err)
	}
	if n := s.asked.Load(); n != 1 {
		t.Errorf("wrong asked %d times", n)
	}
	// Nowhere: network, after every round.
	r.Parts[0].URLs = []string{h.URL + "/absent"}
	if err := run(t, h.Client(), path, r); !isReason(err, ReasonNetwork) {
		t.Fatalf("absent: %v", err)
	}
}

// A server that sends more than the part, or announces another size, is
// refused without writing beyond it.
func TestRunRefusesMore(t *testing.T) {
	s, h := newServer(t)
	_, r := file(t, s, h.URL, 1, 100<<10)
	r.Parts[0].Size--
	path := filepath.Join(t.TempDir(), "f")
	if err := run(t, h.Client(), path, r); !isReason(err, ReasonRefused) {
		t.Fatalf("%v", err)
	}
	if info, _ := os.Stat(path); info.Size() != 0 {
		t.Errorf("%d bytes written", info.Size())
	}
}

func isReason(err error, reason string) bool {
	var e *Error
	return errors.As(err, &e) && e.Reason == reason
}

// Only HTTPS on port 443, never this computer nor its links.
func TestValidAndReachable(t *testing.T) {
	for _, u := range []string{"http://example.org/x", "https://example.org:8443/x", "https://u@example.org/x", "file:///etc/passwd", "relative/x"} {
		if ValidURL(u) == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if ValidURL("https://github.com/osixia/atoll/releases/download/x/y.atoll.0") != nil {
		t.Error("github refused")
	}
	for _, a := range []string{"127.0.0.1", "::1", "169.254.169.254", "10.203.62.1", "0.0.0.0", "::ffff:127.0.0.1", "fe80::1", "224.0.0.1"} {
		if Reachable(netip.MustParseAddr(a)) == nil {
			t.Errorf("%s reachable", a)
		}
	}
	for _, a := range []string{"140.82.121.4", "10.1.2.3", "192.168.1.10", "2606:50c0:8000::153"} {
		if err := Reachable(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// A small file is downloaded whole, within its bound.
func TestRunIndex(t *testing.T) {
	s, h := newServer(t)
	s.files["catalog.json"] = []byte(`{"format":1}`)
	path := filepath.Join(t.TempDir(), "c")
	os.WriteFile(path, []byte("ancien contenu plus long"), 0o600)
	if err := run(t, h.Client(), path, Request{Index: &Index{URL: h.URL + "/catalog.json", Max: 64}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != `{"format":1}` {
		t.Fatalf("%q", got)
	}
	if err := run(t, h.Client(), path, Request{Index: &Index{URL: h.URL + "/catalog.json", Max: 4}}); !isReason(err, ReasonRefused) {
		t.Fatalf("beyond the bound: %v", err)
	}
	if (Request{Index: &Index{URL: "https://example.org/c", Max: MaxIndex + 1}}).Validate() == nil {
		t.Error("too large a bound accepted")
	}
}

// The access of a private catalog goes to its server alone: a redirect to
// another, as to an object storage, carries none.
func TestAuthGoesToItsServerAlone(t *testing.T) {
	var leaked atomic.Bool
	storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		w.Write([]byte("fichier"))
	}))
	defer storage.Close()
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, secret, ok := r.BasicAuth(); !ok || user != "atoll" || secret != "jeton" {
			http.Error(w, "refusé", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, storage.URL+"/objet", http.StatusFound)
	}))
	defer registry.Close()
	auth := Auth{Host: strings.TrimPrefix(registry.URL, "https://"), User: "atoll", Secret: "jeton"}
	if err := auth.Validate(); err != nil {
		t.Fatal(err)
	}
	client := registry.Client()
	client.Transport = authTransport{base: client.Transport, auth: auth}
	path := filepath.Join(t.TempDir(), "f")
	if err := run(t, client, path, Request{Index: &Index{URL: registry.URL + "/catalog.json", Max: 64}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "fichier" || leaked.Load() {
		t.Fatalf("%q, leaked %v", got, leaked.Load())
	}
	for _, bad := range []Auth{{Host: auth.Host, User: "at:oll", Secret: "x"}, {Host: auth.Host, User: "atoll", Secret: "deux\nlignes"}, {Host: "a/b", User: "atoll", Secret: "x"}} {
		if bad.Validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// A download in the background keeps under its rate; a rate out of bounds
// is refused.
func TestPace(t *testing.T) {
	p := newPace(16 << 20)
	began := time.Now()
	for range 8 {
		if err := p.wait(context.Background(), 512<<10); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(began); took < 200*time.Millisecond || took > 2*time.Second {
		t.Fatalf("4 MiB at 16 MiB/s took %v", took)
	}
	if newPace(0) != nil {
		t.Fatal("a pace without a rate")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := newPace(MinRate).wait(ctx, 1<<20); err == nil {
		t.Fatal("waited once cancelled")
	}
	for _, rate := range []int64{1, MinRate - 1, MaxRate + 1, -1} {
		r := Request{Rate: rate, Parts: []Part{{Size: 1, SHA256: strings.Repeat("0", 64), URLs: []string{"https://example.org/a"}}}}
		if r.Validate() == nil {
			t.Errorf("rate %d accepted", rate)
		}
	}
}
