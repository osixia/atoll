package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
)

type fixture struct {
	store *Store
	key   ed25519.PrivateKey
	pub   ed25519.PublicKey
}

func testStore(t testing.TB) *fixture {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s := &Store{Base: t.TempDir(), checkMetadata: func(string) error { return nil }}
	if e := os.WriteFile(filepath.Join(s.Base, "update-key.pub"), pub, 0644); e != nil {
		t.Fatal(e)
	}
	return &fixture{store: s, key: key, pub: pub}
}
func (f *fixture) header(t testing.TB, seq uint64, b []byte) *updatev1.Header {
	t.Helper()
	sum := sha256.Sum256(b)
	h, e := guestpackage.Sign(&updatev1.Manifest{Product: guestpackage.Product, System: runtime.GOOS, Architecture: runtime.GOARCH, Version: "test", Sequence: seq, Size: uint64(len(b)), Sha256: sum[:], UpdaterProtocol: guestpackage.Protocol}, f.key)
	if e != nil {
		t.Fatal(e)
	}
	return h
}
func (f *fixture) exchange(t testing.TB, first *updatev1.Request, body []byte) updatev1.Reply_Status {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(time.Second))
	done := make(chan struct{})
	go func() { f.store.Serve(b); b.Close(); close(done) }()
	if e := frame.Write(a, first, guestpackage.MaxHeader+128); e != nil {
		t.Fatal(e)
	}
	var reply updatev1.Reply
	if e := frame.Read(a, &reply, 64, nil); e != nil {
		t.Fatal(e)
	}
	if reply.Status == updatev1.Reply_STATUS_READY {
		for len(body) > 0 {
			n := min(len(body), guestpackage.Chunk)
			if e := frame.Write(a, &updatev1.Request{Body: &updatev1.Request_Chunk{Chunk: body[:n]}}, guestpackage.MaxFrame); e != nil {
				t.Fatal(e)
			}
			body = body[n:]
		}
		if e := frame.Write(a, &updatev1.Request{Body: &updatev1.Request_Done{Done: true}}, 64); e != nil {
			t.Fatal(e)
		}
		if e := frame.Read(a, &reply, 64, nil); e != nil {
			t.Fatal(e)
		}
	}
	<-done
	return reply.Status
}
func (f *fixture) install(t testing.TB, seq uint64, b []byte) updatev1.Reply_Status {
	return f.exchange(t, &updatev1.Request{Body: &updatev1.Request_Header{Header: f.header(t, seq, b)}}, b)
}
func (f *fixture) healthy(t testing.TB, b []byte) updatev1.Reply_Status {
	h := sha256.Sum256(b)
	return f.exchange(t, &updatev1.Request{Body: &updatev1.Request_Healthy{Healthy: h[:]}}, nil)
}
func (f *fixture) read(t testing.TB) []byte {
	t.Helper()
	b, e := os.ReadFile(f.store.Path())
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func BenchmarkInstall8MiB(b *testing.B) {
	f := testStore(b)
	body := make([]byte, 8<<20)
	if f.install(b, 1, body) != updatev1.Reply_STATUS_INSTALLED {
		b.Fatal("initial installation")
	}
	_ = f.store.Activate()
	_ = f.healthy(b, body)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seq := uint64(i + 2)
		for j := 0; j < 8; j++ {
			body[j] = byte(seq >> (8 * j))
		}
		if f.install(b, seq, body) != updatev1.Reply_STATUS_INSTALLED {
			b.Fatal("installation")
		}
		if err := f.store.Activate(); err != nil {
			b.Fatal(err)
		}
		if f.healthy(b, body) != updatev1.Reply_STATUS_INSTALLED {
			b.Fatal("health confirmation")
		}
	}
}
func TestInstallSignatureHealthAndNoReplay(t *testing.T) {
	f := testStore(t)
	old := []byte("old signed program")
	next := []byte("next signed program")
	if f.install(t, 1, old) != updatev1.Reply_STATUS_INSTALLED {
		t.Fatal("first installation failed")
	}
	if e := f.store.Activate(); e != nil {
		t.Fatal(e)
	}
	if f.healthy(t, old) != updatev1.Reply_STATUS_INSTALLED {
		t.Fatal("initial health rejected")
	}
	if f.install(t, 2, next) != updatev1.Reply_STATUS_INSTALLED {
		t.Fatal("next installation failed")
	}
	if e := f.store.Activate(); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(f.read(t), next) {
		t.Fatal("not replaced")
	}
	if f.healthy(t, old) != updatev1.Reply_STATUS_REFUSED {
		t.Fatal("old running guest agent confirmed a new version")
	}
	if f.exchange(t, rollbackRequest(), nil) != updatev1.Reply_STATUS_REFUSED {
		t.Fatal("unprivileged request rolled back before deadline")
	}
	if f.healthy(t, next) != updatev1.Reply_STATUS_INSTALLED {
		t.Fatal("new health rejected")
	}
	if f.install(t, 1, old) != updatev1.Reply_STATUS_REFUSED {
		t.Fatal("accepted rollback")
	}
	if f.install(t, 2, []byte("different bytes, same sequence")) != updatev1.Reply_STATUS_REFUSED {
		t.Fatal("reused sequence")
	}
	bad := f.header(t, 3, []byte("bad signature"))
	bad.Signature[0] ^= 1
	if f.exchange(t, &updatev1.Request{Body: &updatev1.Request_Header{Header: bad}}, nil) != updatev1.Reply_STATUS_REFUSED {
		t.Fatal("accepted forged signature")
	}
	if !bytes.Equal(f.read(t), next) {
		t.Fatal("forgery altered installation")
	}
}
func TestFailedStartupRestoresOnlyVerifiedPredecessorAndKeepsHighWaterMark(t *testing.T) {
	f := testStore(t)
	old := []byte("old")
	bad := []byte("fails startup")
	_ = f.install(t, 1, old)
	_ = f.store.Activate()
	_ = f.healthy(t, old)
	_ = f.install(t, 2, bad)
	_ = f.store.Activate()
	st, e := f.store.state(f.pub)
	if e != nil {
		t.Fatal(e)
	}
	st.HealthDeadlineUnix = time.Now().Add(-time.Second).Unix()
	st.HealthDeadlineMonotonicNs = 1
	if e := f.store.save(st); e != nil {
		t.Fatal(e)
	}
	f.store.Expire()
	if !bytes.Equal(f.read(t), old) {
		t.Fatal("predecessor not restored")
	}
	st, e = f.store.state(f.pub)
	if e != nil || st.HighestSequence != 2 {
		t.Fatal("rollback erased high-water mark")
	}
	if f.install(t, 1, old) != updatev1.Reply_STATUS_REFUSED || f.install(t, 2, bad) != updatev1.Reply_STATUS_REFUSED {
		t.Fatal("failed version or rollback replayed")
	}
	if f.install(t, 3, []byte("fixed startup")) != updatev1.Reply_STATUS_INSTALLED {
		t.Fatal("fixed release refused")
	}
}
func TestTruncatedAndCorruptBodiesLeaveCurrentUntouched(t *testing.T) {
	f := testStore(t)
	old := []byte("current")
	_ = f.install(t, 1, old)
	_ = f.store.Activate()
	_ = f.healthy(t, old)
	for _, body := range [][]byte{[]byte("shor"), []byte("altered")} {
		if f.exchange(t, &updatev1.Request{Body: &updatev1.Request_Header{Header: f.header(t, 2, []byte("payload"))}}, body) != updatev1.Reply_STATUS_REFUSED {
			t.Fatal("accepted invalid body")
		}
		if !bytes.Equal(f.read(t), old) {
			t.Fatal("damaged current program")
		}
	}
}
func TestRecoveryAfterReplacementBeforeJournalCommit(t *testing.T) {
	f := testStore(t)
	old := []byte("old")
	next := []byte("new")
	_ = f.install(t, 1, old)
	_ = f.store.Activate()
	_ = f.healthy(t, old)
	st, _ := f.store.state(f.pub)
	st.Pending = f.header(t, 2, next)
	st.Previous = st.Current
	st.HighestSequence = 2
	sum := sha256.Sum256(next)
	st.HighestSha256 = sum[:]
	if e := os.WriteFile(filepath.Join(f.store.Base, "previous"), old, 0755); e != nil {
		t.Fatal(e)
	}
	if e := f.store.save(st); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(f.store.Path(), next, 0755); e != nil {
		t.Fatal(e)
	}
	if e := f.store.Activate(); e != nil {
		t.Fatal(e)
	}
	if cap := f.store.Capability(); cap == nil || cap.Sequence != 2 {
		t.Fatal("interrupted commit not recovered")
	}
	if f.healthy(t, next) != updatev1.Reply_STATUS_INSTALLED {
		t.Fatal("recovered program not confirmable")
	}
}

// The base of an islet installs the first version and never proves its
// health; the layer built on it installs the next, which awaits its proof
// and returns to that of the base if it fails.
func TestFirstVersionAwaitsNoHealthAndLetsTheNextOneIn(t *testing.T) {
	for _, leftByOldBase := range []bool{false, true} {
		f := testStore(t)
		base := []byte("version of the base")
		layer := []byte("version of the layer")
		if f.install(t, 1, base) != updatev1.Reply_STATUS_INSTALLED || f.store.Activate() != nil {
			t.Fatal("first installation failed")
		}
		st, e := f.store.state(f.pub)
		if e != nil || st.AwaitingHealth {
			t.Fatal("first version awaits a health it cannot fail")
		}
		if leftByOldBase {
			st.AwaitingHealth, st.HealthDeadlineUnix = true, time.Now().Add(time.Hour).Unix()
			if e := f.store.save(st); e != nil {
				t.Fatal(e)
			}
		}
		if cap := f.store.Capability(); cap == nil || cap.HealthPending {
			t.Fatal("first version said pending")
		}
		if f.install(t, 2, layer) != updatev1.Reply_STATUS_INSTALLED || f.store.Activate() != nil {
			t.Fatal("next version refused after the first one")
		}
		if cap := f.store.Capability(); cap == nil || !cap.HealthPending {
			t.Fatal("next version does not await its health")
		}
		if f.install(t, 3, []byte("one more")) != updatev1.Reply_STATUS_BUSY {
			t.Fatal("a third version stacked on an unproven one")
		}
		st, e = f.store.state(f.pub)
		if e != nil {
			t.Fatal(e)
		}
		st.HealthDeadlineUnix = time.Now().Add(-time.Second).Unix()
		st.HealthDeadlineMonotonicNs = 1
		if e := f.store.save(st); e != nil {
			t.Fatal(e)
		}
		f.store.Expire()
		if !bytes.Equal(f.read(t), base) {
			t.Fatal("version of the base not restored")
		}
	}
}
