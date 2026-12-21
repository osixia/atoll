// Package updater owns a fixed installation, independently of the session
// guest agent. All executable bytes require the pinned publisher signature.
package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

var errRefused = errors.New("guest update refused")

type Store struct {
	Base          string
	mu            sync.Mutex
	checkMetadata func(string) error
}

func (s *Store) protected(path string) error {
	if s.checkMetadata != nil {
		return s.checkMetadata(path)
	}
	return protectedMetadata(path)
}

func Binary() string {
	if runtime.GOOS == "windows" {
		return "osixia-atoll-guest-agent.exe"
	}
	return "osixia-atoll-guest-agent"
}
func (s *Store) Path() string { return filepath.Join(s.Base, Binary()) }

func readBounded(path string, max int64) ([]byte, error) {
	f, err := openRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > max {
		return nil, errRefused
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

func (s *Store) key() (ed25519.PublicKey, error) {
	if err := s.protected(filepath.Join(s.Base, "update-key.pub")); err != nil {
		return nil, err
	}
	b, err := readBounded(filepath.Join(s.Base, "update-key.pub"), ed25519.PublicKeySize)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errRefused
	}
	return ed25519.PublicKey(b), nil
}

func (s *Store) state(key ed25519.PublicKey) (*updatev1.State, error) {
	if err := s.protected(filepath.Join(s.Base, "state.pb")); errors.Is(err, os.ErrNotExist) {
		return &updatev1.State{}, nil
	} else if err != nil {
		return nil, err
	}
	b, err := readBounded(filepath.Join(s.Base, "state.pb"), 3*guestpackage.MaxHeader+256)
	if errors.Is(err, os.ErrNotExist) {
		return &updatev1.State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var st updatev1.State
	if strict.Unmarshal(b, &st) != nil {
		return nil, errRefused
	}
	for _, h := range []*updatev1.Header{st.Current, st.Previous, st.Pending} {
		if h == nil {
			continue
		}
		m, err := guestpackage.Verify(h, key)
		if err != nil || m.System != runtime.GOOS || m.Architecture != runtime.GOARCH || m.Sequence > st.HighestSequence {
			return nil, errRefused
		}
	}
	if st.HighestSequence != 0 && len(st.HighestSha256) != sha256.Size {
		return nil, errRefused
	}
	return &st, nil
}

func (s *Store) save(st *updatev1.State) error {
	b, err := proto.Marshal(st)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.Base, "state.pb"), b, 0644)
}

func atomicWrite(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".update-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	e := f.Close()
	if err != nil {
		return err
	}
	if e != nil {
		return e
	}
	if err := replace(f.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func matching(path string, h *updatev1.Header, key ed25519.PublicKey) bool {
	m, err := guestpackage.Verify(h, key)
	if err != nil {
		return false
	}
	f, err := openRead(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return guestpackage.CopyBody(io.Discard, f, m) == nil
}

func copyVerified(source, target string, h *updatev1.Header, key ed25519.PublicKey) error {
	m, err := guestpackage.Verify(h, key)
	if err != nil {
		return err
	}
	f, err := openRead(source)
	if err != nil {
		return err
	}
	defer f.Close()
	out, err := os.CreateTemp(filepath.Dir(target), ".copy-")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	if err = guestpackage.CopyBody(out, f, m); err == nil {
		err = out.Chmod(0755)
	}
	if err == nil {
		err = out.Sync()
	}
	e := out.Close()
	if err != nil {
		return err
	}
	if e != nil {
		return e
	}
	if err := replace(out.Name(), target); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(target))
}

// activate is called with mu held, never while Windows has its child running.
// A durable journal precedes the atomic executable replacement.
func (s *Store) activate(st *updatev1.State, key ed25519.PublicKey) error {
	if st.Pending == nil {
		return nil
	}
	if matching(s.Path(), st.Pending, key) {
		return s.started(st)
	}
	if !matching(filepath.Join(s.Base, "candidate"), st.Pending, key) {
		// An incomplete/corrupt candidate is never activated. A still-valid
		// current program permits abandoning it without losing the ledger.
		if matching(s.Path(), st.Current, key) {
			st.Pending = nil
			_ = os.Remove(filepath.Join(s.Base, "candidate"))
			return s.save(st)
		}
		return errRefused
	}
	if st.Current != nil {
		if err := copyVerified(s.Path(), filepath.Join(s.Base, "previous"), st.Current, key); err != nil {
			return err
		}
		st.Previous = proto.Clone(st.Current).(*updatev1.Header)
		if err := s.save(st); err != nil {
			return err
		}
	}
	if err := replace(filepath.Join(s.Base, "candidate"), s.Path()); err != nil {
		return err
	}
	if err := syncDirectory(s.Base); err != nil {
		return err
	}
	return s.started(st)
}

const healthWindow = 30 * time.Second

// started makes the pending version current. It awaits its proof of health
// only when there is a predecessor to return to: the first one installed,
// as in the base of an islet, has none, and waiting would only refuse the
// next version, that of a layer built on the base (ARCHITECTURE.md 13.1).
func (s *Store) started(st *updatev1.State) error {
	st.Current, st.Pending = st.Pending, nil
	st.AwaitingHealth, st.HealthDeadlineUnix = st.Previous != nil, 0
	if st.AwaitingHealth {
		if err := beginHealth(st); err != nil {
			return err
		}
	}
	return s.save(st)
}

// awaitingHealth says whether the current version still has to prove its
// health. A wait without a predecessor, left by a base built before
// started, can lead to no return and blocks nothing.
func awaitingHealth(st *updatev1.State) bool {
	return st.AwaitingHealth && st.Previous != nil
}

func (s *Store) Activate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.key()
	if err != nil {
		return err
	}
	st, err := s.state(key)
	if err != nil {
		return err
	}
	return s.activate(st, key)
}

func (s *Store) rollback(st *updatev1.State, key ed25519.PublicKey) error {
	if !st.AwaitingHealth || st.Previous == nil {
		return errRefused
	}
	if err := copyVerified(filepath.Join(s.Base, "previous"), s.Path(), st.Previous, key); err != nil {
		return err
	}
	bad, _ := guestpackage.Verify(st.Current, key)
	if bad != nil {
		st.RejectedSha256 = bytes.Clone(bad.Sha256)
	}
	st.Current, st.Previous, st.Pending, st.AwaitingHealth = st.Previous, nil, nil, false
	// The high-water mark deliberately never moves backwards.
	return s.save(st)
}

// Expire is called by the privileged service, not on the session's assertion
// that a version failed. Only the recorded, verified predecessor is allowed.
func (s *Store) Expire() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.key()
	if err != nil {
		return time.Time{}
	}
	st, err := s.state(key)
	if err != nil || !awaitingHealth(st) {
		return time.Time{}
	}
	due, err := healthDeadline(st)
	if err != nil {
		return time.Time{}
	}
	if !time.Now().Before(due) {
		_ = s.rollback(st, key)
		return time.Time{}
	}
	return due
}

func (s *Store) Capability() *updatev1.Capability {
	key, err := s.key()
	if err != nil {
		return nil
	}
	st, err := s.state(key)
	if err != nil || st.Current == nil {
		return nil
	}
	m, err := guestpackage.Verify(st.Current, key)
	if err != nil {
		return nil
	}
	return &updatev1.Capability{System: m.System, Architecture: m.Architecture, Sequence: m.Sequence, Sha256: bytes.Clone(m.Sha256), UpdaterProtocol: guestpackage.Protocol, PreviousUpdateFailed: len(st.RejectedSha256) != 0, HealthPending: awaitingHealth(st)}
}

func ExecutableHash() ([]byte, error) {
	p, err := os.Executable()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, guestpackage.MaxBinary+1))
	if err != nil || n > guestpackage.MaxBinary {
		return nil, errRefused
	}
	return h.Sum(nil), nil
}

func reply(w io.Writer, status updatev1.Reply_Status) error {
	return frame.Write(w, &updatev1.Reply{Status: status}, 64)
}

// Serve processes one bounded local request. Failure is deliberately generic:
// no publisher bytes or arbitrary OS error go back to the session or host.
func (s *Store) Serve(c io.ReadWriter) {
	if d, ok := c.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(time.Now().Add(2 * time.Second))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.serve(c) != nil {
		_ = reply(c, updatev1.Reply_STATUS_REFUSED)
	}
}
func (s *Store) serve(c io.ReadWriter) error {
	var first updatev1.Request
	if frame.Read(c, &first, guestpackage.MaxHeader+128, nil) != nil {
		return errRefused
	}
	// The time zone of the computer, which the session cannot set: checked,
	// found under /usr/share/zoneinfo, applied by timedated, nothing else.
	if zone := first.GetTimeZone(); zone != "" {
		if err := setTimeZone(zone); err != nil {
			return err
		}
		return reply(c, updatev1.Reply_STATUS_INSTALLED)
	}
	// And its time, its own clock having stopped with a pause.
	if ms := first.GetTimeUnixMillis(); ms != 0 {
		if err := setTime(ms); err != nil {
			return err
		}
		return reply(c, updatev1.Reply_STATUS_INSTALLED)
	}
	key, err := s.key()
	if err != nil {
		return err
	}
	st, err := s.state(key)
	if err != nil {
		return err
	}
	switch {
	case first.GetRecover():
		if err := s.activate(st, key); err != nil {
			return err
		}
		return reply(c, updatev1.Reply_STATUS_INSTALLED)
	case first.GetRollback():
		if due, err := healthDeadline(st); err != nil || time.Now().Before(due) {
			return errRefused
		}
		if err := s.rollback(st, key); err != nil {
			return err
		}
		return reply(c, updatev1.Reply_STATUS_INSTALLED)
	case len(first.GetHealthy()) != 0:
		m, err := guestpackage.Verify(st.Current, key)
		if err != nil || !bytes.Equal(first.GetHealthy(), m.Sha256) || !matching(s.Path(), st.Current, key) {
			return errRefused
		}
		if awaitingHealth(st) {
			if due, err := healthDeadline(st); err != nil || !time.Now().Before(due) {
				return errRefused
			}
		}
		st.AwaitingHealth = false
		st.Previous = nil
		if m.Sequence == st.HighestSequence && bytes.Equal(m.Sha256, st.HighestSha256) {
			st.RejectedSha256 = nil
		}
		if err := s.save(st); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(s.Base, "previous"))
		return reply(c, updatev1.Reply_STATUS_INSTALLED)
	}
	h := first.GetHeader()
	m, err := guestpackage.Verify(h, key)
	if err != nil || m.System != runtime.GOOS || m.Architecture != runtime.GOARCH {
		return errRefused
	}
	if bytes.Equal(m.Sha256, st.RejectedSha256) || m.Sequence < st.HighestSequence || (m.Sequence == st.HighestSequence && !bytes.Equal(m.Sha256, st.HighestSha256)) {
		return errRefused
	}
	if st.Current != nil {
		current, _ := guestpackage.Verify(st.Current, key)
		if current != nil && bytes.Equal(current.Sha256, m.Sha256) && matching(s.Path(), st.Current, key) {
			return reply(c, updatev1.Reply_STATUS_UNCHANGED)
		}
	}
	if st.Pending != nil || awaitingHealth(st) {
		return reply(c, updatev1.Reply_STATUS_BUSY)
	}
	if d, ok := c.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(time.Now().Add(60 * time.Second))
	}
	f, err := os.CreateTemp(s.Base, ".incoming-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := reply(c, updatev1.Reply_STATUS_READY); err != nil {
		return err
	}
	hash := sha256.New()
	var n uint64
	for {
		var req updatev1.Request
		if frame.Read(c, &req, guestpackage.MaxFrame, nil) != nil {
			return errRefused
		}
		if req.GetDone() {
			break
		}
		b := req.GetChunk()
		if len(b) == 0 || len(b) > guestpackage.Chunk || uint64(len(b)) > m.Size-n {
			return errRefused
		}
		if _, err := io.MultiWriter(f, hash).Write(b); err != nil {
			return err
		}
		n += uint64(len(b))
	}
	if n != m.Size || !bytes.Equal(hash.Sum(nil), m.Sha256) {
		return errRefused
	}
	if err := f.Chmod(0755); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := replace(f.Name(), filepath.Join(s.Base, "candidate")); err != nil {
		return err
	}
	st.Pending = proto.Clone(h).(*updatev1.Header)
	st.HighestSequence = m.Sequence
	st.HighestSha256 = bytes.Clone(m.Sha256)
	if err := s.save(st); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := s.activate(st, key); err != nil {
			return err
		}
	}
	return reply(c, updatev1.Reply_STATUS_INSTALLED)
}
