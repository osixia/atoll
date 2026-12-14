package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"golang.org/x/sys/unix"
)

const stateName = "enrollment.pb"
const maxState = MaxOrganization + MaxRequest + MaxResponse + 4096

var errState = errors.New("état d’inscription local invalide")

// Store serializes one enrollment in a directory writable by osixia-atoll-agent
// alone. The caller must additionally check that the computer has no people
// and is eligible before starting a new enrollment.
type Store struct {
	mu   sync.Mutex
	root *os.Root
}

func OpenStore(dir string) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	if info, err := root.Stat("."); err != nil || !privateFile(info, true) {
		root.Close()
		return nil, errState
	}
	return &Store{root: root}, nil
}

func (s *Store) Close() error { return s.root.Close() }

// Start creates or retrieves the signed request. An expired request can be
// replaced for the same organization only while no response has been accepted.
func (s *Store) Start(organization []byte, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, fingerprint, err := ReadOrganization(organization, now)
	if err != nil {
		return nil, err
	}
	state, err := s.read()
	switch {
	case errors.Is(err, os.ErrNotExist):
		_, signing, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		encryption, err := kem.GenerateKey()
		if err != nil {
			return nil, err
		}
		raw, err := encryption.Bytes()
		if err != nil {
			return nil, err
		}
		state = &enrollmentv1.EnrollmentState{
			Organization: organization, DeviceSigningPrivateKey: signing, DeviceEncryptionPrivateKey: raw,
		}
	case err != nil:
		return nil, err
	case !bytes.Equal(state.Organization, organization) || state.AppliedRevision != 0 || len(state.AcceptedResponse) != 0:
		return nil, errState
	default:
		if _, err := VerifyRequest(state.Request, fingerprint, now); err == nil {
			return state.Request, s.sync()
		}
	}

	encryption, err := kem.NewPrivateKey(state.DeviceEncryptionPrivateKey)
	if err != nil {
		return nil, errState
	}
	state.Request, err = NewRequest(fingerprint, state.DeviceSigningPrivateKey, encryption.PublicKey(), now, now.Add(maxValidity))
	if err != nil {
		return nil, err
	}
	if err := s.write(state); err != nil {
		return nil, err
	}
	return state.Request, nil
}

// Accept persists a verified response before its configuration is used. A
// retry of the same artifact is harmless until application is committed.
func (s *Store) Accept(raw []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return err
	}
	if state.AppliedRevision != 0 {
		return errState
	}
	if len(state.AcceptedResponse) != 0 {
		if bytes.Equal(state.AcceptedResponse, raw) {
			return s.sync()
		}
		return errState
	}
	if now.Unix() <= 0 {
		return errState
	}
	state.AcceptedResponse, state.AcceptedUnix = raw, now.Unix()
	_, config, err := openAccepted(state)
	clear(config)
	if err != nil {
		return err
	}
	return s.write(state)
}

// Accepted opens the persisted response at the time it was accepted. A valid
// response already accepted can finish applying after its transport expires.
func (s *Store) Accepted() (*enrollmentv1.EnrollmentResponse, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return nil, nil, err
	}
	return openAccepted(state)
}

// MarkApplied is called only after the configuration has been applied and
// synced. It discards the encrypted configuration and keeps the identity for
// confirmation by the MDM.
func (s *Store) MarkApplied(digest [sha256.Size]byte, revision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return err
	}
	if sha256.Sum256(state.Request) != digest || revision == 0 {
		return errState
	}
	if state.AppliedRevision == revision {
		return s.sync()
	}
	resp, config, err := openAccepted(state)
	clear(config)
	if err != nil || resp.Revision != revision {
		return errState
	}
	state.AcceptedResponse, state.AcceptedUnix, state.AppliedRevision = nil, 0, revision
	state.InventoryId = resp.InventoryId
	return s.write(state)
}

func openAccepted(state *enrollmentv1.EnrollmentState) (*enrollmentv1.EnrollmentResponse, []byte, error) {
	if len(state.AcceptedResponse) == 0 || state.AcceptedUnix <= 0 || state.AppliedRevision != 0 {
		return nil, nil, errState
	}
	now := time.Unix(state.AcceptedUnix, 0)
	org, fingerprint, err := ReadOrganization(state.Organization, now)
	if err != nil {
		return nil, nil, err
	}
	encryption, err := kem.NewPrivateKey(state.DeviceEncryptionPrivateKey)
	if err != nil {
		return nil, nil, errState
	}
	return OpenResponse(state.AcceptedResponse, state.Request, fingerprint, org.SigningKey, encryption, 0, now)
}

func privateFile(info os.FileInfo, dir bool) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
		return false
	}
	if dir {
		return info.IsDir()
	}
	return info.Mode().IsRegular() && stat.Nlink == 1
}

func (s *Store) read() (*enrollmentv1.EnrollmentState, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), stateName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), stateName)
	defer f.Close()
	if info, err := f.Stat(); err != nil || !privateFile(info, false) || info.Size() > maxState {
		return nil, errState
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxState+1))
	defer clear(raw)
	state := new(enrollmentv1.EnrollmentState)
	if err != nil || len(raw) > maxState || !canonical(raw, state) ||
		len(state.DeviceSigningPrivateKey) != ed25519.PrivateKeySize || len(state.Request) == 0 ||
		len(state.DeviceEncryptionPrivateKey) == 0 || (len(state.AcceptedResponse) != 0) != (state.AcceptedUnix > 0) ||
		state.AppliedRevision != 0 && (len(state.AcceptedResponse) != 0 || !validInventory(state.InventoryId)) ||
		state.AppliedRevision == 0 && state.InventoryId != "" {
		return nil, errState
	}
	return state, nil
}

func (s *Store) write(state *enrollmentv1.EnrollmentState) error {
	raw, err := encoding.Marshal(state)
	if err != nil {
		return err
	}
	defer clear(raw)
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := fmt.Sprintf(".enrollment-%x", nonce[:])
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.root.Remove(tmp)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := s.root.Rename(tmp, stateName); err != nil {
		return err
	}
	return s.sync()
}

func (s *Store) sync() error {
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
