package enrollment

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

const stateName = "enrollment.pb"
const maxState = MaxOrganization + contract.MaxRequest + contract.MaxResponse + 4096

var (
	errState = errors.New("état d’inscription local invalide")
	encoding = proto.MarshalOptions{Deterministic: true}
	kem      = orgfile.KEM
)

// Store serializes one enrollment in a directory writable by osixia-atoll-agent
// alone. The caller must additionally check that the computer has no people
// and is eligible before starting a new enrollment.
type Store struct {
	mu   sync.Mutex
	root *os.Root
	tpm  DeviceKeys
	// facts gives what the computer says of itself in a request signed
	// anew (SetFacts); nil, nothing known.
	facts func() *enrollmentv1.DeviceFacts
}

// SetFacts sets what gives the facts of the next requests: read only when
// one is signed, a request still valid keeping those it has. Called
// before the store is used.
func (s *Store) SetFacts(facts func() *enrollmentv1.DeviceFacts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.facts = facts
}

func (s *Store) deviceFacts() *enrollmentv1.DeviceFacts {
	if s.facts == nil {
		return nil
	}
	return s.facts()
}

// OpenStore opens the store of a computer without a TPM: its signing key
// is kept in software.
func OpenStore(dir string) (*Store, error) { return OpenStoreWithTPM(dir, nil) }

// OpenStoreWithTPM opens the store of a computer whose TPM, when not nil,
// makes and holds its signing key (keys.go).
func OpenStoreWithTPM(dir string, tpm DeviceKeys) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	if info, err := root.Stat("."); err != nil || !privateFile(info, true) {
		root.Close()
		return nil, errState
	}
	return &Store{root: root, tpm: tpm}, nil
}

func (s *Store) Close() error { return s.root.Close() }

// Start creates or retrieves the signed request. An expired request is
// replaced while no response has been accepted. Another organization file,
// before a response is accepted, starts the enrollment again with new keys
// (ARCHITECTURE.md 6.0, « Un autre fichier d’organisation »): a response to
// the former request no longer opens.
func (s *Store) Start(organization []byte, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, fingerprint, err := ReadOrganization(organization, now)
	if err != nil {
		return nil, err
	}
	state, err := s.read()
	if err == nil && !bytes.Equal(state.Organization, organization) && state.AppliedRevision == 0 && len(state.AcceptedResponse) == 0 {
		err = os.ErrNotExist
	}
	// A key this computer no longer holds (TPM cleared or replaced, or gone)
	// starts the enrollment again with new keys while no response is
	// accepted, the way another organization file does.
	var signer crypto.Signer
	var keyErr error
	if err == nil && bytes.Equal(state.Organization, organization) && state.AppliedRevision == 0 && len(state.AcceptedResponse) == 0 {
		signer, keyErr = s.signer(state)
		if errors.Is(keyErr, errKeyLost) {
			err = os.ErrNotExist
		}
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		state, signer, err = s.newKeys(organization)
		if err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case !bytes.Equal(state.Organization, organization) || state.AppliedRevision != 0 || len(state.AcceptedResponse) != 0:
		return nil, errState
	default:
		if _, err := contract.VerifyRequest(state.Request, fingerprint, now); err == nil {
			return state.Request, s.sync()
		}
		// Expired: signed again by the same key, which the TPM must give.
		if keyErr != nil {
			return nil, keyErr
		}
	}

	encryption, err := kem.NewPrivateKey(state.DeviceEncryptionPrivateKey)
	if err != nil {
		return nil, errState
	}
	state.Request, err = contract.NewRequest(fingerprint, signer, state.DeviceSigningStorage, encryption.PublicKey(), s.deviceFacts(), now, now.Add(contract.MaxValidity))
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
	if _, _, err := openAccepted(state); err != nil {
		return err
	}
	return s.write(state)
}

// Accepted opens the persisted response at the time it was accepted, and
// reads its initial configuration again. A valid response already accepted
// can finish applying after its transport expires.
func (s *Store) Accepted() (*enrollmentv1.EnrollmentResponse, *contract.Configuration, error) {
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
// confirmation by the MDM: the inventory identifier and the name the MDM
// knows this computer by.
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
	if err != nil || resp.Revision != revision {
		return errState
	}
	state.AcceptedResponse, state.AcceptedUnix, state.AppliedRevision = nil, 0, revision
	state.InventoryId, state.Computer = resp.InventoryId, config.Anchor.Computer
	return s.write(state)
}

// Phase is where an enrollment is.
type Phase int

const (
	// PhaseNone: no enrollment begun.
	PhaseNone Phase = iota
	// PhasePending: a request waits for its response.
	PhasePending
	// PhaseAccepted: a response is accepted, its configuration not yet
	// applied.
	PhaseAccepted
	// PhaseApplied: the configuration is applied.
	PhaseApplied
)

// Status tells the phase of the enrollment and the digest of its request,
// which the computer shows for the operator to compare.
func (s *Store) Status() (Phase, [sha256.Size]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if errors.Is(err, os.ErrNotExist) {
		return PhaseNone, [sha256.Size]byte{}, nil
	}
	if err != nil {
		return PhaseNone, [sha256.Size]byte{}, err
	}
	digest := sha256.Sum256(state.Request)
	switch {
	case state.AppliedRevision != 0:
		return PhaseApplied, digest, nil
	case len(state.AcceptedResponse) != 0:
		return PhaseAccepted, digest, nil
	}
	return PhasePending, digest, nil
}

// Discard forgets an enrollment whose response is not accepted yet: the
// organization file no longer names an MDM. One accepted or applied stays.
func (s *Store) Discard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if state.AppliedRevision != 0 || len(state.AcceptedResponse) != 0 {
		return errState
	}
	if err := s.root.Remove(stateName); err != nil {
		return err
	}
	return s.sync()
}

// Request is the request waiting for its response, nil without one.
func (s *Store) Request() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if state.AppliedRevision != 0 || len(state.AcceptedResponse) != 0 {
		return nil, nil
	}
	return state.Request, nil
}

// openAccepted opens the accepted response of state and reads its initial
// configuration: the response and its documents checked by their
// certificates, up to a CA of the organization file, at the time it was
// accepted, against the revocation lists that came with it, which the
// configuration carries for the agent to keep (Configuration.At).
func openAccepted(state *enrollmentv1.EnrollmentState) (*enrollmentv1.EnrollmentResponse, *contract.Configuration, error) {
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
	resp, raw, lists, err := contract.OpenResponse(state.AcceptedResponse, state.Request, fingerprint, org.Authorities, encryption, 0, now)
	if err != nil {
		return nil, nil, err
	}
	at := orgca.At{Now: now}
	if at.Lists, _, err = (*orgca.Lists)(nil).Merge(org.Authorities, lists); err != nil {
		clear(raw)
		return nil, nil, err
	}
	// Its documents are copies: the plain configuration goes.
	config, err := contract.ReadConfiguration(raw, org.Authorities, at)
	clear(raw)
	if err != nil {
		return nil, nil, err
	}
	return resp, config, nil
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
	if err != nil || len(raw) > maxState {
		return nil, errState
	}
	return ReadState(raw)
}

// ReadState reads the bytes of the state kept, strictly.
func ReadState(raw []byte) (*enrollmentv1.EnrollmentState, error) {
	state := new(enrollmentv1.EnrollmentState)
	if !contract.Canonical(raw, state) ||
		!validKey(state) || len(state.Request) == 0 ||
		len(state.DeviceEncryptionPrivateKey) == 0 || (len(state.AcceptedResponse) != 0) != (state.AcceptedUnix > 0) ||
		state.AppliedRevision != 0 && (len(state.AcceptedResponse) != 0 || !contract.ValidInventory(state.InventoryId) || !policy.ValidMDMComputer(state.Computer)) ||
		state.AppliedRevision == 0 && (state.InventoryId != "" || state.Computer != "") {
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
