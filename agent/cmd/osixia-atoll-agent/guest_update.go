package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
	"google.golang.org/protobuf/proto"
)

const guestUpdatesDirectory = "/usr/lib/osixia-atoll/guest-updates"

type preparedGuestUpdate struct {
	request     *agentv1.GuestUpdate
	packageFile *os.File
	destination *net.UnixConn
	key         ed25519.PublicKey
	release     func()
	timer       *time.Timer
	expires     time.Time
}

func (p *preparedGuestUpdate) close() {
	p.timer.Stop()
	shutdownClipboard(p.destination)
	p.packageFile.Close()
	p.release()
	clear(p.request.Ticket)
}

type guestUpdates struct {
	mu        sync.Mutex
	directory string
	files     *fileSends
	staged    map[string]*preparedGuestUpdate
	open      func(string) (*os.File, error)
	busy      bool
	// owned tells an islet of the person open, the only ones she may update;
	// nil, none.
	owned func(id string) bool
	// tried is the last update of each islet: an islet that changes what it
	// announces gets one every guestUpdateRetry at most, whatever it says.
	tried map[string]guestUpdateTry
	// verified is the package whose body was hashed, by its path, until its
	// file changes.
	verified map[string]verifiedPackage
}

// guestUpdateRetry bounds the updates of an islet: each one reads the
// package again and starts a relay.
const guestUpdateRetry = 3 * time.Minute

type guestUpdateTry struct {
	at time.Time
	// busy: the files port of the islet was taken, the person waits for the
	// end of a sending.
	busy bool
	// again: the one try that the end of the sending gives within
	// guestUpdateRetry was made (ARCHITECTURE.md 13.1).
	again bool
}

// verifiedPackage is a package whose body matched digest, as long as its file
// keeps the same identity, size and dates.
type verifiedPackage struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
	digest       []byte
}

// packageIdentity is the identity of the package file f, false when unknown.
func packageIdentity(f *os.File, digest []byte) (verifiedPackage, bool) {
	st, err := f.Stat()
	if err != nil {
		return verifiedPackage{}, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return verifiedPackage{}, false
	}
	return verifiedPackage{dev: sys.Dev, ino: sys.Ino, size: sys.Size, mtime: sys.Mtim, ctime: sys.Ctim, digest: bytes.Clone(digest)}, true
}

// bodyVerified checks the body of the package f against m, hashing it only
// when its file changed since the last check.
func (u *guestUpdates) bodyVerified(path string, f *os.File, m *updatev1.Manifest) bool {
	identity, known := packageIdentity(f, m.Sha256)
	u.mu.Lock()
	cached, hit := u.verified[path]
	u.mu.Unlock()
	if known && hit && cached.dev == identity.dev && cached.ino == identity.ino && cached.size == identity.size &&
		cached.mtime == identity.mtime && cached.ctime == identity.ctime && bytes.Equal(cached.digest, identity.digest) {
		return true
	}
	if guestpackage.CopyBody(io.Discard, f, m) != nil {
		return false
	}
	if known {
		u.mu.Lock()
		if u.verified == nil {
			u.verified = map[string]verifiedPackage{}
		}
		u.verified[path] = identity
		u.mu.Unlock()
	}
	return true
}

// mayTry tells whether the islet id may have an update now, and records it;
// the caller holds u.mu.
func (u *guestUpdates) mayTry(id string, now time.Time) error {
	if last, ok := u.tried[id]; ok && now.Sub(last.at) < guestUpdateRetry {
		// A try that only waited for the end of a sending gives one more,
		// when the islet says it is free again, without waiting: one only,
		// the bound counted from the first.
		if last.busy && !last.again {
			u.tried[id] = guestUpdateTry{at: last.at, again: true}
			return nil
		}
		if last.busy {
			return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Un envoi de fichiers est en attente. La mise à jour reprendra ensuite.")
		}
		return errGuestTried
	}
	if u.tried == nil {
		u.tried = map[string]guestUpdateTry{}
	}
	for other, last := range u.tried {
		if now.Sub(last.at) >= guestUpdateRetry {
			delete(u.tried, other)
		}
	}
	u.tried[id] = guestUpdateTry{at: now}
	return nil
}

// triedBusy notes that the last update of id waited for a sending.
func (u *guestUpdates) triedBusy(id string, err error) {
	if agentipc.ErrorCodeOf(err) != agentv1.ErrorCode_ERROR_CODE_BUSY {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if last, ok := u.tried[id]; ok {
		last.busy = true
		u.tried[id] = last
	}
}

func openTrustedUpdate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&022 != 0 || st.Size() > guestpackage.MaxBinary+guestpackage.MaxHeader+4 {
		f.Close()
		return nil, errors.New("untrusted update package")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 {
		f.Close()
		return nil, errors.New("untrusted update owner")
	}
	return f, nil
}

// sameMechanism refuses, before anything is reserved, sent or counted, the
// update of an islet whose update mechanism is not the one the package names.
// The islet only announces it: its mechanism checks the package itself
// (ARCHITECTURE.md 13.1).
func sameMechanism(islet, pkg uint32) error {
	switch {
	case islet < pkg:
		return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE, "Le service de cet îlot est trop ancien pour se mettre à jour seul. Il continue de marcher : réinstallez-le dans l’îlot, ou repartez d’une version récente de l’îlot.")
	case islet > pkg:
		return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE, "Le service de cet îlot est plus récent que cet ordinateur. Il continue de marcher et se mettra à jour quand Osixia Atoll le sera aussi.")
	}
	return nil
}

// prepare also gives the version of the signed package when the guest already
// runs it: the fingerprint, not the guest, tells it.
func (u *guestUpdates) prepare(ctx context.Context, r *agentv1.GuestUpdate) ([]byte, string, error) {
	if r == nil || len(r.Ticket) != 0 || guestpackage.CheckCapability(r.Capability) != nil || !u.files.envs.contains(r.Destination) ||
		u.owned == nil || !u.owned(r.Destination) {
		return nil, "", errors.New("Service invité non compatible avec la mise à jour automatique.")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u.mu.Lock()
	if u.busy {
		u.mu.Unlock()
		return nil, "", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Une mise à jour est déjà en cours.")
	}
	u.busy = true
	u.mu.Unlock()
	keepBusy := false
	defer func() {
		if !keepBusy {
			u.mu.Lock()
			u.busy = false
			u.mu.Unlock()
		}
	}()
	open := u.open
	if open == nil {
		open = openTrustedUpdate
	}
	// Fixed filenames, never a path learned from a guest or the webview.
	keyFile, err := open(filepath.Join(u.directory, "update-key.pub"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_CATALOGUE_MISSING, "Le catalogue de mise à jour du service n’est pas installé.")
		}
		return nil, "", errors.New("La clé des mises à jour n’a pas pu être vérifiée.")
	}
	key, err := io.ReadAll(io.LimitReader(keyFile, ed25519.PublicKeySize+1))
	keyFile.Close()
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, "", errors.New("La clé des mises à jour n’est pas disponible.")
	}
	pkgPath := filepath.Join(u.directory, r.Capability.System+"-"+r.Capability.Architecture+".atupd")
	pkg, err := open(pkgPath)
	if err != nil {
		return nil, "", errors.New("Le paquet de mise à jour n’est pas disponible.")
	}
	keep := false
	defer func() {
		if !keep {
			pkg.Close()
		}
	}()
	_, m, err := guestpackage.ReadHeader(pkg, key)
	if err != nil || m.System != r.Capability.System || m.Architecture != r.Capability.Architecture || !u.bodyVerified(pkgPath, pkg, m) {
		return nil, "", errors.New("Le paquet de mise à jour n’a pas pu être vérifié.")
	}
	if bytes.Equal(m.Sha256, r.Capability.Sha256) {
		return nil, m.Version, nil
	}
	if err := sameMechanism(r.Capability.UpdaterProtocol, m.UpdaterProtocol); err != nil {
		return nil, "", err
	}
	if m.Sequence <= r.Capability.Sequence {
		return nil, "", nil
	}
	if _, err := pkg.Seek(0, io.SeekStart); err != nil {
		return nil, "", errors.New("Le paquet de mise à jour n’a pas pu être vérifié.")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, exists := u.staged[r.Destination]; exists {
		return nil, "", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Une mise à jour est déjà en préparation.")
	}
	// Counted before the files port, whose reservation already costs.
	if err := u.mayTry(r.Destination, time.Now()); err != nil {
		return nil, "", err
	}
	dst, release, err := u.files.reserveURL(ctx, r.Destination)
	if err != nil {
		if agentipc.ErrorCodeOf(err) == agentv1.ErrorCode_ERROR_CODE_BUSY {
			last := u.tried[r.Destination]
			last.busy = true
			u.tried[r.Destination] = last
		}
		return nil, "", err
	}
	ticket := make([]byte, 32)
	if _, err := rand.Read(ticket); err != nil {
		shutdownClipboard(dst)
		release()
		return nil, "", err
	}
	request := proto.Clone(r).(*agentv1.GuestUpdate)
	request.Ticket = bytes.Clone(ticket)
	p := &preparedGuestUpdate{request: request, packageFile: pkg, destination: dst, key: key, release: release, expires: time.Now().Add(time.Minute)}
	p.timer = time.AfterFunc(time.Minute, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.staged[r.Destination] == p {
			delete(u.staged, r.Destination)
			u.busy = false
			p.close()
		}
	})
	u.staged[r.Destination] = p
	keep = true
	keepBusy = true
	return ticket, "", nil
}

func (u *guestUpdates) take(r *agentv1.GuestUpdate) *preparedGuestUpdate {
	if r == nil || len(r.Ticket) != 32 {
		return nil
	}
	p := u.staged[r.Destination]
	if p == nil || subtle.ConstantTimeCompare(r.Ticket, p.request.Ticket) != 1 || !proto.Equal(r.Capability, p.request.Capability) {
		return nil
	}
	if time.Now().After(p.expires) {
		delete(u.staged, r.Destination)
		u.busy = false
		p.close()
		return nil
	}
	delete(u.staged, r.Destination)
	p.timer.Stop()
	return p
}
func (u *guestUpdates) run(ctx context.Context, r *agentv1.GuestUpdate) (err error) {
	if r == nil || u.owned == nil || !u.owned(r.Destination) {
		return errors.New("Îlot inconnu.")
	}
	u.mu.Lock()
	p := u.take(r)
	u.mu.Unlock()
	if p == nil {
		return errors.New("Cette mise à jour a expiré.")
	}
	defer func() { u.triedBusy(r.Destination, err) }()
	defer p.close()
	defer func() { u.mu.Lock(); u.busy = false; u.mu.Unlock() }()
	fd, err := p.destination.File()
	if err != nil {
		return err
	}
	defer fd.Close()
	reports, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reports.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(ctx, 85*time.Second)
	defer cancel()
	kill, err := startRelayUnit(ctx, []string{"/osixia-atoll-file-relay", "--guest-update", "--update-key", hex.EncodeToString(p.key)}, []*os.File{p.packageFile, fd, w})
	if err != nil {
		return errors.New("Le relais de mise à jour n’a pas pu démarrer.")
	}
	defer kill()
	w.Close()
	stop := context.AfterFunc(ctx, func() { shutdownClipboard(p.destination); reports.Close() })
	defer stop()
	_ = reports.SetReadDeadline(time.Now().Add(80 * time.Second))
	var reply updatev1.Reply
	if frame.Read(reports, &reply, 64, nil) != nil {
		return errors.New("La mise à jour du service n’a pas pu aboutir.")
	}
	switch reply.Status {
	case updatev1.Reply_STATUS_INSTALLED:
		auditUpdateDone("guest-service", r.Destination, "")
		return nil
	case updatev1.Reply_STATUS_UNCHANGED:
		return nil
	case updatev1.Reply_STATUS_BUSY:
		return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Un envoi de fichiers est en attente. La mise à jour reprendra ensuite.")
	case updatev1.Reply_STATUS_REFUSED:
		return errGuestRefused
	default:
		return errors.New("La mise à jour du service a été interrompue. La version précédente est conservée.")
	}
}
func withGuestUpdates(call func(context.Context, *agentv1.Request) *agentv1.Response, u *guestUpdates) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var ticket []byte
		var version string
		var err error
		switch r.Action {
		case agentv1.Action_ACTION_PREPARE_GUEST_UPDATE:
			ticket, version, err = u.prepare(ctx, r.GuestUpdate)
			auditGuestUpdate("prepare", r.GuestUpdate, err)
		case agentv1.Action_ACTION_RUN_GUEST_UPDATE:
			err = u.run(ctx, r.GuestUpdate)
			auditGuestUpdate("install", r.GuestUpdate, err)
		case agentv1.Action_ACTION_DROP_GUEST_UPDATE:
			u.mu.Lock()
			p := u.take(r.GuestUpdate)
			u.mu.Unlock()
			if p != nil {
				p.close()
				u.mu.Lock()
				u.busy = false
				u.mu.Unlock()
			}
		}
		if r.Action >= agentv1.Action_ACTION_PREPARE_GUEST_UPDATE && r.Action <= agentv1.Action_ACTION_DROP_GUEST_UPDATE {
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		res := call(ctx, r)
		res.GuestUpdateTicket = ticket
		res.GuestUpdateVersion = version
		if err != nil {
			agentipc.SetError(res, err)
		}
		return res
	}
}
