package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/bootchain"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The return to the version of the system before, asked by the administrator
// after its update started well (ARCHITECTURE.md 13.3, « Régressions
// découvertes tard »): withAdmin refuses anyone else. It takes the path of an update: recorded, then published for one
// trial at the next start by osixia-atoll-system-select.service, confirmed
// or given up by systemd-boot. As the running version is the newer one,
// systemd-boot would still choose it: its image is set aside too, without
// tries left (+0), which systemd-boot sorts last and starts again by itself
// when the trial fails. Its first start then confirms it as any trial.

const (
	trialSuffix = "+1.efi"
	// asideSuffix differs from the +0-1 of a failed trial: neither
	// observeTrial nor systemd-bless-boot takes one for the other.
	asideSuffix = "+0.efi"
	// systemSelectTime is a little more than TimeoutStartSec of the unit.
	systemSelectTime = 130 * time.Second
)

func bootFileThere(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("unexpected EFI file")
	}
	return true, nil
}

func renameBootFile(dir, from, to string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, filepath.Join(dir, from), unix.AT_FDCWD, filepath.Join(dir, to), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncSlotFS(dir)
}

// publishReturn gives previous, in the file entry, one trial, then sets
// current aside. In this order, a cut in between starts current, still the
// newest.
func publishReturn(dir, entry, previous, current string) error {
	if entry != previous+trialSuffix {
		if err := renameBootFile(dir, entry, previous+trialSuffix); err != nil {
			return err
		}
	}
	return renameBootFile(dir, current+".efi", current+asideSuffix)
}

// withdrawReturn undoes publishReturn, wherever it stopped, in the reverse
// order. here tells that the computer has not restarted since: only then is
// the image set aside that of a start already confirmed.
func withdrawReturn(dir, previous, current string, here bool) error {
	aside, err := bootFileThere(filepath.Join(dir, current+asideSuffix))
	if err != nil {
		return err
	}
	if aside && here {
		if err := renameBootFile(dir, current+asideSuffix, current+".efi"); err != nil {
			return err
		}
	}
	if confirmed, err := bootFileThere(filepath.Join(dir, current+".efi")); err != nil || !confirmed {
		return errors.Join(errors.New("running boot image not confirmed"), err)
	}
	trial, err := bootFileThere(filepath.Join(dir, previous+trialSuffix))
	if err != nil || !trial {
		return err
	}
	return renameBootFile(dir, previous+trialSuffix, previous+".efi")
}

// returnPublished tells whether the next start tries the version of b.
func returnPublished(dir string, b isletupdate.Boot, running string) bool {
	trial, err := bootFileThere(filepath.Join(dir, bootBase(b.Version, b.Slot)+trialSuffix))
	if err != nil || !trial {
		return false
	}
	aside, err := bootFileThere(filepath.Join(dir, bootBase(b.From, running)+asideSuffix))
	return err == nil && aside
}

// revokedImage tells whether the signature lists of a dbx name the image of
// this Authenticode digest. Lists of other types, those of a firmware
// without the product's keys, are passed over; one cut short is refused.
func revokedImage(dbx, digest []byte) (bool, error) {
	for len(dbx) > 0 {
		if len(dbx) < 28 {
			return false, errors.New("dbx: short list")
		}
		size := uint64(binary.LittleEndian.Uint32(dbx[16:]))
		header := uint64(binary.LittleEndian.Uint32(dbx[20:]))
		entry := uint64(binary.LittleEndian.Uint32(dbx[24:]))
		if size < 28+header || size > uint64(len(dbx)) || entry < 16 || (size-28-header)%entry != 0 {
			return false, errors.New("dbx: invalid list")
		}
		if bytes.Equal(dbx[:16], efiCertSHA256) {
			if entry != 48 {
				return false, errors.New("dbx: invalid SHA-256 list")
			}
			for at := 28 + header; at < size; at += entry {
				if bytes.Equal(dbx[at+16:at+entry], digest) {
					return true, nil
				}
			}
		}
		dbx = dbx[size:]
	}
	return false, nil
}

// checkNotRevoked refuses the image at path when the dbx of the firmware,
// or that of the running version not written yet, revokes it: the firmware
// would, or will, refuse to start it.
func checkNotRevoked(s diskSeal, path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	image, err := io.ReadAll(io.LimitReader(f, maxSystemUKI+1))
	if err != nil || len(image) > maxSystemUKI {
		return errSystemUKI
	}
	digest, err := bootchain.Authenticode(image)
	if err != nil {
		return err
	}
	live, err := s.liveDBX()
	if err != nil {
		return fmt.Errorf("dbx of the firmware: %w", err)
	}
	_, shipped, err := readDBXFile(filepath.Join(s.enroll, dbxFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("dbx of this version: %w", err)
	}
	for _, list := range [][]byte{live, shipped} {
		if revoked, err := revokedImage(list, digest); err != nil {
			return err
		} else if revoked {
			return errors.New("revoked boot image")
		}
	}
	return nil
}

func olderSystem(ctx context.Context, version, than string) bool {
	return installmedia.ValidVersion(version) && installmedia.ValidVersion(than) &&
		exec.CommandContext(ctx, "systemd-analyze", "compare-versions", version, "lt", than).Run() == nil
}

// checkReturn is what the trust kept on the computer says of the return b,
// before any file is read: only the version just before the running one,
// under the keys it still trusts.
func (p systemUpdatePolicy) checkReturn(ctx context.Context, b isletupdate.Boot, computer policy.Computer, boot string) error {
	switch {
	case !computer.ReturnAllowed():
		return errors.New("return forbidden by the configuration of the computer")
	case b.ReadyBoot == "" || b.ReadyBoot != boot:
		return errors.New("return asked in another start")
	case isletfile.Revoked(p.trusted, p.revoked):
		return errors.New("revoked system signing key")
	case !olderSystem(ctx, b.Version, p.currentVersion):
		return errors.New("not an older version")
	}
	return nil
}

// systemReturnEntry is systemBootEntry for a return. The version before has
// no signed manifest any more: its image is checked by the certificates of
// db the running version knows, its tree by the signature of its OSTree
// commit.
//
// The TPM needs nothing more: as long as the image of the version before is
// on the EFI partition, settleRootLocks keeps the lock of root for its
// policy of PCR 11 and the key of db that signed it, and bindNext lets
// nothing of PCR 7 change while either is another than the running one's.
func systemReturnEntry(ctx context.Context, b isletupdate.Boot) error {
	p, err := localSystemPolicy()
	if err != nil {
		return err
	}
	active, err := runningSystemSlot()
	if err != nil {
		return err
	}
	plan, err := planSlots(ctx, systemDeploymentRoot, active, p.currentVersion, installmedia.Manifest{})
	if err != nil {
		return err
	}
	if err := plan.checkRunning(); err != nil {
		return err
	}
	slot := plan.inactive()
	if b.From != p.currentVersion || b.Slot != slot || plan.Other == nil || !plan.Linked || plan.Other.Checksum != b.Commit || plan.Other.Version != b.Version {
		return errors.New("return differs from the deployment before")
	}
	previous, current := bootBase(b.Version, slot), bootBase(p.currentVersion, active)
	boot := currentBoot()
	if b.Withdrawn {
		return withdrawReturn(bootDir, previous, current, boot != "" && b.ReadyBoot == boot)
	}
	computer, _, err := policystore.ReadSystem(systemPolicyDir)
	if err != nil {
		return err
	}
	if err := p.checkReturn(ctx, b, computer, boot); err != nil {
		return err
	}
	entry, err := plan.confirmedEntries(ctx, bootDir)
	if err != nil {
		return err
	}
	if entry != previous+".efi" && entry != previous+trialSuffix {
		return errors.New("version before without a boot image that started")
	}
	m := installmedia.Manifest{OS: plan.Other.Stateroot, Version: b.Version, Ref: p.authorizedRef, Commit: b.Commit}
	image := filepath.Join(bootDir, entry)
	certs, err := newDiskSeal().presentCerts()
	if err != nil {
		return err
	}
	if err := verifySystemUKI(image, certs, m, slot); err != nil {
		return err
	}
	if err := checkNotRevoked(newDiskSeal(), image); err != nil {
		return err
	}
	digest, err := verifySystemCommit(ctx, installedSystemRepo, m, p.trusted)
	if err != nil {
		return err
	}
	stage := systemStage{composeDigest: digest}
	if err := stage.verifyDeployment(ctx, filepath.Join(systemDeploymentRoot, "ostree", plan.Other.target())); err != nil {
		return err
	}
	return publishReturn(bootDir, entry, previous, current)
}

// previousSystem is the version of the other slot that started before the
// one running, with its commit, as the names of the boot images and the
// link of the slot give them; empty without. The unit checks it all again.
func previousSystem(dir, root, running, version string) (string, string) {
	slot := map[string]string{"a": "b", "b": "a"}[running]
	if slot == "" {
		return "", ""
	}
	if confirmed, err := bootFileThere(filepath.Join(dir, bootBase(version, running)+".efi")); err != nil || !confirmed {
		return "", ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		return "", ""
	}
	previous := ""
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), trialSuffix)
		if !ok {
			name = strings.TrimSuffix(e.Name(), ".efi")
		}
		v, ok := strings.CutSuffix(strings.TrimPrefix(name, "osixia-atoll-"), "-"+slot)
		if ok && installmedia.ValidVersion(v) && name == bootBase(v, slot) && regularBootFile(filepath.Join(dir, e.Name())) {
			previous = v
		}
	}
	link, err := os.Readlink(filepath.Join(root, "ostree", "root."+slot))
	if err != nil || previous == "" {
		return "", ""
	}
	deployment, ok := strings.CutPrefix(link, "deploy/osixia-atoll/deploy/")
	commit, _, dot := strings.Cut(deployment, ".")
	if !ok || !dot || len(commit) != 64 {
		return "", ""
	}
	return previous, commit
}

// previous is previousSystem while no other version is prepared, and only
// an older one that no dbx known here revokes, whose copy of the state is
// here: without it, that version would refuse to start (state_return.go). The answer is kept: it
// starts a program and reads a boot image whole.
func (u *isletUpdates) previous(ctx context.Context) (string, string) {
	if b := u.state.Boot(); u.runningSlot == "" || b.Version != "" && !b.Failed {
		return "", ""
	}
	u.previousMu.Lock()
	defer u.previousMu.Unlock()
	version, commit := previousSystem(bootDir, systemDeploymentRoot, u.runningSlot, u.runningVersion)
	if version == "" {
		return "", ""
	}
	if version != u.comparedVersion {
		u.comparedVersion, u.comparedOlder = version, u.usablePrevious(ctx, version)
	}
	if !u.comparedOlder || u.copied != nil && !u.copied(version, false) {
		return "", ""
	}
	return version, commit
}

func (u *isletUpdates) usablePrevious(ctx context.Context, version string) bool {
	if !olderSystem(ctx, version, u.runningVersion) {
		return false
	}
	s := newDiskSeal()
	if _, err := os.Lstat(filepath.Join(s.enroll, dbxFile)); errors.Is(err, os.ErrNotExist) {
		return true // nothing revoked by this version; the unit reads that of the firmware
	}
	slot := map[string]string{"a": "b", "b": "a"}[u.runningSlot]
	path := filepath.Join(bootDir, bootBase(version, slot))
	if there, _ := bootFileThere(path + ".efi"); there {
		path += ".efi"
	} else {
		path += trialSuffix
	}
	err := checkNotRevoked(s, path)
	if err != nil {
		log.Printf("system return: version %s not offered: %v", version, err)
	}
	return err == nil
}

// systemReturn asks for the return and withdraws it. Its functions are
// apart for the tests.
type systemReturn struct {
	ops      *systemOperations
	state    *isletupdate.State
	computer func() policy.Computer
	person   func() string
	// previous is the version offered, with its commit; running, the slot
	// and version running.
	previous func(context.Context) (string, string)
	running  func() (string, string)
	boot     func() string
	updates  *isletUpdates
	// idle tells no unit of a preparation is still at work; apply runs the
	// unit that makes the EFI partition follow the state; published, what
	// it did.
	idle      func(context.Context) error
	apply     func(context.Context) error
	published func(isletupdate.Boot) bool
	changed   func()
	wait      time.Duration
}

func newSystemReturn(ops *systemOperations, u *isletUpdates, computer func() policy.Computer, person func() string, changed func()) *systemReturn {
	return &systemReturn{ops: ops, updates: u, state: u.state, computer: computer, person: person, previous: u.previous,
		running: func() (string, string) { return u.runningSlot, u.runningVersion }, boot: currentBoot,
		idle: systemUnitsIdle, apply: startSystemSelect, changed: changed, wait: 5 * time.Second,
		published: func(b isletupdate.Boot) bool { return returnPublished(bootDir, b, u.runningSlot) }}
}

var (
	errReturnForbidden = errors.New("Le retour à la version précédente est interdit par l’administrateur.")
	errReturnGone      = errors.New("La version précédente n’est plus disponible sur cet ordinateur.")
	errReturnFailed    = errors.New("Impossible de revenir à la version précédente. Cet ordinateur garde la version actuelle.")
	errSystemWithheld  = errors.New("Cette version a été laissée de côté sur cet ordinateur. Seul l’administrateur peut la réinstaller.")
)

// withheldSystem refuses to prepare a version left aside, online or from a
// key, unless the administrator asks for it.
func withheldSystem(u *isletUpdates, a *admin.Admin) func(string) error {
	return func(version string) error {
		switch {
		case !u.withheld(version):
			return nil
		case !a.Allowed():
			return errSystemWithheld
		case a.CheckGeneration() != nil:
			return admin.ErrUnavailable
		}
		return nil
	}
}

func (s *systemReturn) refused() error {
	if c := s.computer(); !c.ReturnAllowed() {
		return lockedRefusal(errReturnForbidden, policy.SetBy(c.Locked, "updateReturn"), "Le retour à la version précédente est interdit")
	}
	return nil
}

// ask publishes the return to version, or leaves everything as it was.
func (s *systemReturn) ask(ctx context.Context, version string) (err error) {
	reason := "refused"
	defer func() {
		if err != nil {
			auditSystemUpdate("return", version, reason)
		}
	}()
	if err := s.refused(); err != nil {
		return err
	}
	previous, commit := s.previous(ctx)
	if previous == "" || previous != version {
		reason = "changed"
		return errReturnGone
	}
	if s.updates.copied != nil && !s.updates.copied(version, true) {
		reason = "changed"
		return errReturnGone
	}
	if err := s.idle(ctx); err != nil {
		reason = "running"
		return errSystemBusy
	}
	slot, from := s.running()
	other := map[string]string{"a": "b", "b": "a"}[slot]
	if err := s.state.Return(s.updates.clock(), version, commit, other, from, s.boot()); err != nil {
		reason = "not-recorded"
		return errReturnFailed
	}
	// Its unit goes on without its caller: wait for it, then look.
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), systemSelectTime)
	defer cancel()
	err = s.apply(work)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !s.published(s.state.Boot()) {
		err = errors.New("boot images not published")
	}
	if err != nil {
		log.Printf("system return: %v", err)
		s.withdraw(ctx)
		return errReturnFailed
	}
	// Forbidden meanwhile: the one who forbade it wins.
	if err := s.refused(); err != nil {
		s.withdraw(ctx)
		return err
	}
	auditReturnAsked(s.person(), version, from)
	return nil
}

// withdraw puts the boot images back, even once its caller is gone: kept
// in the state until done, it is taken up again at the next start of the
// agent.
func (s *systemReturn) withdraw(ctx context.Context) error {
	b := s.state.Boot()
	if !b.Returning() {
		return nil
	}
	if slot, _ := s.running(); b.Slot == slot {
		return nil // under trial: its start decides
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), systemSelectTime)
	defer cancel()
	err := s.state.WithdrawReturn()
	if err == nil {
		err = s.apply(ctx)
	}
	if err == nil && s.published(b) {
		err = errors.New("boot images not put back")
	}
	if err == nil {
		err = s.state.ReturnWithdrawn()
	}
	if err != nil {
		log.Printf("system return: not withdrawn: %v", err)
		auditSystemUpdate("return", b.Version, "failed")
		return errors.New("Le retour à la version précédente n’a pas pu être annulé. Il se fera au prochain démarrage.")
	}
	return nil
}

// settle withdraws, at the start of the agent, a return the computer did
// not take, cut before it was published; and, when the configuration
// changes, one it now forbids.
func (s *systemReturn) settle(ctx context.Context, starting bool) {
	for s.state.Boot().Returning() && (starting || s.refused() != nil) {
		if op, end, ok := s.ops.begin(ctx, systemSelectTime, false); ok {
			_ = s.withdraw(op)
			end()
			s.changed()
			return
		}
		// A search or a key being read: short, and stopped with the space.
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.wait):
		}
	}
}

// withSystemReturn answers ACTION_RETURN_SYSTEM and
// ACTION_WITHDRAW_SYSTEM_RETURN, on our ISO, a space open.
func withSystemReturn(call func(context.Context, *agentv1.Request) *agentv1.Response, s *systemReturn, open func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		ask := r.Action == agentv1.Action_ACTION_RETURN_SYSTEM
		if !ask && r.Action != agentv1.Action_ACTION_WITHDRAW_SYSTEM_RETURN {
			return call(ctx, r)
		}
		err := func() error {
			if s == nil || !open() {
				return errReturnGone
			}
			op, end, ok := s.ops.begin(ctx, agentipc.SlowRequestTime, false)
			if !ok {
				return errSystemBusy
			}
			defer end()
			defer s.changed()
			if ask {
				return s.ask(op, r.SystemUpdateVersion)
			}
			return s.withdraw(op)
		}()
		reply := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			reply.Error = err.Error()
		}
		return reply
	}
}
