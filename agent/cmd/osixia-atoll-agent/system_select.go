package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/installmedia"
	"golang.org/x/sys/unix"
)

const bootDir = "/efi/EFI/Linux"
const updateHistory = "/var/lib/osixia-atoll/agent/islet-updates.json"

func bootBase(version, slot string) string {
	return strings.TrimSuffix(installmedia.UKIName(version, slot), ".efi")
}

func bootFileMatches(name, want string) error {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSystemUKI {
		return errSystemUKI
	}
	hash := sha256.New()
	if n, err := io.Copy(hash, io.LimitReader(f, maxSystemUKI+1)); err != nil || n != info.Size() || hex.EncodeToString(hash.Sum(nil)) != want {
		return errSystemUKI
	}
	return nil
}

// The signed manifest names the only file allowed to be added to the ESP.
// A partial copy cannot match systemd-boot's *.efi pattern.
func stageBootFile(ctx context.Context, dir string, src systemSource, uki installmedia.UKI) error {
	name := installmedia.UKIDir + "/" + uki.Name
	in, err := src(ctx, name, maxSystemUKI)
	if err != nil {
		return err
	}
	defer in.Close()
	dst := filepath.Join(dir, strings.TrimSuffix(uki.Name, ".efi")+".pending")
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			os.Remove(dst)
		}
	}()
	n, err := io.Copy(f, io.LimitReader(in, maxSystemUKI+1))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if n == 0 || n > maxSystemUKI {
		return errSystemUKI
	}
	if err = bootFileMatches(dst, uki.SHA256); err != nil {
		return err
	}
	if err = syncSlotFS(dir); err != nil {
		return err
	}
	keep = true
	return nil
}

func publishTrial(dir string, uki installmedia.UKI) error {
	base := filepath.Join(dir, strings.TrimSuffix(uki.Name, ".efi"))
	if err := bootFileMatches(base+".pending", uki.SHA256); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, base+".pending", unix.AT_FDCWD, base+"+1.efi", unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncSlotFS(dir)
}

func verifiedBootPlan(ctx context.Context, src systemSource) (slotPlan, error) {
	var empty slotPlan
	p, err := localSystemPolicy()
	if err != nil {
		return empty, err
	}
	m, err := p.checkSource(ctx, src)
	if err != nil {
		return empty, err
	}
	active, err := runningSystemSlot()
	if err != nil {
		return empty, err
	}
	plan, err := planSlots(ctx, systemDeploymentRoot, active, p.currentVersion, m)
	if err != nil {
		return empty, err
	}
	if plan.Other == nil || !plan.Linked || plan.Other.Checksum != m.Commit || plan.Other.Version != m.Version {
		return empty, errors.New("prepared deployment mismatch")
	}
	if err := plan.checkRunning(); err != nil {
		return empty, err
	}
	return plan, nil
}

// checkRunning refuses a plan whose active deployment is not the one
// running.
func (p slotPlan) checkRunning() error {
	live, err := os.Stat("/etc")
	if err != nil {
		return err
	}
	installed, err := os.Stat(filepath.Join(systemDeploymentRoot, "ostree", p.Current.target(), "etc"))
	if err != nil || !os.SameFile(live, installed) {
		return errors.New("unexpected running system")
	}
	return nil
}

// Invoked in two isolated units, one after the other once a version is
// prepared, never at shutdown: the first copies the verified boot image
// under a name systemd-boot ignores, the second, once the agent recorded
// the version, publishes it for one trial at the next boot, however the
// computer goes off (ARCHITECTURE.md 13.3, « Prise d’effet »). Neither can
// write OSTree, the firmware variables, the boot loader configuration or
// the update history.
func systemBootEntry(ctx context.Context, selecting bool) error {
	if err := checkBootService(); err != nil {
		return err
	}
	var b isletupdate.Boot
	var err error
	if selecting {
		b, err = isletupdate.ReadBoot(updateHistory)
		if err != nil {
			return err
		}
		if !b.Trial() && !b.Withdrawn {
			return errors.New("no version recorded for a trial")
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(bootDir, &fs); err != nil || fs.Type != unix.MSDOS_SUPER_MAGIC {
		return errors.New("missing EFI filesystem")
	}
	if b.From != "" {
		return systemReturnEntry(ctx, b)
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, systemUpdatePrepared, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	src := inboxSource(fd)
	plan, err := verifiedBootPlan(ctx, src)
	if err != nil {
		return err
	}
	slot := plan.inactive()
	m := plan.Candidate
	uki := m.UKIs[slot]
	entry, err := plan.confirmedEntries(ctx, bootDir)
	if err != nil {
		return err
	}
	if selecting {
		if b.Commit != m.Commit || b.Version != m.Version || b.Slot != slot {
			return errors.New("trial differs from prepared version")
		}
		if entry == bootBase(m.Version, slot)+"+1.efi" {
			return nil
		}
		if entry != bootBase(m.Version, slot)+".pending" {
			return errors.New("prepared boot image missing")
		}
		return publishTrial(bootDir, uki)
	}
	if entry != "" {
		return errors.New("inactive entry already present")
	}
	path := filepath.Join(systemUpdatePrepared, installmedia.UKIDir, uki.Name)
	if err := verifySystemUKI(path, systemDB, m, slot); err != nil {
		return err
	}
	return stageBootFile(ctx, bootDir, src, uki)
}

// Confirmation can arrive after readiness even when nobody signs in.
// Subscribe before checking again so a rename during setup cannot be lost.
func (u *isletUpdates) followTrial(ctx context.Context) {
	b := u.state.Boot()
	if b.Version == "" || b.Failed || b.Slot != u.runningSlot || b.Version != u.runningVersion {
		return
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(fd), "boot-entries")
	defer f.Close()
	if _, err = unix.InotifyAddWatch(fd, bootDir, unix.IN_MOVED_TO|unix.IN_CREATE); err != nil {
		return
	}
	if f.SetReadDeadline(time.Now().Add(16*time.Minute)) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	var buf [4096]byte
	for {
		u.observeTrial()
		if u.state.Boot().Commit != b.Commit {
			return
		}
		if _, err = f.Read(buf[:]); err != nil {
			return
		}
	}
}

// An exhausted entry on the other slot records a failed trial. On the
// trial slot only the uncounted file published by systemd-bless-boot
// confirms the boot. An agent restart alone never confirms anything.
func (u *isletUpdates) observeTrial() {
	b := u.state.Boot()
	if b.Version == "" || b.Failed || u.runningSlot == "" {
		return
	}
	base := filepath.Join(bootDir, bootBase(b.Version, b.Slot))
	if b.Slot != u.runningSlot {
		if regularBootFile(base + "+0-1.efi") {
			auditSystemUpdate("trial", b.Version, "not-started")
			_ = u.state.BootResult(u.clock(), b.Commit, false)
		}
		return
	}
	if b.Version != u.runningVersion || !regularBootFile(base+".efi") {
		return
	}
	link, err := os.Readlink(filepath.Join(systemDeploymentRoot, "ostree", "root."+b.Slot))
	if err != nil || !strings.HasPrefix(link, "deploy/osixia-atoll/deploy/"+b.Commit+".") {
		return
	}
	live, err := os.Stat("/etc")
	if err != nil {
		return
	}
	installed, err := os.Stat(filepath.Join(systemDeploymentRoot, "ostree", "root."+b.Slot, "etc"))
	if err != nil || !os.SameFile(live, installed) {
		return
	}
	if u.state.BootResult(u.clock(), b.Commit, true) == nil {
		auditUpdateDone("system", "", b.Version)
		if u.confirmed != nil {
			u.confirmed()
		}
	}
}

func regularBootFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxSystemUKI
}

// trialPublished tells whether the prepared version b is published for its
// trial at the next boot.
func trialPublished(b isletupdate.Boot) bool {
	return b.Trial() && regularBootFile(filepath.Join(bootDir, bootBase(b.Version, b.Slot)+"+1.efi"))
}

// startSystemSelect runs the fixed unit that makes the EFI partition follow
// the version recorded for the next start (systemBootEntry).
func startSystemSelect(ctx context.Context) error {
	return exec.CommandContext(ctx, "/usr/bin/systemctl", "start", "osixia-atoll-system-select.service").Run()
}

// publishPrepared starts the fixed unit that publishes the recorded version
// for its trial, then checks it did.
func (u *isletUpdates) publishPrepared(ctx context.Context) error {
	if err := startSystemSelect(ctx); err != nil {
		return err
	}
	if !trialPublished(u.state.Boot()) {
		return errors.New("trial not published")
	}
	u.trialReady()
	return nil
}

// trialReady keeps since when the published version waits for a restart. Not
// kept, that version only never stops an islet from opening.
func (u *isletUpdates) trialReady() {
	if err := u.state.Published(u.clock(), currentBoot()); err != nil {
		log.Printf("system update: when the version was ready is not kept: %v", err)
	}
}
