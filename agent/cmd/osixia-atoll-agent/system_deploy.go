package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"golang.org/x/sys/unix"
)

const (
	systemUpdateParent   = "/var/lib/osixia-atoll/agent/system-update"
	systemUpdateInbox    = systemUpdateParent + "/incoming"
	systemDeploymentRoot = "/sysroot"
	installedSystemRepo  = systemDeploymentRoot + "/ostree/repo"
	systemPrepareDir     = systemDeploymentRoot + "/ostree/osixia-atoll"
	systemUpdatePrepared = systemPrepareDir + "/prepared"
)

func runningSystemSlot() (string, error) {
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return "", err
	}
	return systemSlot(string(data))
}

func systemSlot(cmdline string) (string, error) {
	slot := ""
	for _, field := range strings.Fields(cmdline) {
		if field == "osixia-atoll.install" {
			return "", errors.New("cannot update installation media")
		}
		if raw, ok := strings.CutPrefix(field, "androidboot.slot_suffix="); ok {
			if slot != "" || (raw != "_a" && raw != "_b") {
				return "", errors.New("invalid or duplicate system slot")
			}
			slot = raw[1:]
		}
	}
	if slot == "" {
		return "", errors.New("missing system slot")
	}
	return slot, nil
}

// Rebuild the sparse archive in a directory writable only by the one-shot
// service. Nothing in the incoming repo (including its config) is passed
// directly to OSTree. Read only the files selected by the verified manifest
// and commit, without following links, traversing mounts or blocking on FIFOs.
func inboxSource(dir int) systemSource {
	return func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fd, err := unix.Openat2(dir, name, &unix.OpenHow{
			Flags:   unix.O_CLOEXEC | unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if err != nil {
			return nil, err
		}
		var info unix.Stat_t
		if err := unix.Fstat(fd, &info); err != nil || info.Mode&unix.S_IFMT != unix.S_IFREG || info.Nlink != 1 || info.Size <= 0 || info.Size > limit {
			unix.Close(fd)
			return nil, errors.New("invalid staged system file")
		}
		return os.NewFile(uintptr(fd), name), nil
	}
}

const systemPolicyDir = "/var/lib/osixia-atoll/agent/policy"

func localSystemPolicy() (systemUpdatePolicy, error) {
	_, revoked, err := policystore.ReadSystem(systemPolicyDir)
	if err != nil {
		return systemUpdatePolicy{}, err
	}
	return installedUpdatePolicy("/usr", revoked)
}

// prepareSystemUpdate runs only in the isolated unit, with no network
// and neither write access to EFI nor authority to switch the boot slot.
func prepareSystemUpdate(ctx context.Context) error {
	slot, err := runningSystemSlot()
	if err != nil {
		return err
	}
	p, err := localSystemPolicy()
	if err != nil {
		return err
	}
	in, err := unix.Openat2(unix.AT_FDCWD, systemUpdateInbox, &unix.OpenHow{
		Flags: unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_RDONLY, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	defer unix.Close(in)

	if err := os.MkdirAll(systemPrepareDir, 0700); err != nil {
		return err
	}
	// systemd serializes this service. Remove any interrupted private copy
	// before starting over from the unchanged, read-only inbox.
	work := filepath.Join(systemPrepareDir, "work")
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	if err := os.Mkdir(work, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(work)
	stage, err := p.stageSystem(ctx, work, installedSystemRepo, slot, inboxSource(in))
	if err != nil {
		return err
	}
	image := filepath.Join(stage.dir, installmedia.UKIDir, stage.manifest.UKIs[stage.slot].Name)
	if err := verifySystemUKI(image, systemDB, stage.manifest, stage.slot); err != nil {
		return err
	}

	recheck := func() error {
		current, err := localSystemPolicy()
		if err != nil {
			return err
		}
		if !bytes.Equal(current.trusted, p.trusted) || current.authorizedRef != p.authorizedRef || current.currentVersion != p.currentVersion || isletfile.Revoked(current.trusted, current.revoked) {
			return errors.New("system trust policy changed")
		}
		return ctx.Err()
	}
	receipt, err := os.ReadFile(slotReceipt)
	if err != nil {
		return err
	}
	next, err := stage.deploy(ctx, systemDeploymentRoot, slot, p, receipt, recheck)
	if err != nil {
		return err
	}
	if err := stage.verifyDeployment(ctx, next); err != nil {
		return err
	}
	if err := recheck(); err != nil {
		return err
	}

	computer, _, err := policystore.ReadSystem(systemPolicyDir)
	if err != nil {
		return err
	}
	if err := writeBootTimeout(next, computer); err != nil {
		return err
	}

	// Keep only the verified UKI and its signed manifest. The boot
	// selection step must independently authenticate them again.
	if err := os.RemoveAll(filepath.Join(stage.dir, installmedia.RepoDir)); err != nil {
		return err
	}
	// Only a fully verified deployment may be referenced by a boot image.
	if err := stage.linkDeployment(systemDeploymentRoot, next); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, stage.dir, unix.AT_FDCWD, systemUpdatePrepared, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	f, err := os.Open(systemPrepareDir)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}

func (stage *systemStage) matchesPrepared(dir string) (bool, error) {
	files := map[string]int64{
		installmedia.ManifestName:            installmedia.MaxManifestSize,
		installmedia.SignatureName:           ed25519.SignatureSize,
		stage.manifest.UKIs[stage.slot].Name: maxSystemUKI,
	}
	for name, limit := range files {
		var hashes [2][]byte
		for i, base := range []string{stage.dir, dir} {
			f, err := os.Open(filepath.Join(base, installmedia.UKIDir, name))
			if err != nil {
				return false, err
			}
			h := sha256.New()
			n, err := io.Copy(h, io.LimitReader(f, limit+1))
			f.Close()
			if err != nil || n == 0 || n > limit {
				return false, errors.New("invalid prepared update")
			}
			hashes[i] = h.Sum(nil)
		}
		if !bytes.Equal(hashes[0], hashes[1]) {
			return false, nil
		}
	}
	return true, nil
}

type systemDeployment struct {
	Checksum  string
	Stateroot string
	Serial    int
	Version   string
	Staged    bool
}

func (d systemDeployment) target() string {
	return fmt.Sprintf("deploy/%s/deploy/%s.%d", d.Stateroot, d.Checksum, d.Serial)
}

func systemDeployments(ctx context.Context, root string) ([]systemDeployment, error) {
	out, err := exec.CommandContext(ctx, "ostree", "admin", "status", "--sysroot="+root, "--json", "--skip-signatures").Output()
	if err != nil {
		return nil, err
	}
	var status struct{ Deployments []systemDeployment }
	if err := json.Unmarshal(out, &status); err != nil {
		return nil, err
	}
	list := status.Deployments
	if len(list) == 0 || len(list) > 2 {
		return nil, errors.New("unexpected number of system deployments")
	}
	for _, d := range list {
		sum, err := hex.DecodeString(d.Checksum)
		if d.Stateroot != "osixia-atoll" || !installmedia.ValidVersion(d.Version) || err != nil || len(sum) != sha256.Size || d.Serial < 0 || d.Staged {
			return nil, errors.New("invalid system deployment")
		}
	}
	return list, nil
}

// --sysroot points to the underlying partition. OSTree merges /etc
// from its first entry, so refuse to work on a different deployment.
// Never prune or undeploy anything referenced by either boot slot.
func (stage *systemStage) deployments(ctx context.Context, root, active, version string) ([]systemDeployment, error) {
	if !((active == "a" && stage.slot == "b") || (active == "b" && stage.slot == "a")) {
		return nil, errors.New("invalid system slot pair")
	}
	// Even a dangling link could make the deployment bootable as soon
	// as OSTree creates its directory. Only a detached slot is reusable.
	if _, err := os.Lstat(filepath.Join(root, "ostree", "root."+stage.slot)); err == nil {
		return nil, errors.New("inactive system slot still referenced")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	list, err := systemDeployments(ctx, root)
	if err != nil {
		return nil, err
	}
	link, err := os.Readlink(filepath.Join(root, "ostree", "root."+active))
	if err != nil || link != list[0].target() || list[0].Version != version || list[0].Checksum == stage.manifest.Commit {
		return nil, errors.New("unexpected active system deployment")
	}
	if len(list) == 2 && (list[1].Checksum != stage.manifest.Commit || list[1].Version != stage.manifest.Version) {
		return nil, errors.New("another deployment is already present")
	}
	return list, nil
}

func runDeploymentCommand(ctx context.Context, args ...string) error {
	if err := exec.CommandContext(ctx, "ostree", args...).Run(); err != nil {
		return fmt.Errorf("ostree %s: %w", args[0], err)
	}
	return nil
}

func (stage *systemStage) importCommit(ctx context.Context, root string, p systemUpdatePolicy, recheck func() error) error {
	repo := filepath.Join(root, "ostree", "repo")
	commit := stage.manifest.Commit
	if err := recheck(); err != nil {
		return err
	}
	if err := runDeploymentCommand(ctx, "pull-local", "--untrusted", "--repo="+repo, filepath.Join(stage.dir, installmedia.RepoDir), commit); err != nil {
		return err
	}
	digest, err := verifySystemCommit(ctx, repo, stage.manifest, p.trusted)
	if err != nil || digest != stage.composeDigest {
		return errors.New("unverified installed OSTree commit")
	}
	// undeploy prunes unreachable objects. Keep the candidate reachable,
	// including objects shared only with the deployment being removed.
	if err := runDeploymentCommand(ctx, "refs", "--repo="+repo, "--create=atoll-preparing", "--force", commit); err != nil {
		return err
	}
	return dropOtherRefs(ctx, repo)
}

// Any other ref, such as the one an earlier installer created for its
// commit, would keep a third tree on the disk after undeploy. The refs
// OSTree keeps for the deployments themselves ("ostree/…") stay: they hold
// the running system.
func dropOtherRefs(ctx context.Context, repo string) error {
	out, err := exec.CommandContext(ctx, "ostree", "refs", "--repo="+repo).Output()
	if err != nil {
		return fmt.Errorf("ostree refs: %w", err)
	}
	for _, ref := range strings.Fields(string(out)) {
		if ref == "atoll-preparing" || strings.HasPrefix(ref, "ostree/") {
			continue
		}
		if err := runDeploymentCommand(ctx, "refs", "--repo="+repo, "--delete", ref); err != nil {
			return err
		}
	}
	return nil
}

// Returning the deployment path does not mark it ready. The filesystem
// protections and local policy must still be checked before publishing it.
func (stage *systemStage) deploy(ctx context.Context, root, active string, p systemUpdatePolicy, receipt []byte, recheck func() error) (string, error) {
	if err := stage.reuseSlot(ctx, root, active, p, receipt, recheck); err != nil {
		return "", err
	}
	list, err := stage.deployments(ctx, root, active, p.currentVersion)
	if err != nil {
		return "", err
	}

	commit := stage.manifest.Commit
	sys := "--sysroot=" + root
	if len(list) == 1 {
		if err := recheck(); err != nil {
			return "", err
		}
		if err := runDeploymentCommand(ctx, "admin", "deploy", sys, "--os="+stage.manifest.OS, "--retain", "--not-as-default", "--no-prune", commit); err != nil {
			return "", err
		}
	}
	if err := runDeploymentCommand(ctx, "admin", "post-copy", sys); err != nil {
		return "", err
	}
	list, err = stage.deployments(ctx, root, active, p.currentVersion)
	if err != nil {
		return "", err
	}
	if len(list) != 2 {
		return "", errors.New("missing second system deployment")
	}
	return filepath.Join(root, "ostree", list[1].target()), nil
}

func (stage *systemStage) verifyDeployment(ctx context.Context, dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	const immutable = 0x10 // FS_IMMUTABLE_FL
	flags, err := unix.IoctlGetInt(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil || flags&immutable == 0 {
		return errors.New("system deployment is not immutable")
	}
	image := filepath.Join(dir, ".ostree.cfs")
	out, err := exec.CommandContext(ctx, "fsverity", "measure", image).Output()
	if err != nil || !bytes.HasPrefix(out, []byte("sha256:"+stage.composeDigest+" ")) {
		return errors.New("unverified composefs image")
	}
	return nil
}

// Restore the status for display after an agent restart. Only a signed
// release with its matching inactive UKI can be reported as prepared; one
// still waiting for its trial to be published, the computer having gone
// off in between, is published now.
func (u *isletUpdates) restorePrepared(ctx context.Context, revoked []string) {
	p, err := installedUpdatePolicy("/usr", revoked)
	if err != nil {
		return
	}
	current, err := runningSystemSlot()
	if err != nil {
		return
	}
	u.runningSlot, u.runningVersion = current, p.currentVersion
	u.observeTrial()
	b := u.state.Boot()
	if b.Slot == current {
		return
	}
	fd, err := unix.Open(systemUpdatePrepared, unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	src := inboxSource(fd)
	m, err := p.checkSource(ctx, src)
	if err != nil {
		return
	}
	slot := map[string]string{"a": "b", "b": "a"}[current]
	base := filepath.Join(bootDir, bootBase(m.Version, slot))
	staged := bootFileMatches(base+".pending", m.UKIs[slot].SHA256) == nil
	if !staged && bootFileMatches(base+"+1.efi", m.UKIs[slot].SHA256) != nil {
		return
	}
	if u.state.Ready(m.Version, m.Commit, slot) != nil {
		return
	}
	if !staged {
		// Published just before a cut, before it was kept.
		if u.state.Boot().ReadyUnix == 0 {
			u.trialReady()
		}
		_ = u.scheduleSystem(m.Version, true)
		return
	}
	// The unit waits for this agent to serve: never wait for it here.
	go func() {
		if err := u.publishPrepared(ctx); err != nil {
			log.Printf("system update: prepared version not published for its trial: %v", err)
			auditSystemUpdate("publish", m.Version, "failed")
			return
		}
		_ = u.scheduleSystem(m.Version, true)
	}()
}

func preparedVersion(ctx context.Context, p systemUpdatePolicy, current string, files systemSource) string {
	m, err := p.checkSource(ctx, files)
	if err != nil {
		return ""
	}
	slot := map[string]string{"a": "b", "b": "a"}[current]
	if slot == "" {
		return ""
	}
	uki := m.UKIs[slot]
	f, err := files(ctx, installmedia.UKIDir+"/"+uki.Name, maxSystemUKI)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, maxSystemUKI+1)); err != nil || n <= 0 || n > maxSystemUKI || hex.EncodeToString(h.Sum(nil)) != uki.SHA256 {
		return ""
	}
	return m.Version
}

func (stage *systemStage) linkDeployment(root, next string) error {
	dir := filepath.Join(root, "ostree")
	target, err := filepath.Rel(dir, next)
	if err != nil || !filepath.IsLocal(target) || (stage.slot != "a" && stage.slot != "b") {
		return errors.New("invalid slot target")
	}
	if err := os.Symlink(target, filepath.Join(dir, "root."+stage.slot)); err != nil {
		return err
	}
	return syncSlotFS(dir)
}
