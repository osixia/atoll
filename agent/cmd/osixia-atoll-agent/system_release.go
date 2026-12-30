package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/nolink"
	"github.com/osixia/atoll/contracts/installmedia"
	"golang.org/x/sys/unix"
)

const slotReceipt = "/run/osixia-atoll-system-release/confirmed"

type slotPlan struct {
	Active    string
	Current   systemDeployment
	Other     *systemDeployment
	Index     int
	Linked    bool
	Candidate installmedia.Manifest
}

// The active deployment may still be second after a successful trial boot.
// Never infer the running slot from OSTree ordering or version numbers.
func planSlots(ctx context.Context, root, active, version string, m installmedia.Manifest) (slotPlan, error) {
	var plan slotPlan
	if active != "a" && active != "b" {
		return plan, errors.New("invalid active slot")
	}
	list, err := systemDeployments(ctx, root)
	if err != nil {
		return plan, err
	}
	link, err := os.Readlink(filepath.Join(root, "ostree", "root."+active))
	if err != nil {
		return plan, err
	}
	plan.Active = active
	plan.Candidate = m
	for i, d := range list {
		if d.target() == link {
			if plan.Current.Checksum != "" || d.Version != version || d.Checksum == m.Commit {
				return plan, errors.New("ambiguous active system")
			}
			plan.Current = d
		} else {
			plan.Other = &d
			plan.Index = i
		}
	}
	if plan.Current.Checksum == "" || (plan.Other != nil && plan.Other.Checksum == plan.Current.Checksum) {
		return plan, errors.New("unrecognized running deployment")
	}
	other, err := os.Readlink(filepath.Join(root, "ostree", "root."+plan.inactive()))
	if err == nil {
		if plan.Other == nil || other != plan.Other.target() {
			return plan, errors.New("unexpected inactive system link")
		}
		plan.Linked = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return plan, err
	}
	return plan, nil
}

func (p slotPlan) inactive() string {
	if p.Active == "a" {
		return "b"
	}
	return "a"
}

func (p slotPlan) receipt() ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// bootStatus names the EFI partition: in the start of a trial, systemd-bless-boot
// otherwise looks for it by its block device, which PrivateDevices= hides from
// these units, and fails until the next start. They require /efi to be mounted.
var bootStatus = []string{"/usr/lib/systemd/systemd-bless-boot", "--path=/efi", "status"}

func (p slotPlan) confirmedEntries(ctx context.Context, dir string) (string, error) {
	status, err := exec.CommandContext(ctx, bootStatus[0], bootStatus[1:]...).Output()
	if err != nil {
		return "", fmt.Errorf("boot confirmation: %w", err)
	}
	return p.bootEntries(dir, strings.TrimSpace(string(status)))
}

// Entry names come only from validated deployments. A trial can be staged,
// published with one attempt remaining, or have one failed attempt: a
// newer version replaces it before it was tried. One left by a return
// (system_return.go) was set aside. Reject unfamiliar layouts.
func (p slotPlan) bootEntries(dir, status string) (string, error) {
	if status != "clean" && status != "good" {
		return "", errors.New("system boot not confirmed")
	}
	f, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer f.Close()
	entries, err := f.ReadDir(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if len(entries) == 0 || len(entries) > 2 {
		return "", errors.New("unexpected number of boot entries")
	}
	active := installmedia.UKIName(p.Current.Version, p.Active)
	found := false
	remove := ""
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			return "", errors.New("unexpected EFI file")
		}
		name := e.Name()
		if name == active {
			found = true
			continue
		}
		if p.Other == nil || !p.Linked || remove != "" {
			return "", errors.New("unidentified boot entry")
		}
		base := strings.TrimSuffix(installmedia.UKIName(p.Other.Version, p.inactive()), ".efi")
		if name != base+".efi" && name != base+".pending" && name != base+"+1.efi" && name != base+"+0-1.efi" && name != base+asideSuffix {
			return "", errors.New("unexpected inactive boot entry")
		}
		remove = name
	}
	if !found {
		return "", errors.New("confirmed boot entry missing")
	}
	return remove, nil
}

func syncSlotFS(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}

// This unit has no capabilities and no writable access to OSTree. Read only
// the signed request and its UKI from the inbox, using a private copy.
func releaseSystemSlot(ctx context.Context) error {
	if err := checkBootService(); err != nil {
		return err
	}
	if err := os.Remove(slotReceipt); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	slot, err := runningSystemSlot()
	if err != nil {
		return err
	}
	policy, err := localSystemPolicy()
	if err != nil {
		return err
	}
	in, err := nolink.Dir(systemUpdateInbox)
	if err != nil {
		return err
	}
	defer unix.Close(in)
	src := inboxSource(in)
	doc, err := src(ctx, installmedia.UKIDir+"/"+installmedia.ManifestName, installmedia.MaxManifestSize)
	if err != nil {
		return err
	}
	defer doc.Close()
	sig, err := src(ctx, installmedia.UKIDir+"/"+installmedia.SignatureName, ed25519.SignatureSize)
	if err != nil {
		return err
	}
	defer sig.Close()
	m, err := policy.verifyManifest(ctx, doc, sig)
	if err != nil {
		return err
	}
	plan, err := planSlots(ctx, systemDeploymentRoot, slot, policy.currentVersion, m)
	if err != nil {
		return err
	}
	live, err := os.Stat("/etc")
	if err != nil {
		return err
	}
	installed, err := os.Stat(filepath.Join(systemDeploymentRoot, "ostree", plan.Current.target(), "etc"))
	if err != nil || !os.SameFile(live, installed) {
		return errors.New("running deployment differs from active link")
	}
	tmp, err := os.MkdirTemp("", "uki-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	u := m.UKIs[plan.inactive()]
	name := installmedia.UKIDir + "/" + u.Name
	if err := src.fetchTo(ctx, tmp, name, maxSystemUKI, u.SHA256); err != nil {
		return err
	}
	// Refused here, before anything there is touched, when the firmware
	// does not have its key yet: it would not start.
	seal := newDiskSeal()
	certs, err := seal.startableCerts()
	if err != nil {
		return err
	}
	if err := verifySystemUKI(filepath.Join(tmp, name), certs, m, plan.inactive()); err != nil {
		return err
	}
	const dir = "/efi/EFI/Linux"
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil || fs.Type != unix.MSDOS_SUPER_MAGIC {
		return errors.New("missing EFI filesystem")
	}
	remove, err := plan.confirmedEntries(ctx, dir)
	if err != nil {
		return err
	}
	if certs, err = seal.presentCerts(); err != nil {
		return err
	}
	active := installmedia.Manifest{Version: plan.Current.Version, OS: plan.Current.Stateroot}
	if err := verifySystemUKI(filepath.Join(dir, installmedia.UKIName(active.Version, slot)), certs, active, slot); err != nil {
		return err
	}
	receipt, err := plan.receipt()
	if err != nil {
		return err
	}
	if remove != "" {
		if err := unix.Unlink(filepath.Join(dir, remove)); err != nil {
			return err
		}
	}
	if err := syncSlotFS(dir); err != nil {
		return err
	}
	return os.WriteFile(slotReceipt, receipt, 0600)
}

func (stage *systemStage) reuseSlot(ctx context.Context, root, active string, p systemUpdatePolicy, receipt []byte, recheck func() error) error {
	plan, err := planSlots(ctx, root, active, p.currentVersion, stage.manifest)
	if err != nil {
		return err
	}
	expected, err := plan.receipt()
	if err != nil || !bytes.Equal(receipt, expected) || stage.slot != plan.inactive() {
		return errors.New("unconfirmed system slot release")
	}
	if err := stage.importCommit(ctx, root, p, recheck); err != nil {
		return err
	}
	if err := recheck(); err != nil {
		return err
	}
	// Withdraw any previously prepared result before its deployment
	// can disappear. Only the final verified rename publishes a result.
	parent := filepath.Join(root, "ostree", "osixia-atoll")
	if err := os.RemoveAll(filepath.Join(parent, "prepared")); err != nil {
		return err
	}
	if err := syncSlotFS(filepath.Join(root, "ostree")); err != nil {
		return err
	}
	if plan.Linked {
		if err := unix.Unlink(filepath.Join(root, "ostree", "root."+stage.slot)); err != nil {
			return err
		}
	}
	if err := syncSlotFS(filepath.Join(root, "ostree")); err != nil {
		return err
	}
	if plan.Other != nil && (plan.Other.Checksum != stage.manifest.Commit || plan.Other.Version != stage.manifest.Version || plan.Index == 0) {
		if err := recheck(); err != nil {
			return err
		}
		if err := exec.CommandContext(ctx, "ostree", "admin", "undeploy", "--sysroot="+root, strconv.Itoa(plan.Index)).Run(); err != nil {
			return fmt.Errorf("release inactive deployment: %w", err)
		}
	}
	return nil
}

func checkBootService() error {
	var caps [2]unix.CapUserData
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); os.Geteuid() != 0 || err != nil || n != 1 || unix.Capget(&header, &caps[0]) != nil || caps != deploymentRights(0) {
		return errors.New("invalid boot entry service context")
	}
	return nil
}
