package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"golang.org/x/sys/unix"
)

// ExportSpace is private to root: another person in the common Linux session
// must never see a vault temporarily opened by the administrator for export.
func ExportSpace(images, person string) string { return filepath.Join(images, ".export-"+person) }
func exportMapper(person string) string        { return "osixia-atoll-export-" + person }

// CloseStaleExports closes only the private mounts created for export. A
// directory is created before its mapping, so a mapping left after a failed
// mount is found here too. The caller serializes this with export requests.
func (v *Vaults) CloseStaleExports(ctx context.Context) error {
	entries, err := os.ReadDir(v.Images)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	seen := map[string]bool{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		id, ok := strings.CutPrefix(entry.Name(), ".export-")
		if !ok {
			continue
		}
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), exportWorkPrefix) {
			id, ok = strings.CutSuffix(strings.TrimPrefix(entry.Name(), exportWorkPrefix), ".luks")
		} else {
			ok = entry.IsDir()
		}
		if !ok || !validPerson(id) || seen[id] {
			continue
		}
		seen[id] = true
		outcome, err := v.closeExport(ctx, who{person: id})
		if err != nil {
			failures = append(failures, fmt.Errorf("close export %s: %w", id, err))
		} else if outcome != vaultv1.Outcome_OUTCOME_DONE {
			failures = append(failures, fmt.Errorf("close export %s: %s", id, outcome))
		}
	}
	return errors.Join(failures...)
}

func (v *Vaults) openExport(ctx context.Context, w who, recovery []byte) (vaultv1.Outcome, error) {
	if len(recovery) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	exists, open, err := v.state(w)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if !exists {
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	}
	if open {
		return vaultv1.Outcome_OUTCOME_BUSY, nil
	}
	if err := v.rootDir(v.Images, 0700); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	// The service holds lockExports through this request. A directory is
	// created before opening the mapping and removed only after closing it.
	// A failed close must block even a later export of another person.
	entries, err := os.ReadDir(v.Images)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	for _, entry := range entries {
		if id, ok := strings.CutPrefix(entry.Name(), ".export-"); ok && validPerson(id) && id != w.person {
			return vaultv1.Outcome_OUTCOME_BUSY, nil
		}
	}
	where := ExportSpace(v.Images, w.person)
	// A previous export never authorizes this one. Its leftover mapping must
	// first be closed; the caller rechecks the administrator key every time.
	if outcome, err := v.closeExport(ctx, w); err != nil || outcome != vaultv1.Outcome_OUTCOME_DONE {
		return outcome, err
	}
	if err := v.rootDir(where, 0700); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	name := exportMapper(w.person)
	for _, slot := range []string{recoverySlot, spareRecoverySlot} {
		err = v.Run(ctx, keys(recovery), "cryptsetup", "open", "--type", "luks2", "--readonly", "--key-slot", slot, "--key-file", "-", "--disable-external-tokens", v.image(w.person), name)
		if !errors.Is(err, errWrongSecret) {
			break
		}
	}
	if errors.Is(err, errWrongSecret) {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if err != nil {
		v.discardExport(ctx, name)
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	mount := v.ExportMount
	if mount == nil {
		mount = func(device, dir string) error {
			return unix.Mount(device, dir, "ext4", unix.MS_RDONLY|unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, "")
		}
	}
	if err := mount(filepath.Join("/dev/mapper", name), where); err != nil {
		v.discardExport(ctx, name)
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}
func (v *Vaults) closeExport(ctx context.Context, w who) (outcome vaultv1.Outcome, err error) {
	defer func() {
		if workErr := v.closeExportWork(ctx, w.person); workErr != nil {
			outcome, err = vaultv1.Outcome_OUTCOME_FAILED, errors.Join(err, workErr)
		}
	}()
	where := ExportSpace(v.Images, w.person)
	mounted, err := v.Mounted(where)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if mounted {
		if err := v.Unmount(where); err != nil {
			if errors.Is(err, unix.EBUSY) {
				return vaultv1.Outcome_OUTCOME_BUSY, nil
			}
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
	}
	if v.Opened(exportMapper(w.person)) {
		if err := v.Run(ctx, nil, "cryptsetup", "close", exportMapper(w.person)); err != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
	}
	if err := os.Remove(where); err != nil && !errors.Is(err, os.ErrNotExist) {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

func (v *Vaults) discardExport(ctx context.Context, name string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_ = v.Run(cleanup, nil, "cryptsetup", "close", name)
}
