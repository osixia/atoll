package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/osixia/atoll/agent/internal/transferfiles"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"golang.org/x/sys/unix"
)

const ExportWorkRoot = "/run/osixia-atoll/export-work"
const exportWorkPrefix = ".export-work-"
const maxExportWork = 8 << 40

func exportWorkMapper(person string) string { return "osixia-atoll-export-work-" + person }
func (v *Vaults) exportWorkImage(person string) string {
	return filepath.Join(v.Images, exportWorkPrefix+person+".luks")
}

func (v *Vaults) openExportWork(ctx context.Context, w who, requested uint64) (vaultv1.Outcome, error) {
	failed := vaultv1.Outcome_OUTCOME_FAILED
	if v.ExportWork == "" || requested == 0 || requested > maxExportWork {
		return failed, errors.New("invalid export workspace size")
	}
	open, err := v.Mounted(ExportSpace(v.Images, w.person))
	if err != nil {
		return failed, err
	}
	if !open || !v.Opened(exportMapper(w.person)) {
		exists, _, err := v.state(w)
		if err != nil {
			return failed, err
		}
		if exists || v.ExportClear == "" {
			return vaultv1.Outcome_OUTCOME_MISSING, nil
		}
		// A person who never created a vault can also have exported
		// islets. The configured account and opaque identity name the
		// only source directory eligible for this fallback.
		clearSpace, err := transferfiles.Open(filepath.Join(v.ExportClear, strconv.FormatUint(uint64(w.uid), 10), w.person), int(w.uid))
		if err != nil {
			return vaultv1.Outcome_OUTCOME_MISSING, err
		}
		clearSpace.Close()
	}
	if err := v.rootDir(v.Images, 0700); err != nil {
		return failed, err
	}
	size := max(requested, 128<<20)
	const mib = 1 << 20
	size = (size + mib - 1) / mib * mib
	free, whole, err := v.Room(v.Images)
	if err != nil {
		return failed, err
	}
	margin := max(uint64(minMargin), whole/100*marginShare)
	if free < margin || size > free-margin {
		return vaultv1.Outcome_OUTCOME_NO_ROOM, nil
	}
	if err := v.rootDir(v.ExportWork, 0711); err != nil {
		return failed, err
	}
	where := filepath.Join(v.ExportWork, w.person)
	if err := os.Mkdir(where, 0700); err != nil {
		// An already mounted workspace cannot be replaced in place.
		return failed, err
	}
	undo := func(original error) (vaultv1.Outcome, error) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return failed, errors.Join(original, v.closeExportWork(cleanup, w.person))
	}
	image := v.exportWorkImage(w.person)
	file, err := os.OpenFile(image, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return undo(err)
	}
	err = file.Truncate(int64(size))
	if err := errors.Join(err, file.Close()); err != nil {
		return undo(err)
	}
	// The workspace key has full entropy and lives only for this opening.
	// The cheap KDF is never used for a code or any persistent vault.
	var secret [64]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return undo(err)
	}
	defer clear(secret[:])
	if err := v.Run(ctx, keys(secret[:]), "cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2", "--pbkdf", "pbkdf2",
		"--pbkdf-force-iterations", "1000", "--key-slot", secretSlot, "--key-file", "-", image); err != nil {
		return undo(err)
	}
	name := exportWorkMapper(w.person)
	if err := v.Run(ctx, keys(secret[:]), "cryptsetup", "open", "--type", "luks2", "--key-slot", secretSlot, "--key-file", "-", image, name); err != nil {
		return undo(err)
	}
	device := filepath.Join("/dev/mapper", name)
	if err := v.Run(ctx, nil, "mkfs.ext4", "-q", "-m", "0", "-E", "nodiscard,lazy_itable_init=1,lazy_journal_init=1", device); err != nil {
		return undo(err)
	}
	mount := v.WorkMount
	if mount == nil {
		mount = func(device, dir string) error {
			return unix.Mount(device, dir, "ext4", unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NOATIME, "")
		}
	}
	if err := mount(device, where); err != nil {
		return undo(err)
	}
	if v.WorkCredential != nil {
		account, err := v.WorkCredential()
		if err != nil {
			return undo(err)
		}
		sessionGroup, err := v.Lookup(w.uid)
		if err != nil {
			return undo(err)
		}
		if account == nil || account.Uid == 0 || account.Gid == 0 || account.Uid == w.uid || account.Gid == sessionGroup {
			return undo(errors.New("export workspace requires a separate conversion account"))
		}
		if err := os.Chown(where, -1, int(account.Gid)); err != nil {
			return undo(err)
		}
		if err := os.Chmod(where, 0750|os.ModeSetgid); err != nil {
			return undo(err)
		}
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

func (v *Vaults) closeExportWork(ctx context.Context, person string) error {
	if v.ExportWork == "" {
		return nil
	}
	where := filepath.Join(v.ExportWork, person)
	mounted, err := v.Mounted(where)
	if err != nil {
		return err
	}
	if mounted {
		if err := v.Unmount(where); err != nil {
			return err
		}
	}
	if name := exportWorkMapper(person); v.Opened(name) {
		if err := v.Run(ctx, nil, "cryptsetup", "close", name); err != nil {
			return err
		}
	}
	for _, path := range []string{where, v.exportWorkImage(person)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove export workspace: %w", err)
		}
	}
	return nil
}
