package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"golang.org/x/sys/unix"
)

// The suspension of the vault while the computer is locked (ARCHITECTURE.md
// 11.1.3, « Clé du coffre effacée de la mémoire »): its file system frozen,
// its key wiped from the memory by cryptsetup luksSuspend, the file cache of
// the computer dropped; the code of unlocking gives the key back
// (luksResume), then the file system is thawed. osixia-atoll-agent decides when;
// the service only does the work, on the device and the mount it makes
// itself from the person.

// The ioctls that freeze and thaw a file system, _IOWR('X', 119, int) and
// _IOWR('X', 120, int); x/sys/unix does not name them.
const (
	fiFreeze = 0xc0045877
	fiThaw   = 0xc0045878
)

// whileSuspended are the operations done on a suspended vault: the others
// would wait on its device, or touch its space, until the key comes back,
// and are refused (OUTCOME_BUSY). TOKEN and VERIFY read the header of the
// image alone, never the device; the administrator recovery reads the
// token before the vault is resumed.
var whileSuspended = map[vaultv1.Operation]bool{
	vaultv1.Operation_OPERATION_STATE:   true,
	vaultv1.Operation_OPERATION_SUSPEND: true,
	vaultv1.Operation_OPERATION_RESUME:  true,
	vaultv1.Operation_OPERATION_VERIFY:  true,
	vaultv1.Operation_OPERATION_TOKEN:   true,
}

// suspendedOf tells whether the vault of person is suspended; false without
// the means to tell (tests that do not set it) or when it is not opened.
func (v *Vaults) suspendedOf(person string) (bool, error) {
	if v.Suspended == nil || !validPerson(person) {
		return false, nil
	}
	return v.Suspended(mapper(person))
}

// RefusedWhileSuspended tells whether r, working on the spaces of persons
// and on that of r.Person, must be refused because one of these vaults is
// suspended. A state that cannot be read refuses too: the work would wait
// on a device it cannot tell about.
func (v *Vaults) RefusedWhileSuspended(r *vaultv1.Request, persons []string) bool {
	if whileSuspended[r.Operation] {
		return false
	}
	for _, person := range append([]string{r.Person}, persons...) {
		if !validPerson(person) {
			continue
		}
		suspended, err := v.suspendedOf(person)
		if err != nil || suspended {
			return true
		}
	}
	return false
}

// suspend sets the open vault of w aside: the writes flushed, its file
// system frozen, its key wiped (luksSuspend), then the file cache of the
// computer dropped. The caller checked that osixia-atoll-agent holds the work lock
// of the space.
//
// The cache is dropped after the key is wiped, not before: the file system
// frozen still reads, and a page read between the drop and the wipe would
// stay in the memory in clear; once the device is suspended, nothing of the
// vault comes into the cache any more. Dropping clean pages and unused
// inodes asks no write of the device, frozen and flushed before.
func (v *Vaults) suspend(ctx context.Context, w who) (vaultv1.Outcome, error) {
	if v.Freeze == nil || v.Thaw == nil || v.DropCaches == nil || v.Sync == nil || v.Suspended == nil {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("suspension not available")
	}
	exists, open, err := v.state(w)
	switch {
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, err
	case !exists:
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	case !open || !v.Opened(mapper(w.person)):
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("the vault is not open")
	}
	suspended, err := v.Suspended(mapper(w.person))
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if suspended {
		return vaultv1.Outcome_OUTCOME_DONE, nil
	}
	space := v.space(w.person)
	v.Sync()
	if err := v.Freeze(space, device(w.person)); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, fmt.Errorf("freeze: %w", err)
	}
	if err := v.Run(ctx, nil, "cryptsetup", "luksSuspend", mapper(w.person)); err != nil {
		// Thawed only when the device is not suspended after all: the thaw
		// of ext4 writes its super block, which would wait on the device.
		if suspended, stateErr := v.Suspended(mapper(w.person)); stateErr != nil || suspended {
			return vaultv1.Outcome_OUTCOME_FAILED, errors.Join(err, stateErr, errors.New("left suspended, not thawed"))
		}
		if thawErr := v.Thaw(space, device(w.person)); thawErr != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, errors.Join(err, fmt.Errorf("thaw: %w", thawErr))
		}
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if err := v.DropCaches(); err != nil {
		// The key is wiped all the same: told, not undone.
		return vaultv1.Outcome_OUTCOME_DONE, fmt.Errorf("file cache not dropped: %w", err)
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// resume gives the key back to the suspended vault of w, by secret on the
// slots of the secret or by recovery on those of the recovery key, one of
// them alone, then thaws its file system. Not suspended, the key is checked
// on the same slots without opening anything, as VERIFY does, and a file
// system left frozen (a suspension cut short) is thawed: a wrong key is told
// as such either way, for osixia-atoll-agent to count it.
func (v *Vaults) resume(ctx context.Context, w who, secret, recovery []byte) (vaultv1.Outcome, error) {
	if len(secret) > 0 && len(recovery) > 0 {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("a secret and a recovery key given together")
	}
	key, slot, spare := secret, secretSlot, spareSecretSlot
	if len(recovery) > 0 {
		key, slot, spare = recovery, recoverySlot, spareRecoverySlot
	}
	if len(key) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if v.Thaw == nil || v.Suspended == nil {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("suspension not available")
	}
	exists, open, err := v.state(w)
	switch {
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, err
	case !exists:
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	case !open:
		return vaultv1.Outcome_OUTCOME_BUSY, nil
	}
	suspended, err := v.Suspended(mapper(w.person))
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if suspended {
		err := v.resumeWith(ctx, w, key, slot, spare)
		if errors.Is(err, errWrongSecret) {
			return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
		}
		if err != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
	} else if !v.testSlot(ctx, v.image(w.person), key, slot, spare) {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if err := v.Thaw(v.space(w.person), device(w.person)); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, fmt.Errorf("the key given back, the file system not thawed: %w", err)
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// resumeWith gives key back to the suspended vault of w, tried on slot, then
// on its spare, where an interrupted change may have left it.
func (v *Vaults) resumeWith(ctx context.Context, w who, key []byte, slot, spare string) error {
	resume := func(slot string) error {
		return v.Run(ctx, keys(key), "cryptsetup", "luksResume", "--type", "luks2", "--key-slot", slot, "--key-file", "-", "--disable-external-tokens", mapper(w.person))
	}
	err := resume(slot)
	if !errors.Is(err, errWrongSecret) {
		return err
	}
	// The spare empty, or another key: the key is wrong.
	if resume(spare) != nil {
		return errWrongSecret
	}
	return nil
}

// suspended reads whether the device mapper keeps the device name
// suspended, by its numbers, never by a path a client gives; not opened, no.
func suspended(name string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join("/dev/mapper", name), &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return false, fmt.Errorf("%s is not a block device", name)
	}
	data, err := os.ReadFile(fmt.Sprintf("/sys/dev/block/%d:%d/dm/suspended", unix.Major(st.Rdev), unix.Minor(st.Rdev)))
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(data)) == "1", nil
}

// fsIoctl sends request to the file system mounted on dir, once it is that
// of dev: never the file system around, were the vault not mounted there.
func fsIoctl(dir, dev string, request uintptr) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var mounted, device unix.Stat_t
	if err := unix.Fstat(fd, &mounted); err != nil {
		return err
	}
	if err := unix.Stat(dev, &device); err != nil {
		return err
	}
	if device.Mode&unix.S_IFMT != unix.S_IFBLK || mounted.Dev != device.Rdev {
		return fmt.Errorf("%s is not the file system of %s", dir, dev)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, 0); errno != 0 {
		return errno
	}
	return nil
}

// freeze freezes the file system of the vault; frozen already (a suspension
// cut short), it stays so.
func freeze(dir, dev string) error {
	if err := fsIoctl(dir, dev, fiFreeze); err != nil && !errors.Is(err, unix.EBUSY) {
		return err
	}
	return nil
}

// thaw thaws it; not frozen, nothing to do.
func thaw(dir, dev string) error {
	if err := fsIoctl(dir, dev, fiThaw); err != nil && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return nil
}

// dropCaches drops the clean pages and the unused inodes and names of the
// whole computer (3): those of the vault among them.
func dropCaches() error {
	f, err := os.OpenFile("/proc/sys/vm/drop_caches", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString("3\n")
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
