// Package vault creates, opens and closes the vault of a person
// (ARCHITECTURE.md 6.0.1): an image LUKS2 of their own, a sparse file of
// root alone, whose ext4 is mounted on their space, reserved to their
// account. It runs in osixia-atoll-vault, for osixia-atoll-agent alone, which decides
// who and when and counts the tries; this package only does the work, on
// paths it makes itself from the account, all of root.
package vault

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/agent/internal/accounts"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"golang.org/x/sys/unix"
)

// Images keeps the image of each vault, named by the account: of root alone,
// never in the directory of the person, who could put a link there.
const Images = "/var/lib/osixia-atoll/vaults"

// MaxSecret bounds the secret, in bytes.
const MaxSecret = 1024

// MaxRestoreFrame bounds a request that restores an islet of an import:
// the prints and extents of its files (ARCHITECTURE.md 8.6).
const MaxRestoreFrame = 1 << 20

// A new vault takes the room free on the computer but a margin, kept for the
// computer and the other people: the image grows as it fills, and gives
// back what is deleted (discard). Below minSize, no vault.
const (
	minSize     = 2 << 30
	minMargin   = 10 << 30
	marginShare = 10 // percent of the whole
)

// MinFree is what stays free on data, and in the space of a person: an
// operation of Atoll that would leave less does not begin, and the islets
// are paused under it (ARCHITECTURE.md 11.2.3).
const MinFree = 2 << 30

// Vaults does the work for the accounts; its fields are moved by tests.
type Vaults struct {
	Images      string // Images
	Spaces      string // agentipc.Spaces
	IsletMounts string // agentipc.IsletStorage
	// ReferenceMounts is agentipc.IsletReferences.
	ReferenceMounts string
	ExportWork      string
	ExportClear     string
	// Run runs a tool with the keys it needs: the first on its input, the
	// second, if any, on the file /dev/fd/3 (keyFile), never written.
	Run func(ctx context.Context, keys [][]byte, name string, args ...string) error
	// Mounted tells whether something is mounted on dir.
	Mounted        func(dir string) (bool, error)
	Mount          func(device, dir string) error
	Unmount        func(dir string) error
	ExportMount    func(device, dir string) error
	WorkMount      func(device, dir string) error
	WorkCredential func() (*syscall.Credential, error)
	// Room is the room free and the whole size of the file system of dir.
	Room   func(dir string) (free, whole uint64, err error)
	Lookup func(uid uint32) (gid uint32, err error)
	// Opened tells whether the device mapper has the vault named so open.
	Opened func(name string) bool
	// SyncDir puts on the disk the names of the files of dir; nil for the
	// real one.
	SyncDir func(dir string) error
	// Export gives the token of the recovery of image, as cryptsetup writes
	// it; nil without one.
	Export func(ctx context.Context, image string) ([]byte, error)
	// Owner is that of the directories of the images and the spaces: root.
	Owner uint32
	// Hold hands down to a worker what the request holds, its work lock
	// (vaultwork.Shares.Pass); nil for nothing.
	Hold func(*exec.Cmd)
	// The suspension of the vault while the computer is locked
	// (suspend.go): Suspended tells whether the device mapper keeps the
	// vault named so suspended, Freeze and Thaw freeze and thaw the file
	// system mounted on dir, that of device, DropCaches drops the file
	// cache of the computer, Sync flushes its writes. Nil, no suspension.
	Suspended  func(name string) (bool, error)
	Freeze     func(dir, device string) error
	Thaw       func(dir, device string) error
	DropCaches func() error
	Sync       func()
}

// New works on the real computer.
func New() *Vaults {
	return &Vaults{Images: Images, Spaces: agentipc.Spaces, IsletMounts: agentipc.IsletStorage, ReferenceMounts: agentipc.IsletReferences, ExportWork: ExportWorkRoot, ExportClear: agentipc.People, WorkCredential: ExportCredential, Run: run, Mounted: mounted, Mount: mount, Unmount: unmount, Room: room, Lookup: lookup, Opened: opened, Export: export,
		Suspended: suspended, Freeze: freeze, Thaw: thaw, DropCaches: dropCaches, Sync: unix.Sync}
}

// errWrongSecret is cryptsetup refusing the secret (its exit code 2).
var errWrongSecret = errors.New("wrong secret")

// The key slots of a vault: the secret of the person, and the recovery key
// (ARCHITECTURE.md 6.0.1). Each is tried on its own slots alone: the
// recovery key typed as a secret opens nothing, and is never used without
// being replaced. Each has a spare slot, where its new key goes before the
// former one is removed: interrupted, a change leaves the former key or
// the new one, never none; the spare is tried after its slot.
const (
	secretSlot        = "0"
	recoverySlot      = "1"
	spareSecretSlot   = "2"
	spareRecoverySlot = "3"
)

// keyFile is where cryptsetup reads the second key Run gives it.
const keyFile = "/dev/fd/3"

func keys(k ...[]byte) [][]byte { return k }

// Do does r and says how it went; detail is for the journal, never for the
// person.
func (v *Vaults) Do(ctx context.Context, r *vaultv1.Request) (response *vaultv1.Response, detail error) {
	if r.Uid == 0 || r.Uid > 1<<31-2 {
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, errors.New("invalid account")
	}
	if len(r.Secret) > MaxSecret || len(r.Recovery) > MaxSecret || len(r.NewSecret) > MaxSecret || len(r.NewRecovery) > MaxSecret || len(r.Token) > maxToken {
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, errors.New("secret too long")
	}
	w := whoOf(r)
	if w == nil {
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, errors.New("invalid person")
	}
	// A suspended vault receives nothing that would wait on its device
	// until the key comes back: neither closed, removed nor worked on.
	if v.RefusedWhileSuspended(r, nil) {
		response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_BUSY, Suspended: true}
		response.Exists, response.Open, _ = v.state(*w)
		return response, errors.New("the vault is suspended")
	}
	var outcome vaultv1.Outcome
	var err error
	switch r.Operation {
	case vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE, vaultv1.Operation_OPERATION_UNPUBLISH_ISLET_STORAGE,
		vaultv1.Operation_OPERATION_REMOVE_ISLET_STORAGE:
		if err := v.isletStorage(ctx, r, *w); err != nil {
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, err
		}
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	case vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES:
		if err := v.publishReferences(ctx, *w); err != nil {
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, err
		}
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	case vaultv1.Operation_OPERATION_OPEN_EXPORT:
		outcome, err = v.openExport(ctx, *w, r.Recovery)
	case vaultv1.Operation_OPERATION_CLOSE_EXPORT:
		outcome, err = v.closeExport(ctx, *w)
	case vaultv1.Operation_OPERATION_OPEN_EXPORT_WORK:
		outcome, err = v.openExportWork(ctx, *w, r.WorkBytes)
	case vaultv1.Operation_OPERATION_CONVERT_EXPORT_DISK:
		outcome, err = v.convertExportDisk(ctx, *w, r.WorkIslet)
	case vaultv1.Operation_OPERATION_STATE:
		outcome = vaultv1.Outcome_OUTCOME_DONE
	case vaultv1.Operation_OPERATION_CREATE:
		outcome, err = v.create(ctx, *w, r.Secret, r.Recovery, r.Token, r.TokenKey)
	case vaultv1.Operation_OPERATION_OPEN:
		outcome, err = v.open(ctx, *w, r.Secret)
	case vaultv1.Operation_OPERATION_CLOSE:
		outcome, err = v.close(ctx, *w)
	case vaultv1.Operation_OPERATION_RECOVER:
		outcome, err = v.recover(ctx, *w, r.Recovery, r.NewSecret, r.NewRecovery, r.Token, r.TokenKey)
	case vaultv1.Operation_OPERATION_ERASE_PERSON:
		outcome, err = v.erasePerson(ctx, *w)
	case vaultv1.Operation_OPERATION_REMOVE_HOME:
		outcome, err = v.removeHome(ctx, *w)
	case vaultv1.Operation_OPERATION_REMOVE_ACCOUNT_DIRECTORY:
		outcome, err = v.removeAccountDirectory(ctx, *w)
	case vaultv1.Operation_OPERATION_VERIFY:
		outcome, err = v.verify(ctx, *w, r.Secret)
	case vaultv1.Operation_OPERATION_CHANGE:
		outcome, err = v.change(ctx, *w, r.Secret, r.NewSecret)
	case vaultv1.Operation_OPERATION_TOKEN:
		var token []byte
		var key string
		outcome, token, key, err = v.token(ctx, *w)
		defer func() {
			if response != nil {
				response.Token, response.TokenKey = token, key
			}
		}()
	case vaultv1.Operation_OPERATION_RESEAL:
		outcome, err = v.reseal(ctx, *w, r.Secret, r.NewRecovery, r.Token, r.TokenKey)
	case vaultv1.Operation_OPERATION_SUSPEND:
		outcome, err = v.suspend(ctx, *w)
	case vaultv1.Operation_OPERATION_RESUME:
		outcome, err = v.resume(ctx, *w, r.Secret, r.Recovery)
	default:
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, errors.New("unknown operation")
	}
	response = &vaultv1.Response{Outcome: outcome}
	exists, open, stateErr := v.state(*w)
	response.Exists, response.Open = exists, open
	suspended, suspendedErr := v.suspendedOf(w.person)
	response.Suspended = suspended
	if stateErr != nil || suspendedErr != nil || open && !exists {
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, errors.Join(err, stateErr, suspendedErr, errors.New("inconsistent vault state"))
	}
	return response, err
}

// who is the vault asked: of person, its files owned by the account uid.
type who struct {
	uid    uint32
	person string
}

// whoOf reads the person of r; nil for a name that is not one
// (validPerson).
func whoOf(r *vaultv1.Request) *who {
	if !validPerson(r.Person) {
		return nil
	}
	return &who{uid: r.Uid, person: r.Person}
}

// validPerson: lowercase letters and figures, 1 to 32, nothing that names
// another place in a path or the device mapper.
func validPerson(p string) bool {
	if len(p) == 0 || len(p) > 32 {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func (v *Vaults) image(person string) string {
	return filepath.Join(v.Images, person+".luks")
}

func (v *Vaults) space(person string) string {
	return filepath.Join(v.Spaces, person)
}

// mapper is the name of the opened vault in the device mapper.
func mapper(person string) string { return "osixia-atoll-vault-" + person }

func device(person string) string { return filepath.Join("/dev/mapper", mapper(person)) }

// state tells whether the image exists and whether the space is mounted.
func (v *Vaults) state(w who) (exists, open bool, err error) {
	info, err := os.Lstat(v.image(w.person))
	switch {
	case err == nil:
		if !info.Mode().IsRegular() {
			return false, false, fmt.Errorf("%s is not a regular file", v.image(w.person))
		}
		exists = true
	case !errors.Is(err, fs.ErrNotExist):
		return false, false, err
	}
	open, err = v.Mounted(v.space(w.person))
	return exists, open, err
}

// prepare makes the directories of root the images and the spaces go in,
// and the one the space of uid mounts on, refusing a link anywhere; mounted,
// that one is the top of the vault, of the person.
func (v *Vaults) prepare(w who) error {
	if err := v.rootDir(v.Images, 0o700); err != nil {
		return err
	}
	if err := v.rootDir(v.Spaces, 0o755); err != nil {
		return err
	}
	if open, err := v.Mounted(v.space(w.person)); err != nil || open {
		return err
	}
	return v.rootDir(v.space(w.person), 0o755)
}

// rootDir makes dir, a directory of v.Owner (root) of mode perm, and refuses it
// otherwise. Its parent is of root: nobody else changes it in between.
func (v *Vaults) rootDir(dir string, perm fs.FileMode) error {
	if err := os.Mkdir(dir, perm); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := v.isRootDir(dir); err != nil {
		return err
	}
	return os.Chmod(dir, perm)
}

// isRootDir refuses dir unless it is a directory of v.Owner (root), not a
// link; fs.ErrNotExist when it is not there. It changes nothing.
func (v *Vaults) isRootDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || stat.Uid != v.Owner {
		return fmt.Errorf("%s is not a directory of root", dir)
	}
	return nil
}

func (v *Vaults) create(ctx context.Context, w who, secret, recovery, token []byte, tokenKey string) (vaultv1.Outcome, error) {
	if len(secret) == 0 || len(recovery) == 0 {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("no secret or no recovery key")
	}
	gid, err := v.Lookup(w.uid)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if _, err := os.Lstat(v.image(w.person)); err == nil {
		return vaultv1.Outcome_OUTCOME_EXISTS, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	free, whole, err := v.Room(v.Images)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	size, ok := Size(free, whole)
	if !ok {
		return vaultv1.Outcome_OUTCOME_NO_ROOM, nil
	}
	// A creation interrupted is made again, never taken up (ARCHITECTURE.md
	// 6.0.1): its image is put in place last.
	partial := v.image(w.person) + ".new"
	v.forget(ctx, w)
	if err := os.Remove(partial); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	file, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	err = file.Truncate(int64(size))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	undo := func(err error) (vaultv1.Outcome, error) {
		v.Unmount(v.space(w.person))
		v.forget(ctx, w)
		os.Remove(partial)
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if err != nil {
		return undo(err)
	}
	// Argon2id, as cryptsetup measures it on this computer, for the secret
	// and the recovery key alike.
	if err := v.Run(ctx, keys(secret), "cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2", "--pbkdf", "argon2id", "--key-slot", secretSlot, "--key-file", "-", partial); err != nil {
		return undo(err)
	}
	if err := v.addKey(ctx, partial, recoverySlot, secret, recovery); err != nil {
		return undo(err)
	}
	if len(token) > 0 {
		if err := v.putToken(ctx, partial, token, tokenKey); err != nil {
			return undo(err)
		}
	}
	if err := v.Run(ctx, keys(secret), "cryptsetup", "open", "--type", "luks2", "--allow-discards", "--key-slot", secretSlot, "--key-file", "-", "--disable-external-tokens", partial, mapper(w.person)); err != nil {
		return undo(err)
	}
	owner := fmt.Sprintf("root_owner=%d:%d", w.uid, gid)
	if err := v.Run(ctx, nil, "mkfs.ext4", "-q", "-E", owner+",discard", "-L", "osixia-atoll", device(w.person)); err != nil {
		return undo(err)
	}
	if err := v.mount(w); err != nil {
		return undo(err)
	}
	// The loop device keeps the file whatever its name: renamed open.
	if err := os.Rename(partial, v.image(w.person)); err != nil {
		return undo(err)
	}
	// Its name on the disk before the vault is said made: a power cut would
	// otherwise take back a vault already in use.
	if err := v.syncDir(v.Images); err != nil {
		outcome, err := undo(err)
		return outcome, errors.Join(err, os.Remove(v.image(w.person)))
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

func (v *Vaults) syncDir(dir string) error {
	if v.SyncDir != nil {
		return v.SyncDir(dir)
	}
	opened, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer opened.Close()
	return opened.Sync()
}

// Size is the size of a new vault with free bytes left of whole: all but
// the margin, in whole MiB, or not at all below minSize.
func Size(free, whole uint64) (uint64, bool) {
	margin := max(uint64(minMargin), whole/100*marginShare)
	if free < margin+minSize {
		return 0, false
	}
	return (free - margin) &^ (1<<20 - 1), true
}

func (v *Vaults) open(ctx context.Context, w who, secret []byte) (vaultv1.Outcome, error) {
	if len(secret) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	exists, open, err := v.state(w)
	switch {
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, err
	case !exists:
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	case open:
		// Nothing to open, the secret checked all the same: DONE says it is
		// right, and osixia-atoll-agent forgets the wrong tries on it.
		return v.verify(ctx, w, secret)
	}
	// Opened but not mounted, after an interruption: the secret is checked
	// again rather than trusted from before.
	v.forget(ctx, w)
	err = v.openWith(ctx, w, secret, secretSlot, spareSecretSlot)
	if errors.Is(err, errWrongSecret) {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if err := v.mount(w); err != nil {
		v.forget(ctx, w)
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// mount mounts the opened vault of uid on its space, without devices nor
// set-user-ID programs, and keeps its top reserved to the account.
func (v *Vaults) mount(w who) error {
	gid, err := v.Lookup(w.uid)
	if err != nil {
		return err
	}
	space := v.space(w.person)
	if err := v.Mount(device(w.person), space); err != nil {
		return err
	}
	// The top of a file system is no link; the person may have changed its
	// rights, put back.
	if err := os.Chown(space, int(w.uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(space, 0o700)
}

func (v *Vaults) close(ctx context.Context, w who) (vaultv1.Outcome, error) {
	release, err := v.lockIsletStorage(ctx, w.person)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	defer release()
	err = v.unpublishPersonIslets(w.person)
	if err == nil {
		err = v.unpublishReferences(w.person)
	}
	if errors.Is(err, unix.EBUSY) {
		return vaultv1.Outcome_OUTCOME_BUSY, nil
	} else if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	open, err := v.Mounted(v.space(w.person))
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if open {
		if err := v.Unmount(v.space(w.person)); errors.Is(err, unix.EBUSY) {
			return vaultv1.Outcome_OUTCOME_BUSY, nil
		} else if err != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
	}
	if err := v.forget(ctx, w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// forget closes the opened vault of uid, if any: its key leaves the memory.
func (v *Vaults) forget(ctx context.Context, w who) error {
	if !v.Opened(mapper(w.person)) {
		return nil
	}
	return v.Run(ctx, nil, "cryptsetup", "close", mapper(w.person))
}

// addKey puts key in slot of image, opened by current.
func (v *Vaults) addKey(ctx context.Context, image, slot string, current, key []byte) error {
	return v.Run(ctx, keys(current, key), "cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf", "argon2id", "--key-slot", slot, "--key-file", "-", "--new-keyfile", keyFile, image)
}

// killSlot empties slot of image, without asking a key again: called only
// once the vault opened with the key of its other slot, which stays. Each
// key cryptsetup checks costs an Argon2id of a few seconds, and a request
// to osixia-atoll-agent lasts 20 seconds at most.
func (v *Vaults) killSlot(ctx context.Context, image, slot string) error {
	return v.Run(ctx, nil, "cryptsetup", "luksKillSlot", "--batch-mode", image, slot)
}

// recover opens the vault of uid with its recovery key, then puts the new
// secret and the new recovery key in place of the former ones, and mounts
// it. Already open, which osixia-atoll-agent asks only while the computer is
// locked (ARCHITECTURE.md 11.1.3), the recovery key is checked on its
// slots alone and the vault stays as it is, neither closed nor mounted
// again. Interrupted, the vault keeps a key the person has: the former
// recovery key until the new secret is in place, then the new secret; only
// a cut between the removal of the former recovery key and the writing of
// the new one leaves it without recovery key (ARCHITECTURE.md 6.0.1).
func (v *Vaults) recover(ctx context.Context, w who, recovery, secret, newRecovery, token []byte, tokenKey string) (vaultv1.Outcome, error) {
	if len(recovery) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if len(secret) == 0 || len(newRecovery) == 0 {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("no new secret or no new recovery key")
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	exists, open, err := v.state(w)
	switch {
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, err
	case !exists:
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	}
	image := v.image(w.person)
	if open {
		if !v.testSlot(ctx, image, recovery, recoverySlot, spareRecoverySlot) {
			return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
		}
	} else {
		v.forget(ctx, w)
		err = v.openWith(ctx, w, recovery, recoverySlot, spareRecoverySlot)
		if errors.Is(err, errWrongSecret) {
			return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
		}
		if err != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
	}
	// Open before, the vault in use stays open; opened here, it closes.
	fail := func(err error) (vaultv1.Outcome, error) {
		if !open {
			v.forget(ctx, w)
		}
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	// The former secret may be gone already, after an interruption; the
	// spare one, left by a change interrupted, is the former secret or the
	// one that was to replace it, neither to open any more.
	if err := v.killSlot(ctx, image, secretSlot); err != nil {
		log.Printf("vault of %s: former secret: %v", w.person, err)
	}
	if err := v.killSlot(ctx, image, spareSecretSlot); err != nil {
		log.Printf("vault of %s: spare secret: %v", w.person, err)
	}
	if err := v.addKey(ctx, image, secretSlot, recovery, secret); err != nil {
		return fail(err)
	}
	if err := v.dropToken(ctx, image); err != nil {
		return fail(err)
	}
	if err := v.replace(ctx, image, recoverySlot, spareRecoverySlot, secretSlot, secret, newRecovery); err != nil {
		return fail(err)
	}
	// The token of the new recovery key, for the administrator.
	if len(token) > 0 {
		if err := v.putToken(ctx, image, token, tokenKey); err != nil {
			return fail(err)
		}
	}
	if !open {
		if err := v.mount(w); err != nil {
			return fail(err)
		}
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// Every opening and check here passes --disable-external-tokens (cryptsetup
// 2.4): cryptsetup otherwise tries the tokens of the header, by the plugins
// of systemd, before the key it is given, and a wrong key would pass.

// testSlot tells whether key opens image by slot, or by its spare, without
// opening it.
func (v *Vaults) testSlot(ctx context.Context, image string, key []byte, slot, spare string) bool {
	for _, s := range []string{slot, spare} {
		if v.Run(ctx, keys(key), "cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--key-slot", s, "--key-file", "-", "--disable-external-tokens", image) == nil {
			return true
		}
	}
	return false
}

// The token of the recovery: the recovery key encrypted for the
// administrator (ARCHITECTURE.md 6.0.1), in the header of the vault,
// readable without opening it.
const (
	tokenID   = "0"
	tokenType = "osixia-atoll-recovery"
	maxToken  = 8 << 10
)

type recoveryToken struct {
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
	HPKE     []byte   `json:"hpke"`
	// Key is the print of the public key it is encrypted for.
	Key string `json:"key,omitempty"`
}

// putToken keeps token in the header of image, in place of the one there.
func (v *Vaults) putToken(ctx context.Context, image string, token []byte, key string) error {
	data, err := json.Marshal(recoveryToken{Type: tokenType, Keyslots: []string{}, HPKE: token, Key: key})
	if err != nil {
		return err
	}
	return v.Run(ctx, keys(data), "cryptsetup", "token", "import", "--token-id", tokenID, "--token-replace", "--json-file", "-", image)
}

// dropToken removes the token of image, before its recovery key changes: a
// cut then leaves none, which the next opening makes again, never one of a
// key gone, which would look good and open nothing.
func (v *Vaults) dropToken(ctx context.Context, image string) error {
	data, err := v.Export(ctx, image)
	if err != nil || data == nil {
		return err
	}
	return v.Run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", tokenID, image)
}

// token gives the token of the vault of w and the print of its key, nil
// without one. It only reads: asked for the vault of anyone, not open or
// not there, it makes and changes nothing (no directory of her space).
func (v *Vaults) token(ctx context.Context, w who) (vaultv1.Outcome, []byte, string, error) {
	switch err := v.isRootDir(v.Images); {
	case errors.Is(err, fs.ErrNotExist):
		return vaultv1.Outcome_OUTCOME_MISSING, nil, "", nil
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, nil, "", err
	}
	exists, _, err := v.state(w)
	switch {
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, nil, "", err
	case !exists:
		return vaultv1.Outcome_OUTCOME_MISSING, nil, "", nil
	}
	data, err := v.Export(ctx, v.image(w.person))
	if err != nil || data == nil {
		return vaultv1.Outcome_OUTCOME_DONE, nil, "", err
	}
	var t recoveryToken
	d := json.NewDecoder(bytes.NewReader(data))
	if len(data) > maxToken*2 || d.Decode(&t) != nil || t.Type != tokenType || len(t.HPKE) == 0 || len(t.HPKE) > maxToken || len(t.Key) > 128 {
		return vaultv1.Outcome_OUTCOME_FAILED, nil, "", errors.New("recovery token not valid")
	}
	return vaultv1.Outcome_OUTCOME_DONE, t.HPKE, t.Key, nil
}

// reseal makes the recovery lock of the vault of w again: once secret is
// checked on the slots of the secret, recovery replaces the recovery key,
// through its spare slot, the former token gone first (dropToken), then
// token the token. Interrupted, the next opening makes them again.
func (v *Vaults) reseal(ctx context.Context, w who, secret, recovery, token []byte, tokenKey string) (vaultv1.Outcome, error) {
	if len(secret) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if len(recovery) == 0 || len(token) == 0 {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("no recovery key or no token")
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	exists, _, err := v.state(w)
	switch {
	case err != nil:
		return vaultv1.Outcome_OUTCOME_FAILED, err
	case !exists:
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	}
	image := v.image(w.person)
	from := ""
	for _, slot := range []string{secretSlot, spareSecretSlot} {
		if v.Run(ctx, keys(secret), "cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--key-slot", slot, "--key-file", "-", "--disable-external-tokens", image) == nil {
			from = slot
			break
		}
	}
	if from == "" {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if err := v.dropToken(ctx, image); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if err := v.replace(ctx, image, recoverySlot, spareRecoverySlot, from, secret, recovery); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if err := v.putToken(ctx, image, token, tokenKey); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// export runs cryptsetup token export, nil when the token is not there.
func export(ctx context.Context, image string) ([]byte, error) {
	path, err := lookPath("cryptsetup")
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, "token", "export", "--token-id", tokenID, image)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		// No token there: cryptsetup says so with a failure.
		if bytes.Contains(errOut.Bytes(), []byte("not in use")) || bytes.Contains(errOut.Bytes(), []byte("Failed to get token")) {
			return nil, nil
		}
		return nil, fmt.Errorf("cryptsetup token export: %v: %s", err, bytes.TrimSpace(errOut.Bytes()))
	}
	return out.Bytes(), nil
}

// openWith opens the vault of w with key, tried on slot, then on its spare,
// where an interrupted change may have left it.
func (v *Vaults) openWith(ctx context.Context, w who, key []byte, slot, spare string) error {
	open := func(slot string) error {
		return v.Run(ctx, keys(key), "cryptsetup", "open", "--type", "luks2", "--allow-discards", "--key-slot", slot, "--key-file", "-", "--disable-external-tokens", v.image(w.person), mapper(w.person))
	}
	err := open(slot)
	if !errors.Is(err, errWrongSecret) {
		return err
	}
	// The spare empty, or another key: the key is wrong.
	if open(spare) != nil {
		return errWrongSecret
	}
	return nil
}

// replace puts key in slot of image in place of the key there, through
// spare: key in spare first, opened by current in from, then the former
// key removed, key in slot, opened by itself in spare, and spare emptied.
// Interrupted, the former key or key opens slot or spare, never none.
func (v *Vaults) replace(ctx context.Context, image, slot, spare, from string, current, key []byte) error {
	// Left by a change interrupted before: its key is the current one, or
	// gone with it.
	if err := v.killSlot(ctx, image, spare); err != nil {
		log.Printf("vault: spare slot %s: %v", spare, err)
	}
	if err := v.addKeyFrom(ctx, image, from, spare, current, key); err != nil {
		return err
	}
	if err := v.killSlot(ctx, image, slot); err != nil {
		log.Printf("vault: slot %s: %v", slot, err)
	}
	if err := v.addKeyFrom(ctx, image, spare, slot, key, key); err != nil {
		return err
	}
	return v.killSlot(ctx, image, spare)
}

// addKeyFrom puts key in slot of image, opened by current in from alone.
func (v *Vaults) addKeyFrom(ctx context.Context, image, from, slot string, current, key []byte) error {
	return v.Run(ctx, keys(current, key), "cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf", "argon2id", "--key-slot", from, "--new-key-slot", slot, "--key-file", "-", "--new-keyfile", keyFile, image)
}

// change replaces the secret of the open vault of w by secret, once current
// is checked on the slots of the secret alone: the recovery key typed as
// current changes nothing. The recovery key stays.
func (v *Vaults) change(ctx context.Context, w who, current, secret []byte) (vaultv1.Outcome, error) {
	if len(current) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if len(secret) == 0 {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("no new secret")
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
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
	image := v.image(w.person)
	from := ""
	for _, slot := range []string{secretSlot, spareSecretSlot} {
		err := v.Run(ctx, keys(current), "cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--key-slot", slot, "--key-file", "-", "--disable-external-tokens", image)
		if err == nil {
			from = slot
			break
		}
	}
	if from == "" {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if from == spareSecretSlot {
		// Left there by a change interrupted: the slot of the secret is
		// emptied first, the current secret staying in the spare.
		if err := v.killSlot(ctx, image, secretSlot); err != nil {
			log.Printf("vault of %s: former secret: %v", w.person, err)
		}
		if err := v.addKeyFrom(ctx, image, spareSecretSlot, secretSlot, current, secret); err != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
		return vaultv1.Outcome_OUTCOME_DONE, v.killSlot(ctx, image, spareSecretSlot)
	}
	if err := v.replace(ctx, image, secretSlot, spareSecretSlot, secretSlot, current, secret); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// run runs name with its keys, the first on its input, the second on a
// pipe it reads as /dev/fd/3, with a bare environment; cryptsetup's exit
// code 2 is a wrong key.
func run(ctx context.Context, keys [][]byte, name string, args ...string) error {
	path, err := lookPath(name)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if len(keys) > 0 {
		cmd.Stdin = bytes.NewReader(keys[0])
	}
	if len(keys) > 1 {
		// A key fits the buffer of a pipe: written whole before the tool
		// starts, the pipe closed after, never on a disk.
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		_, err = w.Write(keys[1])
		w.Close()
		if err != nil {
			r.Close()
			return err
		}
		defer r.Close()
		cmd.ExtraFiles = []*os.File{r}
	}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	err = cmd.Run()
	var exit *exec.ExitError
	if name == "cryptsetup" && errors.As(err, &exit) && exit.ExitCode() == 2 {
		return errWrongSecret
	}
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, args[0], err, bytes.TrimSpace(output.Bytes()))
	}
	return nil
}

// lookPath finds a tool among the directories of the system alone.
func lookPath(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s is missing: install cryptsetup-bin and e2fsprogs", name)
}

// mounted reads the mounts of the computer for one on dir.
func mounted(dir string) (bool, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 4 && unescape(fields[4]) == dir {
			return true, nil
		}
	}
	return false, scanner.Err()
}

// unescape decodes the octal escapes of mountinfo (\040 for a space).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func mount(device, dir string) error {
	return unix.Mount(device, dir, "ext4", unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOATIME, "discard")
}

func opened(name string) bool {
	_, err := os.Lstat(filepath.Join("/dev/mapper", name))
	return err == nil
}

func unmount(dir string) error { return unix.Unmount(dir, 0) }

func room(dir string) (free, whole uint64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, 0, err
	}
	return s.Bavail * uint64(s.Bsize), s.Blocks * uint64(s.Bsize), nil
}

func lookup(uid uint32) (uint32, error) {
	u, err := accounts.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return 0, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(gid), nil
}

// verify never accepts a recovery slot, and does not open or alter a vault.
func (v *Vaults) verify(ctx context.Context, w who, secret []byte) (vaultv1.Outcome, error) {
	if len(secret) == 0 {
		return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	exists, open, err := v.state(w)
	if err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if !exists {
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	}
	if !open {
		return vaultv1.Outcome_OUTCOME_BUSY, nil
	}
	for _, slot := range []string{secretSlot, spareSecretSlot} {
		if err := v.Run(ctx, keys(secret), "cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--key-slot", slot, "--key-file", "-", "--disable-external-tokens", v.image(w.person)); err == nil {
			return vaultv1.Outcome_OUTCOME_DONE, nil
		}
	}
	return vaultv1.Outcome_OUTCOME_WRONG_SECRET, nil
}
