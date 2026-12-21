package main

import (
	"bytes"
	"context"
	"debug/pe"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
	"github.com/osixia/atoll/contracts/installmedia"
)

// The key of root and the locks it adds (ARCHITECTURE.md 6.0.1, « Liaison
// au TPM »). Once root is bound to the signed UKI, the TPM gives its key
// to that UKI's initramfs alone: the system in its course can no longer
// open a lock to add another. So, when its volume key is renewed at the
// first start, root gets a key of its own, drawn then, kept in root beside
// that of data (rootKeyFile), never used to open root at a start: by it,
// osixia-atoll-agent adds the lock a change will need before the change
// takes effect, and wipes the old one after.
//
//   - A change of dbx (updateDBX): the value PCR 7 will have is foreseen
//     from the log of the measurements of this start (bootchain.NextPCR7),
//     a lock bound to it and to the same signed policy of PCR 11 added,
//     noted in a token (bootchain.NextLock), and only then may dbx be
//     written; not foreseen, the change is refused. At the first start
//     with that PCR 7, the other locks go (settleRootLocks).
//   - A new key of the PCR 11 policy (bindRootToPreparedUKI): a lock bound
//     to PCR 7 and to the new public key is added before the UKI that
//     carries it goes to the EFI partition; the lock of the old key goes
//     at a start under the new one once no UKI of the EFI partition
//     carries the old key, so that going back to the version before still
//     opens root while it is there.

// rootKeyFile is the key of root, in root: 32 random bytes, readable by
// root alone, carried by OSTree with the rest of /etc.
const rootKeyFile = "/etc/cryptsetup-keys.d/osixia-atoll-root.key"

// rootLocks is where the key of root and what PCR 7 is are read; boot,
// the EFI partition's UKIs.
type rootLocks struct {
	key  string
	boot string
	log  string // the log of the measurements of this start
	pcr7 string // PCR 7 in its SHA-256 bank, as the kernel gives it
	// flock: the lock taken across the processes that change the locks of
	// root (the sealing before the agent, osixia-atoll-root-lock.service,
	// osixia-atoll-dbx.service); none in the tests.
	flock string
}

func newRootLocks() rootLocks {
	return rootLocks{key: rootKeyFile, boot: bootDir,
		log: "/sys/kernel/security/tpm0/binary_bios_measurements", pcr7: "/sys/class/tpm/tpm0/pcr-sha256/7",
		flock: "/run/osixia-atoll-root.lock"}
}

// rootLockMu: one change of the locks of root at a time in this process;
// lockRoot, across the processes.
var rootLockMu sync.Mutex

// lockRoot takes rootLockMu and the lock of the file flock, waiting for
// the other processes; what it gives releases both.
func (s diskSeal) lockRoot() (func(), error) {
	rootLockMu.Lock()
	if s.locks.flock == "" {
		return rootLockMu.Unlock, nil
	}
	f, err := os.OpenFile(s.locks.flock, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err == nil {
		if err = unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			f.Close()
		}
	}
	if err != nil {
		rootLockMu.Unlock()
		return nil, fmt.Errorf("lock of the locks of root: %w", err)
	}
	return func() {
		f.Close()
		rootLockMu.Unlock()
	}, nil
}

// errRootNotBound: root is not bound to the signed UKI yet, or has no key
// of its own: no lock can be added from the system in its course.
var errRootNotBound = errors.New("root not bound to the signed UKI with a key of its own")

// ensureRootKey enrolls the key of root, by the lock bound to PCR 7 alone
// that the system in its course opens, once the volume key is renewed: a
// key file that opens no key slot is drawn again, never enrolled, for no
// key read before the renewal to open the new volume key. Written and
// synchronized beside the old file first, enrolled, then renamed over it:
// a power cut leaves the lock bound to PCR 7 alone, which the next start
// uses again.
func (s diskSeal) ensureRootKey(ctx context.Context, dev string, h bootchain.Header) error {
	if s.locks.key == "" {
		return nil
	}
	if _, err := s.keySlot(ctx, dev, s.locks.key); err == nil {
		return nil
	}
	if len(h.BareTokens) != 1 {
		return fmt.Errorf("key of root: %d locks bound to PCR %d alone", len(h.BareTokens), sealPCR)
	}
	next := s.locks.key + ".new"
	if _, err := os.Lstat(next); err == nil {
		if _, err := s.keySlot(ctx, dev, next); err != nil {
			if err := os.Remove(next); err != nil {
				return err
			}
		}
	}
	if _, err := os.Lstat(next); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(next), 0o700); err != nil {
			return err
		}
		if err := writeKeyFile(next); err != nil {
			return err
		}
		if _, err := s.run(ctx, nil, "cryptsetup", "luksAddKey", "--batch-mode", "--token-only", "--token-id="+strconv.Itoa(h.BareTokens[0]),
			"--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000", dev, next); err != nil {
			_ = os.Remove(next)
			return err
		}
	} else if err != nil {
		return err
	}
	if err := os.Rename(next, s.locks.key); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(s.locks.key)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	log.Printf("TPM lock of root: key of root enrolled")
	return nil
}

// boundRoot is root when it is bound to the signed UKI and has its key:
// its partition and header; "" when root is not encrypted.
func (s diskSeal) boundRoot(ctx context.Context) (string, bootchain.Header, error) {
	dev, err := s.backing(sealedVolumes[0])
	if err != nil {
		return "", bootchain.Header{}, nil
	}
	h, err := s.header(ctx, dev)
	if err != nil {
		return "", h, err
	}
	if s.locks.key == "" || !h.Signed || len(h.Bare) != 0 || len(h.Provisional) != 0 || len(h.StartKeys) != 0 || h.Reencrypting {
		return "", h, errRootNotBound
	}
	if _, err := s.keySlot(ctx, dev, s.locks.key); err != nil {
		return "", h, fmt.Errorf("%w: %v", errRootNotBound, err)
	}
	return dev, h, nil
}

// runningPolicyKey is the public key of the PCR 11 policy of the running
// tree, its path and its DER.
func (s diskSeal) runningPolicyKey() (string, []byte, error) {
	path, err := s.pcrPublicKey()
	if err != nil {
		return "", nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	der := bootchain.PublicKeyDER(b)
	if der == nil {
		return "", nil, errors.New("public key of the PCR 11 policy: not a public key")
	}
	return path, der, nil
}

// readPCR7 is PCR 7 in its SHA-256 bank, as the kernel gives it.
func (s diskSeal) readPCR7() ([]byte, error) {
	b, err := readBounded(s.locks.pcr7, 128)
	if err != nil {
		return nil, err
	}
	v, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(string(b))))
	if err != nil || len(v) != 32 {
		return nil, errors.New("PCR 7: not a SHA-256 value")
	}
	return v, nil
}

// readBounded reads at most max bytes of path, refused beyond.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: too large", path)
	}
	return b, nil
}

// foresee is the value PCR 7 will have with dbx at the next start, and
// the dbx this start measured.
func (s diskSeal) foresee(dbx []byte) (pcr7, measured []byte, err error) {
	now, err := s.readPCR7()
	if err != nil {
		return nil, nil, err
	}
	events, err := readBounded(s.locks.log, bootchain.MaxEventLog)
	if err != nil {
		return nil, nil, err
	}
	return bootchain.NextPCR7(events, now, dbx)
}

// liveDBX is dbx as the firmware has it now, empty when absent.
func (s diskSeal) liveDBX() ([]byte, error) {
	v, err := s.efivar("dbx", efiImageDB)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return v, err
}

func signedSlot(h bootchain.Header, slot int) bool {
	return slices.ContainsFunc(h.SignedLocks, func(l bootchain.SignedLock) bool { return l.Slot == slot })
}

// updateDBX is the only way dbx changes on our ISO: root bound to the PCR
// 7 the next start will have with dbx, then dbx written by write, whole,
// never appended, for the firmware to keep the list bound, then
// what the firmware keeps read back and, when it differs, root bound to
// that one before anything else. Refused, dbx left as it is, when PCR 7
// cannot be foreseen.
func updateDBX(ctx context.Context, s diskSeal, dbx []byte, write func([]byte) error) error {
	unlock, err := s.lockRoot()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.bindNextPCR7(ctx, dbx); err != nil {
		return fmt.Errorf("dbx update refused: %w", err)
	}
	if err := write(dbx); err != nil {
		return err
	}
	live, err := s.liveDBX()
	if err != nil {
		return err
	}
	if bytes.Equal(live, dbx) {
		return nil
	}
	log.Printf("TPM lock of root: dbx kept otherwise by the firmware, bound again")
	return s.bindNextPCR7(ctx, live)
}

// bindNextPCR7 adds to root, by its key, a lock bound to the PCR 7 the
// next start will have with dbx and to the signed policy of PCR 11 of the
// running tree, noted in a token, then wipes the locks foreseen for
// another dbx. Refused while a key of the policy changes, or while
// another dbx waits for a restart.
func (s diskSeal) bindNextPCR7(ctx context.Context, dbx []byte) error {
	dev, h, err := s.boundRoot(ctx)
	if err != nil {
		return err
	}
	if dev == "" {
		return nil // root not encrypted: nothing bound to PCR 7
	}
	path, running, err := s.runningPolicyKey()
	if err != nil {
		return err
	}
	for _, l := range h.SignedLocks {
		if !bytes.Equal(l.Key, running) {
			return errors.New("a new key of the PCR 11 policy waits for a restart")
		}
	}
	pcr7, measured, err := s.foresee(dbx)
	if err != nil {
		return err
	}
	live, err := s.liveDBX()
	if err != nil {
		return err
	}
	if !bytes.Equal(live, measured) && !bytes.Equal(live, dbx) {
		return errors.New("another dbx waits for a restart")
	}
	want := hex.EncodeToString(pcr7)
	now, err := s.readPCR7()
	if err != nil {
		return err
	}
	if want != hex.EncodeToString(now) && !slices.ContainsFunc(h.Next, func(n bootchain.NextLock) bool { return n.PCR7 == want && signedSlot(h, n.Slot) }) {
		var before []int
		for _, l := range h.SignedLocks {
			before = append(before, l.Slot)
		}
		if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-key-file="+s.locks.key, "--tpm2-device=auto",
			"--tpm2-pcrs="+strconv.Itoa(sealPCR)+":sha256="+want, "--tpm2-public-key="+path, "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR), dev); err != nil {
			return err
		}
		if h, err = s.header(ctx, dev); err != nil {
			return err
		}
		added := -1
		for _, l := range h.SignedLocks {
			if !slices.Contains(before, l.Slot) {
				if added >= 0 {
					return errors.New("several locks added")
				}
				added = l.Slot
			}
		}
		if added < 0 {
			return errors.New("no lock added")
		}
		if _, err := s.run(ctx, bootchain.NextJSON(bootchain.NextLock{Slot: added, PCR7: want, DBX: bootchain.Digest(dbx)}),
			"cryptsetup", "token", "import", "--json-file", "-", dev); err != nil {
			return err
		}
		log.Printf("TPM lock of root: bound beforehand to the PCR %d of the next dbx", sealPCR)
	}
	if h, err = s.header(ctx, dev); err != nil {
		return err
	}
	return s.wipeNext(ctx, dev, h, func(n bootchain.NextLock) bool { return n.PCR7 != want && n.PCR7 != hex.EncodeToString(now) })
}

// wipeNext wipes the locks bound beforehand that drop says will never
// open, then their tokens; a lock that is not one of the signed policy
// is never wiped by its token.
func (s diskSeal) wipeNext(ctx context.Context, dev string, h bootchain.Header, drop func(bootchain.NextLock) bool) error {
	for i, n := range h.Next {
		if !drop(n) {
			continue
		}
		if signedSlot(h, n.Slot) {
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(n.Slot), dev); err != nil {
				return err
			}
		}
		if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(h.NextTokens[i]), dev); err != nil {
			return err
		}
	}
	return nil
}

// settleRootLocks, at each start, root bound to the signed UKI, wipes the
// locks no start will open any more. Started with a PCR 7 bound
// beforehand: the other locks, then the tokens. dbx back as this start
// measured it (its change failed or did not happen): the locks bound
// beforehand. Under a key of the PCR 11 policy: the locks of the other
// keys that no UKI of the EFI partition carries. Anything not read keeps
// every lock.
func (s diskSeal) settleRootLocks(ctx context.Context, dev string, h bootchain.Header) (bootchain.Header, error) {
	unlock, err := s.lockRoot()
	if err != nil {
		return h, err
	}
	defer unlock()
	if len(h.Next) != 0 {
		now, err := s.readPCR7()
		if err != nil {
			return h, err
		}
		nowHex := hex.EncodeToString(now)
		at := slices.IndexFunc(h.Next, func(n bootchain.NextLock) bool { return n.PCR7 == nowHex && signedSlot(h, n.Slot) })
		if at >= 0 {
			keep := h.Next[at].Slot
			for _, l := range h.SignedLocks {
				if l.Slot == keep || slices.ContainsFunc(h.Next, func(n bootchain.NextLock) bool { return n.Slot == l.Slot && n.PCR7 == nowHex }) {
					continue
				}
				if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(l.Slot), dev); err != nil {
					return h, err
				}
			}
			for _, id := range h.NextTokens {
				if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(id), dev); err != nil {
					return h, err
				}
			}
			log.Printf("TPM lock of root: started with the new dbx, the lock of the PCR %d before wiped", sealPCR)
		} else {
			_, measured, err := s.foresee(nil)
			if err != nil {
				return h, err
			}
			live, err := s.liveDBX()
			if err != nil {
				return h, err
			}
			if !bytes.Equal(live, measured) {
				return h, nil // a dbx waits for the next start
			}
			// None of them is bound to this PCR 7 (at < 0): all go.
			if err := s.wipeNext(ctx, dev, h, func(bootchain.NextLock) bool { return true }); err != nil {
				return h, err
			}
			log.Printf("TPM lock of root: dbx unchanged, the locks bound beforehand wiped")
		}
		next, err := s.header(ctx, dev)
		if err != nil {
			return h, err
		}
		h = next
		if len(h.Next) != 0 {
			return h, nil
		}
	}
	if s.locks.boot == "" {
		return h, nil
	}
	_, running, err := s.runningPolicyKey()
	if err != nil {
		return h, err
	}
	if !slices.ContainsFunc(h.SignedLocks, func(l bootchain.SignedLock) bool { return bytes.Equal(l.Key, running) }) {
		return h, nil
	}
	var old []int
	for _, l := range h.SignedLocks {
		if l.Key != nil && !bytes.Equal(l.Key, running) {
			old = append(old, l.Slot)
		}
	}
	if len(old) == 0 {
		return h, nil
	}
	carried, err := bootKeys(s.locks.boot)
	if err != nil {
		return h, err
	}
	wiped := false
	for _, l := range h.SignedLocks {
		if slices.Contains(old, l.Slot) && !carried[string(l.Key)] {
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(l.Slot), dev); err != nil {
				return h, err
			}
			wiped = true
		}
	}
	if !wiped {
		return h, nil
	}
	log.Printf("TPM lock of root: the lock of an old key of the PCR 11 policy wiped")
	return s.header(ctx, dev)
}

// bootKeys are the public keys of the PCR 11 policy, in DER, that the
// UKIs of the EFI partition carry, staged ones included; a file not read
// fails it all, for no lock to go on a guess.
func bootKeys(dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) > 64 {
		return nil, errors.New("too many files on the EFI partition")
	}
	keys := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".efi") && !strings.HasSuffix(e.Name(), ".pending") {
			continue
		}
		key, err := ukiPolicyKey(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if key != nil {
			keys[string(key)] = true
		}
	}
	return keys, nil
}

// ukiPolicyKey is the public key of the PCR 11 policy a UKI carries
// (.pcrpkey), in DER; nil without.
func ukiPolicyKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSystemUKI {
		return nil, fmt.Errorf("%s: not a UKI", filepath.Base(path))
	}
	p, err := pe.NewFile(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	var found *pe.Section
	for _, sec := range p.Sections {
		if sec.Name == ".pcrpkey" {
			if found != nil {
				return nil, fmt.Errorf("%s: two .pcrpkey sections", filepath.Base(path))
			}
			found = sec
		}
	}
	if found == nil {
		return nil, nil
	}
	n := found.VirtualSize
	if n == 0 || n > found.Size {
		n = found.Size
	}
	if n > 16<<10 {
		return nil, fmt.Errorf("%s: .pcrpkey too large", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(found.Open(), int64(n)))
	if err != nil {
		return nil, err
	}
	key := bootchain.PublicKeyDER(b)
	if key == nil {
		return nil, fmt.Errorf("%s: .pcrpkey not a public key", filepath.Base(path))
	}
	return key, nil
}

// bindRootToPreparedSystem binds root to the key of the PCR 11 policy of
// the prepared version, its plan checked again from the prepared files as
// the boot selection checks it. Run by osixia-atoll-root-lock.service,
// with the rights the header of root, the TPM and the key of root need.
func bindRootToPreparedSystem(ctx context.Context) error {
	fd, err := unix.Openat2(unix.AT_FDCWD, systemUpdatePrepared, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	plan, err := verifiedBootPlan(ctx, inboxSource(fd))
	if err != nil {
		return err
	}
	return bindRootToPreparedUKI(ctx, plan.Candidate, plan.inactive())
}

// bindRootToPreparedUKI, before the UKI of a prepared version goes to the
// EFI partition, adds to root a lock for the key of the PCR 11 policy it
// carries when root has none: checked again as the start will check it,
// then bound to PCR 7 and to that key, by the key of root. Refused while
// root has no key of its own or a change of dbx waits for a restart: the
// UKI would not open root.
func bindRootToPreparedUKI(ctx context.Context, m installmedia.Manifest, slot string) error {
	uki, ok := m.UKIs[slot]
	if !ok {
		return errSystemUKI
	}
	path := filepath.Join(systemUpdatePrepared, installmedia.UKIDir, uki.Name)
	if err := verifySystemUKI(path, systemDB, m, slot); err != nil {
		return err
	}
	key, err := ukiPolicyKey(path)
	if err != nil {
		return err
	}
	return newDiskSeal().bindRootToPolicyKey(ctx, key)
}

// bindRootToPolicyKey adds to root a lock bound to PCR 7 and to the public
// key of the PCR 11 policy key (DER), by the key of root, when it has
// none.
func (s diskSeal) bindRootToPolicyKey(ctx context.Context, key []byte) error {
	unlock, err := s.lockRoot()
	if err != nil {
		return err
	}
	defer unlock()
	dev0, err := s.backing(sealedVolumes[0])
	if err != nil {
		return nil // root not encrypted
	}
	h, err := s.header(ctx, dev0)
	if err != nil {
		return err
	}
	if !h.Signed {
		// What opens root now does not depend on the UKI: the start under
		// it binds root to the key its tree gives (seal).
		return nil
	}
	dev, h, err := s.boundRoot(ctx)
	if err != nil {
		return err
	}
	if key == nil {
		return errors.New("UKI without the public key of the PCR 11 policy")
	}
	if slices.ContainsFunc(h.SignedLocks, func(l bootchain.SignedLock) bool { return bytes.Equal(l.Key, key) }) {
		return nil
	}
	if len(h.Next) != 0 {
		return errors.New("a change of dbx waits for a restart")
	}
	f, err := os.CreateTemp("", "osixia-atoll-pcr-public-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(pemPublicKey(key))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-key-file="+s.locks.key, "--tpm2-device=auto",
		"--tpm2-pcrs="+strconv.Itoa(sealPCR), "--tpm2-public-key="+f.Name(), "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR), dev); err != nil {
		return err
	}
	log.Printf("TPM lock of root: bound to a new key of the PCR %d policy", policyPCR)
	return nil
}

// pemPublicKey is a public key in DER as systemd-cryptenroll reads it.
func pemPublicKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
