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
	"github.com/osixia/atoll/agent/internal/nolink"
	"github.com/osixia/atoll/contracts/installmedia"
)

// The key of root and the locks it adds (ARCHITECTURE.md 6.0.1, « Liaison
// au TPM »). Once root is bound to the signed UKI, the TPM gives its key
// to that UKI's initramfs alone: the system in its course can no longer
// open a lock to add another. So root has a key of its own, drawn and
// enrolled by the installation, kept in root beside that of data
// (rootKeyFile), never used to open root at a start: by it,
// osixia-atoll-agent seals the locks of the first start (diskseal.go),
// adds the lock a change will need before the change takes effect, and
// wipes the old one after.
//
//   - A change of dbx, of db or of the loader (changeStart): the value PCR
//     7 will have is foreseen from the log of the measurements of this
//     start (bootchain.ReadStart), a lock bound to it and to the same signed
//     policy of PCR 11 noted in a token (bootchain.NextLock), then added,
//     and only then may the change be made; not foreseen, it is refused. At
//     the first start with that PCR 7, the other locks go (settleRootLocks).
//     One at a time, and while all the UKIs of the EFI partition open root
//     by the same lock.
//   - A new key of the PCR 11 policy (bindRootToPreparedUKI): a lock bound
//     to PCR 7 and to the new public key is added before the UKI that
//     carries it goes to the EFI partition; the lock of the old key goes
//     at a start under the new one once no UKI of the EFI partition
//     carries the old key, so that going back to the version before still
//     opens root while it is there.
//   - A UKI signed by another key of db than the running one: PCR 7
//     measures which key allowed it. The lock added before it goes to the
//     EFI partition is bound to the PCR 7 of its start; what each lock is
//     for is noted (bootchain.SignerLock), and a lock goes once no UKI
//     there needs it (settleSigners).

// rootKeyFile is the key of root, in root: 32 random bytes, readable by
// root alone, carried by OSTree with the rest of /etc.
const rootKeyFile = "/etc/cryptsetup-keys.d/osixia-atoll-root.key"

// rootLocks is where the key of root and what PCR 7 is are read; boot,
// the EFI partition's UKIs.
type rootLocks struct {
	key  string
	boot string
	// loader is systemd-boot on the EFI partition, started by the firmware
	// (loader_update.go).
	loader string
	log    string // the log of the measurements of this start
	pcr7   string // PCR 7 in its SHA-256 bank, as the kernel gives it
	// flock: the lock taken across the processes that change the locks of
	// root (the sealing before the agent, osixia-atoll-root-lock.service,
	// osixia-atoll-dbx.service); none in the tests.
	flock string
}

func newRootLocks() rootLocks {
	return rootLocks{key: rootKeyFile, boot: bootDir, loader: bootLoader,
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

// keySlot is the one key slot of dev that the key file opens. Without
// --disable-external-tokens (cryptsetup 2.4), cryptsetup first tries the
// tokens of the header, that of the TPM of systemd among them, whatever the
// key file: every slot the TPM opens would then seem opened by the key.
func (s diskSeal) keySlot(ctx context.Context, dev, file string) (int, error) {
	if file == "" {
		return 0, errors.New("no key file")
	}
	h, err := s.header(ctx, dev)
	if err != nil {
		return 0, err
	}
	found := -1
	for _, slot := range h.Keyslots {
		if _, err := s.run(ctx, nil, "cryptsetup", "open", "--test-passphrase", "--key-file="+file, "--key-slot="+strconv.Itoa(slot), "--disable-external-tokens", dev); err != nil {
			continue
		}
		if found >= 0 {
			return 0, fmt.Errorf("%s opens several key slots", file)
		}
		found = slot
	}
	if found < 0 {
		return 0, fmt.Errorf("%s opens no key slot", file)
	}
	return found, nil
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
	if s.locks.key == "" || !h.Signed || len(h.Provisional) != 0 || h.Cleared != nil {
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

// start is what this start measured in PCR 7, from its log checked against
// PCR 7 as it is.
func (s diskSeal) start() (*bootchain.StartLog, error) {
	now, err := s.readPCR7()
	if err != nil {
		return nil, err
	}
	events, err := readBounded(s.locks.log, bootchain.MaxEventLog)
	if err != nil {
		return nil, err
	}
	return bootchain.ReadStart(events, now)
}

// next is what a start would measure now, db, dbx and the loader as they
// are, its UKI signed by the key of the running one. Of the loader, nothing
// is read while the product has had one db alone.
func (s diskSeal) next(started *bootchain.StartLog) (bootchain.Measured, error) {
	m := started.Measured
	var err error
	if m.DBX, err = s.liveDBX(); err != nil {
		return m, err
	}
	if m.DB, err = s.efivar("db", efiImageDB); err != nil {
		return m, err
	}
	if several, err := s.severalDB(); err != nil || !several || s.locks.loader == "" {
		return m, err
	}
	if len(started.Authorities) == 0 {
		return m, errors.New("no image allowed by db at this start")
	}
	loader, err := s.signerOf(s.locks.loader)
	if err != nil {
		return m, err
	}
	m.Authorities = bootchain.Authorities(loader, started.Authorities[len(started.Authorities)-1])
	return m, nil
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

// changeStart is the only way what PCR 7 measures changes on our ISO, dbx,
// db (each written whole, never appended, for the firmware to keep the list
// bound) or the loader: root bound to the
// PCR 7 the next start will have with it, then the change made by write,
// then what is there read back and, when it differs, root bound to that
// before anything else. Refused, nothing changed, when PCR 7 cannot be
// foreseen.
func (s diskSeal) changeStart(ctx context.Context, what string, change func(*bootchain.Measured), write func() error) error {
	unlock, err := s.lockRoot()
	if err != nil {
		return err
	}
	defer unlock()
	dev, h, err := s.boundRoot(ctx)
	if err != nil {
		return fmt.Errorf("%s update refused: %w", what, err)
	}
	if dev == "" {
		return write() // root not encrypted: nothing bound to PCR 7
	}
	started, err := s.start()
	if err != nil {
		return fmt.Errorf("%s update refused: %w", what, err)
	}
	want := started.Measured
	change(&want)
	if err := s.bindNext(ctx, dev, h, started, want, what); err != nil {
		return fmt.Errorf("%s update refused: %w", what, err)
	}
	if err := write(); err != nil {
		return err
	}
	live, err := s.next(started)
	if err != nil {
		return err
	}
	if live.Equal(want) {
		return nil
	}
	log.Printf("TPM lock of root: %s kept otherwise by the firmware, bound again", what)
	if h, err = s.header(ctx, dev); err != nil {
		return err
	}
	return s.bindNext(ctx, dev, h, started, live, what)
}

// bindNext adds to root, by its key, a lock bound to the PCR 7 the next
// start will have when it measures want, and to the signed policy of PCR 11
// of the running tree, first noted in a token, then wipes the locks
// foreseen for another. Refused while a key of the policy or of db changes,
// or while another change waits for a restart.
func (s diskSeal) bindNext(ctx context.Context, dev string, h bootchain.Header, started *bootchain.StartLog, wanted bootchain.Measured, what string) error {
	path, running, err := s.runningPolicyKey()
	if err != nil {
		return err
	}
	for _, l := range h.SignedLocks {
		if !bytes.Equal(l.Key, running) {
			return errors.New("a new key of the PCR 11 policy waits for a restart")
		}
	}
	if len(h.Signers) != 0 {
		return errors.New("UKIs signed by two keys are on the EFI partition")
	}
	pcr7, err := started.PCR7(wanted)
	if err != nil {
		return err
	}
	live, err := s.next(started)
	if err != nil {
		return err
	}
	if !live.Equal(started.Measured) && !live.Equal(wanted) {
		return errors.New("another change of what starts waits for a restart")
	}
	want := hex.EncodeToString(pcr7)
	now, err := s.readPCR7()
	if err != nil {
		return err
	}
	if want != hex.EncodeToString(now) && !slices.ContainsFunc(h.Next, func(n bootchain.NextLock) bool { return n.PCR7 == want && signedSlot(h, n.Slot) }) {
		unused := func(n bootchain.NextLock) bool { return !signedSlot(h, n.Slot) }
		if err := s.wipeNext(ctx, dev, h, unused); err != nil {
			return err
		}
		note := func(slot int) []byte {
			return bootchain.NextJSON(bootchain.NextLock{Slot: slot, PCR7: want, DB: bootchain.Digest(wanted.DB), DBX: bootchain.Digest(wanted.DBX)})
		}
		if h, err = s.addNotedLock(ctx, dev, h, note, want, path); err != nil {
			if h, herr := s.header(ctx, dev); herr == nil {
				err = errors.Join(err, s.wipeNext(ctx, dev, h, unused))
			}
			return err
		}
		log.Printf("TPM lock of root: bound beforehand to the PCR %d of the next %s", sealPCR, what)
	}
	if h, err = s.header(ctx, dev); err != nil {
		return err
	}
	return s.wipeNext(ctx, dev, h, func(n bootchain.NextLock) bool { return n.PCR7 != want && n.PCR7 != hex.EncodeToString(now) })
}

// addNotedLock adds to root, by its key, a lock bound to the value pcr7 of
// PCR 7 and to the policy of PCR 11 of the public key at path. Its note is
// written before it, with the slot cryptsetup gives it, the first free one:
// after a power cut between the two the note alone is there, dropped at the
// next start. A lock without its note would stay for good, and
// systemd-cryptenroll adds no other of the same policy.
func (s diskSeal) addNotedLock(ctx context.Context, dev string, h bootchain.Header, note func(slot int) []byte, pcr7, path string) (bootchain.Header, error) {
	slot := 0
	for slices.Contains(h.Keyslots, slot) {
		slot++
	}
	if _, err := s.run(ctx, note(slot), "cryptsetup", "token", "import", "--json-file", "-", dev); err != nil {
		return h, err
	}
	if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-key-file="+s.locks.key, "--tpm2-device=auto",
		"--tpm2-pcrs="+strconv.Itoa(sealPCR)+":sha256="+pcr7, "--tpm2-public-key="+path, "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR), dev); err != nil {
		return h, err
	}
	h, err := s.header(ctx, dev)
	if err == nil && !signedSlot(h, slot) {
		err = errors.New("no lock added")
	}
	return h, err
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
// beforehand: the other locks, then the tokens. db, dbx and the loader as
// this start measured them (their change failed or did not happen): the
// locks bound beforehand. UKIs signed by two keys: settleSigners. Under a
// key of the PCR 11 policy: the locks of the other keys that no UKI of the
// EFI partition carries. Anything not read keeps every lock.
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
			log.Printf("TPM lock of root: started with the change foreseen, the lock of the PCR %d before wiped", sealPCR)
		} else {
			started, err := s.start()
			if err != nil {
				return h, err
			}
			live, err := s.next(started)
			if err != nil {
				return h, err
			}
			if !live.Equal(started.Measured) {
				return h, nil // a change waits for the next start
			}
			// None of them is bound to this PCR 7 (at < 0): all go.
			if err := s.wipeNext(ctx, dev, h, func(bootchain.NextLock) bool { return true }); err != nil {
				return h, err
			}
			log.Printf("TPM lock of root: nothing changed, the locks bound beforehand wiped")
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
	if len(h.Signers) != 0 {
		if h, err = s.settleSigners(ctx, dev, h, running); err != nil || len(h.Signers) != 0 {
			return h, err
		}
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
	files, err := bootImages(dir)
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	for _, file := range files {
		key, err := ukiPolicyKey(file)
		if err != nil {
			return nil, err
		}
		if key != nil {
			keys[string(key)] = true
		}
	}
	return keys, nil
}

// bootImages are the UKIs of the EFI partition, staged ones included.
func bootImages(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) > 64 {
		return nil, errors.New("too many files on the EFI partition")
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".efi") || strings.HasSuffix(e.Name(), ".pending") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files, nil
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
	fd, err := nolink.Dir(systemUpdatePrepared)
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
// EFI partition, adds to root the lock its start will open when root has
// none: for the key of the PCR 11 policy it carries, and for the PCR 7 the
// db key that signed it gives. Checked again as the start will check it.
// Refused while root has no key of its own or a change of what starts waits
// for a restart: the UKI would not open root.
func bindRootToPreparedUKI(ctx context.Context, m installmedia.Manifest, slot string) error {
	uki, ok := m.UKIs[slot]
	if !ok {
		return errSystemUKI
	}
	s := newDiskSeal()
	path := filepath.Join(systemUpdatePrepared, installmedia.UKIDir, uki.Name)
	certs, err := s.startableCerts()
	if err != nil {
		return err
	}
	if err := verifySystemUKI(path, certs, m, slot); err != nil {
		return err
	}
	return s.bindRootToUKI(ctx, path)
}

// bindRootToUKI adds to root the lock the start of the UKI at path will
// open, by the key of root, when it has none.
func (s diskSeal) bindRootToUKI(ctx context.Context, path string) error {
	key, err := ukiPolicyKey(path)
	if err != nil {
		return err
	}
	var signer, running []byte
	if several, err := s.severalDB(); err != nil {
		return err
	} else if several {
		if signer, err = s.signerOf(path); err != nil {
			return err
		}
		started, err := s.startedUKI(s.locks.boot)
		if err != nil {
			return fmt.Errorf("UKI of this start: %w", err)
		}
		if running, err = s.signerOf(started); err != nil {
			return fmt.Errorf("UKI of this start: %w", err)
		}
	}
	return s.bindRootToImage(ctx, key, signer, running)
}

// bindRootToImage adds to root a lock bound to the public key of the PCR 11
// policy key (DER) and to the PCR 7 of the start of a UKI allowed by the
// entry signer of db, when it has none; running is the entry that allowed
// the running one, both nil while the product has had one db alone.
func (s diskSeal) bindRootToImage(ctx context.Context, key, signer, running []byte) error {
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
	other := !bytes.Equal(signer, running)
	hasLock := func(pcr7 string) bool {
		return slices.ContainsFunc(h.SignedLocks, func(l bootchain.SignedLock) bool {
			at := slices.IndexFunc(h.Signers, func(n bootchain.SignerLock) bool { return n.Slot == l.Slot })
			if at < 0 {
				return !other && bytes.Equal(l.Key, key)
			}
			return h.Signers[at].PCR7 == pcr7 && bytes.Equal(l.Key, key)
		})
	}
	now := ""
	if other || len(h.Signers) != 0 {
		v, err := s.readPCR7()
		if err != nil {
			return err
		}
		now = hex.EncodeToString(v)
	}
	if !other && hasLock(now) {
		return nil
	}
	if len(h.Next) != 0 {
		return errors.New("a change of what starts waits for a restart")
	}
	want := now
	if other {
		pcr7, err := s.pcr7Of(signer, running)
		if err != nil {
			return err
		}
		if want = hex.EncodeToString(pcr7); hasLock(want) {
			return nil
		}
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
	if !other && len(h.Signers) == 0 {
		if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-key-file="+s.locks.key, "--tpm2-device=auto",
			"--tpm2-pcrs="+strconv.Itoa(sealPCR), "--tpm2-public-key="+f.Name(), "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR), dev); err != nil {
			return err
		}
		log.Printf("TPM lock of root: bound to a new key of the PCR %d policy", policyPCR)
		return nil
	}
	// What each lock there is for is noted first: with one alone, the start
	// of the UKI by the other key would not know it is still needed.
	if h, err = s.wipeSigners(ctx, dev, h, func(n bootchain.SignerLock) bool { return !signedSlot(h, n.Slot) }); err != nil {
		return err
	}
	for _, l := range h.SignedLocks {
		if slices.ContainsFunc(h.Signers, func(n bootchain.SignerLock) bool { return n.Slot == l.Slot }) {
			continue
		}
		if _, err := s.run(ctx, bootchain.SignerJSON(bootchain.SignerLock{Slot: l.Slot, PCR7: now, Signer: bootchain.Digest(running)}),
			"cryptsetup", "token", "import", "--json-file", "-", dev); err != nil {
			return err
		}
	}
	if h, err = s.header(ctx, dev); err != nil {
		return err
	}
	note := func(slot int) []byte {
		return bootchain.SignerJSON(bootchain.SignerLock{Slot: slot, PCR7: want, Signer: bootchain.Digest(signer)})
	}
	if _, err = s.addNotedLock(ctx, dev, h, note, want, f.Name()); err != nil {
		return err
	}
	log.Printf("TPM lock of root: bound beforehand to the PCR %d of a UKI signed by another key", sealPCR)
	return nil
}

// pcr7Of is PCR 7 at the start of a UKI allowed by the entry signer of db,
// that of the running one being running, and nothing else changed.
func (s diskSeal) pcr7Of(signer, running []byte) ([]byte, error) {
	started, err := s.start()
	if err != nil {
		return nil, err
	}
	live, err := s.next(started)
	if err != nil {
		return nil, err
	}
	n := len(started.Authorities)
	if !live.Equal(started.Measured) || n == 0 {
		return nil, errors.New("a change of what starts waits for a restart")
	}
	if !bytes.Equal(started.Authorities[n-1], running) {
		return nil, errors.New("this start was not allowed by the signer of its UKI")
	}
	next := started.Measured
	next.Authorities = bootchain.Authorities(started.Authorities[0], signer)
	return started.PCR7(next)
}

// settleSigners wipes, while the locks are noted by signer, those that no
// UKI of the EFI partition needs, that of this start aside, then the notes
// once every lock left is of this start. A UKI not read keeps them all.
func (s diskSeal) settleSigners(ctx context.Context, dev string, h bootchain.Header, running []byte) (bootchain.Header, error) {
	v, err := s.readPCR7()
	if err != nil {
		return h, err
	}
	now := hex.EncodeToString(v)
	files, err := bootImages(s.locks.boot)
	if err != nil {
		return h, err
	}
	type image struct{ signer, key string }
	needed := map[image]bool{}
	for _, file := range files {
		signer, err := s.signerOf(file)
		if err != nil {
			return h, err
		}
		key, err := ukiPolicyKey(file)
		if err != nil {
			return h, err
		}
		needed[image{bootchain.Digest(signer), string(key)}] = true
	}
	h, err = s.wipeSigners(ctx, dev, h, func(n bootchain.SignerLock) bool {
		at := slices.IndexFunc(h.SignedLocks, func(l bootchain.SignedLock) bool { return l.Slot == n.Slot })
		if at < 0 {
			return true // noted, never added
		}
		key := h.SignedLocks[at].Key
		return !needed[image{n.Signer, string(key)}] && (n.PCR7 != now || !bytes.Equal(key, running))
	})
	if err != nil || slices.ContainsFunc(h.Signers, func(n bootchain.SignerLock) bool { return n.PCR7 != now }) {
		return h, err
	}
	for _, id := range h.SignerTokens {
		if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(id), dev); err != nil {
			return h, err
		}
	}
	return s.header(ctx, dev)
}

// wipeSigners wipes the locks noted by signer that drop says no start will
// open, then their notes, and gives the header after.
func (s diskSeal) wipeSigners(ctx context.Context, dev string, h bootchain.Header, drop func(bootchain.SignerLock) bool) (bootchain.Header, error) {
	changed := false
	for i, n := range h.Signers {
		if !drop(n) {
			continue
		}
		if signedSlot(h, n.Slot) {
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(n.Slot), dev); err != nil {
				return h, err
			}
			log.Printf("TPM lock of root: the lock of a UKI no longer there wiped")
		}
		if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(h.SignerTokens[i]), dev); err != nil {
			return h, err
		}
		changed = true
	}
	if !changed {
		return h, nil
	}
	return s.header(ctx, dev)
}

// pemPublicKey is a public key in DER as systemd-cryptenroll reads it.
func pemPublicKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
