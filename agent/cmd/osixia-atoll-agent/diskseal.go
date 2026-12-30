package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"

	"github.com/osixia/atoll/agent/internal/bootchain"
	"github.com/osixia/atoll/agent/internal/tpmclear"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The lock of root by the TPM on our ISO (ARCHITECTURE.md 6.0.1,
// « Premier démarrage : une serrure provisoire, puis la remise à zéro du
// TPM »). The installation leaves root a TPM lock bound to no PCR and the
// key of root (rootKeyFile), enrolls the product's Secure Boot keys and
// restarts. At the first start, Secure Boot active or not, before anything
// else writes in the TPM, osixia-atoll-agent checks that the key of root
// opens root and that the public key of the PCR 11 policy reads, clears
// the TPM (TPM2_Clear by the lockout hierarchy), which kills the
// provisional lock and every copy of the header that carries it, then by
// the key of root seals the lock bound to PCR 7 and to the signed policy
// of PCR 11 when Secure Boot is active under the product's keys alone,
// otherwise a new provisional lock with a note in the header that the
// clear is done (bootchain.ClearedLock); then it wipes the old
// provisional lock, and forbids the system to clear the TPM again
// (TPM2_ClearControl). The signed lock or the note says the clear is
// done: the TPM is never cleared again. Secure Boot active later, the
// signed lock is sealed by the key of root, then the new provisional lock
// and the note go, without a clear. A power cut before the clear changes
// nothing; between the clear and the new lock, root is lost (an accepted
// risk); after, the next start ends the work. Bound, the TPM gives the
// key of root to a signed UKI in its initramfs alone, never to the system
// once started nor to another root; root keeps in a token what PCR 7
// measures (the digests of PK, KEK, db and dbx, bootchain): the
// installation key reads it to repair a computer whose firmware lost the
// keys, without any secret (ARCHITECTURE.md 6.0.1, « Récupération »). data
// has no TPM lock: the crypttab opens it after the initramfs by its key
// kept in root.

// The volumes sealed to the TPM: root, opened by systemd's discovery in
// the initramfs.
var sealedVolumes = []string{"root"}

const (
	efiGlobal  = bootchain.EFIGlobal
	efiImageDB = bootchain.EFIImageDB
	sealPCR    = bootchain.SealPCR
	policyPCR  = bootchain.PolicyPCR
	// pcrPublicName is the public key of the PCR 11 policy in the enroll
	// directory (system-builder, pcrpolicy.go).
	pcrPublicName = "tpm2-pcr-public-key.pem"
)

// clearTPM is what the first start asks of the TPM (tpmclear).
type clearTPM interface {
	// Forbidden tells whether the TPM refuses its clear.
	Forbidden() (bool, error)
	// LockoutHeld tells whether its lockout has an authorization, which
	// Clear and Forbid do not send.
	LockoutHeld() (bool, error)
	// Clear clears it, by the lockout hierarchy.
	Clear() error
	// Forbid forbids its clear until the firmware allows it again.
	Forbid() error
}

// tpmDevice is the TPM of the computer, opened at each use.
type tpmDevice string

func (d tpmDevice) do(f func(transport.TPM) error) error {
	t, err := linuxtpm.Open(string(d))
	if err != nil {
		return err
	}
	defer t.Close()
	return f(t)
}

func (d tpmDevice) Forbidden() (forbidden bool, err error) {
	err = d.do(func(t transport.TPM) error {
		forbidden, err = tpmclear.Forbidden(t)
		return err
	})
	return forbidden, err
}

func (d tpmDevice) LockoutHeld() (held bool, err error) {
	err = d.do(func(t transport.TPM) error {
		held, err = tpmclear.LockoutHeld(t)
		return err
	})
	return held, err
}

func (d tpmDevice) Clear() error  { return d.do(tpmclear.Clear) }
func (d tpmDevice) Forbid() error { return d.do(tpmclear.Forbid) }

// diskSeal is what the sealing reads and runs, apart for the tests.
type diskSeal struct {
	efivars  string // /sys/firmware/efi/efivars
	enroll   string // the tree's enrollment files (system-builder)
	mapper   string // /dev/mapper
	sysBlock string // /sys/block
	mark     string // provisionalMark, none in the tests
	ready    string // tpmReadyMark, none in the tests
	// locks: the key of root and what its locks follow (root_lock.go).
	locks rootLocks
	// tpm: the TPM the first start clears; none in the tests of what
	// follows it.
	tpm clearTPM
	// run runs a command, stdin its input, or none.
	run func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

func newDiskSeal() diskSeal {
	return diskSeal{
		efivars: "/sys/firmware/efi/efivars", enroll: "/usr/lib/osixia-atoll/secureboot",
		mapper: "/dev/mapper", sysBlock: "/sys/block", mark: provisionalMark, ready: tpmReadyMark, locks: newRootLocks(),
		tpm: tpmDevice("/dev/tpmrm0"),
		run: func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
			var stderr bytes.Buffer
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stderr = &stderr
			if stdin != nil {
				cmd.Stdin = bytes.NewReader(stdin)
			}
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
			}
			return out, nil
		},
	}
}

// provisionalMark tells osixia-atoll-agent, at each start, that a lock
// stayed provisional (withProvisionalLock), and why: empty for Secure
// Boot, markFailed for a failure. In its runtime directory, made at the
// start of the computer before the sealing (osixia-atoll.tmpfiles),
// written by root alone.
const provisionalMark = "/run/osixia-atoll/provisional-lock"

// markFailed is the content of provisionalMark when the first start
// failed.
const markFailed = "failed"

// tpmReadyMark tells osixia-atoll-agent that the first start is over, or
// had nothing to do: it may write in the TPM (tpm_held.go). Removed
// before the sealing, written after it once no volume waits for its first
// start, so that a sealing that fails, or never ends, leaves the TPM
// untouched. In the same directory as provisionalMark.
const tpmReadyMark = "/run/osixia-atoll/tpm-ready"

// sealDisks seals each encrypted volume to the start; nothing on a
// computer whose volumes are not encrypted. A lock left provisional is
// marked for the start window, with the failure if there is one; the mark
// removed otherwise. The TPM is marked ready once the first start is over.
func sealDisks(ctx context.Context, s diskSeal) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if s.ready != "" {
		if err := os.Remove(s.ready); err != nil && !os.IsNotExist(err) {
			log.Printf("TPM lock: mark of the TPM ready: %v", err)
		}
	}
	productKeys, why := s.productKeysOnly()
	provisional, failed, pending := false, false, false
	for _, name := range sealedVolumes {
		dev, err := s.backing(name)
		if err != nil {
			continue // not encrypted, or not opened
		}
		left, waits, err := s.seal(ctx, name, dev, productKeys, why)
		if err != nil {
			log.Printf("TPM lock of %s: %v", name, err)
			failed = failed || left
		}
		provisional = provisional || left
		pending = pending || waits
	}
	if s.ready != "" {
		if pending {
			log.Printf("TPM lock: first start not over, nothing else written in the TPM until it is")
		} else if err := os.WriteFile(s.ready, nil, 0o644); err != nil {
			log.Printf("TPM lock: mark of the TPM ready: %v", err)
		}
	}
	if s.mark == "" {
		return
	}
	if provisional {
		content := ""
		if failed {
			content = markFailed
		}
		if err := os.WriteFile(s.mark, []byte(content), 0o644); err != nil {
			log.Printf("TPM lock: mark of the provisional lock: %v", err)
		}
	} else if err := os.Remove(s.mark); err != nil && !os.IsNotExist(err) {
		log.Printf("TPM lock: mark of the provisional lock: %v", err)
	}
}

// seal binds the volume name, on dev, to the start; left tells a
// provisional lock still there, pending a first start not over: neither
// the signed lock nor the note of the clear in the header, or a header
// not read, which may be so unless the TPM refuses its clear.
func (s diskSeal) seal(ctx context.Context, name, dev string, productKeys bool, why string) (left, pending bool, err error) {
	h, err := s.lockStart(ctx, dev, productKeys)
	cleared := h.Signed || h.Cleared != nil
	if err != nil {
		// No lock of ours ends lockStart without an error: none read with
		// one is a header not read.
		unknown := !cleared && len(h.Provisional) == 0
		if unknown && s.clearForbiddenUnread(name) {
			return true, false, err
		}
		return len(h.Provisional) != 0 || unknown, !cleared, err
	}
	if len(h.Provisional) != 0 {
		log.Printf("TPM lock of %s: provisional, not bound to the start (%s)", name, why)
		return true, !cleared, nil
	}
	if !h.Signed {
		return false, false, nil
	}
	if h, err = s.settleRootLocks(ctx, dev, h); err != nil {
		log.Printf("TPM lock of %s: %v", name, err)
	}
	return false, false, s.keepChain(ctx, dev, h)
}

// lockStart does, in turn, what is left of the first start and of the
// binding to Secure Boot, under the lock of the locks of root, and gives
// the header as it is then (ARCHITECTURE.md 6.0.1, « Premier
// démarrage »).
func (s diskSeal) lockStart(ctx context.Context, dev string, productKeys bool) (bootchain.Header, error) {
	unlock, err := s.lockRoot()
	if err != nil {
		return bootchain.Header{}, err
	}
	defer unlock()
	h, err := s.header(ctx, dev)
	if err != nil {
		return h, err
	}
	cleared := h.Signed || h.Cleared != nil
	if !cleared {
		if len(h.Provisional) == 0 {
			return h, nil // no lock of ours
		}
		if h, err = s.firstStart(ctx, dev, h, productKeys); err != nil {
			return h, err
		}
	} else if !h.Signed && productKeys {
		// Secure Boot active since the first start: the signed lock, by
		// the key of root, without a clear.
		key, err := s.pcrPublicKey()
		if err != nil {
			return h, err
		}
		if err := s.enrollByRootKey(ctx, dev, "--tpm2-pcrs="+strconv.Itoa(sealPCR), "--tpm2-public-key="+key, "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR)); err != nil {
			return h, err
		}
		log.Printf("TPM lock of root: Secure Boot active, bound to it (PCR %d) and to the signed UKI in its initramfs (PCR %d)", sealPCR, policyPCR)
		if h, err = s.header(ctx, dev); err != nil {
			return h, err
		}
	}
	if h, err = s.wipeProvisional(ctx, dev, h); err != nil {
		return h, err
	}
	return h, s.forbidClear()
}

// firstStart clears the TPM and seals root again by its key, the clear
// never done twice: the signed lock, or the note, is in the header before
// anything else writes in the TPM. Before the clear, a failure changes
// nothing.
func (s diskSeal) firstStart(ctx context.Context, dev string, h bootchain.Header, productKeys bool) (bootchain.Header, error) {
	if s.tpm == nil {
		return h, errors.New("no TPM")
	}
	if _, err := s.keySlot(ctx, dev, s.locks.key); err != nil {
		return h, fmt.Errorf("key of root: %w", err)
	}
	key, err := s.pcrPublicKey()
	if err != nil {
		return h, err
	}
	// A lockout with an authorization refuses the clear, and a try would
	// cost its recovery time: not tried.
	if held, err := s.tpm.LockoutHeld(); err != nil || held {
		return h, fmt.Errorf("TPM not cleared: its lockout has an authorization (%v)", err)
	}
	if err := s.tpm.Clear(); err != nil {
		return h, fmt.Errorf("TPM not cleared: %w", err)
	}
	log.Printf("TPM lock of root: TPM cleared, the provisional lock of the installation opens no more")
	before := h.Provisional
	if productKeys {
		if err := s.enrollByRootKey(ctx, dev, "--tpm2-pcrs="+strconv.Itoa(sealPCR), "--tpm2-public-key="+key, "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR)); err != nil {
			return h, err
		}
		log.Printf("TPM lock of root: bound to Secure Boot (PCR %d) and to the signed UKI in its initramfs (PCR %d)", sealPCR, policyPCR)
		return s.header(ctx, dev)
	}
	// Without the public key of the PCR 11 policy, which systemd otherwise
	// takes from /run/systemd, where systemd-stub's is copied: the lock
	// would not be known as provisional, and each start clear the TPM.
	if err := s.markDead(ctx, dev); err != nil {
		return h, err
	}
	if err := s.enrollByRootKey(ctx, dev, "--tpm2-pcrs=", "--tpm2-public-key="); err != nil {
		return h, err
	}
	if h, err = s.header(ctx, dev); err != nil {
		return h, err
	}
	added := -1
	for _, slot := range h.Provisional {
		if !slices.Contains(before, slot) {
			if added >= 0 {
				return h, errors.New("several provisional locks added")
			}
			added = slot
		}
	}
	if added < 0 {
		return h, errors.New("no provisional lock added")
	}
	if _, err := s.run(ctx, bootchain.ClearedJSON(bootchain.ClearedLock{Slot: added}), "cryptsetup", "token", "import", "--json-file", "-", dev); err != nil {
		return h, err
	}
	log.Printf("TPM lock of root: a new provisional lock, Secure Boot not active under the product's keys alone")
	return s.header(ctx, dev)
}

// enrollByRootKey adds to root, by its key, a TPM lock bound as args say.
func (s diskSeal) enrollByRootKey(ctx context.Context, dev string, args ...string) error {
	args = append([]string{"--unlock-key-file=" + s.locks.key, "--tpm2-device=auto"}, args...)
	_, err := s.run(ctx, nil, "systemd-cryptenroll", append(args, dev)...)
	return err
}

// wipeProvisional, the TPM cleared, wipes the provisional locks sealed
// before the clear, which open nothing, and, root bound to Secure Boot,
// the provisional lock sealed after the clear and its note. Wiped after
// the lock that takes their place: a power cut leaves both.
func (s diskSeal) wipeProvisional(ctx context.Context, dev string, h bootchain.Header) (bootchain.Header, error) {
	if !h.Signed && h.Cleared == nil {
		return h, nil
	}
	keep := -1
	if !h.Signed {
		keep = h.Cleared.Slot
		if !slices.Contains(h.Provisional, keep) {
			return h, fmt.Errorf("the provisional lock of the note (key slot %d) is missing", keep)
		}
	}
	changed := false
	for _, slot := range h.Provisional {
		if slot == keep {
			continue
		}
		if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(slot), dev); err != nil {
			return h, err
		}
		changed = true
	}
	if h.Signed {
		for _, id := range h.ClearedTokens {
			if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(id), dev); err != nil {
				return h, err
			}
			changed = true
		}
	}
	if !changed {
		return h, nil
	}
	log.Printf("TPM lock of root: provisional lock wiped")
	return s.header(ctx, dev)
}

// forbidClear forbids the system to clear the TPM again, when it does
// not already. Once the lockout has an authorization, the administrator
// code's, the ban is osixia-atoll-agent's, which sets it with the
// authorization (tpm_lockout.go): a try without would cost the recovery
// time of the lockout.
func (s diskSeal) forbidClear() error {
	if s.tpm == nil {
		return nil
	}
	forbidden, err := s.tpm.Forbidden()
	if err != nil || forbidden {
		return err
	}
	if held, err := s.tpm.LockoutHeld(); err != nil || held {
		if held {
			log.Printf("TPM lock of root: clear of the TPM left to the authorization of its lockout")
		}
		return err
	}
	if err := s.tpm.Forbid(); err != nil {
		return fmt.Errorf("clear of the TPM not forbidden: %w", err)
	}
	log.Printf("TPM lock of root: clear of the TPM forbidden to the system")
	return nil
}

// clearForbiddenUnread tells, the header of the volume name not read,
// whether the TPM already refuses its clear: forbidden only once the
// first start is over, here by forbidClear, or by osixia-atoll-agent
// with the authorization of the lockout, given once the TPM is free
// (tpmLockout.forbidClear), and refused by the installation
// (checkFreshTPM), it proves the first start over. Not read, it proves
// nothing.
func (s diskSeal) clearForbiddenUnread(name string) bool {
	if s.tpm == nil {
		return false
	}
	forbidden, err := s.tpm.Forbidden()
	if err != nil {
		log.Printf("TPM lock of %s: header not read, ban of the clear not read: %v", name, err)
		return false
	}
	if forbidden {
		log.Printf("TPM lock of %s: header not read, but the clear of the TPM is forbidden: first start over", name)
	}
	return forbidden
}

// pcrPublicKey is the public key of the PCR 11 policy that the tree, signed
// with the UKIs it came with, gives: checked to be one PEM public key
// before the TPM is cleared and systemd-cryptenroll binds root to it.
func (s diskSeal) pcrPublicKey() (string, error) {
	path := filepath.Join(s.enroll, pcrPublicName)
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("public key of the PCR 11 policy: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("public key of the PCR 11 policy: not a file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	if err != nil {
		return "", err
	}
	block, rest := pem.Decode(b)
	if len(b) > 16<<10 || block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return "", fmt.Errorf("public key of the PCR 11 policy: not one PEM public key")
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return "", fmt.Errorf("public key of the PCR 11 policy: %w", err)
	}
	return path, nil
}

// withProvisionalLock tells, on our ISO, in every response, the lock of
// root left provisional at this start, and whether for a failure
// (sealDisks): the start window says it (ARCHITECTURE.md 6.0.1).
func withProvisionalLock(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, mark string) func(context.Context, *agentv1.Request) *agentv1.Response {
	if !iso {
		return call
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil {
			b, err := readBounded(mark, 64)
			response.ProvisionalLock = err == nil
			response.FirstStartFailed = err == nil && string(b) == markFailed
			response.Error = heldError(response.Error)
		}
		return response
	}
}

// keepChain writes in root the token of the keys PCR 7 measures now, the
// ones its lock opened with, when it does not have them: the new one
// first, then the old ones, so that a power cut leaves one.
func (s diskSeal) keepChain(ctx context.Context, dev string, h bootchain.Header) error {
	keys, err := bootchain.Read(s.efivars)
	if err != nil {
		return err
	}
	if h.Chain != nil && *h.Chain == keys {
		return nil
	}
	if _, err := s.run(ctx, bootchain.TokenJSON(keys), "cryptsetup", "token", "import", "--json-file", "-", dev); err != nil {
		return err
	}
	for _, id := range h.ChainTokens {
		if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(id), dev); err != nil {
			return err
		}
	}
	log.Printf("TPM lock of root: Secure Boot keys and dbx noted for a repair")
	return nil
}

// backing is the encrypted partition under the opened volume name: the
// one device under its device mapper, never found by a label a plugged
// disk could carry.
func (s diskSeal) backing(name string) (string, error) {
	dev, _, err := s.under(name)
	return dev, err
}

// under is backing, and whether the volume is opened over an integrity
// device (authenticated_disk.go), its partition under that one.
func (s diskSeal) under(name string) (dev string, integrity bool, err error) {
	target, err := filepath.EvalSymlinks(filepath.Join(s.mapper, name))
	if err != nil {
		return "", false, err
	}
	below, err := s.slave(name, filepath.Base(target))
	if err != nil {
		return "", false, err
	}
	if !strings.HasPrefix(below, "dm-") {
		return "/dev/" + below, false, nil
	}
	mapped, err := os.ReadFile(filepath.Join(s.sysBlock, below, "dm/name"))
	if err != nil {
		return "", false, err
	}
	if strings.TrimSpace(string(mapped)) != integrityName(name) {
		return "", false, fmt.Errorf("%s: over another volume", name)
	}
	if below, err = s.slave(name, below); err != nil {
		return "", false, err
	}
	if strings.HasPrefix(below, "dm-") {
		return "", false, fmt.Errorf("%s: over another volume", name)
	}
	return "/dev/" + below, true, nil
}

// slave is the one device under block, of the volume name.
func (s diskSeal) slave(name, block string) (string, error) {
	slaves, err := os.ReadDir(filepath.Join(s.sysBlock, block, "slaves"))
	if err != nil {
		return "", err
	}
	if len(slaves) != 1 {
		return "", fmt.Errorf("%s: %d devices under it", name, len(slaves))
	}
	return slaves[0].Name(), nil
}

// markDead has systemd-cryptenroll add a provisional lock beside those the
// clear of the TPM made useless, which it otherwise takes for the same
// (bootchain.DeadTokens). They stay to be wiped once it is there.
func (s diskSeal) markDead(ctx context.Context, dev string) error {
	out, err := s.run(ctx, nil, "cryptsetup", "luksDump", "--dump-json-metadata", dev)
	if err != nil {
		return err
	}
	dead, err := bootchain.DeadTokens(out)
	if err != nil {
		return err
	}
	for id, token := range dead {
		if _, err := s.run(ctx, token, "cryptsetup", "token", "import", "--token-id", strconv.Itoa(id), "--token-replace", "--json-file", "-", dev); err != nil {
			return err
		}
	}
	return nil
}

// header reads the tokens of a LUKS2 header.
func (s diskSeal) header(ctx context.Context, dev string) (bootchain.Header, error) {
	out, err := s.run(ctx, nil, "cryptsetup", "luksDump", "--dump-json-metadata", dev)
	if err != nil {
		return bootchain.Header{}, err
	}
	return bootchain.ParseHeader(out)
}

// productKeysOnly tells whether Secure Boot is active with the product's
// keys alone: PK and KEK each exactly the list the tree enrolls, db one of
// the lists the product has had, or certificates of theirs alone
// (db_update.go); otherwise why not, in words for the journal.
func (s diskSeal) productKeysOnly() (bool, string) {
	if v, err := s.efivar("SecureBoot", efiGlobal); err != nil || !bytes.Equal(v, []byte{1}) {
		return false, "Secure Boot inactive"
	}
	if v, err := s.efivar("SetupMode", efiGlobal); err != nil || !bytes.Equal(v, []byte{0}) {
		return false, "firmware in Setup mode"
	}
	for _, name := range []string{"PK", "KEK"} {
		want, err := enrolledList(filepath.Join(s.enroll, name+".auth"))
		if err != nil {
			return false, fmt.Sprintf("enrollment file of %s: %v", name, err)
		}
		got, err := s.efivar(name, efiGlobal)
		if err != nil || !bytes.Equal(got, want) {
			return false, "other Secure Boot keys (" + name + ")"
		}
	}
	writes, err := bootchain.DBWrites(s.enroll)
	if err != nil {
		return false, fmt.Sprintf("enrollment files of db: %v", err)
	}
	if db, err := s.efivar("db", efiImageDB); err != nil || !productDB(writes, db) {
		return false, "other Secure Boot keys (db)"
	}
	return true, ""
}

// efivar is a variable's value, without its attributes.
func (s diskSeal) efivar(name, guid string) ([]byte, error) {
	return bootchain.Var(s.efivars, name, guid)
}

// enrolledList is the signature list an enrollment file writes.
func enrolledList(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return bootchain.EnrolledList(b)
}
