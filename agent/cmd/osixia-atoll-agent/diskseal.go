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
	"strconv"
	"time"

	"github.com/osixia/atoll/agent/internal/bootchain"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The lock of root by the TPM on our ISO (ARCHITECTURE.md 6.0.1,
// « Premier démarrage : une serrure provisoire, puis une nouvelle clé de
// volume »). The installation leaves root a TPM lock bound to no PCR,
// enrolls the product's Secure Boot keys and restarts. At each start,
// osixia-atoll-agent looks: Secure Boot active under the product's keys
// alone, it notes in root the digest of the key the installation drew,
// adds the lock bound to PCR 7 alone, wipes the provisional one, then has
// the volume key renewed (disk_key.go); a power cut between two steps
// leaves the locks of the one before, and the next start ends the work.
// Renewed, the lock of root is bound to PCR 7 and to the policy of PCR 11
// that each UKI signs for its initramfs (ARCHITECTURE.md 6.0.1, « Liaison
// au TPM »): the TPM gives its key to a signed UKI in its initramfs alone,
// never to the system once started nor to another root. data has no TPM
// lock: the crypttab opens it after the initramfs by its key kept in root
// (dataKeyFile), renewed with its volume key once root's is (disk_key.go).
// Secure Boot inactive, or other keys, it adds nothing and the provisional
// lock stays, which it says. Bound, root keeps in a token what PCR 7
// measures (the digests of PK, KEK, db and dbx, bootchain): the
// installation key reads it to repair a computer whose firmware lost the
// keys, without any secret (ARCHITECTURE.md 6.0.1, « Récupération »).

// The volumes sealed to the TPM: root, opened by systemd's discovery in
// the initramfs.
var sealedVolumes = []string{"root"}

// dataVolume is data, opened by the crypttab the installation wrote, by
// its key in root, dataKeyFile (osixia-atoll-install, disk.go).
const (
	dataVolume  = "osixia-atoll-data"
	dataKeyFile = "/etc/cryptsetup-keys.d/" + dataVolume + ".key"
)

const (
	efiGlobal  = bootchain.EFIGlobal
	efiImageDB = bootchain.EFIImageDB
	sealPCR    = bootchain.SealPCR
	policyPCR  = bootchain.PolicyPCR
	// pcrPublicName is the public key of the PCR 11 policy in the enroll
	// directory (system-builder, pcrpolicy.go).
	pcrPublicName = "tpm2-pcr-public-key.pem"
)

// diskSeal is what the sealing reads and runs, apart for the tests.
type diskSeal struct {
	efivars  string // /sys/firmware/efi/efivars
	enroll   string // the tree's enrollment files (system-builder)
	mapper   string // /dev/mapper
	sysBlock string // /sys/block
	mark     string // provisionalMark, none in the tests
	// keyDir: where the renewal of the volume keys tells how far it is
	// (diskKeyDir, disk_key.go); renewal, the volumes whose key waits for
	// it, filled by seal and checkData; dataKey, the key of data
	// (dataKeyFile).
	keyDir  string
	renewal map[string]bool
	dataKey string
	// failures: the count of the renewals failed in a row
	// (diskKeyFailures, disk_key_failures.go), none in the tests.
	failures string
	// locks: the key of root and what its locks follow (root_lock.go),
	// none in the tests.
	locks rootLocks
	// run runs a command, stdin its input, or none; follow, one whose
	// lines are given as they come (followCommand).
	run    func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	follow func(ctx context.Context, line func([]byte), name string, args ...string) error
}

func newDiskSeal() diskSeal {
	return diskSeal{
		efivars: "/sys/firmware/efi/efivars", enroll: "/usr/lib/osixia-atoll/secureboot",
		mapper: "/dev/mapper", sysBlock: "/sys/block", mark: provisionalMark, keyDir: diskKeyDir, dataKey: dataKeyFile,
		failures: diskKeyFailures, locks: newRootLocks(),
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
		follow: followCommand,
	}
}

// provisionalMark tells osixia-atoll-agent, at each start, that a lock
// stayed provisional (withProvisionalLock): in its runtime directory, made
// by systemd before the sealing, written by root alone.
const provisionalMark = "/run/osixia-atoll/provisional-lock"

// sealDisks seals each encrypted volume to the start when the chain allows it;
// nothing on a computer whose volumes are not encrypted. A lock left
// provisional is marked for the start window, the mark removed otherwise.
func sealDisks(ctx context.Context, s diskSeal) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	productKeys, why := s.productKeysOnly()
	provisional := false
	// blocked: a volume key to renew whose renewal could not be prepared;
	// counted with the renewal's failures when it does not start
	// (disk_key_failures.go), once per start.
	blocked := false
	s.renewal = map[string]bool{}
	for _, name := range sealedVolumes {
		dev, err := s.backing(name)
		if err != nil {
			continue // not encrypted, or not opened
		}
		left, err := s.seal(ctx, name, dev, productKeys, why)
		if err != nil {
			log.Printf("TPM lock of %s: %v", name, err)
			blocked = blocked || errors.Is(err, errRenewalBlocked)
		}
		provisional = provisional || left
	}
	s.checkData(ctx, productKeys && !provisional)
	started := len(s.renewal) != 0 && s.startRenewal(ctx)
	if (blocked || len(s.renewal) != 0) && !started {
		s.countFailure()
	}
	if s.mark == "" {
		return
	}
	if provisional {
		if err := os.WriteFile(s.mark, nil, 0o644); err != nil {
			log.Printf("TPM lock: mark of the provisional lock: %v", err)
		}
	} else if err := os.Remove(s.mark); err != nil && !os.IsNotExist(err) {
		log.Printf("TPM lock: mark of the provisional lock: %v", err)
	}
}

// errRenewalBlocked marks an error of seal that leaves a volume key to
// renew without its renewal.
var errRenewalBlocked = errors.New("volume key not renewed")

// seal binds the volume name, on dev, when the chain allows it; left tells
// its provisional lock still there.
func (s diskSeal) seal(ctx context.Context, name, dev string, productKeys bool, why string) (left bool, err error) {
	h, err := s.header(ctx, dev)
	if err != nil {
		return false, err
	}
	if !productKeys {
		if len(h.Provisional) != 0 {
			log.Printf("TPM lock of %s: provisional, not bound to the start (%s)", name, why)
		}
		return len(h.Provisional) != 0, nil
	}
	signed := name == sealedVolumes[0]
	// The volume key the installation drew is renewed first (disk_key.go):
	// the provisional lock, which opens it from any start, is wiped before,
	// never carried to the new key; the lock bound to PCR 7 alone that
	// takes its place, the system in its course can open, to reencrypt.
	if len(h.Provisional) != 0 {
		if err := s.leaveStartKey(ctx, name, dev, h); err != nil {
			return true, fmt.Errorf("%w: %w", errRenewalBlocked, err)
		}
		if h, err = s.header(ctx, dev); err != nil {
			return false, fmt.Errorf("%w: %w", errRenewalBlocked, err)
		}
	}
	renewing := false
	if len(h.StartKeys) != 0 {
		if renewing = !h.Renewed(); renewing && s.renewal != nil {
			s.renewal[name] = true
		}
		if !renewing {
			if err := s.forgetStartKey(ctx, name, dev, h); err != nil {
				return false, err
			}
		}
	}
	// Renewed, root bound to the signed UKI by its lock bound to PCR 7
	// alone, wiped after: a power cut between the two leaves both.
	if signed && !renewing && len(h.Bare) != 0 {
		// The key of root first, enrolled on the renewed volume key by the
		// lock the system in its course opens (root_lock.go).
		if err := s.ensureRootKey(ctx, dev, h); err != nil {
			return false, err
		}
		if !h.Signed {
			key, err := s.pcrPublicKey()
			if err != nil {
				return false, err
			}
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-tpm2-device=auto", "--tpm2-device=auto",
				"--tpm2-pcrs="+strconv.Itoa(sealPCR), "--tpm2-public-key="+key, "--tpm2-public-key-pcrs="+strconv.Itoa(policyPCR), dev); err != nil {
				return false, err
			}
			log.Printf("TPM lock of %s: bound to Secure Boot (PCR %d) and to the signed UKI in its initramfs (PCR %d)", name, sealPCR, policyPCR)
		}
		for _, slot := range h.Bare {
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(slot), dev); err != nil {
				return false, err
			}
		}
		log.Printf("TPM lock of %s: lock bound to PCR %d alone wiped", name, sealPCR)
		if h, err = s.header(ctx, dev); err != nil {
			return false, err
		}
	}
	if signed && !renewing && h.Signed && len(h.Bare) == 0 {
		if h, err = s.settleRootLocks(ctx, dev, h); err != nil {
			log.Printf("TPM lock of %s: %v", name, err)
		}
	}
	if name == sealedVolumes[0] && h.Sealed {
		return false, s.keepChain(ctx, dev, h)
	}
	return false, nil
}

// pcrPublicKey is the public key of the PCR 11 policy that the tree, signed
// with the UKIs it came with, gives: checked to be one PEM public key
// before systemd-cryptenroll binds root to it, the provisional lock wiped
// after.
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
// root left provisional at this start (sealDisks): the start
// window says it (ARCHITECTURE.md 6.0.1).
func withProvisionalLock(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, mark string) func(context.Context, *agentv1.Request) *agentv1.Response {
	if !iso {
		return call
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil {
			_, err := os.Stat(mark)
			response.ProvisionalLock = err == nil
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
	target, err := filepath.EvalSymlinks(filepath.Join(s.mapper, name))
	if err != nil {
		return "", err
	}
	slaves, err := os.ReadDir(filepath.Join(s.sysBlock, filepath.Base(target), "slaves"))
	if err != nil {
		return "", err
	}
	if len(slaves) != 1 {
		return "", fmt.Errorf("%s: %d devices under it", name, len(slaves))
	}
	return "/dev/" + slaves[0].Name(), nil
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
// keys alone: PK, KEK and db each exactly the list the tree enrolls, and
// otherwise why not, in words for the journal.
func (s diskSeal) productKeysOnly() (bool, string) {
	if v, err := s.efivar("SecureBoot", efiGlobal); err != nil || !bytes.Equal(v, []byte{1}) {
		return false, "Secure Boot inactive"
	}
	if v, err := s.efivar("SetupMode", efiGlobal); err != nil || !bytes.Equal(v, []byte{0}) {
		return false, "firmware in Setup mode"
	}
	for _, v := range [][2]string{{"PK", efiGlobal}, {"KEK", efiGlobal}, {"db", efiImageDB}} {
		want, err := enrolledList(filepath.Join(s.enroll, v[0]+".auth"))
		if err != nil {
			return false, fmt.Sprintf("enrollment file of %s: %v", v[0], err)
		}
		got, err := s.efivar(v[0], v[1])
		if err != nil || !bytes.Equal(got, want) {
			return false, "other Secure Boot keys (" + v[0] + ")"
		}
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
