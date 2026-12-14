package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/osixia/atoll/agent/internal/bootchain"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The lock of root and data by the TPM on our ISO (ARCHITECTURE.md 6.0.1,
// « Premier démarrage : une serrure provisoire »). The installation leaves
// each volume a TPM lock bound to no PCR, enrolls the product's Secure
// Boot keys and restarts. At each start, osixia-atoll-agent looks: Secure
// Boot active under the product's keys alone, it adds to each volume the
// lock bound to PCR 7, then wipes the provisional one; a power cut between
// the two leaves both, and the next start ends the work. Secure Boot
// inactive, or other keys, it adds nothing and the provisional lock stays,
// which it says. Bound, root keeps in a token what PCR 7 measures (the
// digests of PK, KEK, db and dbx, bootchain): the installation key reads
// it to repair a computer whose firmware lost the keys, without any secret
// (ARCHITECTURE.md 6.0.1, « Récupération »).

// The volumes opened at start: root by systemd's discovery in the
// initramfs, data by the crypttab the installation wrote.
var sealedVolumes = []string{"root", "osixia-atoll-data"}

const (
	efiGlobal  = bootchain.EFIGlobal
	efiImageDB = bootchain.EFIImageDB
	sealPCR    = bootchain.SealPCR
)

// diskSeal is what the sealing reads and runs, apart for the tests.
type diskSeal struct {
	efivars  string // /sys/firmware/efi/efivars
	enroll   string // the tree's enrollment files (system-builder)
	mapper   string // /dev/mapper
	sysBlock string // /sys/block
	mark     string // provisionalMark, none in the tests
	// run runs a command, stdin its input, or none.
	run func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

func newDiskSeal() diskSeal {
	return diskSeal{
		efivars: "/sys/firmware/efi/efivars", enroll: "/usr/lib/osixia-atoll/secureboot",
		mapper: "/dev/mapper", sysBlock: "/sys/block", mark: provisionalMark,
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
// stayed provisional (withProvisionalLock): in its runtime directory, made
// by systemd before the sealing, written by root alone.
const provisionalMark = "/run/osixia-atoll/provisional-lock"

// sealDisks seals each encrypted volume to PCR 7 when the chain allows it;
// nothing on a computer whose volumes are not encrypted. A lock left
// provisional is marked for the start window, the mark removed otherwise.
func sealDisks(ctx context.Context, s diskSeal) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	productKeys, why := s.productKeysOnly()
	provisional := false
	for _, name := range sealedVolumes {
		dev, err := s.backing(name)
		if err != nil {
			continue // not encrypted, or not opened
		}
		left, err := s.seal(ctx, name, dev, productKeys, why)
		if err != nil {
			log.Printf("TPM lock of %s: %v", name, err)
		}
		provisional = provisional || left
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
	if len(h.Provisional) != 0 {
		if !h.Sealed {
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-tpm2-device=auto",
				"--tpm2-device=auto", "--tpm2-pcrs="+strconv.Itoa(sealPCR), dev); err != nil {
				return true, err
			}
			log.Printf("TPM lock of %s: bound to Secure Boot (PCR %d)", name, sealPCR)
		}
		for _, slot := range h.Provisional {
			if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(slot), dev); err != nil {
				return true, err
			}
		}
		log.Printf("TPM lock of %s: provisional lock wiped", name)
		if h, err = s.header(ctx, dev); err != nil {
			return false, err
		}
	}
	if name == sealedVolumes[0] && h.Sealed {
		return false, s.keepChain(ctx, dev, h)
	}
	return false, nil
}

// withProvisionalLock tells, on our ISO, in every response, the lock of
// root and data left provisional at this start (sealDisks): the start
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
