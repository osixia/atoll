package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/agent/internal/efivar"
)

// The strengthened chain (ARCHITECTURE.md 6.0.1): root and data in LUKS2;
// root with a provisional lock sealed in the TPM with no PCR and with the
// key of root (rootKey), data with a random key kept in root (dataKey),
// never a TPM lock; the product's Secure Boot keys enrolled in a firmware
// in Setup mode, then a restart on the disk (bootentry.go). At the first
// start, osixia-atoll-agent clears the TPM, which kills the provisional
// lock and every copy of it, and binds root to the start by the key of
// root (its diskseal.go). Without a TPM2 or a firmware in Setup mode, the
// same system in clear, said before beginning.

// Where the chain is read, apart for the tests.
type chainPaths struct {
	efivars string // /sys/firmware/efi/efivars
	tpm     string // /sys/class/tpm
	enroll  string // the tree's enrollment files (system-builder)
}

var systemChain = chainPaths{
	efivars: "/sys/firmware/efi/efivars",
	tpm:     "/sys/class/tpm",
	enroll:  "/usr/lib/osixia-atoll/secureboot",
}

const efiGlobal = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// enrollments are the variables written, in this order: PK last, since
// writing it leaves Setup mode.
var enrollments = []struct{ name, guid string }{
	{"db", "d719b2cb-3d3a-4596-a3bc-dad00e67656f"},
	{"KEK", efiGlobal},
	{"PK", efiGlobal},
}

// Why a computer cannot have the strengthened chain.
const (
	weakerTPM   = "no TPM 2.0"
	weakerSetup = "the firmware is not in Setup mode"
	weakerKeys  = "no Secure Boot keys in this system"
)

// strong tells whether this computer can have the strengthened chain, and
// otherwise why not, in words for the installation's journal.
func (c chainPaths) strong() (bool, string) {
	major, err := os.ReadFile(filepath.Join(c.tpm, "tpm0/tpm_version_major"))
	if err != nil || strings.TrimSpace(string(major)) != "2" {
		return false, weakerTPM
	}
	mode, err := os.ReadFile(filepath.Join(c.efivars, "SetupMode-"+efiGlobal))
	if err != nil || len(mode) != 5 || mode[4] != 1 {
		return false, weakerSetup
	}
	for _, e := range enrollments {
		if _, err := os.Stat(filepath.Join(c.enroll, e.name+".auth")); err != nil {
			return false, weakerKeys
		}
	}
	return true, ""
}

// versionDB is the write of db of this version, which an installation
// enrolls; a repair may take one before (repair.go).
func (c chainPaths) versionDB() string { return filepath.Join(c.enroll, "db.auth") }

// enrollKeys writes db, from the file db, KEK then PK, each in one write of
// its attributes and its signed payload, as the firmware takes it in Setup
// mode.
func (c chainPaths) enrollKeys(db string) error {
	for _, e := range enrollments {
		file := filepath.Join(c.enroll, e.name+".auth")
		if e.name == "db" {
			file = db
		}
		payload, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		// Non-volatile, boot and runtime access, time-based authenticated.
		if err := efivar.Write(filepath.Join(c.efivars, e.name+"-"+e.guid), 0x27, payload); err != nil {
			return fmt.Errorf("Secure Boot %s: %w", e.name, err)
		}
	}
	mode, err := os.ReadFile(filepath.Join(c.efivars, "SetupMode-"+efiGlobal))
	if err != nil || len(mode) != 5 || mode[4] != 0 {
		return errors.New("Secure Boot keys written, but the firmware stays in Setup mode")
	}
	return nil
}

// startKey draws the volumes' first key, 32 random bytes, in a file of the
// installation's memory, given to systemd-repart; nobody sees it, and it is
// wiped from the volumes at the end (killStartKey).
func startKey(dir string) (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	file := filepath.Join(dir, "start-key")
	if err := os.WriteFile(file, key, 0o600); err != nil {
		return "", err
	}
	return file, nil
}

// killStartKey wipes the key slot of the start key, the first one, made by
// systemd-repart: root's provisional lock and key, or data's key, stay.
func killStartKey(ctx context.Context, node string) error {
	return runCmd(ctx, "cryptsetup", "luksKillSlot", "--batch-mode", node, "0")
}

// provisionalLock seals in the TPM, bound to no PCR, a lock of root,
// until the first start clears the TPM (osixia-atoll-agent, diskseal.go).
// Without the public key systemd would take by default in /run/systemd,
// left there by a UKI that has one: that start looks for a lock without.
func provisionalLock(ctx context.Context, node, keyFile string) error {
	return runCmd(ctx, "systemd-cryptenroll", "--unlock-key-file="+keyFile, "--tpm2-device=auto", "--tpm2-pcrs=", "--tpm2-public-key=", node)
}

// dataKey draws the key of data and writes it in the /etc of the
// deployment, in root (dataKeyFile): the crypttab opens data by it, after
// the initramfs, the TPM opening root alone (ARCHITECTURE.md 6.0.1,
// « Liaison au TPM »).
func dataKey(etc string) (string, error) {
	return keyFile(etc, dataKeyFile)
}

// rootKey draws the key of root and writes it in the /etc of the
// deployment, in root itself (rootKeyFile): it never opens root at a
// start, osixia-atoll-agent adds and wipes the TPM locks of root by it
// from the system in its course (ARCHITECTURE.md 6.0.1, « Liaison au
// TPM »).
func rootKey(etc string) (string, error) {
	return keyFile(etc, rootKeyFile)
}

// rootKeyFile is the key of root, in root (osixia-atoll-agent,
// root_lock.go).
const rootKeyFile = "/etc/cryptsetup-keys.d/osixia-atoll-root.key"

// keyFile draws 32 random bytes and writes them at path, under the /etc
// of the deployment, readable by root alone, in a folder for root alone.
func keyFile(etc, path string) (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	file := filepath.Join(etc, strings.TrimPrefix(path, "/etc/"))
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(filepath.Dir(file), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", err
	}
	_, err = f.Write(key)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	return file, nil
}

// enrollKeyFile adds the key in file to the header of node, by the start
// key: a key slot of its own, by PBKDF2 at its lowest, since the key is
// random. The start key wiped at the end, it stays with the provisional
// lock for root, alone for data.
func enrollKeyFile(ctx context.Context, node, startKeyFile, file string) error {
	return runCmd(ctx, "cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000",
		"--key-file="+startKeyFile, node, file)
}

// openVolume opens an encrypted partition under name, by the key file, for
// the installation; close closes it.
func openVolume(ctx context.Context, node, name, keyFile string) (dev string, close func(), err error) {
	if err := runCmd(ctx, "cryptsetup", "open", "--type=luks2", "--key-file="+keyFile, "--disable-external-tokens", node, name); err != nil {
		return "", nil, err
	}
	return "/dev/mapper/" + name, func() {
		_ = runCmd(context.WithoutCancel(ctx), "cryptsetup", "close", name)
	}, nil
}

// wipeFile overwrites a key file before removing it; the installation's
// memory is lost at power off anyway.
func wipeFile(path string) {
	if st, err := os.Stat(path); err == nil {
		_ = os.WriteFile(path, bytes.Repeat([]byte{0}, int(st.Size())), 0o600)
	}
	_ = os.Remove(path)
}
