package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// The strengthened chain (ARCHITECTURE.md 6.0.1): root and data in LUKS2;
// root with a provisional lock sealed in the TPM with no PCR, data with a
// random key kept in root (dataKey), never a TPM lock; the product's
// Secure Boot keys enrolled in a firmware in Setup mode. At the first
// start, osixia-atoll-agent wipes the provisional lock, renews the volume
// keys drawn here and the key of data, and binds root to the start (its
// diskseal.go and disk_key.go). Without a TPM2 or a firmware in Setup
// mode, the same system in clear, said before beginning.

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

// strong tells whether this computer can have the strengthened chain, and
// otherwise why not, in words for the installation's journal.
func (c chainPaths) strong() (bool, string) {
	major, err := os.ReadFile(filepath.Join(c.tpm, "tpm0/tpm_version_major"))
	if err != nil || strings.TrimSpace(string(major)) != "2" {
		return false, "no TPM 2.0"
	}
	mode, err := os.ReadFile(filepath.Join(c.efivars, "SetupMode-"+efiGlobal))
	if err != nil || len(mode) != 5 || mode[4] != 1 {
		return false, "the firmware is not in Setup mode"
	}
	for _, e := range enrollments {
		if _, err := os.Stat(filepath.Join(c.enroll, e.name+".auth")); err != nil {
			return false, "no Secure Boot keys in this system"
		}
	}
	return true, ""
}

// enroll writes db, KEK then PK, each in one write of its attributes and
// its signed payload, as the firmware takes it in Setup mode.
func (c chainPaths) enrollKeys() error {
	for _, e := range enrollments {
		payload, err := os.ReadFile(filepath.Join(c.enroll, e.name+".auth"))
		if err != nil {
			return err
		}
		// Non-volatile, boot and runtime access, time-based authenticated.
		value := append([]byte{0x27, 0, 0, 0}, payload...)
		if err := writeEFIVar(filepath.Join(c.efivars, e.name+"-"+e.guid), value); err != nil {
			return fmt.Errorf("Secure Boot %s: %w", e.name, err)
		}
	}
	mode, err := os.ReadFile(filepath.Join(c.efivars, "SetupMode-"+efiGlobal))
	if err != nil || len(mode) != 5 || mode[4] != 0 {
		return errors.New("Secure Boot keys written, but the firmware stays in Setup mode")
	}
	return nil
}

// writeEFIVar writes a variable of efivarfs, whose existing files are
// immutable: the flag cleared first.
func writeEFIVar(path string, value []byte) error {
	if f, err := os.Open(path); err == nil {
		var err error
		if flags, gerr := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS); gerr == nil && flags&fsImmutable != 0 {
			err = unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, int(flags&^fsImmutable))
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, err := f.Write(value)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != len(value) {
		err = errors.New("short write")
	}
	return err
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
// systemd-repart: root's provisional lock, or data's key, stays alone.
func killStartKey(ctx context.Context, node string) error {
	return runCmd(ctx, "cryptsetup", "luksKillSlot", "--batch-mode", node, "0")
}

// provisionalLock seals in the TPM, bound to no PCR, a lock of root,
// until the first start wipes it and renews the volume key it opens.
func provisionalLock(ctx context.Context, node, keyFile string) error {
	return runCmd(ctx, "systemd-cryptenroll", "--unlock-key-file="+keyFile, "--tpm2-device=auto", "--tpm2-pcrs=", node)
}

// dataKey draws the key of data, 32 random bytes, and writes it in the
// /etc of the deployment, in root (dataKeyFile), readable by root alone:
// the crypttab opens data by it, after the initramfs, the TPM opening root
// alone (ARCHITECTURE.md 6.0.1, « Liaison au TPM »).
func dataKey(etc string) (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	file := filepath.Join(etc, strings.TrimPrefix(dataKeyFile, "/etc/"))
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

// enrollDataKey adds the key of data to its header, by the start key: a
// key slot of its own, by PBKDF2 at its lowest, since the key is random
// and opens at each start. The start key wiped at the end, it stays alone.
func enrollDataKey(ctx context.Context, node, keyFile, dataKeyFile string) error {
	return runCmd(ctx, "cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000",
		"--key-file="+keyFile, node, dataKeyFile)
}

// noteStartKey notes in the header of data the digest of the volume key
// drawn here, for the first start to renew it with the key of data
// (disk_key.go of osixia-atoll-agent): root, which keeps that key, opens
// from any start until then by its provisional lock.
func noteStartKey(ctx context.Context, node string) error {
	meta, err := outputBounded(ctx, bootchain.MaxHeader, "cryptsetup", "luksDump", "--dump-json-metadata", node)
	if err != nil {
		return err
	}
	h, err := bootchain.ParseHeader(meta)
	if err != nil {
		return err
	}
	if len(h.Digests) != 1 {
		return fmt.Errorf("%d volume keys", len(h.Digests))
	}
	cmd := exec.CommandContext(ctx, "cryptsetup", "token", "import", "--json-file", "-", node)
	cmd.Stdin = bytes.NewReader(bootchain.StartKeyJSON(h.Digests[0]))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cryptsetup token import: %w", err)
	}
	return nil
}

// openVolume opens an encrypted partition under name, by the key file, for
// the installation; close closes it.
func openVolume(ctx context.Context, node, name, keyFile string) (dev string, close func(), err error) {
	if err := runCmd(ctx, "cryptsetup", "open", "--type=luks2", "--key-file="+keyFile, node, name); err != nil {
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

// fsImmutable is the inode flag FS_IMMUTABLE_FL.
const fsImmutable = 0x10
