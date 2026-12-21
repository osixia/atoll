package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// The dbx of a version (ARCHITECTURE.md 6.0.1, « Changement de dbx »,
// section 6.3, « Clés de démarrage »): who signs the UKIs builds it with
// the version, signed by its KEK, in the signed tree (system-builder,
// secureboot.go), absent when the version revokes no UKI. At the first
// confirmed start of the version, osixia-atoll-dbx.service runs
// applyShippedDBX: the list differs from the firmware's, it goes through
// updateDBX, root bound beforehand to the PCR 7 it will give. Refused by
// the agent (start not confirmed, PCR 7 not foreseen, another change
// waiting, no key of root), it is tried again at a following start, never
// sooner. Written, or refused by the firmware, it is noted and not tried
// again: only another list, with a next version, is; the lock added
// before a refused write goes at the next start (settleRootLocks). The
// agent refuses too a list that revokes the UKI this start came from, or
// when that UKI cannot be told or read, the computer going on with the
// dbx it has; one that revokes other UKIs, that of the other slot
// included, is written.

const (
	// dbxFile is the dbx of the version in the enroll directory: the
	// payload of the authenticated write, after its attributes.
	dbxFile = "dbx.auth"
	// maxDBXFile bounds it: a firmware keeps far less.
	maxDBXFile = 64 << 10
	// dbxWrittenFile notes the digest of the last list written or refused
	// by the firmware, and which, for it not to be tried at each start.
	dbxWrittenFile = "/var/lib/osixia-atoll/agent/dbx-written"
	// dbxAttributes: non-volatile, boot and runtime access, time-based
	// authenticated writes.
	dbxAttributes = 0x01 | 0x02 | 0x04 | 0x20
)

// GUIDs as UEFI lays them out: EFI_CERT_TYPE_PKCS7_GUID and
// EFI_CERT_SHA256_GUID.
var (
	efiCertTypePKCS7 = []byte{0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7}
	efiCertSHA256    = []byte{0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28}
)

// dbxUpdate is what applyShippedDBX reads and writes, apart for the tests.
type dbxUpdate struct {
	seal    diskSeal
	boot    string // the EFI partition's UKIs (bootDir)
	written string // dbxWrittenFile
	// confirmed tells whether this start is confirmed (systemd-bless-boot).
	confirmed func(context.Context) (bool, error)
	// write writes dbx, the payload of its authenticated write.
	write func(payload []byte) error
}

func newDBXUpdate() dbxUpdate {
	s := newDiskSeal()
	return dbxUpdate{seal: s, boot: bootDir, written: dbxWrittenFile, confirmed: bootConfirmed,
		write: func(payload []byte) error {
			return writeEFIVariable(filepath.Join(s.efivars, "dbx-"+efiImageDB), dbxAttributes, payload)
		}}
}

// bootConfirmed: systemd-bless-boot says the start good, or clean, a start
// without a count of tries.
func bootConfirmed(ctx context.Context) (bool, error) {
	out, err := exec.CommandContext(ctx, "/usr/lib/systemd/systemd-bless-boot", "status").Output()
	if err != nil {
		return false, fmt.Errorf("boot confirmation: %w", err)
	}
	status := strings.TrimSpace(string(out))
	return status == "good" || status == "clean", nil
}

// applyShippedDBX writes the dbx of the running version when it should:
// nothing without one, without the product's keys alone (the chain not
// strengthened, or an added session), before the start is confirmed, when
// the firmware has it already, or when it was written already.
func applyShippedDBX(ctx context.Context, u dbxUpdate) error {
	payload, list, err := readDBXFile(filepath.Join(u.seal.enroll, dbxFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("dbx of this version: %w", err)
	}
	if ok, why := u.seal.productKeysOnly(); !ok {
		log.Printf("dbx of this version not applied: %s", why)
		return nil
	}
	if ok, err := u.confirmed(ctx); err != nil || !ok {
		if err == nil {
			err = errors.New("start not confirmed")
		}
		return fmt.Errorf("dbx of this version, at a next start: %w", err)
	}
	live, err := u.seal.liveDBX()
	if err != nil {
		return err
	}
	if bytes.Equal(live, list) {
		return nil
	}
	digest := bootchain.Digest(list)
	if b, err := readBounded(u.written, 128); err == nil {
		switch strings.TrimSpace(string(b)) {
		case digest + " " + dbxWritten:
			log.Printf("dbx of this version written before, the firmware keeps another list")
			return nil
		case digest + " " + dbxRefused:
			log.Printf("dbx of this version refused by the firmware before, not tried again")
			return nil
		}
	}
	if err := u.startedUKIKept(list); err != nil {
		return fmt.Errorf("dbx of this version refused: %w", err)
	}
	err = updateDBX(ctx, u.seal, list, func(dbx []byte) error {
		if !bytes.Equal(dbx, list) {
			return errors.New("dbx: not the list of this version")
		}
		// Written or refused by the firmware: noted, for it not to be
		// tried again; not noted, it would be once more at the next start,
		// nothing worse.
		werr := u.write(payload)
		state := dbxWritten
		if werr != nil {
			state = dbxRefused
			werr = &firmwareRefusal{werr}
		}
		if err := writeSynced(u.written, []byte(digest+" "+state+"\n")); err != nil {
			log.Printf("dbx %s, not noted: %v", state, err)
		}
		return werr
	})
	var refused *firmwareRefusal
	if errors.As(err, &refused) {
		return fmt.Errorf("%w; not tried again before another list", err)
	}
	if err != nil {
		return fmt.Errorf("%w; tried again at a next start", err)
	}
	log.Printf("dbx of this version written, root bound to the PCR %d of the next start", sealPCR)
	return nil
}

// What dbxWrittenFile notes after the digest of the list.
const (
	dbxWritten = "written"
	dbxRefused = "refused-by-firmware"
)

// firmwareRefusal: the firmware refused the write of dbx.
type firmwareRefusal struct{ err error }

func (e *firmwareRefusal) Error() string { return "dbx refused by the firmware: " + e.err.Error() }
func (e *firmwareRefusal) Unwrap() error { return e.err }

// loaderGUID is that of the variables of systemd-boot and systemd-stub.
const loaderGUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"

// startedUKIKept refuses a list that revokes the UKI this start came from,
// or when that UKI cannot be told or read.
func (u dbxUpdate) startedUKIKept(list []byte) error {
	path, err := u.startedUKI()
	if err != nil {
		return fmt.Errorf("UKI of this start: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("UKI of this start: %w", err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSystemUKI {
		return errors.New("UKI of this start: not a file")
	}
	image, err := io.ReadAll(io.LimitReader(f, maxSystemUKI+1))
	if err != nil {
		return err
	}
	digest, err := bootchain.Authenticode(image)
	if err != nil {
		return fmt.Errorf("UKI of this start: %w", err)
	}
	for at := 28; at+48 <= len(list); at += 48 {
		if bytes.Equal(list[at+16:at+48], digest) {
			return errors.New("it revokes the UKI of this start")
		}
	}
	return nil
}

// startedUKI is the file of the EFI partition this start came from: the
// path systemd-stub gives (StubImageIdentifier), or else the entry
// systemd-boot chose (LoaderEntrySelected), without the count of tries
// that systemd-bless-boot removed since.
func (u dbxUpdate) startedUKI() (string, error) {
	for _, v := range []string{"StubImageIdentifier", "LoaderEntrySelected"} {
		value, err := u.seal.efivar(v, loaderGUID)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		name, err := efiString(value)
		if err != nil {
			return "", fmt.Errorf("%s: %w", v, err)
		}
		if v == "StubImageIdentifier" {
			const dir = `\EFI\Linux\`
			if len(name) <= len(dir) || !strings.EqualFold(name[:len(dir)], dir) {
				return "", fmt.Errorf("%s: not in the directory of the UKIs", v)
			}
			name = name[len(dir):]
		}
		base, ok := strings.CutSuffix(name, ".efi")
		if !ok {
			return "", fmt.Errorf("%s: not a UKI", v)
		}
		if i := strings.LastIndexByte(base, '+'); i > 0 && triesCount(base[i+1:]) {
			base = base[:i]
		}
		if base == "" || strings.ContainsAny(base, `/\+`) || strings.HasPrefix(base, ".") {
			return "", fmt.Errorf("%s: not a UKI", v)
		}
		return filepath.Join(u.boot, base+".efi"), nil
	}
	return "", errors.New("neither systemd-stub nor systemd-boot tells it")
}

// triesCount: "N" or "N-M", the count of tries of systemd-boot.
func triesCount(s string) bool {
	left, done, two := strings.Cut(s, "-")
	digits := func(d string) bool {
		return d != "" && len(d) <= 5 && strings.Trim(d, "0123456789") == ""
	}
	return digits(left) && (!two || digits(done))
}

// efiString is a UTF-16 string of a variable, ended by its NUL.
func efiString(b []byte) (string, error) {
	if len(b) < 4 || len(b) > 1024 || len(b)%2 != 0 || b[len(b)-1] != 0 || b[len(b)-2] != 0 {
		return "", errors.New("not a UTF-16 string")
	}
	units := make([]uint16, 0, len(b)/2-1)
	for i := 0; i < len(b)-2; i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c < 0x20 || c >= 0x7f {
			return "", errors.New("not a name")
		}
		units = append(units, c)
	}
	return string(utf16.Decode(units)), nil
}

// readDBXFile reads the dbx of the version, from the signed tree yet
// decoded strictly: one EFI_VARIABLE_AUTHENTICATION_2 whose time has no
// nanoseconds nor zone, a PKCS #7 certificate, then one non-empty
// EFI_SIGNATURE_LIST of SHA-256, sorted and once each, nothing after. The
// firmware checks the signature.
func readDBXFile(path string) (payload, list []byte, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, nil, errors.New("not a file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxDBXFile+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxDBXFile {
		return nil, nil, errors.New("too large")
	}
	list, err = decodeDBX(b)
	if err != nil {
		return nil, nil, err
	}
	return b, list, nil
}

func decodeDBX(b []byte) ([]byte, error) {
	const header = 16 + 8 + 16
	if len(b) < header {
		return nil, errors.New("short")
	}
	if !bytes.Equal(b[7:16], make([]byte, 9)) {
		return nil, errors.New("time: not one of an authenticated write")
	}
	n := int(binary.LittleEndian.Uint32(b[16:]))
	if n <= 8+16 || n > len(b)-16 {
		return nil, errors.New("certificate length")
	}
	if binary.LittleEndian.Uint16(b[20:]) != 0x0200 || binary.LittleEndian.Uint16(b[22:]) != 0x0EF1 || !bytes.Equal(b[24:40], efiCertTypePKCS7) {
		return nil, errors.New("not a PKCS #7 certificate")
	}
	list := b[16+n:]
	const entry = 16 + 32
	if len(list) < 28+entry || !bytes.Equal(list[:16], efiCertSHA256) || int(binary.LittleEndian.Uint32(list[16:])) != len(list) ||
		binary.LittleEndian.Uint32(list[20:]) != 0 || binary.LittleEndian.Uint32(list[24:]) != entry || (len(list)-28)%entry != 0 {
		return nil, errors.New("not one list of SHA-256")
	}
	var last []byte
	for at := 28; at < len(list); at += entry {
		d := list[at+16 : at+entry]
		if last != nil && bytes.Compare(last, d) >= 0 {
			return nil, errors.New("digests not sorted once each")
		}
		last = d
	}
	return list, nil
}

// writeEFIVariable writes a variable of efivarfs, in one write of its
// attributes and payload; efivarfs keeps its files immutable: the flag
// cleared before, set again after.
func writeEFIVariable(path string, attrs uint32, payload []byte) error {
	immutable := false
	if f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0); err == nil {
		flags, gerr := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS)
		if gerr == nil && flags&fsImmutable != 0 {
			immutable = true
			err = unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, int(flags&^fsImmutable))
		}
		f.Close()
		if err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	value := binary.LittleEndian.AppendUint32(nil, attrs)
	value = append(value, payload...)
	n, err := f.Write(value)
	if err == nil && n != len(value) {
		err = io.ErrShortWrite
	}
	if immutable {
		if flags, gerr := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS); gerr == nil {
			_ = unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, int(flags|fsImmutable))
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// fsImmutable is the inode flag FS_IMMUTABLE_FL.
const fsImmutable = 0x10

// writeSynced writes path beside it, synchronized, then renamed over it.
func writeSynced(path string, b []byte) error {
	next := path + ".new"
	f, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(next, path)
	}
	if err != nil {
		_ = os.Remove(next)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
