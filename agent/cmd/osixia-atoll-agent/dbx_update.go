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
	"github.com/osixia/atoll/agent/internal/efivar"
)

// The dbx of a version (ARCHITECTURE.md 6.0.1, « Changement de dbx »,
// section 6.3, « Clés de démarrage »): who signs the UKIs builds it with
// the version, signed by its KEK, in the signed tree (system-builder,
// secureboot.go), absent when the version revokes no UKI. At the first
// confirmed start of the version, osixia-atoll-dbx.service runs
// applyShippedDBX: the list differs from the firmware's, it goes through
// changeStart, root bound beforehand to the PCR 7 it will give. Refused by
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

	// The same for db (db_update.go), and the loader of the version
	// (loader_update.go) with what puts it on the EFI partition.
	writtenDB     string
	writeDB       func(payload []byte) error
	loader        string
	replaceLoader func(path string, image []byte) error
}

func newDBXUpdate() dbxUpdate {
	s := newDiskSeal()
	write := func(name string) func([]byte) error {
		return func(payload []byte) error {
			return efivar.Write(filepath.Join(s.efivars, name+"-"+efiImageDB), dbxAttributes, payload)
		}
	}
	return dbxUpdate{seal: s, boot: bootDir, written: dbxWrittenFile, confirmed: bootConfirmed, write: write("dbx"),
		writtenDB: dbWrittenFile, writeDB: write("db"), loader: treeLoader, replaceLoader: replaceLoader}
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
	if err := u.startConfirmed(ctx, "dbx"); err != nil {
		return err
	}
	live, err := u.seal.liveDBX()
	if err != nil {
		return err
	}
	if bytes.Equal(live, list) {
		return nil
	}
	w := listWrite{what: "dbx", list: list, payload: payload, noted: u.written, write: u.write, change: func(m *bootchain.Measured) { m.DBX = list }}
	if w.done() {
		return nil
	}
	if err := u.startedUKIKept(list); err != nil {
		return fmt.Errorf("dbx of this version refused: %w", err)
	}
	return u.writeList(ctx, w)
}

// startConfirmed: nothing of what starts changes before systemd-bless-boot
// confirmed this start.
func (u dbxUpdate) startConfirmed(ctx context.Context, what string) error {
	ok, err := u.confirmed(ctx)
	if err == nil && !ok {
		err = errors.New("start not confirmed")
	}
	if err != nil {
		return fmt.Errorf("%s of this version, at a next start: %w", what, err)
	}
	return nil
}

// listWrite is the write of a list of the version, dbx or db: its
// authenticated payload, where its end is noted, and what it changes in
// what the start measures.
type listWrite struct {
	what          string
	list, payload []byte
	noted         string
	write         func([]byte) error
	change        func(*bootchain.Measured)
}

// done tells whether the list was written, or refused by the firmware,
// before: not tried again.
func (w listWrite) done() bool {
	b, err := readBounded(w.noted, 128)
	if err != nil {
		return false
	}
	digest := bootchain.Digest(w.list)
	switch strings.TrimSpace(string(b)) {
	case digest + " " + dbxWritten:
		log.Printf("%s of this version written before, the firmware keeps another list", w.what)
		return true
	case digest + " " + dbxRefused:
		log.Printf("%s of this version refused by the firmware before, not tried again", w.what)
		return true
	}
	return false
}

// writeList writes a list of the version, root bound beforehand to the PCR
// 7 it gives, unless it was already.
func (u dbxUpdate) writeList(ctx context.Context, w listWrite) error {
	if w.done() {
		return nil
	}
	err := u.seal.changeStart(ctx, w.what, w.change, func() error {
		// Written or refused by the firmware: noted, for it not to be
		// tried again; not noted, it would be once more at the next start,
		// nothing worse.
		werr := w.write(w.payload)
		state := dbxWritten
		if werr != nil {
			state = dbxRefused
			werr = &firmwareRefusal{w.what, werr}
		}
		if err := writeSynced(w.noted, []byte(bootchain.Digest(w.list)+" "+state+"\n")); err != nil {
			log.Printf("%s %s, not noted: %v", w.what, state, err)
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
	log.Printf("%s of this version written, root bound to the PCR %d of the next start", w.what, sealPCR)
	return nil
}

// What dbxWrittenFile notes after the digest of the list.
const (
	dbxWritten = "written"
	dbxRefused = "refused-by-firmware"
)

// firmwareRefusal: the firmware refused the write of dbx or db.
type firmwareRefusal struct {
	what string
	err  error
}

func (e *firmwareRefusal) Error() string {
	return e.what + " refused by the firmware: " + e.err.Error()
}
func (e *firmwareRefusal) Unwrap() error { return e.err }

// loaderGUID is that of the variables of systemd-boot and systemd-stub.
const loaderGUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"

// startedUKIKept refuses a list that revokes the UKI this start came from,
// or when that UKI cannot be told or read.
func (u dbxUpdate) startedUKIKept(list []byte) error {
	path, err := u.seal.startedUKI(u.boot)
	if err != nil {
		return fmt.Errorf("UKI of this start: %w", err)
	}
	image, err := readBootImage(path)
	if err != nil {
		return fmt.Errorf("UKI of this start: %w", err)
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
func (s diskSeal) startedUKI(boot string) (string, error) {
	for _, v := range []string{"StubImageIdentifier", "LoaderEntrySelected"} {
		value, err := s.efivar(v, loaderGUID)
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
		return filepath.Join(boot, base+".efi"), nil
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
