package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// The replacement of db, the key that signs what starts, by updates of the
// system (ARCHITECTURE.md 6.0.1, « Remplacement de db »). The signed tree
// carries every list of db the product has had, each a write signed by KEK
// (bootchain.DBWrites), the last being that of the version. Three changes
// of what PCR 7 measures, each made by applyShippedStart at a confirmed
// start, one at a time, root bound beforehand to the PCR 7 it gives
// (root_lock.go, changeStart), the next one at a start after it:
//
//   - db goes from a list before to that of the version, once the loader and
//     every UKI of the EFI partition are signed by a key it keeps: at first
//     the new key beside the old one, then, versions later, the new one
//     alone;
//   - in between, a version signed by the new key comes as any other, its
//     lock added before its UKI is there (bindRootToImage);
//   - the loader is replaced by that of the version once every UKI is
//     signed by the new key (loader_update.go).
//
// Whatever the versions a computer skipped, one of these conditions not met
// leaves all as it is until a version meets it. A UKI signed by a key db
// does not have yet is refused before anything of it is prepared
// (startableCerts).

// dbWrittenFile notes, as dbxWrittenFile, the last list of db written or
// refused by the firmware.
const dbWrittenFile = "/var/lib/osixia-atoll/agent/db-written"

// productDB tells whether db holds the product's certificates alone: one of
// the lists of writes, or entries of theirs, as a version before the last
// list sees it.
func productDB(writes []bootchain.DBWrite, db []byte) bool {
	if len(db) == 0 {
		return false
	}
	if slices.ContainsFunc(writes, func(w bootchain.DBWrite) bool { return bytes.Equal(w.List, db) }) {
		return true
	}
	known, err := knownEntries(writes)
	if err != nil {
		return false
	}
	entries, err := bootchain.DBEntries(db)
	return err == nil && !slices.ContainsFunc(entries, func(e []byte) bool { return !bootchain.HasEntry(known, e) })
}

// knownEntries are the entries of all the lists of writes, once each.
func knownEntries(writes []bootchain.DBWrite) ([][]byte, error) {
	var known [][]byte
	for _, w := range writes {
		entries, err := bootchain.DBEntries(w.List)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(w.File), err)
		}
		for _, e := range entries {
			if !bootchain.HasEntry(known, e) {
				known = append(known, e)
			}
		}
	}
	return known, nil
}

// severalDB tells whether the product has had several lists of db: with one
// alone, a single key signs all that starts.
func (s diskSeal) severalDB() (bool, error) {
	writes, err := bootchain.DBWrites(s.enroll)
	return len(writes) > 1, err
}

// versionCerts are the certificates the db of the running version holds:
// those a new version may be signed by.
func (s diskSeal) versionCerts() ([]*x509.Certificate, error) {
	writes, err := bootchain.DBWrites(s.enroll)
	if err != nil {
		return nil, err
	}
	return entryCerts(writes[len(writes)-1:], nil)
}

// startableCerts are versionCerts less those the firmware does not have
// yet, or no longer, when it starts by the product's keys: it would refuse
// the image.
func (s diskSeal) startableCerts() ([]*x509.Certificate, error) {
	writes, err := bootchain.DBWrites(s.enroll)
	if err != nil {
		return nil, err
	}
	return s.enrolledCerts(writes[len(writes)-1:])
}

// presentCerts are the certificates of every list of the product, less
// those the firmware does not have: what a version already there, the
// running one or the one before, may be signed by.
func (s diskSeal) presentCerts() ([]*x509.Certificate, error) {
	writes, err := bootchain.DBWrites(s.enroll)
	if err != nil {
		return nil, err
	}
	return s.enrolledCerts(writes)
}

func (s diskSeal) enrolledCerts(writes []bootchain.DBWrite) ([]*x509.Certificate, error) {
	if ok, _ := s.productKeysOnly(); !ok {
		return entryCerts(writes, nil)
	}
	db, err := s.efivar("db", efiImageDB)
	if err != nil {
		return nil, err
	}
	live, err := bootchain.DBEntries(db)
	if err != nil {
		return nil, err
	}
	return entryCerts(writes, func(e []byte) bool { return bootchain.HasEntry(live, e) })
}

// entryCerts are the certificates of the entries of writes that keep keeps.
func entryCerts(writes []bootchain.DBWrite, keep func([]byte) bool) ([]*x509.Certificate, error) {
	entries, err := knownEntries(writes)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for _, e := range entries {
		if keep != nil && !keep(e) {
			continue
		}
		cert, err := bootchain.EntryCert(e)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no key of this version in db")
	}
	return certs, nil
}

// signerOf is the entry of the lists of db of the product that allows the
// image at path, by its signature, checked.
func (s diskSeal) signerOf(path string) ([]byte, error) {
	image, err := readBootImage(path)
	if err != nil {
		return nil, err
	}
	signer, err := s.imageSigner(image)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return signer, nil
}

func (s diskSeal) imageSigner(image []byte) ([]byte, error) {
	writes, err := bootchain.DBWrites(s.enroll)
	if err != nil {
		return nil, err
	}
	known, err := knownEntries(writes)
	if err != nil {
		return nil, err
	}
	digest, err := bootchain.Authenticode(image)
	if err != nil {
		return nil, err
	}
	signature, err := bootchain.Signature(image)
	if err != nil {
		return nil, err
	}
	for _, e := range known {
		cert, err := bootchain.EntryCert(e)
		if err != nil {
			return nil, err
		}
		if verifyUKISigner(signature, digest, cert) == nil {
			return e, nil
		}
	}
	return nil, errors.New("not signed by a key of the product")
}

// readBootImage reads an image of the EFI partition or of the tree, a
// regular file, whole.
func readBootImage(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSystemUKI {
		return nil, fmt.Errorf("%s: not a boot image", filepath.Base(path))
	}
	image, err := io.ReadAll(io.LimitReader(f, maxSystemUKI+1))
	if err != nil {
		return nil, err
	}
	if len(image) > maxSystemUKI {
		return nil, fmt.Errorf("%s: not a boot image", filepath.Base(path))
	}
	return image, nil
}

// applyShippedStart makes what is left of the changes the version brings to
// what starts, one at a time: the dbx list, then db, then the loader. A
// change that waits for a restart holds the others.
func applyShippedStart(ctx context.Context, u dbxUpdate) error {
	var errs []error
	for _, apply := range []func(context.Context, dbxUpdate) error{applyShippedDBX, applyShippedDB, applyShippedLoader} {
		errs = append(errs, apply(ctx, u))
		if waits, err := u.seal.changeWaits(); err != nil || waits {
			return errors.Join(append(errs, err)...)
		}
	}
	return errors.Join(errs...)
}

// changeWaits tells whether the next start will measure in PCR 7 otherwise
// than this one, root bound to it. Nothing is read while nothing but dbx
// can change.
func (s diskSeal) changeWaits() (bool, error) {
	if several, err := s.severalDB(); err != nil || !several {
		return false, err
	}
	if ok, _ := s.productKeysOnly(); !ok {
		return false, nil
	}
	if _, err := s.backing(sealedVolumes[0]); err != nil {
		return false, nil // root not encrypted: nothing bound to PCR 7
	}
	started, err := s.start()
	if err != nil {
		return false, err
	}
	live, err := s.next(started)
	return err == nil && !live.Equal(started.Measured), err
}

// applyShippedDB writes the db of the version when the firmware has a list
// before: nothing without one before, without the product's keys alone,
// before the start is confirmed, when it was written already, nor while the
// loader or a UKI of the EFI partition, the running one and the one a
// return would start included, is signed by a key it takes away.
func applyShippedDB(ctx context.Context, u dbxUpdate) error {
	writes, err := bootchain.DBWrites(u.seal.enroll)
	if err != nil {
		return fmt.Errorf("db of this version: %w", err)
	}
	if len(writes) < 2 {
		return nil
	}
	if ok, why := u.seal.productKeysOnly(); !ok {
		log.Printf("db of this version not applied: %s", why)
		return nil
	}
	target := writes[len(writes)-1]
	live, err := u.seal.efivar("db", efiImageDB)
	if err != nil {
		return err
	}
	if bytes.Equal(live, target.List) {
		return nil
	}
	if !slices.ContainsFunc(writes, func(w bootchain.DBWrite) bool { return bytes.Equal(w.List, live) }) {
		// That of a version after this one, the computer gone back since:
		// the firmware would refuse an older write.
		log.Printf("db of this version not applied: the firmware has the list of another")
		return nil
	}
	if err := u.startConfirmed(ctx, "db"); err != nil {
		return err
	}
	kept, err := bootchain.DBEntries(target.List)
	if err != nil {
		return err
	}
	files, err := bootImages(u.boot)
	if err != nil {
		return err
	}
	for _, file := range append(files, u.seal.locks.loader) {
		signer, err := u.seal.signerOf(file)
		if err != nil {
			return fmt.Errorf("db of this version refused: %w", err)
		}
		if !bootchain.HasEntry(kept, signer) {
			log.Printf("db of this version waits: %s is signed by a key it takes away", filepath.Base(file))
			return nil
		}
	}
	payload, err := readBounded(target.File, maxDBXFile)
	if err != nil {
		return err
	}
	return u.writeList(ctx, listWrite{what: "db", list: target.List, payload: payload, noted: u.writtenDB, write: u.writeDB,
		change: func(m *bootchain.Measured) { m.DB = target.List }})
}
