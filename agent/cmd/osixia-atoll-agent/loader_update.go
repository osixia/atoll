package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// The loader, systemd-boot, is put on the EFI partition by the
// installation. It is replaced only when db changes (db_update.go): signed
// by the old key, it would no longer start without it.

const (
	// bootLoader is what the firmware starts (osixia-atoll-install).
	bootLoader = "/efi/EFI/BOOT/BOOTX64.EFI"
	// treeLoader is that of the version, signed with its UKIs
	// (system-builder).
	treeLoader = "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed"
	// loaderAside is the new loader while it is written, then the old one
	// until it is removed: the firmware starts neither.
	loaderAside = "BOOTX64.NEW"
)

// applyShippedLoader puts the loader of the version on the EFI partition
// when the one there is signed by another key than the UKI of this start:
// the start confirmed, every UKI there signed by that key, none left whose
// lock was bound to the start by the old loader.
func applyShippedLoader(ctx context.Context, u dbxUpdate) error {
	s := u.seal
	if several, err := s.severalDB(); err != nil || !several {
		return err
	}
	if ok, why := s.productKeysOnly(); !ok {
		log.Printf("loader of this version not applied: %s", why)
		return nil
	}
	path, err := s.startedUKI(u.boot)
	if err != nil {
		return fmt.Errorf("loader: UKI of this start: %w", err)
	}
	signer, err := s.signerOf(path)
	if err != nil {
		return fmt.Errorf("loader: UKI of this start: %w", err)
	}
	loader, err := s.signerOf(s.locks.loader)
	if err != nil {
		return fmt.Errorf("loader: %w", err)
	}
	if bytes.Equal(loader, signer) {
		// Left by a power cut once the new one was in its place.
		aside := filepath.Join(filepath.Dir(s.locks.loader), loaderAside)
		if err := os.Remove(aside); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := u.startConfirmed(ctx, "loader"); err != nil {
		return err
	}
	files, err := bootImages(u.boot)
	if err != nil {
		return err
	}
	for _, file := range files {
		other, err := s.signerOf(file)
		if err != nil {
			return fmt.Errorf("loader of this version refused: %w", err)
		}
		if !bytes.Equal(other, signer) {
			log.Printf("loader of this version waits: %s is signed by another key", filepath.Base(file))
			return nil
		}
	}
	image, err := readBootImage(u.loader)
	if err != nil {
		return fmt.Errorf("loader of this version: %w", err)
	}
	if by, err := s.imageSigner(image); err != nil || !bytes.Equal(by, signer) {
		return fmt.Errorf("loader of this version refused: not signed as its UKI (%v)", err)
	}
	db, err := s.efivar("db", efiImageDB)
	if err != nil {
		return err
	}
	if entries, err := bootchain.DBEntries(db); err != nil || !bootchain.HasEntry(entries, signer) {
		return fmt.Errorf("loader of this version refused: its key is not in db (%v)", err)
	}
	if err := checkNotRevoked(s, u.loader); err != nil {
		return fmt.Errorf("loader of this version refused: %w", err)
	}
	err = s.changeStart(ctx, "loader", func(m *bootchain.Measured) { m.Authorities = bootchain.Authorities(signer, signer) },
		func() error { return u.replaceLoader(s.locks.loader, image) })
	if err != nil {
		return fmt.Errorf("%w; tried again at a next start", err)
	}
	log.Printf("loader of this version in place, root bound to the PCR %d of the next start", sealPCR)
	return nil
}

// replaceLoader puts image in the place of the loader at path. On vfat, a
// rename over a file frees the old one's clusters, which a power cut could
// leave under the name the firmware starts: the new file, written and
// synchronized beside it, is exchanged with it instead, each name giving a
// whole loader at any time, then the old one is removed.
func replaceLoader(path string, image []byte) error {
	dir := filepath.Dir(path)
	aside := filepath.Join(dir, loaderAside)
	if err := os.Remove(aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(aside, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(image)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncSlotFS(dir)
	}
	if err == nil {
		err = sameContent(aside, image)
	}
	if err == nil {
		err = unix.Renameat2(unix.AT_FDCWD, aside, unix.AT_FDCWD, path, unix.RENAME_EXCHANGE)
	}
	if err != nil {
		os.Remove(aside)
		return err
	}
	if err := syncSlotFS(dir); err != nil {
		return err
	}
	if err := os.Remove(aside); err != nil {
		log.Printf("loader before not removed: %v", err)
		return nil
	}
	return syncSlotFS(dir)
}

func sameContent(path string, want []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err == nil && !bytes.Equal(got, want) {
		err = fmt.Errorf("%s: not what was written", filepath.Base(path))
	}
	return err
}
