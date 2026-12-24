package policystore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

// The files of the policies (contracts/policy, Files), each kept under the
// print of its content in a directory of root alone beside them. osixia-atoll-agent
// never decodes them: it counts their bytes and checks their print; the
// interface decodes a picture in the session, as one of a key.

const (
	filesDir   = "files"
	uploadFile = ".upload"
	// FilePart bounds a part read or added: a message of the local API
	// holds 256 KiB.
	FilePart = 128 << 10
)

var (
	errNoFile  = errors.New("Fichier de la politique inconnu.")
	errBadFile = errors.New("Ce fichier n’est pas celui que la politique désigne.")
	// ErrMissing refuses documents while a file of the policy in force is
	// not kept.
	ErrMissing  = errors.New("Un fichier de cette politique n’est pas sur cet ordinateur : déposez-le d’abord.")
	errFilePart = errors.New("Partie de fichier invalide.")
)

// upload is the file being added, by parts in order.
type upload struct {
	print string
	size  uint64
	have  uint64
}

func (s *Store) filePath(print string) string { return filepath.Join(s.dir, filesDir, print) }

// hasFile tells whether the file of print is kept; the caller holds s.mu.
func (s *Store) hasFile(print string) bool {
	info, err := os.Lstat(s.filePath(print))
	return err == nil && info.Mode().IsRegular()
}

// missingFiles refuses a document while one of its files, prints, is not
// kept.
func (s *Store) missingFiles(prints []string) error {
	for _, print := range prints {
		if !s.hasFile(print) {
			return ErrMissing
		}
	}
	return nil
}

// PutFile adds the part data at offset of the file of print, of size bytes
// in all, the parts in order from 0; the last one checks the print and keeps
// the file. It tells whether the file is now kept.
func (s *Store) PutFile(print string, offset, size uint64, data []byte) (bool, error) {
	kept, err := s.putFile(print, offset, size, data)
	if errors.Is(err, errFilePart) || errors.Is(err, errBadFile) {
		return kept, err
	}
	return kept, agentipc.Explain("policy: file", agentipc.NotSaved, err)
}

func (s *Store) putFile(print string, offset, size uint64, data []byte) (bool, error) {
	if !policy.ValidFilePrint(print) || size == 0 || size > policy.MaxFile || len(data) == 0 || len(data) > FilePart || offset+uint64(len(data)) > size {
		return false, errFilePart
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.dir, filesDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	path := filepath.Join(dir, uploadFile)
	flags := os.O_WRONLY | os.O_APPEND
	switch {
	case offset == 0:
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		s.upload = &upload{print: print, size: size}
	case s.upload == nil || s.upload.print != print || s.upload.size != size || s.upload.have != offset:
		return false, errFilePart
	}
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return false, err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		s.upload = nil
		return false, err
	}
	s.upload.have += uint64(len(data))
	if s.upload.have < size {
		return false, nil
	}
	s.upload = nil
	if got, err := printOf(path); err != nil || got != print {
		os.Remove(path)
		return false, errBadFile
	}
	if err := os.Rename(path, s.filePath(print)); err != nil {
		return false, err
	}
	s.lastFile = print
	log.Printf("policy: file %s kept, %d bytes", print, size)
	return true, syncDir(dir)
}

// ReadFile gives the part at offset of the file of print, which the policy
// that applies to person or the organisation refers to, and its size; the print is checked
// once, the file being one root may also have put there by hand.
func (s *Store) ReadFile(person, print string, offset uint64) ([]byte, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	referred := false
	for _, p := range append(s.personNow(person).Files(), s.organizationNow().Files()...) {
		referred = referred || p == print
	}
	if !referred || !s.hasFile(print) {
		return nil, 0, errNoFile
	}
	path := s.filePath(print)
	if !s.checked[print] {
		if got, err := printOf(path); err != nil || got != print {
			log.Printf("policy: file %s does not match its print", print)
			return nil, 0, errBadFile
		}
		s.checked[print] = true
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := uint64(info.Size())
	if size > policy.MaxFile || offset > size {
		return nil, 0, errFilePart
	}
	part := make([]byte, min(size-offset, FilePart))
	if _, err := f.ReadAt(part, int64(offset)); err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	return part, size, nil
}

// pruneFiles removes the files no policy refers to any more, but the last
// one added, which a policy may refer to next; the caller holds s.mu.
func (s *Store) pruneFiles() {
	keep := map[string]bool{s.lastFile: true}
	for print, n := range s.pins {
		if n > 0 {
			keep[print] = true
		}
	}
	for _, p := range s.people {
		for _, print := range p.Files() {
			keep[print] = true
		}
	}
	for _, print := range append(s.organization.Files(), s.organizationNow().Files()...) {
		keep[print] = true
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, filesDir))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !keep[e.Name()] && e.Name() != uploadFile {
			if err := os.Remove(filepath.Join(s.dir, filesDir, e.Name())); err == nil {
				delete(s.checked, e.Name())
				log.Printf("policy: file %s removed, no policy refers to it", e.Name())
			}
		}
	}
}

// printOf gives the print of the file at path, within policy.MaxFile.
func printOf(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, policy.MaxFile+1))
	if err != nil {
		return "", err
	}
	if n > policy.MaxFile {
		return "", errBadFile
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// File gives the whole file of print kept, for an export of the policy.
func (s *Store) File(print string) ([]byte, error) {
	if !policy.ValidFilePrint(print) {
		return nil, errNoFile
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasFile(print) {
		return nil, errNoFile
	}
	data, err := os.ReadFile(s.filePath(print))
	if err != nil || len(data) > policy.MaxFile {
		return nil, errNoFile
	}
	return data, nil
}

// PinFiles keeps attachments alive while a group of imported documents is
// prepared. The returned function releases the pin and prunes unused files.
func (s *Store) PinFiles(prints []string) func() {
	s.mu.Lock()
	if s.pins == nil {
		s.pins = map[string]int{}
	}
	for _, p := range prints {
		s.pins[p]++
	}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, p := range prints {
			s.pins[p]--
			if s.pins[p] <= 0 {
				delete(s.pins, p)
			}
		}
		s.pruneFiles()
	}
}
