package personaldir

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/strictjson"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Sealing (ARCHITECTURE.md 2.1, « Deux niveaux, l’ordinateur et la
// personne »): what the person may not change alone, kept in their space
// all the same, their policy and the choices that ask the code of the
// administrator. osixia-atoll-agent signs each such file with a key it keeps, over
// the person, the name, a revision and the content, and remembers the last
// revision of each: a file changed, or an older one put back, is refused; a
// file removed leaves the values of the computer.

// ErrSealBroken refuses a sealed file that is not the last one osixia-atoll-agent
// wrote.
var ErrSealBroken = errors.New("personaldir: seal broken")

const (
	sealMagic  = "OSA-SEAL1"
	sealHeader = len(sealMagic) + 8 + sha256.Size
	keyLen     = 32
	// maxSeals bounds the revisions remembered.
	maxSeals = 4096
)

// Sealer keeps the key and the revisions, in files of root alone.
type Sealer struct {
	key  []byte
	path string
	mu   sync.Mutex
	revs map[string]uint64
}

// OpenSealer reads the key at keyPath, made if missing, and the revisions at
// revisions. An unreadable key or revisions refuse: no seal is checked
// against nothing.
func OpenSealer(keyPath, revisions string) (*Sealer, error) {
	key, err := readRoot(keyPath, keyLen)
	if errors.Is(err, fs.ErrNotExist) {
		key = make([]byte, keyLen)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := writeRoot(keyPath, key); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(key) != keyLen {
		return nil, errors.New("personaldir: invalid seal key")
	}
	s := &Sealer{key: key, path: revisions, revs: map[string]uint64{}}
	data, err := readRoot(revisions, 1<<20)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := strictjson.Unmarshal(data, &s.revs); err != nil || len(s.revs) > maxSeals {
			return nil, errors.New("personaldir: invalid seal revisions")
		}
	}
	return s, nil
}

// readRoot reads a small regular file of root, without following a link.
func readRoot(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return nil, errors.New("personaldir: invalid file of root")
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// writeRoot writes a file of root alone, whole or not at all.
func writeRoot(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".seal-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Seal gives the files of person, sealed: what Read gives was written by
// Write, last.
func (s *Sealer) Seal(files Files, person string) Files {
	return sealed{s: s, files: files, person: person}
}

type sealed struct {
	s      *Sealer
	files  Files
	person string
}

func (s *Sealer) mac(person, name string, rev uint64, data []byte) []byte {
	m := hmac.New(sha256.New, s.key)
	io.WriteString(m, sealMagic)
	for _, part := range []string{person, name} {
		binary.Write(m, binary.BigEndian, uint32(len(part)))
		io.WriteString(m, part)
	}
	binary.Write(m, binary.BigEndian, rev)
	m.Write(data)
	return m.Sum(nil)
}

func (f sealed) key(name string) string { return f.person + "/" + name }

func (f sealed) Read(name string, max int64) ([]byte, error) {
	b, err := f.files.Read(name, max+int64(sealHeader))
	if err != nil {
		return nil, err
	}
	if len(b) < sealHeader || string(b[:len(sealMagic)]) != sealMagic {
		return nil, ErrSealBroken
	}
	rev := binary.BigEndian.Uint64(b[len(sealMagic):])
	sum := b[len(sealMagic)+8 : sealHeader]
	data := b[sealHeader:]
	if !hmac.Equal(sum, f.s.mac(f.person, name, rev, data)) {
		return nil, ErrSealBroken
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	known := f.s.revs[f.key(name)]
	switch {
	case rev < known:
		// An older version put back.
		return nil, ErrSealBroken
	case rev > known:
		// Written, then osixia-atoll-agent stopped before it remembered it.
		f.s.revs[f.key(name)] = rev
		_ = f.s.save()
	}
	return data, nil
}

func (f sealed) Write(name string, data []byte) error {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if _, ok := f.s.revs[f.key(name)]; !ok && len(f.s.revs) >= maxSeals {
		return errors.New("personaldir: too many sealed files")
	}
	rev := f.s.revs[f.key(name)] + 1
	b := make([]byte, 0, sealHeader+len(data))
	b = append(b, sealMagic...)
	b = binary.BigEndian.AppendUint64(b, rev)
	b = append(b, f.s.mac(f.person, name, rev, data)...)
	b = append(b, data...)
	if err := f.files.Write(name, b); err != nil {
		return err
	}
	f.s.revs[f.key(name)] = rev
	return f.s.save()
}

// save keeps the revisions; with s.mu held.
func (s *Sealer) save() error {
	return agentipc.Explain("personaldir: seals", agentipc.NotSaved, s.writeFile())
}

func (s *Sealer) writeFile() error {
	data, err := json.Marshal(s.revs)
	if err != nil {
		return err
	}
	return writeRoot(s.path, data)
}

// Known tells whether osixia-atoll-agent sealed name for person before: missing
// now, it was removed.
func (s *Sealer) Known(person, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revs[person+"/"+name] > 0
}

// ForgetPerson discards only this retired identity's revisions. The shared
// signing key and all other people's revisions remain intact.
func (s *Sealer) ForgetPerson(person string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := map[string]uint64{}
	for name, rev := range s.revs {
		if strings.HasPrefix(name, person+"/") {
			previous[name] = rev
			delete(s.revs, name)
		}
	}
	if err := s.save(); err != nil {
		for name, rev := range previous {
			s.revs[name] = rev
		}
		return err
	}
	return nil
}
