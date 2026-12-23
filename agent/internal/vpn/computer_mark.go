package vpn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
)

// The mark of the computer (ARCHITECTURE.md 9, « Pas d’autre réseau
// privé »): drawn anew each time its configuration gives it its own private
// network, kept outside the vaults, reserved to root. The space of a person
// notes the mark its uses of the computer go with, in the same write as
// their erasure: of another mark, they are from before that network and
// never come back, however long the space stayed closed, nor from an old
// copy of it. Empty, the computer never had its own network and nothing is
// erased. Missing beside a state of the network, or unreadable, it is drawn
// anew: the uses are erased rather than back.

// computerMarkFile is that file, beside the state of the network.
const computerMarkFile = "computer-vpn-mark.json"

type computerMark struct {
	Version int    `json:"version"`
	Mark    string `json:"mark"`
}

func newComputerMark() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	return hex.EncodeToString(b[:])
}

func readComputerMark(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4<<10))
	if err != nil {
		return "", err
	}
	var file computerMark
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&file); err != nil {
		return "", err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return "", errors.New("trailing data")
	}
	if raw, err := hex.DecodeString(file.Mark); err != nil || file.Version != 1 || len(raw) != 0 && len(raw) != 16 {
		return "", errors.New("invalid file")
	}
	return file.Mark, nil
}

// openComputerMark reads the mark; fresh, the computer has no state of the
// network yet, hence no use of it in any space.
func (s *Service) openComputerMark(fresh bool) {
	mark, err := readComputerMark(s.markPath())
	if err == nil {
		s.mark = mark
		return
	}
	if !errors.Is(err, os.ErrNotExist) || !fresh {
		log.Printf("network: mark of the private network of the computer drawn anew: %v", err)
		s.mark = newComputerMark()
	}
	s.markUnsaved = true
	s.saveComputerMark()
}

func (s *Service) markPath() string { return filepath.Join(filepath.Dir(s.path), computerMarkFile) }

// saveComputerMark writes a mark not written yet; tried again by Run.
func (s *Service) saveComputerMark() {
	if !s.markUnsaved {
		return
	}
	data, err := json.Marshal(computerMark{Version: 1, Mark: s.mark})
	if err == nil {
		err = writeState(s.markPath(), data)
	}
	if err != nil {
		if !s.markFailed {
			log.Printf("network: mark of the private network of the computer not written yet: %v", err)
		}
		s.markFailed = true
		return
	}
	s.markUnsaved, s.markFailed = false, false
}

// ComputerMark is the mark of the computer, empty while it never had its own
// private network: an export or an import leaves out the uses of the
// computer of another one.
func (s *Service) ComputerMark() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mark
}
