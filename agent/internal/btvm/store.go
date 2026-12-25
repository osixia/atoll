package btvm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
)

// What osixia-atoll-agent keeps across the starts of the VM, which keeps nothing
// (ARCHITECTURE.md 11.6.4): whether the Bluetooth is on, and the keys of
// the paired devices, by adapter, as BlueZ writes them. They come from the
// VM, which is not trusted: bounded and checked line by line before they
// are kept, and given back to the VM only.

// Bounds of the keys: BlueZ writes some 1 KiB per device.
const (
	maxStored = 32
	maxInfo   = 4096
)

var (
	addressPattern = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)
	// The lines of an info file of BlueZ: a section, or a key and its value.
	sectionPattern = regexp.MustCompile(`^\[[A-Za-z]{1,40}\]$`)
	keyPattern     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,40}=`)
)

// ValidAddress tells a Bluetooth address as BlueZ writes it.
func ValidAddress(address string) bool { return addressPattern.MatchString(address) }

// checkInfo checks an info file of BlueZ: text in lines, sections and keys
// only, bounded.
func checkInfo(info []byte) error {
	if len(info) == 0 || len(info) > maxInfo || !utf8.Valid(info) {
		return errors.New("size or encoding")
	}
	for line := range strings.SplitSeq(strings.TrimRight(string(info), "\n"), "\n") {
		if line == "" || sectionPattern.MatchString(line) {
			continue
		}
		if !keyPattern.MatchString(line) || strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("line %q", line)
		}
	}
	return nil
}

// checkKeys checks the keys the VM sends.
func checkKeys(k *btvmv1.Keys) error {
	if !ValidAddress(k.Address) {
		return errors.New("keys: adapter address")
	}
	if len(k.Stored) > maxStored {
		return errors.New("keys: too many")
	}
	seen := map[string]bool{}
	for _, s := range k.Stored {
		if !ValidAddress(s.Address) || seen[s.Address] {
			return errors.New("keys: device address")
		}
		seen[s.Address] = true
		if err := checkInfo(s.Info); err != nil {
			return fmt.Errorf("keys of %s: %w", s.Address, err)
		}
	}
	return nil
}

// Store is the file of what osixia-atoll-agent keeps for the VM (btvmv1.Kept),
// owned by root and private.
type Store struct {
	Path string
	// personal is the space of the person open (personal.go), nil before. A
	// copy of the store keeps the space it was taken with: what is kept for a
	// person is never written to the space opened after theirs.
	personal personaldir.Files
}

// load reads what was kept, checked as if it came from the VM; nothing
// kept is the Bluetooth on, without keys.
func (s Store) load() (*btvmv1.Kept, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return &btvmv1.Kept{}, nil
	}
	if err != nil {
		return &btvmv1.Kept{}, err
	}
	var kept btvmv1.Kept
	if err := proto.Unmarshal(b, &kept); err != nil {
		return &btvmv1.Kept{}, err
	}
	if kept.Keys != nil {
		if err := checkKeys(kept.Keys); err != nil {
			return &btvmv1.Kept{Off: kept.Off}, err
		}
	}
	if len(kept.Connected) > maxStored {
		kept.Connected = nil
	}
	for _, a := range kept.Connected {
		if !ValidAddress(a) {
			kept.Connected = nil
			break
		}
	}
	// The keyboards accepted, bounded and checked alike: one wrong, none
	// kept, each to accept again.
	if len(kept.AcceptedKeyboards) > maxStored || slices.ContainsFunc(kept.AcceptedKeyboards, func(a string) bool { return !ValidAddress(a) }) {
		kept.AcceptedKeyboards = nil
	}
	// The keyboards and mice of the computer alone: the other devices are
	// the person's, in their space.
	computer, _ := splitKept(&kept)
	if p := s.personal; p != nil {
		return mergeKept(computer, readPersonal(p)), nil
	}
	return computer, nil
}

// save keeps the state, written whole then renamed.
func (s Store) save(kept *btvmv1.Kept) error {
	return agentipc.Explain("bluetooth: devices kept", agentipc.NotSaved, s.writeFile(kept))
}

func (s Store) writeFile(kept *btvmv1.Kept) error {
	if s.Path == "" {
		return nil
	}
	computer, person := splitKept(kept)
	// Each part apart: the space just closed does not lose the keyboards of
	// the computer.
	return errors.Join(s.writePersonal(person), s.writeComputer(computer))
}

func (s Store) writePersonal(person *btvmv1.Kept) error {
	if s.personal == nil {
		return nil
	}
	b, err := proto.Marshal(person)
	if err != nil {
		return err
	}
	return s.personal.Write(personalFile, b)
}

func (s Store) writeComputer(computer *btvmv1.Kept) error {
	b, err := proto.Marshal(computer)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	// A name of its own: two saves at once each write theirs whole, the
	// last renamed wins, none finds the other's gone.
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), "."+filepath.Base(s.Path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}
