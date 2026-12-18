package islets

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Images frozen on this computer (ARCHITECTURE.md 12.11): the state of a
// closed islet, its backups left out, written as an image over its own; an
// islet made from it starts as the other was. It is signed by nobody and
// never leaves the computer; it keeps the manifest and the signature of the
// signed image it descends from, by which osixia-atoll-agent verifies each of its
// instances, and the image under it, kept as long as it is.

// frozenFile tells an image frozen here: the image under it.
const frozenFile = "frozen.json"

type frozen struct {
	Parent  string `json:"parent"`
	From    string `json:"from"`
	Created int64  `json:"created"`
}

// parentOf gives the image under the image print, empty for one signed.
func (s *Store) parentOf(print string) string {
	b, err := os.ReadFile(filepath.Join(s.imagePath(print), frozenFile))
	if err != nil {
		return ""
	}
	var f frozen
	if json.Unmarshal(b, &f) != nil || !validPrint.MatchString(f.Parent) {
		return ""
	}
	return f.Parent
}

// Copy makes an islet from the closed islet id as it is now: its state is
// frozen as an image, its backups left out, and a new islet over that
// image, with its own disk, empty, its own VM and its own name, the name of
// the other as the name of its image. The caller has stopped the VM of id
// and copies its firmware; the islet id goes on over its own image, as it
// was.
func (s *Store) Copy(ctx context.Context, id string, report func(Progress)) (Record, error) {
	if !s.importing.TryLock() {
		return Record{}, ErrBusy
	}
	defer s.importing.Unlock()
	s.mu.Lock()
	i := slices.IndexFunc(s.records, func(r Record) bool { return r.ID == id })
	var from Record
	if i >= 0 {
		from = s.records[i]
	}
	s.mu.Unlock()
	switch {
	case i < 0:
		return Record{}, ErrUnknown
	case !s.hasImage(from.Image):
		return Record{}, ErrNoImage
	}
	// Its disk is its account's: osixia-atoll-agent freezes it and keeps the image
	// with the personal references (ARCHITECTURE.md 11.1).
	if s.Freeze == nil {
		return Record{}, errors.New("La copie de cet îlot n’est pas disponible.")
	}
	report(Progress{Phase: PhaseCopying})
	prepared := filepath.Join(s.Dir, preparation)
	if err := os.RemoveAll(prepared); err != nil {
		return Record{}, err
	}
	defer os.RemoveAll(prepared)
	print, err := s.Freeze(ctx, id)
	if err != nil {
		return Record{}, err
	}
	r := from
	r.Image, r.ImageName = print, from.Name
	var made Record
	if err = ctx.Err(); err == nil {
		made, err = s.instanceOf(ctx, r, As{}, filepath.Join(prepared, "islet"))
	}
	// A copy that fails leaves no image.
	if err != nil && s.DiscardFrozen != nil {
		discard, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		if derr := s.DiscardFrozen(discard, id, print); derr != nil {
			log.Printf("islets: frozen image of %s not removed: %v", id, derr)
		}
		cancel()
	}
	return made, err
}

