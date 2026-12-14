package islets

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxName bounds the name a person gives an islet, as that of an archipelago.
const MaxName = 32

var (
	ErrName      = errors.New("Donnez un nom d’une seule ligne, de 32 caractères au plus.")
	ErrNameTaken = errors.New("Un autre îlot porte déjà ce nom : choisissez-en un autre.")
)

// ValidName tells a name a person may give an islet: one line, without
// control nor invisible character, of MaxName characters at most.
func ValidName(name string) bool {
	if !utf8.ValidString(name) || name != strings.TrimSpace(name) || name == "" || utf8.RuneCountInString(name) > MaxName {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp) || r == unicode.ReplacementChar
	})
}

// Rename gives the islet id the name name, which no other islet, imported
// or not, bears; only its shown name changes, not its identifier nor its
// instance name, by which osixia-atoll-agent and the policy know it. Its record is
// written again by a rename, whole or not at all.
func (s *Store) Rename(id, name string) (Record, error) {
	if !ValidName(name) {
		return Record{}, ErrName
	}
	// The other environments first, without s.mu: NameTaken reads them.
	if s.NameTaken != nil && s.NameTaken(name) {
		if current, ok := s.find(id); !ok || !strings.EqualFold(current.Name, name) {
			return Record{}, ErrNameTaken
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := -1
	for j, r := range s.records {
		switch {
		case r.ID == id:
			i = j
		case strings.EqualFold(r.Name, name):
			return Record{}, ErrNameTaken
		}
	}
	if i < 0 {
		return Record{}, ErrUnknown
	}
	r := s.records[i]
	r.Name = name
	b, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	path := filepath.Join(s.Dir, id, recordFile)
	partial := path + ".partial"
	os.Remove(partial)
	if err := writeSynced(partial, b); err != nil {
		return Record{}, err
	}
	if err := os.Rename(partial, path); err != nil {
		os.Remove(partial)
		return Record{}, err
	}
	syncDir(filepath.Dir(path))
	s.records[i] = r
	return r, nil
}

func (s *Store) find(id string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			return r, true
		}
	}
	return Record{}, false
}
