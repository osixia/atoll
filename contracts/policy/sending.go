package policy

import (
	"errors"
	"slices"

	"github.com/osixia/atoll/contracts/files"
)

// Sending is a rule of the sends between islets (ARCHITECTURE.md 11.7):
// those of files, or those of copied text. Imposed, it is a floor that the
// person may only harden; proposed, it applies until the person chooses.
type Sending struct {
	Enabled bool `json:"enabled"`
	// NoSend are the islets that send nothing, NoReceive those that
	// receive nothing, by identifier.
	NoSend    []string `json:"noSend,omitempty"`
	NoReceive []string `json:"noReceive,omitempty"`
	// OpenURLs, for copied text only, are the islets where a copied web
	// link may open.
	OpenURLs []string `json:"openUrls,omitempty"`
	// MakeSafe, for files only, are the islets whose received files are
	// always made safe (ARCHITECTURE.md 11.7, « Rendre sûr »).
	MakeSafe []string `json:"makeSafe,omitempty"`
	// MaxBytes, for files only, bounds a send; 0, the bound of Atoll
	// (files.DefaultMaxTotalSize).
	MaxBytes uint64 `json:"maxBytes,omitempty"`
}

// maxSendingIslets bounds the islets a rule names.
const maxSendingIslets = 64

// validate checks a rule of files (text false) or of copied text.
func (s Sending) validate(text bool) error {
	for _, list := range [][]string{s.NoSend, s.NoReceive, s.OpenURLs, s.MakeSafe} {
		if len(list) > maxSendingIslets {
			return errors.New("règle d’envoi invalide : trop d’îlots")
		}
		for i, id := range list {
			if id == "" || len(id) > 64 || slices.Contains(list[:i], id) {
				return errors.New("règle d’envoi invalide : îlot")
			}
		}
	}
	switch {
	case text && s.MaxBytes != 0:
		return errors.New("règle d’envoi de texte invalide : pas de taille")
	case !text && len(s.OpenURLs) != 0:
		return errors.New("règle d’envoi de fichiers invalide : pas de liens")
	case text && len(s.MakeSafe) != 0:
		return errors.New("règle d’envoi de texte invalide : rien à rendre sûr")
	case s.MaxBytes > files.MaxTotalSize:
		return errors.New("règle d’envoi de fichiers invalide : taille")
	}
	return nil
}

// Harden is the stricter of a and b: open only if both are, the islets
// left out by either, the links only where both let them open, the files
// made safe where either makes them, the smaller bound.
func (a Sending) Harden(b Sending) Sending {
	h := Sending{Enabled: a.Enabled && b.Enabled, NoSend: union(a.NoSend, b.NoSend), NoReceive: union(a.NoReceive, b.NoReceive), MakeSafe: union(a.MakeSafe, b.MakeSafe)}
	for _, id := range a.OpenURLs {
		if slices.Contains(b.OpenURLs, id) {
			h.OpenURLs = append(h.OpenURLs, id)
		}
	}
	slices.Sort(h.OpenURLs)
	switch {
	case a.MaxBytes == 0:
		h.MaxBytes = b.MaxBytes
	case b.MaxBytes == 0:
		h.MaxBytes = a.MaxBytes
	default:
		h.MaxBytes = min(a.MaxBytes, b.MaxBytes)
	}
	return h
}

func union(a, b []string) []string {
	u := slices.Concat(a, b)
	slices.Sort(u)
	return slices.Compact(u)
}

// MaxFileBytes is the bound of a send of files: that of the rule, or that
// of Atoll.
func (s Sending) MaxFileBytes() uint64 {
	if s.MaxBytes == 0 {
		return files.DefaultMaxTotalSize
	}
	return s.MaxBytes
}

// validateGiven checks a rule a policy gives: for the whole computer, it
// names no islet, each islet having its share in its own entry
// (Islet.FileSending, Islet.ClipboardSending), named as every computer
// knows it.
func (s Sending) validateGiven(text bool) error {
	if len(s.NoSend) != 0 || len(s.NoReceive) != 0 || len(s.OpenURLs) != 0 || len(s.MakeSafe) != 0 {
		return errors.New("règle d’envoi invalide : les îlots se règlent chacun dans leur entrée")
	}
	return s.validate(text)
}
