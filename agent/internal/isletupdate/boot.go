package isletupdate

import (
	"encoding/hex"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
)

// Boot holds the machine's installation clock, independently of offers,
// and the version prepared for the next boot, which always tries it
// (ARCHITECTURE.md 13.3, « Prise d’effet »).
type Boot struct {
	Since   int64  `json:"since"`
	Version string `json:"version,omitempty"`
	Commit  string `json:"commit,omitempty"`
	Slot    string `json:"slot,omitempty"`
	Failed  bool   `json:"failed,omitempty"`
}

func (b Boot) valid() bool {
	if b.Version == "" {
		return b == (Boot{Since: b.Since}) && b.Since >= 0
	}
	digest, err := hex.DecodeString(b.Commit)
	return b.Since > 0 && installmedia.ValidVersion(b.Version) && err == nil && len(digest) == 32 && (b.Slot == "a" || b.Slot == "b")
}

// Trial tells whether the prepared version is to be tried at the next boot:
// recorded and not already failed.
func (b Boot) Trial() bool {
	return b.Version != "" && !b.Failed
}

func (s *State) Boot() Boot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Boot
}

// ReadBoot never initializes or writes the history in the boot entry service.
func ReadBoot(path string) (Boot, error) {
	s := openState(path, true)
	return s.f.Boot, s.loadErr
}

func (s *State) changeBoot(edit func(*Boot) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	before := s.f.Boot
	b := before
	if err := edit(&b); err != nil {
		return err
	}
	if !b.valid() {
		return ErrState
	}
	if before == b {
		return nil
	}
	s.f.Boot = b
	if err := s.save(); err != nil {
		s.f.Boot = before
		return err
	}
	return nil
}

func (s *State) Installed(now time.Time) error {
	return s.changeBoot(func(b *Boot) error {
		if b.Since != 0 || now.Unix() <= 0 {
			return ErrState
		}
		b.Since = now.Unix()
		return nil
	})
}

func (s *State) Ready(version, commit, slot string) error {
	return s.changeBoot(func(b *Boot) error {
		if b.Since == 0 {
			return ErrState
		}
		b.Version, b.Commit, b.Slot, b.Failed = version, commit, slot, false
		return nil
	})
}

// Success is reported only after the boot loader has removed its counter.
func (s *State) BootResult(now time.Time, commit string, success bool) error {
	return s.changeBoot(func(b *Boot) error {
		if b.Version == "" || b.Commit != commit {
			return ErrState
		}
		if success {
			*b = Boot{Since: max(now.Unix(), b.Since)}
		} else {
			b.Failed = true
		}
		return nil
	})
}
