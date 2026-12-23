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
	// ReadyUnix is since when a version is ready and only waits for a
	// restart, a later one taking its place keeping it; ReadyBoot, the start
	// of the computer the version was published in.
	ReadyUnix int64  `json:"readyUnix,omitempty"`
	ReadyBoot string `json:"readyBoot,omitempty"`
}

func (b Boot) valid() bool {
	if b.Version == "" {
		return b == (Boot{Since: b.Since}) && b.Since >= 0
	}
	if b.ReadyUnix < 0 || len(b.ReadyBoot) > 64 || b.ReadyUnix == 0 && b.ReadyBoot != "" {
		return false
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
		// After a failed trial, the next version has its whole delay.
		if b.Failed {
			b.ReadyUnix, b.ReadyBoot = 0, ""
		}
		b.Version, b.Commit, b.Slot, b.Failed = version, commit, slot, false
		return nil
	})
}

// Published keeps that the version recorded is published for its trial, in
// the start boot of the computer: from the first one, the delay to restart
// runs (ARCHITECTURE.md 13.3, « Délai pour redémarrer »).
func (s *State) Published(now time.Time, boot string) error {
	return s.changeBoot(func(b *Boot) error {
		if !b.Trial() || now.Unix() <= 0 {
			return ErrState
		}
		if b.ReadyUnix == 0 || now.Unix() < b.ReadyUnix {
			b.ReadyUnix = now.Unix()
		}
		b.ReadyBoot = boot
		return nil
	})
}

// ClockBack has the delay to restart run again from now, when the clock
// went back before its beginning: one wrong for a while neither puts it off
// for good nor ends it too soon.
func (s *State) ClockBack(now time.Time) error {
	return s.changeBoot(func(b *Boot) error {
		if now.Unix() > 0 && now.Unix() < b.ReadyUnix {
			b.ReadyUnix = now.Unix()
		}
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
