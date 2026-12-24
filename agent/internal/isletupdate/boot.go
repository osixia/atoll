package isletupdate

import (
	"encoding/hex"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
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
	// From is the running version a person asked to leave for Version, the
	// one before (ARCHITECTURE.md 13.3, « Régressions découvertes tard »);
	// empty for an update. Withdrawn: she gave it up, the boot images still
	// to put back.
	From      string `json:"from,omitempty"`
	Withdrawn bool   `json:"withdrawn,omitempty"`
	// Left is the version a return left, since LeftUnix.
	Left     string `json:"left,omitempty"`
	LeftUnix int64  `json:"leftUnix,omitempty"`
}

// settled is b without a version prepared.
func (b Boot) settled() Boot {
	return Boot{Since: b.Since, Left: b.Left, LeftUnix: b.LeftUnix}
}

func (b Boot) valid() bool {
	if (b.Left == "") != (b.LeftUnix == 0) || b.LeftUnix < 0 || b.Left != "" && !installmedia.ValidVersion(b.Left) {
		return false
	}
	if b.Version == "" {
		return b == b.settled() && b.Since >= 0
	}
	if b.From == "" && b.Withdrawn || b.From != "" && (!installmedia.ValidVersion(b.From) || b.From == b.Version || b.ReadyBoot == "") {
		return false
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
	return b.Version != "" && !b.Failed && !b.Withdrawn
}

// Returning tells whether Version is that of a return, its start neither
// confirmed nor failed yet.
func (b Boot) Returning() bool {
	return b.From != "" && !b.Failed
}

// Withheld tells whether version, left by a return, is not installed again
// by itself: while the computer allows the return, and no longer than the
// age past which an update is not put off. Any other version is not.
func (b Boot) Withheld(version string, now time.Time, c policy.Computer) bool {
	if b.Left == "" || b.Left != version || !c.ReturnAllowed() {
		return false
	}
	left := time.Unix(b.LeftUnix, 0)
	return !now.Before(left) && now.Before(left.Add(time.Duration(c.Updates().MaxAge)*day))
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
	before, missing := s.f.Boot, s.f.MissingUnix
	b := before
	// edit may change MissingUnix too, last: nothing refuses it after but
	// the checks below.
	if err := edit(&b); err != nil {
		return err
	}
	if !b.valid() {
		s.f.MissingUnix = missing
		return ErrState
	}
	if before == b {
		return nil
	}
	s.f.Boot = b
	if err := s.save(); err != nil {
		s.f.Boot, s.f.MissingUnix = before, missing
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
		if b.Since == 0 || b.Returning() {
			return ErrState
		}
		b.From = ""
		// Asked for again, or replaced by the next one once started.
		if b.Left == version {
			b.Left, b.LeftUnix = "", 0
		}
		// After a failed trial, the next version has its whole delay.
		if b.Failed {
			b.ReadyUnix, b.ReadyBoot = 0, ""
		}
		b.Version, b.Commit, b.Slot, b.Failed = version, commit, slot, false
		return nil
	})
}

// Return records, before anything changes on the EFI partition, that the
// next start goes back from the running version from to version, in slot,
// asked in the start boot of the computer.
func (s *State) Return(now time.Time, version, commit, slot, from, boot string) error {
	return s.changeBoot(func(b *Boot) error {
		if b.Since == 0 || b.Version != "" && !b.Failed || from == "" || now.Unix() <= 0 {
			return ErrState
		}
		*b = b.settled()
		b.Version, b.Commit, b.Slot, b.From = version, commit, slot, from
		b.ReadyUnix, b.ReadyBoot = now.Unix(), boot
		return nil
	})
}

// WithdrawReturn has the boot images put back; ReturnWithdrawn, once they
// are, forgets the return.
func (s *State) WithdrawReturn() error {
	return s.changeBoot(func(b *Boot) error {
		if !b.Returning() {
			return ErrState
		}
		b.Withdrawn = true
		return nil
	})
}

func (s *State) ReturnWithdrawn() error {
	return s.changeBoot(func(b *Boot) error {
		if !b.Withdrawn {
			return ErrState
		}
		*b = b.settled()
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
		if success && b.From != "" {
			// Not an update: the age of the system goes on.
			*b = Boot{Since: b.Since, Left: b.From, LeftUnix: max(now.Unix(), 1)}
		} else if success {
			// Only a version newer than it is missing now.
			s.f.MissingUnix = 0
			if offer := s.f.System; offer != nil && offer.Version != b.Version {
				s.f.MissingUnix = offer.FirstUnix
			}
			*b = Boot{Since: max(now.Unix(), b.Since)}
		} else {
			b.Failed, b.Withdrawn = true, false
		}
		return nil
	})
}
