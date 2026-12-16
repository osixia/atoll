package isletupdate

import (
	"encoding/hex"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
)

// Boot holds the machine's installation clock, independently of offers.
// A replacement before the first boot inherits the original deadline.
type Boot struct {
	Since     int64  `json:"since"`
	Ready     int64  `json:"ready,omitempty"`
	Until     int64  `json:"until,omitempty"`
	Version   string `json:"version,omitempty"`
	Commit    string `json:"commit,omitempty"`
	Slot      string `json:"slot,omitempty"`
	Requested string `json:"requested,omitempty"`
	Failed    bool   `json:"failed,omitempty"`
}

func (b Boot) valid() bool {
	if b.Version == "" {
		return b == (Boot{Since: b.Since}) && b.Since >= 0
	}
	digest, err := hex.DecodeString(b.Commit)
	return b.Since > 0 && b.Ready >= b.Since && b.Until > 0 && installmedia.ValidVersion(b.Version) && err == nil && len(digest) == 32 && (b.Slot == "a" || b.Slot == "b") && (b.Requested == "" || len(b.Requested) == 36)
}

func (b Boot) deadline(c policy.Computer) int64 {
	r := c.Updates()
	return min(b.Ready+int64(r.InstallDeferral)*86400, b.Since+int64(r.MaxAge)*86400)
}

// A backward jump before preparation cannot grant another deferral.
func (b Boot) Due(now time.Time, c policy.Computer) bool {
	return b.Version != "" && !b.Failed && (now.Unix() < b.Ready || now.Unix() >= min(b.Until, b.deadline(c)))
}

func (b Boot) Select(now time.Time, c policy.Computer, bootID string) bool {
	return b.Version != "" && !b.Failed && (b.Due(now, c) || bootID != "" && b.Requested == bootID)
}

func (s *State) Boot() Boot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Boot
}

// ReadBoot never initializes or writes the history in the shutdown service.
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

func (s *State) Ready(now time.Time, c policy.Computer, version, commit, slot string) error {
	return s.changeBoot(func(b *Boot) error {
		if b.Since == 0 {
			return ErrState
		}
		if b.Ready == 0 {
			b.Ready = max(b.Since, now.Unix())
		}
		if b.Commit != commit || b.Slot != slot || b.Version != version {
			b.Requested = ""
		}
		b.Version, b.Commit, b.Slot, b.Failed = version, commit, slot, false
		b.limit(now, c)
		return nil
	})
}

func (b *Boot) limit(now time.Time, c policy.Computer) {
	if b.Version == "" {
		return
	}
	end := b.deadline(c)
	if b.Until == 0 || end < b.Until {
		b.Until = end
	}
	if b.Due(now, c) {
		b.Until = b.Ready
	}
}

func (s *State) LimitBoot(now time.Time, c policy.Computer) error {
	return s.changeBoot(func(b *Boot) error { b.limit(now, c); return nil })
}

func (s *State) ChooseBoot(version, bootID string) error {
	return s.changeBoot(func(b *Boot) error {
		if b.Version == "" || version != b.Version || b.Failed {
			return ErrState
		}
		b.Requested = bootID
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
			b.Requested = ""
		}
		return nil
	})
}
