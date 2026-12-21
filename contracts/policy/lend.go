package policy

import "errors"

// Lend is whether a device only the computer can drive, such as the chip of
// a DisplayLink dock, may be lent to it by the USB VM. The person’s policy
// follows the usual MDM and local administrator locks (ARCHITECTURE.md
// 8.2, 11.6.1). Without a setting, osixia-atoll-agent asks before lending
// an unremembered dock.
type Lend string

const (
	LendNever  Lend = "never"
	LendAsk    Lend = "ask"
	LendAlways Lend = "always"
)

// strictness orders the values, the strictest first.
func (l Lend) strictness() int {
	switch l {
	case LendNever:
		return 2
	case LendAsk:
		return 1
	}
	return 0
}

// Harden keeps the stricter of two values.
func (l Lend) Harden(other Lend) Lend {
	if other.strictness() > l.strictness() {
		return other
	}
	return l
}

// Within tells whether l is at least as strict as floor.
func (l Lend) Within(floor Lend) bool { return l.strictness() >= floor.strictness() }

// Validate accepts the three values only.
func (l Lend) Validate() error {
	switch l {
	case LendNever, LendAsk, LendAlways:
		return nil
	}
	return errors.New("prêt de périphérique invalide : never, ask ou always")
}

// LendOf is the value that applies under a policy, LendAsk when it gives
// none.
func LendOf(s *Setting[Lend]) Lend {
	if s == nil {
		return LendAsk
	}
	return s.Value
}
