package usbvm

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/personaldir"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The docks lent without question (ARCHITECTURE.md 11.6.1, « Prêt d’un
// périphérique à l’ordinateur »): the person chose « Ne plus demander » when
// lending one, which osixia-atoll-agent keeps across the restarts of the USB VM,
// of itself and of the computer. A dock is known by the identity it
// declares, which another device can copy: a risk accepted, narrower than
// the policy « always », which lends every one.

// maxRememberedLends bounds the docks kept.
const maxRememberedLends = 8

// RememberedLend is a dock kept, for the local API.
type RememberedLend struct {
	Identity string `json:"identity"`
	Name     string `json:"name"`
}

// LendMemory keeps the docks lent without question, for the person open:
// in their space, sealed by osixia-atoll-agent, lending being reserved to the
// administrator mode (ARCHITECTURE.md 2.1); none before it opens. Files nil:
// in memory only.
type LendMemory struct {
	files      personaldir.Files
	mu         sync.Mutex
	kept       []RememberedLend
	preference policy.Lend
}

// LendsFile keeps, sealed, the docks lent without question, a JSON list.
const LendsFile = "lends.json"

// LendModeFile keeps, sealed, the way of lending the person chose for
// herself, over what the policy proposes: one of the values of policy.Lend,
// any other (empty) none.
const LendModeFile = "lend-mode"

// NewLendMemory reads the docks kept in files; missing or not valid, none.
func NewLendMemory(files personaldir.Files) *LendMemory {
	m := &LendMemory{}
	m.Reload(files)
	return m
}

func readLends(files personaldir.Files) []RememberedLend {
	if files == nil {
		return nil
	}
	data, err := files.Read(LendsFile, 64<<10)
	if err != nil {
		return nil
	}
	var read []RememberedLend
	if json.Unmarshal(data, &read) != nil {
		return nil
	}
	var kept []RememberedLend
	for _, r := range read {
		if validLendIdentity(r.Identity) && len(kept) < maxRememberedLends && !slices.ContainsFunc(kept, func(k RememberedLend) bool { return k.Identity == r.Identity }) {
			kept = append(kept, RememberedLend{Identity: r.Identity, Name: lendName(r.Name)})
		}
	}
	return kept
}

// Reload takes the docks of the space now open, or none.
func (m *LendMemory) Reload(files personaldir.Files) {
	kept := readLends(files)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files, m.kept, m.preference = files, kept, ""
	if files != nil {
		if raw, err := files.Read(LendModeFile, 16); err == nil && policy.Lend(raw).Validate() == nil {
			m.preference = policy.Lend(raw)
		}
	}
}

// Mode resolves the sealed personal choice only when the policy leaves it free.
func (m *LendMemory) Mode(p policy.Policy) policy.Lend {
	if m != nil && !policy.Imposed(p.Lend, p.Imposed) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.preference != "" {
			return m.preference
		}
	}
	return policy.LendOf(p.Lend)
}

func (m *LendMemory) SetPreference(p policy.Policy, mode policy.Lend) error {
	if err := mode.Validate(); err != nil {
		return errors.New("Ce choix n’est pas proposé.")
	}
	if policy.Imposed(p.Lend, p.Imposed) {
		return fmt.Errorf("Ce réglage est fixé %s.", policy.SetBy(p.Locked, "lend"))
	}
	if m == nil {
		return personaldir.ErrClosed
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.files == nil {
		return personaldir.ErrClosed
	}
	if err := m.files.Write(LendModeFile, []byte(mode)); err != nil {
		return errors.New("Le choix pour les stations d’accueil n’a pas pu être enregistré.")
	}
	m.preference = mode
	return nil
}

// lendIdentity is the identity a device declares, for the memory: its
// vendor, its product and its serial number, empty when its serial number
// is not fit to keep.
func lendIdentity(d *usbvmv1.Device) string {
	identity := fmt.Sprintf("%04x:%04x:%s", d.VendorId&0xffff, d.ProductId&0xffff, d.Serial)
	if !validLendIdentity(identity) {
		return ""
	}
	return identity
}

// validLendIdentity bounds an identity: vendor:product:serial, its serial
// printable and short; a dock without serial number is still kept, any
// copy of the same model then lent too.
func validLendIdentity(identity string) bool {
	if len(identity) < 10 || len(identity) > 10+64 || identity[4] != ':' || identity[9] != ':' || !utf8.ValidString(identity) {
		return false
	}
	for _, r := range identity[:9] {
		if r != ':' && !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return !strings.ContainsFunc(identity[10:], func(r rune) bool { return !unicode.IsPrint(r) || r == ':' })
}

// lendName is the name a device declares, bounded, for the person.
func lendName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, name))
	if utf8.RuneCountInString(name) > 64 {
		name = string([]rune(name)[:64])
	}
	if name == "" {
		return "Station d’accueil"
	}
	return name
}

// has tells whether identity is kept. The caller holds m.mu.
func (m *LendMemory) has(identity string) bool {
	return slices.ContainsFunc(m.kept, func(r RememberedLend) bool { return r.Identity == identity })
}

// Has tells whether the dock identity is lent without question.
func (m *LendMemory) Has(identity string) bool {
	if m == nil || identity == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.has(identity)
}

// List gives the docks kept, for the local API.
func (m *LendMemory) List() []RememberedLend {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.kept)
}

// Remember keeps a dock; the oldest goes when there are too many.
func (m *LendMemory) Remember(identity, name string) error {
	if m == nil || !validLendIdentity(identity) {
		return errors.New("Cette station d’accueil ne peut pas être retenue.")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.has(identity) {
		return nil
	}
	kept := append(slices.Clone(m.kept), RememberedLend{Identity: identity, Name: lendName(name)})
	if len(kept) > maxRememberedLends {
		kept = kept[len(kept)-maxRememberedLends:]
	}
	return m.save(kept)
}

// Forget asks again for a dock kept.
func (m *LendMemory) Forget(identity string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.has(identity) {
		return nil
	}
	return m.save(slices.DeleteFunc(slices.Clone(m.kept), func(r RememberedLend) bool { return r.Identity == identity }))
}

// save writes kept and keeps it once written. The caller holds m.mu.
func (m *LendMemory) save(kept []RememberedLend) error {
	if m.files != nil {
		data, err := json.Marshal(kept)
		if err != nil {
			return err
		}
		if err := m.files.Write(LendsFile, data); errors.Is(err, personaldir.ErrClosed) {
			return err
		} else if err != nil {
			return errors.New("La station d’accueil n’a pas pu être retenue.")
		}
	}
	m.kept = kept
	return nil
}
