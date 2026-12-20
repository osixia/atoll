// Package retained keeps the keyboards and mice retained (ARCHITECTURE.md
// 2.1, « Claviers et souris retenus, et l’écran de connexion »): one a
// person used after their space opened, once accepted, is retained without
// question; whether some are decides, before any space opens, whether the
// USB and Bluetooth VMs start and which keyboards pass at once. The list is
// at the computer, osixia-atoll-agent's alone, as it is needed before the opening:
// for each device the identifiers of the persons who retained it, never
// their names. Each person forgets their own; a device nobody retains any
// more goes.
package retained

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Kind is how a device is known: by the identity a USB device declares, or
// by the address of a Bluetooth device paired.
type Kind string

const (
	USB       Kind = "usb"
	Bluetooth Kind = "bluetooth"
)

// Bounds of the list.
const (
	maxDevices = 32
	maxPersons = 32
	maxFile    = 64 << 10
	maxName    = 64
)

// Device is a keyboard or a mouse retained.
type Device struct {
	Kind     Kind   `json:"kind"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Keyboard bool   `json:"keyboard,omitempty"`
	// Persons are the identifiers of those who retained it.
	Persons []string `json:"persons"`
}

var (
	personPattern  = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	addressPattern = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)
	usbPattern     = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}:`)
)

// validID bounds the identifier of a device of kind: vendor:product:serial
// for USB, the serial printable, short and without ':' (none is still
// kept, any copy of the same model then retained too); a Bluetooth address.
func validID(kind Kind, id string) bool {
	switch kind {
	case USB:
		return len(id) >= 10 && len(id) <= 10+64 && utf8.ValidString(id) && usbPattern.MatchString(id) &&
			!strings.ContainsFunc(id[10:], func(r rune) bool { return !unicode.IsPrint(r) || r == ':' })
	case Bluetooth:
		return addressPattern.MatchString(id)
	}
	return false
}

// name bounds the name a device declares, for the person.
func name(n string, keyboard bool) string {
	n = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, n))
	if utf8.RuneCountInString(n) > maxName {
		n = string([]rune(n)[:maxName])
	}
	if n == "" {
		if keyboard {
			return "Clavier"
		}
		return "Souris"
	}
	return n
}

// Store is the list, in the file at path, root's alone.
type Store struct {
	path    string
	mu      sync.Mutex
	devices []Device
	// changed, when set, is told once the list changed, outside the lock.
	changed func()
}

// Open reads the list at path; missing or not valid, none, a device or a
// person not valid left out.
func Open(path string) *Store {
	s := &Store{path: path}
	data, err := readFile(path)
	if err != nil {
		return s
	}
	var read []Device
	if json.Unmarshal(data, &read) != nil {
		return s
	}
	for _, d := range read {
		if !validID(d.Kind, d.ID) || len(s.devices) >= maxDevices || s.index(d.Kind, d.ID) >= 0 {
			continue
		}
		var persons []string
		for _, p := range d.Persons {
			if personPattern.MatchString(p) && !slices.Contains(persons, p) && len(persons) < maxPersons {
				persons = append(persons, p)
			}
		}
		if len(persons) == 0 {
			continue
		}
		s.devices = append(s.devices, Device{Kind: d.Kind, ID: d.ID, Name: name(d.Name, d.Keyboard), Keyboard: d.Keyboard, Persons: persons})
	}
	return s
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > maxFile {
		return nil, errors.New("retained: not a list")
	}
	return io.ReadAll(io.LimitReader(f, maxFile))
}

// OnChange sets what is told once the list changed.
func (s *Store) OnChange(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changed = f
}

// index is that of the device, -1 for none. The caller holds s.mu.
func (s *Store) index(kind Kind, id string) int {
	return slices.IndexFunc(s.devices, func(d Device) bool { return d.Kind == kind && d.ID == id })
}

// Retain retains the device for person; a new device beyond the bound
// takes the place of the one retained longest ago.
func (s *Store) Retain(kind Kind, id, deviceName string, keyboard bool, person string) error {
	if s == nil || !validID(kind, id) || !personPattern.MatchString(person) {
		return errors.New("Ce périphérique ne peut pas être retenu.")
	}
	s.mu.Lock()
	devices := slices.Clone(s.devices)
	i := s.index(kind, id)
	switch {
	case i < 0:
		devices = append(devices, Device{Kind: kind, ID: id, Name: name(deviceName, keyboard), Keyboard: keyboard, Persons: []string{person}})
		if len(devices) > maxDevices {
			devices = devices[len(devices)-maxDevices:]
		}
	case slices.Contains(devices[i].Persons, person) && (devices[i].Keyboard || !keyboard):
		s.mu.Unlock()
		return nil
	default:
		d := devices[i]
		d.Persons = slices.Clone(d.Persons)
		if !slices.Contains(d.Persons, person) {
			if len(d.Persons) >= maxPersons {
				d.Persons = d.Persons[1:]
			}
			d.Persons = append(d.Persons, person)
		}
		d.Keyboard = d.Keyboard || keyboard
		devices[i] = d
	}
	return s.save(devices)
}

// Forget forgets the device for person; gone tells that nobody retains it
// any more, and that it left the list.
func (s *Store) Forget(kind Kind, id, person string) (gone bool, err error) {
	if s == nil {
		return false, nil
	}
	s.mu.Lock()
	i := s.index(kind, id)
	if i < 0 || !slices.Contains(s.devices[i].Persons, person) {
		s.mu.Unlock()
		return false, nil
	}
	devices := slices.Clone(s.devices)
	d := devices[i]
	d.Persons = slices.DeleteFunc(slices.Clone(d.Persons), func(p string) bool { return p == person })
	if len(d.Persons) == 0 {
		devices = slices.Delete(devices, i, i+1)
		gone = true
	} else {
		devices[i] = d
	}
	return gone, s.save(devices)
}

// Of gives the devices person retained, without the other persons.
func (s *Store) Of(person string) []Device {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Device
	for _, d := range s.devices {
		if slices.Contains(d.Persons, person) {
			d.Persons = nil
			out = append(out, d)
		}
	}
	return out
}

// Has tells whether the device is retained, by anyone.
func (s *Store) Has(kind Kind, id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.index(kind, id) >= 0
}

// HasKeyboard excludes mice that now claim to be keyboards.
func (s *Store) HasKeyboard(kind Kind, id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.index(kind, id)
	return i >= 0 && s.devices[i].Keyboard
}

// Others tells whether the device is retained, but not by person: theirs
// to see and use, never told to person (nothing of the others is).
func (s *Store) Others(kind Kind, id, person string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.index(kind, id)
	return i >= 0 && !slices.Contains(s.devices[i].Persons, person)
}

// Any tells whether a device of kind is retained, a keyboard only when
// keyboards.
func (s *Store) Any(kind Kind, keyboards bool) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.devices, func(d Device) bool { return d.Kind == kind && (d.Keyboard || !keyboards) })
}

// save writes devices, root's alone, whole or not at all, then keeps them
// and tells it. The caller holds s.mu, which save releases.
func (s *Store) save(devices []Device) error {
	data, err := json.Marshal(devices)
	if err == nil {
		err = writeFile(s.path, data)
	}
	if err != nil {
		s.mu.Unlock()
		return errors.New("Ce périphérique n’a pas pu être retenu.")
	}
	s.devices = devices
	changed := s.changed
	s.mu.Unlock()
	if changed != nil {
		changed()
	}
	return nil
}

func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	done = true
	return nil
}
