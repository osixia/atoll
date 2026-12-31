package devices

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// maxDescriptors bounds the descriptors of a USB device: its own, then those
// of its configurations. MaxUSBFunctions bounds its distinct functions.
const (
	maxDescriptors  = 18 + 65535
	MaxUSBFunctions = 32
)

// USB descriptor types, and their least length.
const (
	typeDevice, lengthDevice       = 1, 18
	typeConfig, lengthConfig       = 2, 9
	typeInterface, lengthInterface = 4, 9
)

// unestablished stands for a function nothing establishes: USBKind then
// refuses the device to the islets. Its class, 0, is reserved: no interface
// may declare it.
var unestablished = Interface{}

// unreadable stands for descriptors that cannot be read: USBKind then
// refuses the device to the islets, whatever the rules. Its class is reserved
// too.
var unreadable = Interface{Subclass: 0xff}

// ParseUSB reads the functions a USB device declares in its descriptors, as
// the descriptors file of sysfs gives them: those of every configuration and
// of every alternate setting, each once. The kernel of the computer serves
// one configuration at a time, but the islet a device is given to may choose
// another: judged on the current one alone, a key could hide a network card.
// A configuration none of whose functions is known counts as unestablished:
// chosen, it would make of the device one that is refused. Anything not
// strictly well formed is an error.
func ParseUSB(raw []byte) ([]Interface, error) {
	if len(raw) > maxDescriptors {
		return nil, errors.New("Descripteurs USB trop longs.")
	}
	if len(raw) < lengthDevice || raw[0] != lengthDevice || raw[1] != typeDevice {
		return nil, errors.New("Descripteur USB incomplet.")
	}
	configurations := int(raw[17])
	raw = raw[lengthDevice:]
	var all, current []Interface
	add := func(i Interface) {
		if !slices.Contains(all, i) {
			all = append(all, i)
		}
	}
	end := func() {
		if kind, hub := knownKind(0, current); len(current) > 0 && !hub && kind == KindUnknown {
			add(unestablished)
		}
		current = nil
	}
	found := 0
	for len(raw) != 0 {
		if len(raw) < 2 || raw[0] < 2 || int(raw[0]) > len(raw) {
			return nil, errors.New("Descripteur USB incomplet.")
		}
		length := int(raw[0])
		switch raw[1] {
		case typeConfig:
			if length < lengthConfig {
				return nil, errors.New("Descripteur USB incomplet.")
			}
			end()
			found++
		case typeInterface:
			if length < lengthInterface || found == 0 {
				return nil, errors.New("Interfaces USB invalides.")
			}
			i := Interface{Class: int(raw[5]), Subclass: int(raw[6]), Protocol: int(raw[7])}
			if !slices.Contains(current, i) {
				current = append(current, i)
			}
			add(i)
		}
		if len(all) > MaxUSBFunctions {
			return nil, errors.New("Interfaces USB invalides.")
		}
		raw = raw[length:]
	}
	end()
	switch {
	case found < configurations:
		return nil, errors.New("Descripteur USB incomplet.")
	case len(all) == 0:
		return nil, errors.New("Les fonctions de ce périphérique sont inconnues.")
	case len(all) > MaxUSBFunctions:
		return nil, errors.New("Interfaces USB invalides.")
	}
	return all, nil
}

// USBFunctions gives the functions of the USB device of the directory dir of
// sysfs, by its descriptors (ParseUSB). When they cannot be read, those the
// kernel serves now, current, so that a keyboard, a mouse or a sound card
// still serves the computer, with one unreadable: no islet gets it.
func USBFunctions(dir string, current []Interface) []Interface {
	if raw, err := readDescriptors(filepath.Join(dir, "descriptors")); err == nil {
		if functions, err := ParseUSB(raw); err == nil {
			return functions
		}
	}
	var functions []Interface
	for _, i := range current {
		if len(functions) < MaxUSBFunctions-1 && i != unestablished && i != unreadable && !slices.Contains(functions, i) {
			functions = append(functions, i)
		}
	}
	return append(functions, unreadable)
}

func readDescriptors(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxDescriptors+1))
}
