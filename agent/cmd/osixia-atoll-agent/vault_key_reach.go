package main

import (
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/uevent"
	"github.com/osixia/atoll/agent/internal/usbdev"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The security key of a vault is reached on the side that holds the USB
// (ARCHITECTURE.md 6.0.1, « Forme du code de déverrouillage », and 11.6.5):
// through the USB VM, which relays its FIDO function alone, or on the
// computer, whose kernel already drives the whole key.

// keyReach finds the keys plugged in and holds one, for the vaults.
type keyReach struct {
	// holder tells who holds the USB now; usb is the USB VM running now.
	holder func() holders.Holder
	usb    func() *usbvm.Manager
	// class is sysfs, its class/hidraw, of the computer, and usbDevices
	// its bus/usb/devices.
	class, usbDevices string
	// watch starts, once, following the hidraw nodes of the computer by
	// the events of its kernel; changed is closed at the next one.
	watch   sync.Once
	mu      sync.Mutex
	changed chan struct{}
	follows bool
	// noted are the USB devices of the computer seen as security keys,
	// with their number on the bus: given to an islet, a key no longer has
	// a driver of the computer that tells it is one.
	noted map[string]string
}

var hidrawNode = regexp.MustCompile(`^hidraw[0-9]{1,4}$`)

// computerKeys are the FIDO functions the computer drives, when it holds
// the USB.
func (k *keyReach) computerKeys() []usbdev.HostKey {
	var keys []usbdev.HostKey
	for _, key := range usbdev.HostFIDO(k.class) {
		if hidrawNode.MatchString(key.Node) {
			keys = append(keys, key)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.noted == nil {
		k.noted = map[string]string{}
	}
	for _, key := range keys {
		if number := k.busNumber(key.USB); number != "" {
			k.noted[key.USB] = number
		}
	}
	return keys
}

// busNumber is the number of the USB device name on its bus, which changes
// at each plug; empty when unplugged.
func (k *keyReach) busNumber(name string) string {
	data, err := os.ReadFile(filepath.Join(k.usbDevices, name, "devnum"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// inIslets names, as the interface does, the security keys an islet holds:
// noted, still plugged in, but not reached (ARCHITECTURE.md 11.6.1, « Une
// clé qu’un îlot tient »).
func (k *keyReach) inIslets() []string {
	if k.holder() != holders.Computer {
		if usb := k.usb(); usb != nil {
			return usb.HeldSecurityKeys()
		}
		return nil
	}
	reached := map[string]bool{}
	for _, key := range k.computerKeys() {
		reached[key.USB] = true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var ids []string
	for name, number := range k.noted {
		switch {
		case k.busNumber(name) != number:
			delete(k.noted, name)
		case !reached[name]:
			ids = append(ids, "usb-"+agentipc.USBRef(name, agentipc.HostUSBMark(k.usbDevices, name)))
		}
	}
	slices.Sort(ids)
	return ids
}

// computerChanged is closed at the next event of a hidraw node of the
// computer; never without the events of the kernel, the check then waiting
// its whole time.
func (k *keyReach) computerChanged() <-chan struct{} {
	k.watch.Do(func() {
		events, err := uevent.Watch("hidraw")
		if err != nil {
			log.Printf("vault key: the hidraw nodes of the computer not followed: %v", err)
			return
		}
		k.mu.Lock()
		k.follows = true
		k.mu.Unlock()
		go func() {
			for range events {
				k.mu.Lock()
				if k.changed != nil {
					close(k.changed)
					k.changed = nil
				}
				k.mu.Unlock()
			}
		}()
	})
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.follows {
		return nil
	}
	if k.changed == nil {
		k.changed = make(chan struct{})
	}
	return k.changed
}

// presence names the keys plugged in, each name new at each plug, and
// gives a channel closed once they may have changed.
func (k *keyReach) presence() ([]string, <-chan struct{}) {
	if k.holder() == holders.Computer {
		// Watched before reading: a plug in between closes it.
		changed := k.computerChanged()
		var ids []string
		for _, key := range k.computerKeys() {
			ids = append(ids, "computer:"+key.Device)
		}
		return ids, changed
	}
	if usb := k.usb(); usb != nil {
		return usb.SecurityKeys()
	}
	return nil, nil
}

// elsewhere tells whether a security key is plugged in where the USB VM,
// holding the USB, does not reach it: on a socket the computer keeps, where
// the computer drives its FIDO function, which no vault uses
// (ARCHITECTURE.md 11.6.1, « Clé de sécurité »); with a channel closed at
// the next change of the hidraw nodes of the computer, nil without their
// events.
func (k *keyReach) elsewhere() (bool, <-chan struct{}) {
	if k.holder() == holders.Computer {
		return false, nil
	}
	// Watched before reading: a plug in between closes it.
	changed := k.computerChanged()
	return slices.ContainsFunc(usbdev.HostFIDO(k.class), func(key usbdev.HostKey) bool { return hidrawNode.MatchString(key.Node) }), changed
}

// down tells whether what reads the keys does not run: the USB VM, holding
// the USB, that does not start.
func (k *keyReach) down() bool {
	if k.holder() == holders.Computer {
		return false
	}
	usb := k.usb()
	return usb == nil || usb.DiagnosticState() == agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
}

// hold holds the one key plugged in for an operation: its hidraw node on
// the computer, until release.
func (k *keyReach) hold() (string, func(), error) {
	if k.holder() == holders.Computer {
		keys := k.computerKeys()
		switch {
		case len(keys) == 0:
			return "", nil, usbvm.ErrNoSecurityKey
		case len(keys) > 1:
			return "", nil, usbvm.ErrSeveralSecurityKey
		}
		path := "/dev/" + keys[0].Node
		if info, err := os.Stat(path); err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return "", nil, usbvm.ErrNoSecurityKey
		}
		return path, func() {}, nil
	}
	usb := k.usb()
	if usb == nil {
		return "", nil, usbvm.ErrNoSecurityKey
	}
	key, err := usb.OpenSecurityKey()
	if err != nil {
		return "", nil, err
	}
	return key.Path, key.Close, nil
}
