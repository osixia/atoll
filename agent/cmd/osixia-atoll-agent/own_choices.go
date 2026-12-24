package main

import (
	"bytes"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"

	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/ownchoices"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// ownChoicesStore keeps, outside the vaults, the settings whose own choices
// are to clear for each person (policystore own_choices.go).
type ownChoicesStore interface {
	OwnChoicesToClear(person string) []string
	OwnChoicesCleared(person string, keys []string) error
	Computer() policy.Computer
}

// ownFiles is the folder of osixia-atoll-agent in the space just opened.
type ownFiles interface {
	personaldir.Files
	Remove(name string) error
}

// clearOwnChoices clears the own choices of person, in her space at space
// of the account uid just opened, of the settings the MDM locked for
// everyone since it last opened (ARCHITECTURE.md 8.2, « Qui verrouille »):
// those the interface keeps (ownchoices), then those osixia-atoll-agent
// keeps in its folder, files, before they are read. Each file is replaced
// whole; the list is dropped only once all are, else done again, whole, at
// the next opening: a cut leaves no choice back. It logs each setting
// cleared and the person, never a value. sealer seals the files the person
// may not change alone.
//
// importing tells that the settings of an import are not all in the space
// yet (importWaiting): they may bring back choices as old as the export,
// so that the list stays whole until the opening that finds them.
func clearOwnChoices(store ownChoicesStore, sealer *personaldir.Sealer, person, space string, uid int, files ownFiles, importing bool) {
	keys := store.OwnChoicesToClear(person)
	if len(keys) == 0 {
		return
	}
	var cleared []string
	var errs []error
	if c, err := ownchoices.Preferences(space, uid, keys); err != nil {
		errs = append(errs, err)
	} else {
		cleared = append(cleared, c...)
	}
	for _, clear := range agentOwnChoices {
		c, err := clear(files, keys)
		if err != nil {
			errs = append(errs, err)
		}
		cleared = append(cleared, c...)
	}
	c, err := clearAddressChoices(files, keys, store.Computer().FixedAddresses)
	if err != nil {
		errs = append(errs, err)
	}
	cleared = append(cleared, c...)
	c, err = clearLendChoice(files, sealer, person, keys)
	if err != nil {
		errs = append(errs, err)
	}
	cleared = append(cleared, c...)
	c, err = clearPortalPagesChoice(files, sealer, person, keys)
	if err != nil {
		errs = append(errs, err)
	}
	cleared = append(cleared, c...)
	slices.Sort(cleared)
	cleared = slices.Compact(cleared)
	if len(cleared) > 0 {
		log.Printf("own choices of %s, locked for everyone by the MDM, cleared: %v", person, cleared)
	}
	if err := errors.Join(errs...); err != nil {
		log.Printf("own choices of %s locked for everyone by the MDM not all cleared, again at the next opening: %v", person, err)
		return
	}
	if importing {
		return
	}
	if err := store.OwnChoicesCleared(person, keys); err != nil {
		log.Printf("own choices of %s cleared, not noted: again at the next opening: %v", person, err)
	}
}

// ownChoicesClearer clears the own choices of the space just opened by the
// settings to clear store keeps (personalSpace.clearOwn); pending tells an
// import of the person not brought into her space yet.
func ownChoicesClearer(store ownChoicesStore, sealer *personaldir.Sealer, pending func(person string) bool) func(person, space string, uid int, files ownFiles) {
	return func(person, space string, uid int, files ownFiles) {
		clearOwnChoices(store, sealer, person, space, uid, files, pending(person) || importWaiting(space))
	}
}

// importWaiting tells whether the package of an import waits in space for
// the interface to put its files in their place. The person may keep one
// there: her choices are only cleared again at each opening.
func importWaiting(space string) bool {
	_, err := os.Lstat(filepath.Join(space, portable.PackageName))
	return err == nil
}

// clearAddressChoices clears the fixed addresses the person entered: every
// one when the MDM forbade to enter any, else those where given, what it
// gives now, stands.
func clearAddressChoices(files ownFiles, keys []string, given *policy.Setting[[]policy.FixedAddress]) ([]string, error) {
	every, some := slices.Contains(keys, policy.LocalAddressesLock), slices.Contains(keys, policy.FixedAddressesLock)
	if !every && (!some || given == nil) {
		return nil, nil
	}
	var list []policy.FixedAddress
	if given != nil {
		list = given.Value
	}
	cleared, err := netvm.ClearAddresses(files, every, list)
	if err != nil || !cleared {
		return nil, err
	}
	if every {
		return []string{policy.LocalAddressesLock}, nil
	}
	return []string{policy.FixedAddressesLock}, nil
}

// clearPortalPagesChoice clears the own choice of the person on the pages
// of the captive portals: written again as open, what holds without a
// choice, rather than removed, a file missing being read as closed and the
// former one put back as older, refused.
func clearPortalPagesChoice(files ownFiles, sealer *personaldir.Sealer, person string, keys []string) ([]string, error) {
	if !slices.Contains(keys, "portalPages") {
		return nil, nil
	}
	_, err := files.Read(pagesFile, 1<<20)
	missing := errors.Is(err, fs.ErrNotExist)
	if missing && (sealer == nil || !sealer.Known(person, pagesFile)) {
		return nil, nil
	}
	if sealer == nil {
		return nil, errors.New("portal pages choice: no sealer")
	}
	sealed := sealer.Seal(files, person)
	if data, err := sealed.Read(pagesFile, 1); err == nil && string(data) == pagesOpen {
		return nil, nil
	}
	if err := sealed.Write(pagesFile, []byte(pagesOpen)); err != nil {
		return nil, err
	}
	return []string{"portalPages"}, nil
}

// lendChoiceFiles are the files of the person's own choices of lending
// (usbvm.LendMemory), each with what it holds once cleared: the way of
// lending she chose, and the docks she keeps lent without question.
var lendChoiceFiles = []struct {
	name  string
	empty []byte
}{
	{usbvm.LendModeFile, []byte{}},
	{usbvm.LendsFile, []byte("[]")},
}

// clearLendChoice clears the own choices of the person under the setting
// of lending (lend), sealed: each file written again empty, which is no
// choice, rather than removed, so that the former file put back is older
// and refused.
func clearLendChoice(files ownFiles, sealer *personaldir.Sealer, person string, keys []string) ([]string, error) {
	if !slices.Contains(keys, "lend") {
		return nil, nil
	}
	cleared := false
	var errs []error
	for _, f := range lendChoiceFiles {
		if _, err := files.Read(f.name, 1<<20); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if sealer == nil {
			errs = append(errs, errors.New("lend choice: no sealer"))
			continue
		}
		sealed := sealer.Seal(files, person)
		if data, err := sealed.Read(f.name, 16); err == nil && bytes.Equal(data, f.empty) {
			continue
		}
		if err := sealed.Write(f.name, f.empty); err != nil {
			errs = append(errs, err)
			continue
		}
		cleared = true
	}
	if cleared {
		return []string{"lend"}, errors.Join(errs...)
	}
	return nil, errors.Join(errs...)
}

// agentOwnChoices clear the choices osixia-atoll-agent keeps of keys, each
// in its own file, and give the settings they had.
var agentOwnChoices = []func(ownFiles, []string) ([]string, error){
	clearEnergyChoices, clearDeviceAccessChoices, clearLockChoices,
	removedWith(fileSendingFile, "fileSending"), removedWith(clipboardSendingFile, "clipboardSending"),
}

// editKept reads the message kept as name into m; missing, or not valid
// (read as none by its store), nothing to clear. edit clears from m the
// choices of keys and gives those it had; m is written again if any.
func editKept(files ownFiles, name string, max int64, m proto.Message, keys []string, edit func([]string) []string) ([]string, error) {
	data, err := files.Read(name, max)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if strict.Unmarshal(data, m) != nil {
		return nil, nil
	}
	cleared := edit(keys)
	if len(cleared) == 0 {
		return nil, nil
	}
	if data, err = proto.Marshal(m); err != nil {
		return nil, err
	}
	if err := files.Write(name, data); err != nil {
		return nil, err
	}
	return cleared, nil
}

// clearEnergyChoices clears the profile of energy and the optimization on
// battery the person chose.
func clearEnergyChoices(files ownFiles, keys []string) ([]string, error) {
	var c agentv1.EnergyChoices
	return editKept(files, energyFile, 256, &c, keys, func(keys []string) (cleared []string) {
		if slices.Contains(keys, "powerProfile") && c.Profile != "" {
			c.Profile = ""
			cleared = append(cleared, "powerProfile")
		}
		if slices.Contains(keys, "optimizeOnBattery") && c.OptimizeOnBattery != nil {
			c.OptimizeOnBattery = nil
			cleared = append(cleared, "optimizeOnBattery")
		}
		return cleared
	})
}

// clearDeviceAccessChoices clears the switches of the USB devices, the
// camera, the microphone and the speakers the person chose for the whole
// computer.
func clearDeviceAccessChoices(files ownFiles, keys []string) ([]string, error) {
	var a agentv1.DeviceAccess
	return editKept(files, deviceAccessFile, maxDeviceAccessBytes, &a, keys, func(keys []string) (cleared []string) {
		for _, s := range []struct {
			key              string
			disabled, chosen *bool
		}{
			{"usb", &a.UsbDisabled, &a.UsbChosen},
			{"camera", &a.CameraDisabled, &a.CameraChosen},
			{"microphone", &a.MicrophoneDisabled, &a.MicrophoneChosen},
			{"speakers", &a.SpeakersDisabled, &a.SpeakersChosen},
		} {
			if slices.Contains(keys, s.key) && (*s.disabled || *s.chosen) {
				*s.disabled, *s.chosen = false, false
				cleared = append(cleared, s.key)
			}
		}
		return cleared
	})
}

// clearLockChoices clears the delays of the lock and the way to go to a
// public place the person chose.
func clearLockChoices(files ownFiles, keys []string) ([]string, error) {
	var c agentv1.LockChoices
	return editKept(files, lockDelaysFile, 4<<10, &c, keys, func(keys []string) (cleared []string) {
		c.Delays = slices.DeleteFunc(c.Delays, func(d *agentv1.LockChoices_Delay) bool {
			key := policy.LockDelay(d.Name).Key(d.Public)
			if slices.Contains(keys, key) {
				if !slices.Contains(cleared, key) {
					cleared = append(cleared, key)
				}
				return true
			}
			return false
		})
		if slices.Contains(keys, "publicPlace") && c.PublicMode != "" {
			c.PublicMode = ""
			cleared = append(cleared, "publicPlace")
		}
		return cleared
	})
}

// removedWith removes the file name, all of it the choices of the person
// for the setting key.
func removedWith(name, key string) func(ownFiles, []string) ([]string, error) {
	return func(files ownFiles, keys []string) ([]string, error) {
		if !slices.Contains(keys, key) {
			return nil, nil
		}
		if _, err := files.Read(name, 1<<20); errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if err := files.Remove(name); err != nil {
			return nil, err
		}
		return []string{key}, nil
	}
}
