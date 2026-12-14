package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"github.com/osixia/atoll/contracts/regional"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// windowsLayouts are the keyboard layouts of Windows (KLID) of the XKB
// layouts the interface offers; another one leaves Windows as it is.
var windowsLayouts = map[string]string{
	"fr": "0000040c", "fr+oss": "0000040c", "fr+latin9": "0000040c", "fr+afnor": "0001040c", "fr+bepo": "0002040c",
	"be": "0000080c", "ch+fr": "0000100c", "ca": "00001009",
	"us": "00000409", "us+intl": "00020409", "gb": "00000809",
	"de": "00000407", "es": "0000040a", "it": "00000410",
}

var klid = regexp.MustCompile(`^[0-9a-f]{8}$`)

// keyboardFile keeps the layout of the computer, written by the service of
// the system, read at each opening of session by the helper of the person.
func keyboardFile() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "OsixiaAtoll", "keyboard")
}

// SetKeyboard keeps the layout of the computer for the session of the person:
// the helper of the opening of session applies it (KeyboardInSession). The
// service of the system never writes the settings of the person; a change
// during a session applies at its next opening (a known limit).
func SetKeyboard(layout, variant string) error {
	if !regional.ValidKeyboard(layout, variant) {
		return errors.New("invalid keyboard")
	}
	name := layout
	if variant != "" {
		name += "+" + variant
	}
	id, ok := windowsLayouts[name]
	if !ok {
		return nil
	}
	path := keyboardFile()
	partial := path + ".partial"
	if err := os.WriteFile(partial, []byte(id), 0o644); err != nil {
		return err
	}
	return os.Rename(partial, path)
}

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	loadKeyboardLayout    = user32.NewProc("LoadKeyboardLayoutW")
	systemParametersInfo  = user32.NewProc("SystemParametersInfoW")
	errKeyboardNotApplied = errors.New("keyboard layout not applied")
)

const (
	klfActivate            = 0x1
	spiSetDefaultInputLang = 0x5A
	spifSendChange         = 0x2
)

// KeyboardInSession applies, in the session of the person, the layout the
// service kept: the first of their layouts, and the one of the session.
func KeyboardInSession() error {
	b, err := os.ReadFile(keyboardFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(b))
	if !klid.MatchString(id) {
		return errors.New("invalid keyboard layout")
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Keyboard Layout\Preload`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	err = k.SetStringValue("1", id)
	k.Close()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return err
	}
	hkl, _, _ := loadKeyboardLayout.Call(uintptr(unsafe.Pointer(name)), klfActivate)
	if hkl == 0 {
		return errKeyboardNotApplied
	}
	if ok, _, _ := systemParametersInfo.Call(spiSetDefaultInputLang, 0, uintptr(unsafe.Pointer(&hkl)), spifSendChange); ok == 0 {
		return errKeyboardNotApplied
	}
	return nil
}
