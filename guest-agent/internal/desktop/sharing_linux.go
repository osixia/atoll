package desktop

import (
	"fmt"
	"os"
	"path/filepath"
)

// SetSharing overrides the installed launchers for this session only. No
// system file or permission changes; desktop menus follow their normal events.
func SetSharing(available bool) error {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		base = filepath.Join(home, ".local", "share")
	}
	if !filepath.IsAbs(base) {
		return fmt.Errorf("relative XDG_DATA_HOME")
	}
	for _, rel := range []string{"applications/osixia-atoll-send-files.desktop", "kio/servicemenus/osixia-atoll-send.desktop"} {
		path := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		// A tombstone hides the system entry; when enabled, the system template
		// becomes visible again. These exact overrides belong to this service.
		if available {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else if err := os.WriteFile(path, []byte("[Desktop Entry]\nHidden=true\n"), 0600); err != nil {
			return err
		}
	}
	return nil
}
