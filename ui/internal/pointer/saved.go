package pointer

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/ui/internal/labwc"
	"github.com/osixia/atoll/ui/internal/personal"
)

// The working copy of the configuration of labwc is made again at each
// opening of the session (ui/deploy/session): the choice of the person
// is kept apart, in their own settings, and applied again at the start of
// the interface, as the keyboard does.

// savedPath is where the choice is kept, beside the screens (displays.json).
func savedPath() string { return filepath.Join(personal.Dir(), "pointer.json") }

// maxSaved bounds the file read back.
const maxSaved = 4 << 10

// readSaved reads the choice kept at path, strictly; false without one or
// with one out of bounds.
func readSaved(path string) (Settings, bool) {
	if path == "" {
		return Settings{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return Settings{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSaved+1))
	if err != nil || len(data) > maxSaved {
		return Settings{}, false
	}
	var s Settings
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.More() || !s.valid() {
		return Settings{}, false
	}
	return s, true
}

func writeSaved(path string, s Settings) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return labwc.Replace(path, data)
}
