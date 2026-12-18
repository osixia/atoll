package pointer

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RefreshTouchpad runs on input changes, never on the hot Current path.
func (s *Service) RefreshTouchpad() bool {
	present := touchpadPresent("/sys/class/input", "/run/udev/data")
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.hasTouchpad != present
	s.hasTouchpad = present
	return changed
}

// Only live evdev nodes count. udev may also tag a compatibility mouse
// node, and records can outlive a removed device.
func touchpadPresent(input, database string) bool {
	events, _ := filepath.Glob(filepath.Join(input, "event*"))
	for _, event := range events {
		// sysfs provides the kernel's major:minor in a single page.
		dev, err := os.ReadFile(filepath.Join(event, "dev"))
		if err != nil {
			continue
		}
		minor, ok := strings.CutPrefix(strings.TrimSuffix(string(dev), "\n"), "13:")
		if !ok {
			continue
		}
		if _, err := strconv.ParseUint(minor, 10, 32); err != nil {
			continue
		}
		if touchpadRecord(filepath.Join(database, "c13:"+minor)) {
			return true
		}
	}
	return false
}

func touchpadRecord(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return false
	}
	found := false
	for line := range bytes.Lines(data) {
		switch string(bytes.TrimSuffix(line, []byte("\n"))) {
		case "E:ID_INPUT_TOUCHPAD=1":
			found = true
		case "E:LIBINPUT_IGNORE_DEVICE=1":
			return false
		}
	}
	return found
}
