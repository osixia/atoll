// Package labwc edits the configuration of the labwc compositor the
// interface runs in. Each setting owns a block between its own markers, so
// that the rest of a file, written by the product, is never touched; labwc
// then reloads its configuration.
package labwc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// pid is the compositor the interface runs in: labwc gives its process ID to
// the programs it starts.
func pid() (int, bool) {
	pid, err := strconv.Atoi(os.Getenv("LABWC_PID"))
	if err != nil || pid <= 0 {
		return 0, false
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return pid, err == nil && strings.TrimSpace(string(comm)) == "labwc"
}

// Running reports whether the interface runs in labwc.
func Running() bool {
	_, ok := pid()
	return ok
}

// Exit ends the compositor, and with it the session it holds, as labwc
// --exit does, on SIGTERM.
func Exit() error {
	pid, ok := pid()
	if !ok {
		return errors.New("labwc introuvable")
	}
	return syscall.Kill(pid, syscall.SIGTERM)
}

// ErrReload is returned when the settings are saved but labwc could not
// reload them.
var ErrReload = errors.New("Le réglage est enregistré, mais il ne s’applique pas encore. Fermez votre session, puis rouvrez-la.")

// Reload asks labwc to reload its configuration, on SIGHUP.
func Reload() error {
	pid, ok := pid()
	if !ok || syscall.Kill(pid, syscall.SIGHUP) != nil {
		return ErrReload
	}
	return nil
}

// Markers delimit a block of settings in a file.
type Markers struct{ Begin, End string }

// Block finds the settings between the markers.
func (m Markers) Block(config string) (block string, found bool) {
	begin, end, found := m.find(config)
	if !found {
		return "", false
	}
	return config[begin+len(m.Begin) : end-len(m.End)], true
}

// find returns the offsets of the block, markers included.
func (m Markers) find(config string) (begin, end int, found bool) {
	begin = strings.Index(config, m.Begin)
	end = strings.Index(config, m.End)
	if begin < 0 || end < begin {
		return 0, 0, false
	}
	return begin, end + len(m.End), true
}

// Set replaces the block, markers included, with rendered. Without a block,
// rendered goes before the last closing, or at the end of the file when
// closing is empty; ok is false when closing is missing.
func (m Markers) Set(config, rendered, closing string) (string, bool) {
	if begin, end, found := m.find(config); found {
		return config[:begin] + rendered + config[end:], true
	}
	if closing == "" {
		if config != "" && !strings.HasSuffix(config, "\n") {
			config += "\n"
		}
		return config + rendered + "\n", true
	}
	i := strings.LastIndex(config, closing)
	if i < 0 {
		return "", false
	}
	return config[:i] + "  " + rendered + "\n" + config[i:], true
}

// Replace writes a file atomically.
func Replace(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
