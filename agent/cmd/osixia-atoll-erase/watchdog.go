package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// watchdogs are the hardware watchdogs of the computer, in sys, "/sys", and
// dev, "/dev". systemd (262, src/core/main.c and src/shutdown/shutdown.c)
// disarms its own when the computer turns off, but leaves it armed and feeds
// it no more, for RebootWatchdogSec=, when it restarts, as anyone may ask
// while the islets are cut; and some cannot be disarmed (nowayout). One left
// so would restart the computer in the middle of the erasing, or of the last
// screen.
type watchdogs struct {
	sys, dev string
	log      func(error)
}

const (
	// feedMost and feedUnknown are the longest between two feedings, and
	// what it is for a watchdog that does not tell its time.
	feedMost    = 10 * time.Second
	feedUnknown = time.Second
)

// feed feeds, until the computer is off, every watchdog left armed. It looks
// at nothing of the erasing: a disk that no longer answers keeps the screen
// that says not to turn the computer off, when a restart could leave a
// computer that no longer starts, taken for one erased. A kernel that hangs
// feeds no more, and the computer restarts.
func (w watchdogs) feed() {
	dirs, _ := filepath.Glob(filepath.Join(w.sys, "class/watchdog/watchdog*"))
	for _, dir := range dirs {
		// Opened, one at rest would be armed.
		if b, err := os.ReadFile(filepath.Join(dir, "state")); err == nil && strings.TrimSpace(string(b)) == "inactive" {
			continue
		}
		go w.keep(filepath.Join(w.dev, filepath.Base(dir)), every(filepath.Join(dir, "timeout")))
	}
	if len(dirs) == 0 {
		// An old driver, which systemd takes too, has this name alone.
		if path := filepath.Join(w.dev, "watchdog"); exists(path) {
			go w.keep(path, feedUnknown)
		}
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// every is the time between two feedings of a watchdog, a quarter of its
// own, kept in seconds in the file timeout.
func every(timeout string) time.Duration {
	b, err := os.ReadFile(timeout)
	if err != nil {
		return feedUnknown
	}
	seconds, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 31)
	if err != nil || seconds == 0 {
		return feedUnknown
	}
	return min(time.Duration(seconds)*time.Second/4, feedMost)
}

// keep feeds the watchdog at path, never closed: closed, some stop and some
// do not. What fails is tried again sooner, and said once.
func (w watchdogs) keep(path string, every time.Duration) {
	var f *os.File
	said := false
	for {
		var err error
		if f == nil {
			f, err = os.OpenFile(path, os.O_WRONLY, 0)
		}
		if err == nil {
			// Any byte feeds it, but V, which would let it be disarmed.
			_, err = f.Write([]byte{0})
		}
		next := every
		if err != nil {
			next = min(every, feedUnknown)
			if !said {
				said = true
				w.log(fmt.Errorf("watchdog not fed: %w", err))
			}
		}
		time.Sleep(next)
	}
}
