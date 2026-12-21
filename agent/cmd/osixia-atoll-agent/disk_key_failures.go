package main

import (
	"log"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// The failures of the renewal of the volume keys (disk_key.go), counted
// one after the other across the starts (ARCHITECTURE.md 6.0.1, « Premier
// démarrage »): from diskKeyFailing on, the start window says it, with
// whom to ask. In root, never in data, which the renewal rewrites: the
// directory of osixia-atoll-disk-key.service (its StateDirectory), written
// by the renewal and by the sealing when it cannot start it, both with full
// privileges, read by osixia-atoll-agent, strictly.
const (
	diskKeyFailures = "/var/lib/osixia-atoll-disk-key/failures"
	diskKeyFailing  = 3
	// diskKeyFailuresMax bounds the count: written in two digits at most.
	diskKeyFailuresMax = 99
)

// noteAttempt counts how the renewal ended, once it reached its end, never
// on a panic: a failure adds one, a renewal that ended without one puts the
// count back to zero, a stop (shutdown) leaves it.
func (s diskSeal) noteAttempt(failed, interrupted bool) {
	if s.failures == "" {
		return
	}
	switch {
	case failed:
		s.countFailure()
	case !interrupted:
		if err := os.Remove(s.failures); err != nil && !os.IsNotExist(err) {
			log.Printf("volume key: count of the failures: %v", err)
		}
	}
}

// noteServiceEnd counts, after osixia-atoll-disk-key.service, an end that
// the renewal could not count itself (its ExecStopPost, with the variables
// systemd gives it). The renewal counts every end it reaches and exits 0
// (noteAttempt), stopped by the shutdown included: success is counted
// already. A stop beyond TimeoutStopSec ends in timeout, the only timeout
// of a service started once its program is executed (Type=exec): a stop,
// not a failure. Every other result failed before the renewal could count
// it (its program not executed, a panic, a runtime error, killed by
// another signal than that of a stop): one failure. Without a result, not
// run by systemd: nothing.
func (s diskSeal) noteServiceEnd(result, code, status string) {
	if !serviceWord(result) {
		return
	}
	switch result {
	case "success", "timeout":
		return
	}
	if !serviceWord(code) {
		code = "?"
	}
	if !serviceWord(status) {
		status = "?"
	}
	log.Printf("volume key: the renewal ended by %s (%s %s)", result, code, status)
	s.countFailure()
}

// serviceWord tells a value of systemd's variables, read strictly: a short
// word of letters, digits and dashes (exit-code, 203, TERM).
func serviceWord(v string) bool {
	if v == "" || len(v) > 32 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// countFailure adds one to the count: a renewal that failed, or one that
// the sealing could not start (sealDisks), or one that ended before it
// could count it (noteServiceEnd). The directory made when the
// renewal never ran yet, by the sealing, with full privileges like it.
func (s diskSeal) countFailure() {
	if s.failures == "" {
		return
	}
	if err := os.Mkdir(filepath.Dir(s.failures), 0o755); err != nil && !os.IsExist(err) {
		log.Printf("volume key: count of the failures: %v", err)
		return
	}
	n := min(readFailures(s.failures)+1, diskKeyFailuresMax)
	if err := writeFailures(s.failures, n); err != nil {
		log.Printf("volume key: count of the failures: %v", err)
		return
	}
	log.Printf("volume key: %d failures in a row", n)
}

// readFailures reads the count, strictly: a regular file of one or two
// digits, not a link; anything else counts none.
func readFailures(path string) int {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return 0
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > 2 {
		return 0
	}
	var b [3]byte
	n, _ := f.Read(b[:])
	if n < 1 || n > 2 {
		return 0
	}
	for _, c := range b[:n] {
		if c < '0' || c > '9' {
			return 0
		}
	}
	v, err := strconv.Atoi(string(b[:n]))
	if err != nil {
		return 0
	}
	return v
}

// writeFailures writes the count whole, synchronized, then puts it in place.
func writeFailures(path string, n int) error {
	tmp := path + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.Itoa(n))
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// readFailing tells whether the renewal failed diskKeyFailing times in a
// row, from the count at path, none without.
func (d *diskKeyRenewal) readFailing(c *changes) {
	if d.failures == "" {
		return
	}
	failing := readFailures(d.failures) >= diskKeyFailing
	d.mu.Lock()
	changed := d.failing != failing
	d.failing = failing
	d.mu.Unlock()
	if changed {
		c.bump()
	}
}

func (d *diskKeyRenewal) isFailing() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.failing
}
