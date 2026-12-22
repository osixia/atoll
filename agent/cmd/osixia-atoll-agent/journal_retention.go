package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"

	"github.com/osixia/atoll/contracts/policy"
)

// journalRetentionPath is the drop-in of journald osixia-atoll-agent
// writes, in /etc so that journald reads it from the next start, before
// the agent; its name sorts after the configuration of our ISO
// (90-osixia-atoll.conf, which it never replaces).
const journalRetentionPath = "/etc/systemd/journald.conf.d/91-osixia-atoll-retention.conf"

// journalRetention gives journald the longest the journal of the computer
// keeps an entry (journalRetention, ARCHITECTURE.md 13.2, « Où il est
// gardé, sur notre ISO »), on our ISO only: in an added session the Linux
// and its journal are the person's. Its limit of size stays journald's.
// apply runs at the start of osixia-atoll-agent and after every change of
// the policies, one at a time; it writes the file when it changes, then
// has journald read it again and removes at once what is older.
type journalRetention struct {
	mu   sync.Mutex
	path string
	days func() int
	// reload has journald read its configuration again; vacuum removes the
	// files of the journal older than days.
	reload func(ctx context.Context) error
	vacuum func(ctx context.Context, days int) error
	// loaded is the retention journald applies, 0 while unknown.
	loaded int
}

func newJournalRetention(days func() int) *journalRetention {
	return &journalRetention{path: journalRetentionPath, days: days,
		reload: func(ctx context.Context) error {
			return exec.CommandContext(ctx, "/usr/bin/systemctl", "reload", "systemd-journald.service").Run()
		},
		vacuum: func(ctx context.Context, days int) error {
			// journalctl removes the files itself: in a unit of its own,
			// the confinement of osixia-atoll-agent not letting it write
			// the journal.
			_, err := systemRun(ctx, "osixia-atoll-journal-vacuum", "/usr/bin/journalctl", fmt.Sprintf("--vacuum-time=%dd", days))
			return err
		},
	}
}

func (r *journalRetention) apply(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	days := r.days()
	// Checked again: nothing else ever reaches journald.
	if !slices.Contains(policy.JournalRetentionChoices, days) {
		log.Printf("journal retention: %d days refused", days)
		return
	}
	changed, err := writeJournalRetention(r.path, days)
	if err != nil {
		log.Printf("journal retention: %v", err)
		return
	}
	if !changed && (r.loaded == days || r.loaded == 0) {
		// Unchanged since the start of the computer, journald read it then.
		r.loaded = days
		return
	}
	if err := r.reload(ctx); err != nil {
		r.loaded = -1
		log.Printf("journal retention: journald not reloaded, %d days from the next start: %v", days, err)
		return
	}
	r.loaded = days
	if err := r.vacuum(ctx, days); err != nil {
		log.Printf("journal retention: older files not removed yet: %v", err)
	}
	log.Printf("journal retention: %d days", days)
}

// journalRetentionConf is the drop-in for days.
func journalRetentionConf(days int) []byte {
	return fmt.Appendf(nil, "# Osixia Atoll: the longest the journal of this computer keeps an entry.\n"+
		"# Written by osixia-atoll-agent from the configuration of the computer; changes here are lost.\n"+
		"[Journal]\nMaxRetentionSec=%dd\n", days)
}

// writeJournalRetention writes the drop-in for days at path, atomically and
// never through a link, telling whether it changed.
func writeJournalRetention(path string, days int) (bool, error) {
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return false, fmt.Errorf("%s is not a directory", dir)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	data := journalRetentionConf(days)
	if current, err := readSmall(path, 4<<10); err == nil && bytes.Equal(current, data) {
		return false, nil
	}
	// A temporary name journald does not read: it reads *.conf only.
	file, err := os.CreateTemp(dir, ".osixia-atoll-retention-")
	if err != nil {
		return false, err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o644); err != nil {
		file.Close()
		return false, err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return false, err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return false, err
	}
	if err := file.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(file.Name(), path)
}
