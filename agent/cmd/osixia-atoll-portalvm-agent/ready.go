package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The VM is ready for its snapshot once the browser runs and its processors
// stay under calmLoad for calmFor, or at the latest calmWait after the
// browser started. A browser that stops starts the wait again: a snapshot
// without it would open nothing.
const (
	calmLoad = 25
	calmFor  = 3
	calmWait = 30
)

// ready tells the computer, on the console, the moment of the snapshot, by
// the words osixia-atoll-agent waits for (managed_portal.go).
func ready() {
	var total, idle uint64
	calm, waited := 0, 0
	for calm < calmFor && waited < calmWait {
		time.Sleep(time.Second)
		if !browserRuns("/proc") {
			calm, waited = 0, 0
			continue
		}
		waited++
		// Without a measure, the longest wait.
		t, i, err := processors("/proc")
		if err != nil {
			continue
		}
		if busy(t-total, i-idle) < calmLoad {
			calm++
		} else {
			calm = 0
		}
		total, idle = t, i
	}
	log.Printf("osixia-atoll-browser-ready: idle after %d s, calm %d s", waited, calm)
}

// busy is the part of the time of the processors spent working, in percent.
func busy(total, idle uint64) uint64 {
	if total == 0 || idle > total {
		return 0
	}
	return (total - idle) * 100 / total
}

// processors gives the time of all the processors, and that spent idle.
func processors(proc string) (total, idle uint64, err error) {
	b, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return 0, 0, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	fields := strings.Fields(line)
	if len(fields) < 8 || fields[0] != "cpu" {
		return 0, 0, errors.New("unknown /proc/stat")
	}
	for n, f := range fields[1:8] {
		v, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return 0, 0, err
		}
		total += v
		if n == 3 {
			idle = v
		}
	}
	return total, idle, nil
}

// browserRuns tells whether the browser runs, by the name of its program.
func browserRuns(proc string) bool {
	names, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "comm"))
	for _, name := range names {
		if b, err := os.ReadFile(name); err == nil && strings.TrimSpace(string(b)) == "firefox-esr" {
			return true
		}
	}
	return false
}
