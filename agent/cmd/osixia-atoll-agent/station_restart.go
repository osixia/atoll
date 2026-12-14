package main

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"os"
	"slices"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The agent owns this file under /run. It survives the service, never a
// reboot. Its presence protects the screen even if a write was interrupted.
// The only data is the shutdown deadline, or zero during the lid grace.
func (l *stationLock) restoreLock(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lockFile = path
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var deadline int64
	if err == nil {
		defer f.Close()
		var data [8]byte
		if _, err = io.ReadFull(f, data[:]); err == nil {
			deadline = int64(binary.LittleEndian.Uint64(data[:]))
		}
	}
	if err != nil {
		log.Printf("lock: unreadable deadline, keeping the screen locked: %v", err)
		deadline = 0
	}
	// No reliable lid history across a restart. Require an unlock even if
	// the previous agent was still waiting for the lid to open.
	now := l.now()
	latest := now.Add(time.Duration(slices.Max(policy.DelayOff.Choices())) * time.Minute)
	switch {
	case deadline > 0 && deadline <= now.UnixMilli():
		l.set(agentv1.StationLock_PHASE_OFF)
	case deadline > 0 && deadline <= latest.UnixMilli():
		// The deadline is already on disk. Do not truncate it on restart.
		l.setUntil(agentv1.StationLock_PHASE_LOCKED, time.UnixMilli(deadline))
	default:
		l.set(agentv1.StationLock_PHASE_LOCKED)
	}
}

// Called under mu only on a transition or a shorter deadline. Truncation
// leaves the lock in place until the complete deadline has been written.
func (l *stationLock) saveLock() {
	if l.lockFile == "" {
		return
	}
	if l.phase == agentv1.StationLock_PHASE_UNSPECIFIED {
		if err := os.Remove(l.lockFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("lock: remove marker: %v", err)
		}
		return
	}
	var deadline int64
	switch l.phase {
	case agentv1.StationLock_PHASE_LOCKED:
		deadline = l.offAt.UnixMilli()
	case agentv1.StationLock_PHASE_OFF:
		deadline = 1
	}
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], uint64(deadline))
	if err := os.WriteFile(l.lockFile, data[:], 0600); err != nil {
		log.Printf("lock: save marker: %v", err)
	}
}
