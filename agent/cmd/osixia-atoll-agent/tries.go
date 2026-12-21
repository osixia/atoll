package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// The wrong secrets and recovery codes of each person (ARCHITECTURE.md
// 6.0.1, « Essais »), kept by osixia-atoll-agent in a file of root alone so that a
// restart of osixia-atoll-agent does not give the tries back. With a TPM, a
// monotonic counter of the TPM (counter) goes up at each wrong try, before
// the file is written: a file left behind it, by a cut or by an older copy
// of the disk put back, adds the tries it missed to every person, never
// takes any away.

// monotonic is a counter that only goes up, that of the TPM.
type monotonic interface {
	Read() (uint64, error)
	Increment() (uint64, error)
}

type triesFile struct {
	Version int `json:"version"`
	Penalty int `json:"penalty,omitempty"`
	// Counter is the value of the counter of the TPM when the file was
	// written, 0 without.
	Counter uint64 `json:"counter,omitempty"`
	// Refused are the wrong tries of each person since her right one.
	Refused map[string]int `json:"refused,omitempty"`
}

const (
	triesVersion = 1
	maxTriesFile = 64 << 10
	// maxTriesPeople bounds the people of the file, as their policies.
	maxTriesPeople = 1024
	// maxRefused bounds a count, well past the longest wait.
	maxRefused = 1 << 20
)

type triesStore struct {
	path    string
	counter monotonic
	mu      sync.Mutex
	f       triesFile
}

// openTries reads the tries kept in path; counter is that of the TPM, nil
// without one.
func openTries(path string, counter monotonic) *triesStore {
	t := &triesStore{path: path, counter: counter, f: triesFile{Version: triesVersion}}
	opened, err := os.Open(path)
	var data []byte
	if err == nil {
		data, err = io.ReadAll(io.LimitReader(opened, maxTriesFile+1))
		opened.Close()
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return t
	case err != nil || len(data) > maxTriesFile:
		log.Printf("vault tries: %s not read, every person waits: %v", path, err)
		t.f.Penalty = max(t.f.Penalty, vaultFreeTries)
		return t
	}
	var f triesFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var tail any
	if d.Decode(&f) != nil || d.Decode(&tail) != io.EOF || f.Version != triesVersion || len(f.Refused) > maxTriesPeople || f.Penalty < 0 || f.Penalty > maxRefused {
		log.Printf("vault tries: %s not valid, every person waits", path)
		t.f.Penalty = max(t.f.Penalty, vaultFreeTries)
		return t
	}
	for person, n := range f.Refused {
		if !validPersonID(person) || n < 0 || n > maxRefused {
			log.Printf("vault tries: %s not valid, every person waits", path)
			t.f.Penalty = max(t.f.Penalty, vaultFreeTries)
			return t
		}
	}
	t.f = f
	return t
}

// Refused gives the wrong tries of person, those the counter of the TPM
// counted beyond the file added first to everyone.
func (t *triesStore) Refused(person string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUp()
	if n, ok := t.f.Refused[person]; ok {
		return n
	}
	return t.f.Penalty
}

// catchUp adds to every person the tries the counter counted past the file;
// with t.mu held.
func (t *triesStore) catchUp() {
	if t.counter == nil {
		return
	}
	c, err := t.counter.Read()
	if err != nil {
		// Unread, the tries it counted past the file may be missed, as
		// after a copy of the disk put back: every person waits.
		log.Printf("vault tries: counter of the TPM not read, every person waits: %v", err)
		t.distrust()
		t.save()
		return
	}
	if c < t.f.Counter {
		// Below the file: the counter was removed and defined again, by
		// someone who could: every person waits, the file kept.
		log.Printf("vault tries: counter of the TPM below the file (%d < %d): every person waits", c, t.f.Counter)
		t.distrust()
		t.f.Counter = c
		t.save()
		return
	}
	if c == t.f.Counter {
		return
	}
	missed := int(min(c-t.f.Counter, maxRefused))
	log.Printf("vault tries: %d tries counted by the TPM, not by the file: added to every person", missed)
	t.f.Penalty = min(t.f.Penalty+missed, maxRefused)
	for person, n := range t.f.Refused {
		t.f.Refused[person] = min(n+missed, maxRefused)
	}
	t.f.Counter = c
	t.save()
}

// distrust makes every person wait, as after vaultFreeTries wrong tries:
// the counter of the TPM cannot tell the tries the file may have lost.
// With t.mu held.
func (t *triesStore) distrust() {
	t.f.Penalty = max(t.f.Penalty, vaultFreeTries)
	for person, n := range t.f.Refused {
		t.f.Refused[person] = max(n, vaultFreeTries)
	}
}

// CounterUnavailable is told when the counter of the TPM could not be
// opened: tpm, the computer has a TPM. A file written with the counter
// (Counter > 0), or a TPM there, may hide a copy of the disk put back
// while the counter is kept away: every person waits, rather than trust
// the file alone.
func (t *triesStore) CounterUnavailable(tpm bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.counter != nil || !tpm && t.f.Counter == 0 {
		return
	}
	log.Printf("vault tries: counter of the TPM unavailable (counted %d before): every person waits", t.f.Counter)
	t.distrust()
	t.save()
}

// Wrong counts a wrong try of person: the counter of the TPM first, then
// the file.
func (t *triesStore) Wrong(person string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUp()
	if t.counter != nil {
		if c, err := t.counter.Increment(); err != nil {
			// Not counted by the TPM, the try could be lost with the
			// file: every person waits.
			log.Printf("vault tries: counter of the TPM not counted, every person waits: %v", err)
			t.distrust()
		} else {
			t.f.Counter = c
		}
	}
	if t.f.Refused == nil {
		t.f.Refused = map[string]int{}
	}
	n, ok := t.f.Refused[person]
	if !ok {
		n = t.f.Penalty
	}
	if len(t.f.Refused) < maxTriesPeople || ok {
		t.f.Refused[person] = min(n+1, maxRefused)
	} else {
		t.f.Penalty = maxRefused
	}
	t.save()
}

// GiveBack takes back the try Wrong counted for person whose secret was
// never checked (vaults.settle): in the file alone, the counter of the TPM
// only going up; its value stays that of the file.
func (t *triesStore) GiveBack(person string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUp()
	if n, ok := t.f.Refused[person]; ok && n > 0 {
		t.f.Refused[person] = n - 1
		t.save()
	}
}

// Right forgets the wrong tries of person, her right secret or code given.
func (t *triesStore) Right(person string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUp()
	if t.f.Refused == nil {
		t.f.Refused = map[string]int{}
	}
	if t.f.Penalty == 0 {
		delete(t.f.Refused, person)
	} else {
		if _, ok := t.f.Refused[person]; ok || len(t.f.Refused) < maxTriesPeople {
			t.f.Refused[person] = 0
		}
	}
	t.save()
}

// save writes the file whole, aside then renamed; with t.mu held.
func (t *triesStore) save() {
	data, err := json.Marshal(t.f)
	if err == nil {
		err = writeRootFile(t.path, data)
	}
	if err != nil {
		log.Printf("vault tries: not kept: %v", err)
	}
}

// writeRootFile replaces path by data, for root alone: written aside,
// flushed, then renamed.
func writeRootFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tries-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Forget removes only this identity's entry, preserving penalties and the TPM
// counter of everyone else. IDs of deleted persons are never used again.
func (t *triesStore) Forget(person string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.catchUp()
	old, exists := t.f.Refused[person]
	delete(t.f.Refused, person)
	data, err := json.Marshal(t.f)
	if err == nil {
		err = writeRootFile(t.path, data)
	}
	if err != nil {
		if exists {
			t.f.Refused[person] = old
		}
		return err
	}
	return nil
}
