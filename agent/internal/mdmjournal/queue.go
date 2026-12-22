package mdmjournal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Bounds of the queue: MaxRecords waiting, the oldest dropped beyond and
// counted (Dropped); maxFileBytes the file read back.
const (
	MaxRecords   = 4096
	maxFileBytes = 4 << 20
)

// queueFile is the queue as it is kept: the cursor of the last entry of
// journald read, the records waiting for the MDM, and how many were
// dropped, the queue full, since the MDM last took them.
type queueFile struct {
	Version int      `json:"version"`
	Cursor  string   `json:"cursor,omitempty"`
	Records []Record `json:"records,omitempty"`
	Dropped uint64   `json:"dropped,omitempty"`
}

const queueVersion = 1

// Queue keeps the records for the MDM, in a file of root alone, written
// whole and at once with the cursor of journald they go up to: after a
// stop, reading again from that cursor gives what was not written, so a
// record is neither lost nor kept twice.
type Queue struct {
	mu    sync.Mutex
	path  string
	max   int
	state queueFile
	dirty bool
}

// OpenQueue reads the queue at path, strictly; absent, an empty one. An
// unreadable or invalid file is an error: the caller says so, and starts
// a new queue from the end of the journal (NewQueue), what was waiting
// lost and counted as one drop.
func OpenQueue(path string) (*Queue, error) {
	q := &Queue{path: path, max: MaxRecords, state: queueFile{Version: queueVersion}}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return q, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%s: too large", path)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var s queueFile
	if err := decoder.Decode(&s); err != nil || decoder.More() {
		return nil, fmt.Errorf("%s: invalid", path)
	}
	if s.Version != queueVersion || (s.Cursor != "" && !ValidCursor(s.Cursor)) || len(s.Records) > MaxRecords {
		return nil, fmt.Errorf("%s: invalid", path)
	}
	q.state = s
	return q, nil
}

// NewQueue is an empty queue at path that counts lost records, for a file
// that could not be read.
func NewQueue(path string, lost uint64) *Queue {
	return &Queue{path: path, max: MaxRecords, state: queueFile{Version: queueVersion, Dropped: lost}, dirty: true}
}

// Cursor is that of the last entry read, empty before the first.
func (q *Queue) Cursor() string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.state.Cursor
}

// Read keeps r, read from the journal at cursor.
func (q *Queue) Read(r *Record, cursor string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state.Cursor, q.dirty = cursor, true
	if len(q.state.Records) >= q.max {
		n := len(q.state.Records) - q.max + 1
		q.state.Records = append(q.state.Records[:0], q.state.Records[n:]...)
		q.state.Dropped += uint64(n)
	}
	q.state.Records = append(q.state.Records, *r)
}

// Waiting gives the records waiting, the oldest first, and how many were
// dropped before them: what the MDM is to be given.
func (q *Queue) Waiting() ([]Record, uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]Record(nil), q.state.Records...), q.state.Dropped
}

// Taken removes the n oldest records and the dropped count the MDM
// confirmed it received, once it did.
func (q *Queue) Taken(n int, dropped uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n = min(max(n, 0), len(q.state.Records))
	q.state.Records = append(q.state.Records[:0], q.state.Records[n:]...)
	q.state.Dropped -= min(dropped, q.state.Dropped)
	q.dirty = true
}

// Flush writes the queue when it changed: a new file renamed over the old
// one, synced, of root alone.
func (q *Queue) Flush() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.dirty {
		return nil
	}
	data, err := json.Marshal(q.state)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(q.path), ".mdm-journal-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), q.path); err != nil {
		return err
	}
	q.dirty = false
	return nil
}
