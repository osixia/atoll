package mdmjournal

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// Bounds of the queue: MaxRecords waiting, the oldest dropped beyond and
// counted (Dropped); MaxBatch given at once (Give); maxFileBytes the file
// read back.
const (
	MaxRecords   = 4096
	MaxBatch     = 512
	maxFileBytes = 4 << 20
	// maxOfKind bounds the records waiting of each kind of repeated: a
	// tunnel that comes and goes for days, codes tried again and again,
	// never push out the rest.
	maxOfKind = 512
)

// repeated are the kinds a failure in a loop repeats, grouped by the
// minute only (LogRepeated).
var repeated = map[string]bool{"vault-code": true, "activation-code": true, "admin-code-refused": true, "tunnel": true, "update-failed": true, "update-done": true, "islet-refused": true}

// queueFile is the queue as it is kept: ID names it to the MDM, 16 random
// bytes drawn with it; the cursor of the last entry of journald read; Last,
// the number of the last record kept; the records waiting for the MDM; and
// how many were dropped, the queue full, since its start.
type queueFile struct {
	Version int      `json:"version"`
	ID      []byte   `json:"id"`
	Cursor  string   `json:"cursor,omitempty"`
	Last    uint64   `json:"last,omitempty"`
	Records []Record `json:"records,omitempty"`
	Dropped uint64   `json:"dropped,omitempty"`
}

const (
	queueVersion = 2
	queueIDBytes = 16
)

func newQueueFile() queueFile {
	id := make([]byte, queueIDBytes)
	rand.Read(id) // Never fails (crypto/rand).
	return queueFile{Version: queueVersion, ID: id}
}

// valid tells whether s, read back, holds together: its numbers grow, up
// to Last.
func (s *queueFile) valid() bool {
	if s.Version != queueVersion || len(s.ID) != queueIDBytes || (s.Cursor != "" && !ValidCursor(s.Cursor)) || len(s.Records) > MaxRecords {
		return false
	}
	var before uint64
	for _, r := range s.Records {
		if r.Number <= before || r.Number > s.Last {
			return false
		}
		before = r.Number
	}
	return true
}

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
	// given is the highest number given to the MDM since the queue was
	// opened: it confirms nothing beyond.
	given uint64
}

// OpenQueue reads the queue at path, strictly; absent, an empty one. An
// unreadable or invalid file is an error: the caller says so, and starts
// a new queue from the end of the journal (NewQueue), what was waiting
// lost and counted as one drop.
func OpenQueue(path string) (*Queue, error) {
	q := &Queue{path: path, max: MaxRecords, state: newQueueFile()}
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
	if !s.valid() {
		return nil, fmt.Errorf("%s: invalid", path)
	}
	// Written again before anything is given: a stop may have come between
	// the rename and the sync of its directory (flush), and a power cut
	// would still bring the queue before it back.
	q.state, q.dirty = s, true
	return q, nil
}

// NewQueue is an empty queue at path that counts lost records, for a file
// that could not be read.
func NewQueue(path string, lost uint64) *Queue {
	q := &Queue{path: path, max: MaxRecords, state: newQueueFile(), dirty: true}
	q.state.Dropped = lost
	return q
}

// Cursor is that of the last entry read, empty before the first.
func (q *Queue) Cursor() string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.state.Cursor
}

// Read keeps r, read from the journal at cursor, under the next number.
func (q *Queue) Read(r *Record, cursor string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state.Cursor, q.dirty = cursor, true
	// Make room within the kind first. At both limits this already
	// frees a slot, preserving the oldest unrelated event.
	if repeated[r.Kind] {
		q.makeRoomForKind(r.Kind)
	}
	if len(q.state.Records) >= q.max {
		n := len(q.state.Records) - q.max + 1
		q.state.Records = append(q.state.Records[:0], q.state.Records[n:]...)
		q.state.Dropped += uint64(n)
	}
	q.state.Last++
	kept := *r
	kept.Number = q.state.Last
	q.state.Records = append(q.state.Records, kept)
}

// makeRoomForKind drops the oldest record of kind at its limit.
// Called with q.mu held, before appending the new record.
func (q *Queue) makeRoomForKind(kind string) {
	oldest, count := -1, 0
	for i := range q.state.Records {
		if q.state.Records[i].Kind == kind {
			if oldest < 0 {
				oldest = i
			}
			count++
		}
	}
	if count >= maxOfKind {
		q.state.Records = slices.Delete(q.state.Records, oldest, oldest+1)
		q.state.Dropped++
	}
}

// Waiting gives the records waiting, the oldest first, and how many were
// dropped since the start of the queue.
func (q *Queue) Waiting() ([]Record, uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]Record(nil), q.state.Records...), q.state.Dropped
}

var errNotGiven = errors.New("confirmation of entries not given")

// Taken removes the records of the queue id up to the number through, the
// MDM having confirmed it keeps them, and writes the queue. By their number,
// not their count: some given may have been dropped since. Beyond what was
// given, or for another queue, it removes nothing.
func (q *Queue) Taken(id []byte, through uint64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !bytes.Equal(id, q.state.ID) || through == 0 || through > q.given {
		return errNotGiven
	}
	n := 0
	for n < len(q.state.Records) && q.state.Records[n].Number <= through {
		n++
	}
	if n > 0 {
		q.state.Records = slices.Delete(q.state.Records, 0, n)
		q.dirty = true
	}
	return q.flush()
}

// Flush writes the queue when it changed: a new file renamed over the old
// one, both synced, of root alone.
func (q *Queue) Flush() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.flush()
}

// syncDir makes the names of a directory durable; moved by tests.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// RemoveQueue removes the queue at path, if any, durably: a power cut does
// not bring back what waited.
func RemoveQueue(path string) error {
	if err := os.Remove(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// flush is Flush, called with q.mu held. Until the directory is synced too,
// the queue is not written: a power cut could bring the one before back,
// its numbers used again for other records.
func (q *Queue) flush() error {
	if !q.dirty {
		return nil
	}
	// This file is never HTML. Escaping each '&' in a file name as six
	// bytes would put a full queue of valid names over the read limit.
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(q.state); err != nil {
		return err
	}
	if data.Len() > maxFileBytes {
		return fmt.Errorf("%s: too large", q.path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(q.path), ".mdm-journal-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data.Bytes()); err != nil {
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
	if err := syncDir(filepath.Dir(q.path)); err != nil {
		return err
	}
	q.dirty = false
	return nil
}
