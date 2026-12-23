package journalout

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeJournal is a journald that can stop reading, take lines without
// writing them, or cut the connection.
type fakeJournal struct {
	mu                   sync.Mutex
	full, dropping, gone bool
	text                 strings.Builder
	marks, told          int
}

func (f *fakeJournal) set(change func()) { f.mu.Lock(); defer f.mu.Unlock(); change() }

func (f *fakeJournal) send(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.gone:
		return -1, unix.EPIPE
	case f.full:
		return -1, unix.EAGAIN
	case f.dropping:
		return len(b), nil
	}
	f.text.Write(b)
	f.marks++
	return len(b), nil
}

func (f *fakeJournal) reopen() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone || f.full {
		return errors.New("no journald")
	}
	return nil
}

func (f *fakeJournal) lines() string { f.mu.Lock(); defer f.mu.Unlock(); return f.text.String() }

func fastWriter(f *fakeJournal) *Writer {
	w := newWriter(f.send, f.reopen, func() string { f.mu.Lock(); defer f.mu.Unlock(); return fmt.Sprint(f.marks) },
		func() { f.set(func() { f.told++ }) })
	w.checkAfter, w.confirmAfter, w.grace, w.maxPause = 20*time.Millisecond, 10*time.Millisecond, 100*time.Millisecond, 30*time.Millisecond
	return w
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

func idle(w *Writer) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.timer == nil && w.since.IsZero() && len(w.sent.lines) == 0
}

// Working, each line goes at once and no timer stays at rest.
func TestWritten(t *testing.T) {
	f := &fakeJournal{}
	w := fastWriter(f)
	fmt.Fprintln(w, "a")
	fmt.Fprintln(w, "b")
	if f.lines() != "a\nb\n" {
		t.Fatalf("%q", f.lines())
	}
	eventually(t, "a timer at rest", func() bool { return idle(w) })
	if w.Failing() || w.Last() != nil {
		t.Fatal("an outage")
	}
}

// Each way journald fails: the outage is told once, then the lines come
// back once each, in order, with how many there were.
func TestOutage(t *testing.T) {
	for name, state := range map[string]func(*fakeJournal, bool){
		"full":     func(f *fakeJournal, on bool) { f.full = on },
		"cut":      func(f *fakeJournal, on bool) { f.gone = on },
		"no space": func(f *fakeJournal, on bool) { f.dropping = on },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeJournal{}
			w := fastWriter(f)
			f.set(func() { state(f, true) })
			fmt.Fprintln(w, "one")
			fmt.Fprintln(w, "two")
			eventually(t, "not told", w.Failing)
			fmt.Fprintln(w, "three")
			if o := w.Last(); o == nil || o.Missing != 3 || !o.Until.IsZero() || o.Since.IsZero() {
				t.Fatalf("%+v", o)
			}
			f.set(func() { state(f, false) })
			eventually(t, "not back", func() bool { return idle(w) })
			var kept []string
			for l := range strings.Lines(f.lines()) {
				if !strings.HasSuffix(l, "journal state=checking\n") {
					kept = append(kept, strings.TrimSpace(l))
				}
			}
			if len(kept) != 4 || strings.Join(kept[:3], " ") != "one two three" || !strings.HasSuffix(kept[3], "waited=3 lost=0") {
				t.Fatalf("%q", kept)
			}
			if o := w.Last(); w.Failing() || o == nil || o.Missing != 0 || o.Until.IsZero() {
				t.Fatalf("%+v", o)
			}
			eventually(t, "not told twice", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.told == 2 })
		})
	}
}

// A brief restart of journald tells nothing and loses nothing.
func TestBriefRestart(t *testing.T) {
	f := &fakeJournal{gone: true}
	w := fastWriter(f)
	w.grace = time.Minute
	fmt.Fprintln(w, "one")
	f.set(func() { f.gone = false })
	eventually(t, "not back", func() bool { return idle(w) })
	if w.Failing() || w.Last() != nil || strings.Count(f.lines(), "one\n") != 1 {
		t.Fatalf("%+v %q", w.Last(), f.lines())
	}
}

// Memory stays bounded, the oldest lines lost and counted.
func TestBounded(t *testing.T) {
	f := &fakeJournal{full: true}
	w := fastWriter(f)
	w.maxPause = time.Hour
	for i := range maxLines + 10 {
		fmt.Fprintf(w, "line %d\n", i)
	}
	w.mu.Lock()
	if len(w.waiting.lines) != maxLines || w.lost != 10 || string(w.waiting.lines[0].b) != "line 10\n" {
		t.Errorf("%d lines, %d lost", len(w.waiting.lines), w.lost)
	}
	w.mu.Unlock()
	fmt.Fprintln(w, strings.Repeat("x", maxBytes-10))
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.waiting.bytes > maxBytes {
		t.Errorf("%d bytes", w.waiting.bytes)
	}
}

// A real socket nobody reads: writing never waits, and a line cut in two by
// the full socket is whole once read.
func TestStuckSocket(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(pair[1]), "journald")
	defer unix.Close(pair[0])
	defer reader.Close()
	var mu sync.Mutex
	got, marks := []byte{}, 0
	w := newWriter(func(b []byte) (int, error) {
		return unix.SendmsgN(pair[0], b, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	}, func() error { return errors.New("the same one") }, func() string { mu.Lock(); defer mu.Unlock(); return fmt.Sprint(marks) }, nil)
	w.checkAfter, w.confirmAfter, w.grace, w.maxPause = time.Hour, 10*time.Millisecond, 50*time.Millisecond, 20*time.Millisecond
	// Longer than the socket holds, shorter than the bounds of the memory.
	const count = 300
	text := func(i int) string { return fmt.Sprintf("%d %s\n", i, strings.Repeat("x", 1500)) }
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range count {
			fmt.Fprint(w, text(i))
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("waited for the journal")
	}
	eventually(t, "not told", w.Failing)
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, err := reader.Read(b)
			if err != nil {
				return
			}
			mu.Lock()
			got, marks = append(got, b[:n]...), marks+1
			mu.Unlock()
		}
	}()
	eventually(t, "not back", func() bool { mu.Lock(); defer mu.Unlock(); return strings.Contains(string(got), "state=restored") })
	mu.Lock()
	defer mu.Unlock()
	next := 0
	for l := range strings.Lines(string(got)) {
		if next < count && l == text(next) {
			next++
		}
	}
	if next != count {
		t.Fatalf("%d lines whole and in order", next)
	}
}

func TestMark(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	durable, volatile := t.TempDir(), t.TempDir()
	if markOf(durable, volatile, "../x", true) != nil {
		t.Error("an identifier that is not one")
	}
	if markOf(durable, volatile, id, false) != nil {
		t.Error("a journal without file looked at")
	}
	if err := os.MkdirAll(filepath.Join(volatile, id), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(volatile, id, "system.journal")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	touched := func(mark func() string, at int64) bool {
		before := mark()
		if err := os.Chtimes(path, time.Unix(at, 0), time.Unix(at, 0)); err != nil {
			t.Fatal(err)
		}
		return mark() != before
	}
	// On our ISO, a journal gone to the memory is not the one of the disk.
	if touched(markOf(durable, volatile, id, true), 1) {
		t.Error("the volatile journal counts")
	}
	if !touched(markOf(durable, volatile, id, false), 2) {
		t.Error("an entry not seen")
	}
}
