// Package journalout writes what the log package of osixia-atoll-agent
// says to journald, and notices when journald no longer keeps it
// (ARCHITECTURE.md 13.2, « Journal en panne »): the agent never waits for
// its journal, keeps in bounded memory the lines not written, and writes
// them, with their own time, once it works again.
package journalout

import (
	"fmt"
	"slices"
	"sync"
	"time"
)

// Bounds of the lines kept: the oldest go first, counted.
const (
	maxLines = 2000
	maxBytes = 512 << 10
)

const (
	// checkAfter is how long journald has to write a line before its file
	// is looked at: once for the lines of that time, never at rest.
	checkAfter = 10 * time.Second
	// confirmAfter is the same for a try during an outage.
	confirmAfter = 2 * time.Second
	// grace is how long an outage lasts before it is told: a restart of
	// journald takes seconds.
	grace    = time.Minute
	maxPause = time.Minute
)

// Outage is an outage of the journal: since when, until when (zero while it
// lasts), and how many lines are missing: those lost, and, while it lasts,
// those that wait too.
type Outage struct {
	Since, Until time.Time
	Missing      int
}

// line is a line to write, off its bytes sent already.
type line struct {
	b   []byte
	off int
}

type queue struct {
	lines []line
	bytes int
}

// add gives how many lines went to keep the bounds.
func (q *queue) add(l line) (dropped int) {
	q.lines = append(q.lines, l)
	q.bytes += len(l.b)
	for len(q.lines) > maxLines || q.bytes > maxBytes {
		q.take()
		dropped++
	}
	return dropped
}

func (q *queue) take() {
	q.bytes -= len(q.lines[0].b)
	q.lines[0] = line{}
	q.lines = q.lines[1:]
}

// Writer is the output of the log package (log.SetOutput): it never logs
// itself, nor calls changed with a lock held.
type Writer struct {
	// send writes without ever waiting; reopen connects to journald again.
	send   func([]byte) (int, error)
	reopen func() error
	// mark tells the file of the journal as it is now, another once
	// journald wrote in it; nil without a file to look at.
	mark func() string
	// changed tells that Failing changed.
	changed func()

	checkAfter, confirmAfter, grace, maxPause time.Duration

	mu sync.Mutex
	// sent are the lines given to journald and not seen kept yet;
	// sentDropped counts those no longer held here.
	sent        queue
	sentDropped int
	waiting     queue
	// before is the mark before the lines of sent, or before the probe.
	before string
	timer  *time.Timer
	// The outage: since, zero without; probing, a probe waits for its
	// check; bad, told.
	since        time.Time
	pause        time.Duration
	probing, bad bool
	waited, lost int
	last         *Outage
}

func newWriter(send func([]byte) (int, error), reopen func() error, mark func() string, changed func()) *Writer {
	return &Writer{send: send, reopen: reopen, mark: mark, changed: changed,
		checkAfter: checkAfter, confirmAfter: confirmAfter, grace: grace, maxPause: maxPause}
}

// Write takes a line. It always succeeds and never waits.
func (w *Writer) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.write(line{b: slices.Clone(b)})
	return len(b), nil
}

// write sends l, or keeps it. With w.mu held, as all below.
func (w *Writer) write(l line) {
	if w.since.IsZero() {
		w.watch()
		if w.give(&l) {
			return
		}
		w.fail()
	}
	w.keep(l)
}

// watch looks at the file before the first line of a while, to look again
// after.
func (w *Writer) watch() {
	if w.timer != nil || w.mark == nil {
		return
	}
	w.before = w.mark()
	w.after(w.checkAfter)
}

func (w *Writer) after(d time.Duration) {
	if w.timer != nil {
		w.timer.Stop()
	}
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		w.mu.Lock()
		// Stopped too late: another took its place.
		if w.timer != t {
			w.mu.Unlock()
			return
		}
		w.timer = nil
		tell := w.step()
		w.mu.Unlock()
		if tell && w.changed != nil {
			w.changed()
		}
	})
	w.timer = t
}

// give sends the rest of l; sent whole, it is held until journald is seen
// to have written it.
func (w *Writer) give(l *line) bool {
	for l.off < len(l.b) {
		n, err := w.send(l.b[l.off:])
		if n > 0 {
			l.off += n
		}
		if err != nil || n <= 0 {
			return false
		}
	}
	if w.mark != nil {
		w.sentDropped += w.sent.add(*l)
	}
	return true
}

func (w *Writer) keep(l line) {
	w.waited++
	w.lost += w.waiting.add(l)
}

// fail begins an outage.
func (w *Writer) fail() {
	w.since, w.pause, w.probing = time.Now(), min(time.Second, w.maxPause), false
	w.after(w.pause)
}

// step is what the timer does; it gives whether Failing changed.
func (w *Writer) step() bool {
	if w.since.IsZero() {
		sent, dropped := w.sent, w.sentDropped
		w.sent, w.sentDropped = queue{}, 0
		if w.mark() != w.before {
			return false
		}
		// Nothing written in checkAfter: what was sent is not kept.
		w.fail()
		w.lost += dropped
		w.waited += dropped
		for _, l := range sent.lines {
			l.off = 0
			w.keep(l)
		}
		return false
	}
	if w.probing {
		w.probing = false
		if w.mark == nil || w.mark() != w.before {
			return w.resume()
		}
	} else if w.probe() {
		w.probing = true
		w.after(w.confirmAfter)
		return w.told()
	}
	w.pause = min(2*w.pause, w.maxPause)
	next := w.pause
	if !w.bad {
		next = max(min(next, w.grace-time.Since(w.since)), 10*time.Millisecond)
	}
	w.after(next)
	return w.told()
}

// told says the outage once it lasted grace.
func (w *Writer) told() bool {
	if w.bad || time.Since(w.since) < w.grace {
		return false
	}
	w.bad = true
	return true
}

// probe sends one short line alone: the lines that wait go only once
// journald is seen writing, so that none goes twice.
func (w *Writer) probe() bool {
	if w.mark != nil {
		w.before = w.mark()
	}
	if w.sendProbe() {
		return true
	}
	// The connection may be gone for good, journald back since. A line cut
	// starts again from its beginning on the new one.
	if w.reopen() != nil {
		return false
	}
	if len(w.waiting.lines) > 0 {
		w.waiting.lines[0].off = 0
	}
	return w.sendProbe()
}

func (w *Writer) sendProbe() bool {
	// A line cut by a full socket ends first.
	if len(w.waiting.lines) > 0 && w.waiting.lines[0].off > 0 {
		if !w.give(&w.waiting.lines[0]) {
			return false
		}
		w.waiting.take()
	}
	p := []byte(stamp() + "journal state=checking\n")
	n, err := w.send(p)
	if err == nil && n < len(p) && n > 0 {
		// Cut itself: its end goes before the others.
		w.waiting.lines = slices.Insert(w.waiting.lines, 0, line{b: p, off: n})
		w.waiting.bytes += len(p)
		return false
	}
	return err == nil && n == len(p)
}

func stamp() string { return time.Now().Format("2006/01/02 15:04:05 ") }

// resume writes what waited, then says the outage, over.
func (w *Writer) resume() bool {
	for len(w.waiting.lines) > 0 {
		if !w.give(&w.waiting.lines[0]) {
			// Full for a moment: the rest soon.
			w.pause = min(time.Second, w.maxPause)
			w.after(w.pause)
			return w.told()
		}
		w.waiting.take()
	}
	w.waiting = queue{}
	until, tell := time.Now(), w.bad
	if w.bad || w.lost > 0 {
		w.last = &Outage{Since: w.since, Until: until, Missing: w.lost}
	}
	end := fmt.Appendf(nil, "%sjournal state=restored seconds=%d waited=%d lost=%d\n", stamp(), int(until.Sub(w.since).Seconds()), w.waited, w.lost)
	w.since, w.bad, w.waited, w.lost = time.Time{}, false, 0, 0
	w.write(line{b: end})
	return tell
}

// Failing tells that journald no longer keeps what osixia-atoll-agent
// writes, for longer than a restart of it.
func (w *Writer) Failing() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.bad
}

// Last is the outage under way, once told, or the last one since the start
// of osixia-atoll-agent; nil without.
func (w *Writer) Last() *Outage {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.bad {
		return &Outage{Since: w.since, Missing: w.lost + len(w.waiting.lines)}
	}
	if w.last == nil {
		return nil
	}
	last := *w.last
	return &last
}
