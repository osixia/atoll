package mdmjournal

import (
	"log"
	"strconv"
	"sync"
	"time"
)

// repeatWindow groups the same audit line written again; moved by tests.
var repeatWindow = time.Minute

// maxRepeats bounds the lines followed at once: past it, a line is written
// as it comes.
const maxRepeats = 256

type repeat struct {
	at    time.Time
	count int
	timer *time.Timer
}

var repeats struct {
	sync.Mutex
	lines map[string]*repeat
}

// LogRepeated writes the audit line at once, then the same line at most
// once a minute, with repeated=, how many times it came again meanwhile: a
// tunnel that comes and goes, or tries in a burst, neither fill the journal
// nor disappear from it (ARCHITECTURE.md 13.2). No timer runs for a line
// that does not come again.
func LogRepeated(line string) {
	repeats.Lock()
	defer repeats.Unlock()
	now := time.Now()
	if r := repeats.lines[line]; r != nil && (r.timer != nil || now.Sub(r.at) < repeatWindow) {
		r.count++
		if r.timer == nil {
			r.timer = time.AfterFunc(repeatWindow-now.Sub(r.at), func() { endRepeat(line, r) })
		}
		return
	}
	for l, r := range repeats.lines {
		if r.timer == nil && now.Sub(r.at) >= repeatWindow {
			delete(repeats.lines, l)
		}
	}
	if repeats.lines == nil {
		repeats.lines = map[string]*repeat{}
	}
	if len(repeats.lines) < maxRepeats {
		repeats.lines[line] = &repeat{at: now}
	}
	log.Print(line)
}

// endRepeat writes the repetitions of line counted by r, and counts again
// from now.
func endRepeat(line string, r *repeat) {
	repeats.Lock()
	defer repeats.Unlock()
	if repeats.lines[line] != r || r.count == 0 {
		return
	}
	log.Print(line + " repeated=" + strconv.Itoa(r.count))
	r.at, r.count, r.timer = time.Now(), 0, nil
}

// FlushRepeated writes the repetitions still counted, osixia-atoll-agent
// about to end.
func FlushRepeated() {
	repeats.Lock()
	defer repeats.Unlock()
	for line, r := range repeats.lines {
		if r.timer != nil {
			r.timer.Stop()
			log.Print(line + " repeated=" + strconv.Itoa(r.count))
		}
	}
	repeats.lines = nil
}
