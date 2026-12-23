package mdmjournal

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

// journalOf captures what the log package writes until the test ends.
func journalOf(t *testing.T) func() string {
	t.Helper()
	FlushRepeated()
	var mu sync.Mutex
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(writerFunc(func(b []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return out.Write(b) }))
	log.SetFlags(0)
	t.Cleanup(func() { FlushRepeated(); log.SetOutput(writer); log.SetFlags(flags) })
	return func() string { mu.Lock(); defer mu.Unlock(); return out.String() }
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// The first line is written at once, its repetitions counted, then written
// together; another line is not held back.
func TestLogRepeated(t *testing.T) {
	defer func(d time.Duration) { repeatWindow = d }(repeatWindow)
	repeatWindow = 100 * time.Millisecond
	journal := journalOf(t)
	for range 50 {
		LogRepeated("tunnel id=a state=up")
	}
	LogRepeated("tunnel id=b state=up")
	if got := journal(); got != "tunnel id=a state=up\ntunnel id=b state=up\n" {
		t.Fatalf("%q", got)
	}
	want := "tunnel id=a state=up\ntunnel id=b state=up\ntunnel id=a state=up repeated=49\n"
	for end := time.Now().Add(5 * time.Second); journal() != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%q", journal())
		}
	}
	repeats.Lock()
	r := repeats.lines["tunnel id=b state=up"]
	if r == nil || r.timer != nil {
		t.Error("a timer for a line that did not come again")
	}
	repeats.Unlock()
}

// What is still counted is written before osixia-atoll-agent ends.
func TestFlushRepeated(t *testing.T) {
	journal := journalOf(t)
	LogRepeated("x")
	LogRepeated("x")
	FlushRepeated()
	FlushRepeated()
	if got := journal(); got != "x\nx repeated=1\n" {
		t.Fatalf("%q", got)
	}
}

// The tries of the codes, the tunnels and the updates that failed stay on
// the computer: the MDM is not given them (ARCHITECTURE.md 7.3).
func TestLocalAuditStays(t *testing.T) {
	for _, line := range []string{
		"vault-code session=p1 use=open by=pin outcome=wrong",
		"activation-code session=p1 outcome=wrong",
		"admin-code-refused session=p1 reason=wrong",
		"tunnel id=0123456789ab state=up",
		"update-failed what=system step=trial version=2 reason=not-started",
	} {
		if r, _, ok := Select(entry(t, map[string]any{"MESSAGE": line}), exe); ok {
			t.Errorf("%s: given %+v", strings.Fields(line)[0], r)
		}
	}
}
