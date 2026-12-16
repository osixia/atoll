package environments

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// Silence and the faint noise of a converter do not mark the speakers; a
// sound does, on either channel, at either sign.
func TestAudible(t *testing.T) {
	sample := func(v int16) []byte { return []byte{byte(uint16(v)), byte(uint16(v) >> 8)} }
	for _, c := range []struct {
		samples []byte
		want    bool
	}{
		{nil, false},
		{bytes.Repeat(sample(0), 256), false},
		{append(sample(silenceLevel), sample(-silenceLevel)...), false},
		{append(sample(0), sample(silenceLevel+1)...), true},
		{append(sample(-2000), sample(0)...), true},
		{[]byte{0xff}, false},
	} {
		if got := audible(c.samples); got != c.want {
			t.Errorf("audible(%x) = %v, want %v", c.samples, got, c.want)
		}
	}
}

// The first filling of the pipe never tells that the islet takes the
// microphone: only more than the pipe holds within the window does.
func TestDrain(t *testing.T) {
	start := time.Unix(1000, 0)
	d := newDrain(65536, micRate)
	if d.window != 2*65536*time.Second/micRate {
		t.Fatalf("window %v", d.window)
	}
	if d.wrote(65536, start) {
		t.Fatal("a full pipe counted as read")
	}
	if !d.wrote(1, start.Add(100*time.Millisecond)) {
		t.Fatal("more than the pipe holds not counted as read")
	}
	// A pipe that fills slowly, past the window, is not read.
	d = newDrain(65536, micRate)
	for i := range 10 {
		if d.wrote(40000, start.Add(time.Duration(i)*2*time.Second)) {
			t.Fatalf("write %d counted as read", i)
		}
	}
	if small := newDrain(1024, micRate); small.window != time.Second {
		t.Fatalf("window of a small pipe %v", small.window)
	}
}

// A mark turns on at once, stays while sound passes and turns off usageHold
// after; stop ends it; each turn is told once.
func TestUsage(t *testing.T) {
	var turns atomic.Int32
	u := &usage{changed: func() { turns.Add(1) }}
	u.mark(time.Now())
	u.mark(time.Now())
	if !u.used() || turns.Load() != 1 {
		t.Fatalf("used %v, turns %d", u.used(), turns.Load())
	}
	u.stop()
	if u.used() || turns.Load() != 2 {
		t.Fatalf("after stop: used %v, turns %d", u.used(), turns.Load())
	}
	u.stop()
	if turns.Load() != 2 {
		t.Fatal("a second stop told again")
	}
	// Off by itself: an old mark ends at the next check.
	u.mark(time.Now().Add(-usageHold))
	u.check()
	if u.used() || turns.Load() != 4 {
		t.Fatalf("old mark: used %v, turns %d", u.used(), turns.Load())
	}
}

// The relays pass every byte, marking only sound that is heard, and a
// microphone only when the islet takes more than its pipe holds.
func TestRelays(t *testing.T) {
	quiet := bytes.Repeat([]byte{0}, 9000)
	var out bytes.Buffer
	u := &usage{changed: func() {}}
	relaySpeakers(bytes.NewReader(quiet), &out, u)
	if !bytes.Equal(out.Bytes(), quiet) || u.used() {
		t.Fatalf("silence: %d bytes, used %v", out.Len(), u.used())
	}
	loud := append(bytes.Clone(quiet), 0x00, 0x40)
	out.Reset()
	relaySpeakers(bytes.NewReader(loud), &out, u)
	if !bytes.Equal(out.Bytes(), loud) || !u.used() {
		t.Fatalf("sound: %d bytes, used %v", out.Len(), u.used())
	}
	u.stop()

	out.Reset()
	relayMicrophone(io.LimitReader(bytes.NewReader(make([]byte, 20000)), 20000), &out, newDrain(16384, micRate), u)
	if out.Len() != 20000 || !u.used() {
		t.Fatalf("microphone taken: %d bytes, used %v", out.Len(), u.used())
	}
	u.stop()
	relayMicrophone(bytes.NewReader(make([]byte, 16000)), io.Discard, newDrain(16384, micRate), u)
	if u.used() {
		t.Fatal("a filling under the pipe size counted as taken")
	}
	u.stop()
}
