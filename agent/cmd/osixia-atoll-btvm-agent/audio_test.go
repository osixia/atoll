package main

import (
	"bytes"
	"io"
	"testing"
	"time"
)

// slow takes a chunk every pause, as a speaker plays.
type slow struct {
	bytes.Buffer
	pause  time.Duration
	closed bool
}

func (s *slow) Write(b []byte) (int, error) { time.Sleep(s.pause); return s.Buffer.Write(b) }
func (s *slow) Close() error                { s.closed = true; return nil }

// paced gives its sound a chunk at a time, every pause, as an islet plays.
type paced struct {
	r     io.Reader
	pause time.Duration
}

func (p paced) Read(b []byte) (int, error) {
	time.Sleep(p.pause)
	return p.r.Read(b[:min(len(b), chunkBytes)])
}

// TestFeedDropsWhatIsLate checks that sound coming faster than it is played
// is dropped beyond kept chunks, the oldest first, and that nothing is when
// it is played as it comes.
func TestFeedDropsWhatIsLate(t *testing.T) {
	sound := make([]byte, 40*chunkBytes)
	for i := range 40 {
		sound[i*chunkBytes] = byte(i + 1)
	}
	late := &slow{pause: 20 * time.Millisecond}
	dropped := feed(bytes.NewReader(sound), late, 3)
	if dropped == 0 || !late.closed {
		t.Fatalf("dropped %d, closed %v", dropped, late.closed)
	}
	got := late.Bytes()
	if len(got)%chunkBytes != 0 || int64(len(got)/chunkBytes)+dropped != 40 || got[len(got)-chunkBytes] != 40 {
		t.Fatalf("%d bytes played, %d chunks dropped", len(got), dropped)
	}
	fast := &slow{}
	src := paced{r: io.MultiReader(bytes.NewReader(sound), bytes.NewReader([]byte{1, 2, 3, 4, 5})), pause: 2 * time.Millisecond}
	if dropped := feed(src, fast, 3); dropped != 0 || fast.Len() != len(sound)+4 {
		t.Fatalf("dropped %d, %d bytes played", dropped, fast.Len())
	}
}
