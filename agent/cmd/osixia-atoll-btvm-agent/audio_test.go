package main

import (
	"bytes"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/btvm"
)

func TestPlaybackPipe(t *testing.T) {
	r, w, err := playbackPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	size, err := unix.FcntlInt(r.Fd(), unix.F_GETPIPE_SZ, 0)
	if err != nil || size != os.Getpagesize() {
		t.Fatalf("playback pipe size %d, error %v", size, err)
	}

	// A full burst from PipeWire must survive even if the reader starts
	// after the entire burst has been queued.
	burst := make([]byte, 2048*btvm.AudioChannels*2)
	for i := range burst {
		burst[i] = byte(i)
	}
	done := make(chan int64, 1)
	go func() { done <- feed(bytes.NewReader(burst), w, keptChunks) }()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if dropped := <-done; dropped != 0 || !bytes.Equal(got, burst) {
		t.Fatalf("played %d bytes, dropped %d chunks", len(got), dropped)
	}
}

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
	synctest.Test(t, testFeedDropsWhatIsLate)
}

func testFeedDropsWhatIsLate(t *testing.T) {
	sound := make([]byte, 40*chunkBytes)
	for i := range 40 {
		sound[i*chunkBytes] = byte(i + 1)
	}
	late := &slow{pause: 20 * time.Millisecond}
	dropped := feed(bytes.NewReader(sound), late, keptChunks)
	if dropped == 0 || !late.closed {
		t.Fatalf("dropped %d, closed %v", dropped, late.closed)
	}
	got := late.Bytes()
	// Only the chunk already being written can precede the last 50 ms.
	if len(got) > 6*chunkBytes || int64(len(got))+dropped*chunkBytes != int64(len(sound)) || !bytes.HasSuffix(got, sound[35*chunkBytes:]) {
		t.Fatalf("%d bytes played, %d chunks dropped", len(got), dropped)
	}
	fast := &slow{}
	src := paced{r: io.MultiReader(bytes.NewReader(sound), bytes.NewReader([]byte{1, 2, 3, 4, 5})), pause: 2 * time.Millisecond}
	if dropped := feed(src, fast, keptChunks); dropped != 0 || fast.Len() != len(sound)+4 {
		t.Fatalf("dropped %d, %d bytes played", dropped, fast.Len())
	}
}
