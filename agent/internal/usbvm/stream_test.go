package usbvm

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// A camera that waits sends too little to count; images within a second do,
// at once; the mark ends streamHold after the last, or with the relay.
func TestStreamMeter(t *testing.T) {
	var turns atomic.Int32
	s := &streamMeter{changed: func() { turns.Add(1) }}
	start := time.Now()
	for i := range 20 {
		s.add(16<<10, start.Add(time.Duration(i)*time.Second))
	}
	if s.Streaming() || turns.Load() != 0 {
		t.Fatalf("a waiting camera counted: %v, %d", s.Streaming(), turns.Load())
	}
	s.add(streamBytes, start.Add(30*time.Second))
	s.add(1, start.Add(30*time.Second+time.Millisecond))
	if !s.Streaming() || turns.Load() != 1 {
		t.Fatalf("images not counted: %v, %d", s.Streaming(), turns.Load())
	}
	s.add(streamBytes+1, start.Add(31*time.Second))
	if turns.Load() != 1 {
		t.Fatal("a mark already on told again")
	}
	s.stop()
	if s.Streaming() || turns.Load() != 2 {
		t.Fatalf("after stop: %v, %d", s.Streaming(), turns.Load())
	}
	s.add(streamBytes+1, time.Now().Add(-streamHold))
	s.check()
	if s.Streaming() || turns.Load() != 4 {
		t.Fatalf("an old mark stays: %v, %d", s.Streaming(), turns.Load())
	}
}

// The reader passes every byte, counted.
func TestMeteredReader(t *testing.T) {
	s := &streamMeter{changed: func() {}}
	data := bytes.Repeat([]byte{7}, streamBytes+1)
	got, err := io.ReadAll(meteredReader{r: bytes.NewReader(data), meter: s})
	if err != nil || !bytes.Equal(got, data) || !s.Streaming() {
		t.Fatalf("%d bytes, %v, streaming %v", len(got), err, s.Streaming())
	}
	s.stop()
}
