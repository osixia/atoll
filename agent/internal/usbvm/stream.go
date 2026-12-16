package usbvm

import (
	"io"
	"sync"
	"time"
)

// A camera streams while more than streamBytes pass from the VM to the
// environment within a second, marked until streamHold after the last
// (ARCHITECTURE.md 10.7). A camera that waits sends almost nothing; its
// smallest images, at a few frames a second, are past this.
const (
	streamBytes = 256 << 10
	streamHold  = 3 * time.Second
)

// streamMeter counts the bytes a relay carries to the environment, never
// reading them, and tells changed at each turn of Streaming.
type streamMeter struct {
	mu      sync.Mutex
	start   time.Time
	bytes   int
	last    time.Time
	on      bool
	timer   *time.Timer
	changed func()
}

func (s *streamMeter) add(n int, now time.Time) {
	s.mu.Lock()
	if s.start.IsZero() || now.Sub(s.start) > time.Second {
		s.start, s.bytes = now, 0
	}
	s.bytes += n
	if s.bytes <= streamBytes {
		s.mu.Unlock()
		return
	}
	s.start, s.bytes, s.last = now, 0, now
	if s.on {
		s.mu.Unlock()
		return
	}
	s.on = true
	if s.timer == nil {
		s.timer = time.AfterFunc(streamHold, s.check)
	} else {
		s.timer.Reset(streamHold)
	}
	s.mu.Unlock()
	s.changed()
}

// check turns Streaming off once nothing more passed for streamHold.
func (s *streamMeter) check() {
	s.mu.Lock()
	if !s.on {
		s.mu.Unlock()
		return
	}
	if left := streamHold - time.Since(s.last); left > 0 {
		s.timer.Reset(left)
		s.mu.Unlock()
		return
	}
	s.on = false
	s.mu.Unlock()
	s.changed()
}

// Streaming tells whether the camera sends images now.
func (s *streamMeter) Streaming() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.on
}

// stop ends the count with the relay.
func (s *streamMeter) stop() {
	s.mu.Lock()
	if s.timer != nil {
		s.timer.Stop()
	}
	was := s.on
	s.on = false
	s.mu.Unlock()
	if was {
		s.changed()
	}
}

// meteredReader counts what it reads into its meter.
type meteredReader struct {
	r     io.Reader
	meter *streamMeter
}

func (m meteredReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		m.meter.add(n, time.Now())
	}
	return n, err
}
