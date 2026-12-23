package usbvm

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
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

// A webcam goes to the USB 2 controller of an islet from high speed up; a
// USB 1 one, which that controller refuses, stays on USB 3.
func TestCameraController(t *testing.T) {
	video := []*usbvmv1.Interface{{Class: 0x0e}}
	m := &Manager{Passes: allPass, devices: []*usbvmv1.Device{
		{BusId: "1-1", Interfaces: video, SpeedKbps: 480_000},
		{BusId: "1-2", Interfaces: video, SpeedKbps: 5_000_000},
		{BusId: "1-3", Interfaces: video, SpeedKbps: 12_000},
		{BusId: "1-4", Interfaces: video},
		{BusId: "1-5", SpeedKbps: 480_000},
	}}
	for bus, want := range map[string]bool{"1-1": true, "1-2": true, "1-3": false, "1-4": false, "1-5": false} {
		if got := m.Camera(refOf(m, bus)); got != want {
			t.Errorf("%s: %t", bus, got)
		}
	}
}
