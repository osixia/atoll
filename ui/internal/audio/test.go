package audio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/oscommand"
)

// MeterDuration bounds an input test: the microphone is never left open.
const MeterDuration = 30 * time.Second

const (
	meterRate   = 16000
	meterWindow = meterRate / 40 // one level every 25 ms
	// meterRelease is how much the displayed level may fall per window: it
	// falls back over about 800 ms, like a VU meter.
	meterRelease = 3
)

var playing sync.Mutex

// PlayTest plays a short chime on the default output, on the left then on
// the right: each speaker is heard in turn. It generates the sound itself
// and streams it to pw-play, without temporary files.
func (s *Service) PlayTest() error {
	if !playing.TryLock() {
		return nil
	}
	defer playing.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := oscommand.Command(ctx, "/usr/bin/pw-play", "--raw", "--rate", "48000", "--channels", "2", "--format", "s16", "-")
	cmd.Stdin = bytes.NewReader(chime(48000))
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return errors.New("Impossible de jouer le son de test.")
	}
	return nil
}

// chime returns two short notes on the left, then the same on the right, as
// interleaved stereo signed 16-bit samples.
func chime(rate int) []byte {
	var buf bytes.Buffer
	for s, side := range [][2]float64{{1, 0}, {0, 1}} {
		// A short pause between the sides.
		if s > 0 {
			buf.Write(make([]byte, rate/5*4))
		}
		for _, note := range []struct{ frequency, seconds float64 }{{659.25, 0.18}, {987.77, 0.35}} {
			n := int(note.seconds * float64(rate))
			for i := 0; i < n; i++ {
				t := float64(i) / float64(rate)
				envelope := math.Min(1, t/0.01) * math.Exp(-6*t)
				v := 0.3 * envelope * math.Sin(2*math.Pi*note.frequency*t) * math.MaxInt16
				_ = binary.Write(&buf, binary.LittleEndian, [2]int16{int16(side[0] * v), int16(side[1] * v)})
			}
		}
	}
	return buf.Bytes()
}

// StartMeter reports the default input level, from 0 to 100, about forty
// times per second, until StopMeter is called, ctx ends or MeterDuration
// elapses. report is finally called with active false. The audio is only
// measured in memory: nothing is recorded or stored.
func (s *Service) StartMeter(ctx context.Context, report func(level int, active bool)) error {
	s.meterMu.Lock()
	defer s.meterMu.Unlock()
	if s.meterStop != nil {
		return nil
	}
	meterCtx, cancel := context.WithTimeout(ctx, MeterDuration)
	s.meterStop = cancel
	done := func() {
		cancel()
		s.meterMu.Lock()
		s.meterStop = nil
		s.meterMu.Unlock()
		report(0, false)
	}
	// A low node latency delivers the audio in small chunks instead of
	// 100 ms bursts.
	cmd := oscommand.Command(meterCtx, "/usr/bin/pw-record", "--latency", "20ms", "--raw", "--rate", "16000", "--channels", "1", "--format", "s16", "-")
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		done()
		return err
	}
	if err := cmd.Start(); err != nil {
		done()
		return errors.New("Impossible d’écouter le microphone.")
	}
	go func() {
		defer done()
		defer func() { cancel(); _ = cmd.Wait() }()
		samples := make([]byte, 2*meterWindow)
		shown := 0
		for {
			if _, err := io.ReadFull(stdout, samples); err != nil {
				return
			}
			shown = smooth(shown, level(samples))
			report(shown, true)
		}
	}()
	return nil
}

// StopMeter ends a running input test.
func (s *Service) StopMeter() {
	s.meterMu.Lock()
	stop := s.meterStop
	s.meterMu.Unlock()
	if stop != nil {
		stop()
	}
}

// smooth moves the displayed level halfway towards a higher level and lets
// it fall by at most meterRelease.
func smooth(shown, measured int) int {
	if measured > shown {
		return shown + (measured-shown+1)/2
	}
	return max(measured, shown-meterRelease)
}

// level maps the peak of signed 16-bit samples to 0–100 over a 60 dB range.
func level(samples []byte) int {
	var peak float64
	for i := 0; i+1 < len(samples); i += 2 {
		v := math.Abs(float64(int16(binary.LittleEndian.Uint16(samples[i:])))) / math.MaxInt16
		peak = math.Max(peak, v)
	}
	if peak <= 0 {
		return 0
	}
	db := 20 * math.Log10(peak)
	return int(math.Round(math.Max(0, math.Min(100, (db+60)/60*100))))
}
