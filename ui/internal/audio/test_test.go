package audio

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestLevel(t *testing.T) {
	silence := make([]byte, 2*meterWindow)
	loud := make([]byte, 2*meterWindow)
	for i := 0; i < meterWindow; i++ {
		binary.LittleEndian.PutUint16(loud[2*i:], uint16(int16(math.MaxInt16*math.Sin(float64(i)))))
	}
	if level(silence) != 0 || level(loud) < 90 {
		t.Fatalf("silence %d, loud %d", level(silence), level(loud))
	}
}

func TestChimeIsShortStereoFromLeftToRight(t *testing.T) {
	b := chime(48000)
	if len(b)%4 != 0 || len(b) > 2*48000*4 {
		t.Fatalf("unexpected chime length %d", len(b))
	}
	// The first quarter is louder on the left, the last one on the right.
	energy := func(from, to int) (left, right float64) {
		for i := from; i < to; i += 4 {
			l, r := float64(int16(binary.LittleEndian.Uint16(b[i:]))), float64(int16(binary.LittleEndian.Uint16(b[i+2:])))
			left, right = left+l*l, right+r*r
		}
		return left, right
	}
	quarter := len(b) / 16 * 4
	if l, r := energy(0, quarter); l <= r {
		t.Fatalf("start: left %g, right %g", l, r)
	}
	if l, r := energy(len(b)-quarter, len(b)); r <= l {
		t.Fatalf("end: left %g, right %g", l, r)
	}
}

func TestSmoothRisesFastAndFallsSlowly(t *testing.T) {
	if got := smooth(0, 80); got != 40 {
		t.Fatalf("rise: got %d", got)
	}
	if got := smooth(80, 0); got != 80-meterRelease {
		t.Fatalf("fall: got %d", got)
	}
	if got := smooth(2, 0); got != 0 {
		t.Fatalf("floor: got %d", got)
	}
}
