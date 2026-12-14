package speech

import (
	"encoding/binary"
	"log"
	"math"
)

// The sound signature of Osixia Atoll, « Perle »: two crystal notes, A then
// D a fourth above, about a second, played at its first opening while the
// screen reader is off (desktop.App.show). Whoever does not see the screen
// knows Osixia Atoll is there, and that Alt and S make it speak. Made by
// computation, at its rate: no sound file, nothing to license.
const signatureRate = 48000

// signatureNotes: frequency, start and decay in seconds, loudness, and the
// weights of the harmonics that make it crystal.
var signatureNotes = []struct {
	freq, start, tau, amp float64
	harmonics             []float64
}{
	{880, 0.02, 0.25, 0.8, []float64{1, 0.3, 0.1, 0.05}},
	{1174.66, 0.14, 0.4, 1, []float64{1, 0.25, 0.08, 0.03}},
}

// Signature returns the signature as mono signed 16-bit samples.
func Signature() []byte {
	const length, attack, peak = 1.1, 0.008, 0.4
	wave := make([]float64, int(length*signatureRate))
	for _, n := range signatureNotes {
		first := int(n.start * signatureRate)
		for i := 0; first+i < len(wave); i++ {
			t := float64(i) / signatureRate
			env := min(1, t/attack) * math.Exp(-t/n.tau)
			v := 0.0
			for k, w := range n.harmonics {
				v += w * math.Sin(2*math.Pi*n.freq*float64(k+1)*t)
			}
			wave[first+i] += n.amp * env * v
		}
	}
	top := 0.0
	for _, v := range wave {
		top = max(top, math.Abs(v))
	}
	samples := make([]byte, len(wave)*2)
	for i, v := range wave {
		binary.LittleEndian.PutUint16(samples[i*2:], uint16(int16(v/top*peak*math.MaxInt16)))
	}
	return samples
}

// PlaySignature plays the signature through PipeWire, in the background.
func PlaySignature() {
	go func() {
		p, err := startPlayer(signatureRate)
		if err != nil {
			log.Printf("signature: %v", err)
			return
		}
		_, _ = p.Write(Signature())
		p.finish()
	}()
}
