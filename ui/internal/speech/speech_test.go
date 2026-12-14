package speech

import (
	"context"
	"encoding/binary"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSynth makes a sound of the text itself, so that the test hears what
// was said; block holds it until released.
type fakeSynth struct {
	mu      sync.Mutex
	said    []string
	stopped bool
	block   chan struct{}
}

func (f *fakeSynth) say(_ context.Context, text string) (sound, error) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.said = append(f.said, text)
	return sound{rate: 22050, samples: []byte(text)}, nil
}

func (f *fakeSynth) stop() { f.mu.Lock(); f.stopped = true; f.mu.Unlock() }

// fakeOutput gathers what the players were given, a line per sentence.
type fakeOutput struct {
	mu     sync.Mutex
	heard  []string
	kills  int
	starts int
}

type fakePlayer struct{ out *fakeOutput }

func (p fakePlayer) Write(b []byte) (int, error) {
	p.out.mu.Lock()
	defer p.out.mu.Unlock()
	p.out.heard = append(p.out.heard, string(b))
	return len(b), nil
}
func (p fakePlayer) finish() {}
func (p fakePlayer) kill()   { p.out.mu.Lock(); p.out.kills++; p.out.mu.Unlock() }

func newFake(synth *fakeSynth, rest time.Duration) (*Voice, *fakeOutput, *int) {
	out := &fakeOutput{}
	loads := 0
	v := &Voice{
		ready: func() error { return nil },
		load:  func(Settings) (synthesizer, error) { loads++; return synth, nil },
		newPlayer: func(int) (player, error) {
			out.mu.Lock()
			out.starts++
			out.mu.Unlock()
			return fakePlayer{out}, nil
		},
		rest: rest,
	}
	return v, out, &loads
}

// waitIdle waits for the worker to have said everything.
func waitIdle(t *testing.T, v *Voice) {
	t.Helper()
	for range 500 {
		v.mu.Lock()
		done := !v.running && len(v.queue) == 0
		v.mu.Unlock()
		if done {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the voice did not finish")
}

func TestSaysInOrderAndCachesSentences(t *testing.T) {
	synth := &fakeSynth{}
	v, out, loads := newFake(synth, time.Hour)
	for _, s := range []string{"Wi-Fi, interrupteur, activé", "Annonce", "Wi-Fi, interrupteur, activé"} {
		if err := v.Say(s, false); err != nil {
			t.Fatal(err)
		}
		waitIdle(t, v)
	}
	if got := strings.Join(out.heard, "|"); got != "Wi-Fi, interrupteur, activé|Annonce|Wi-Fi, interrupteur, activé" {
		t.Fatalf("heard %q", got)
	}
	// Said once, heard twice: the second time from the cache.
	if len(synth.said) != 2 || *loads != 1 {
		t.Fatalf("made %q, loaded %d times", synth.said, *loads)
	}
}

func TestInterruptDropsWhatWaits(t *testing.T) {
	synth := &fakeSynth{block: make(chan struct{})}
	v, out, _ := newFake(synth, time.Hour)
	_ = v.Say("Premier", true)
	_ = v.Say("Attend", false)
	// The first is being made: a new focus drops it and what waits.
	_ = v.Say("Nouveau focus", true)
	close(synth.block)
	waitIdle(t, v)
	if got := strings.Join(out.heard, "|"); got != "Nouveau focus" {
		t.Fatalf("heard %q", got)
	}
}

func TestUnloadsAfterRestAndClose(t *testing.T) {
	synth := &fakeSynth{}
	v, _, loads := newFake(synth, 10*time.Millisecond)
	_ = v.Say("Bonjour", false)
	waitIdle(t, v)
	time.Sleep(50 * time.Millisecond)
	v.mu.Lock()
	unloaded := v.synth == nil
	v.mu.Unlock()
	synth.mu.Lock()
	stopped := synth.stopped
	synth.stopped = false
	synth.mu.Unlock()
	if !unloaded || !stopped {
		t.Fatal("the voice stayed loaded after its rest")
	}
	_ = v.Say("Encore", false)
	waitIdle(t, v)
	if *loads != 2 {
		t.Fatalf("loaded %d times", *loads)
	}
	v.Close()
	synth.mu.Lock()
	defer synth.mu.Unlock()
	if !synth.stopped || v.cache.index != nil {
		t.Fatal("Close kept the voice or its sounds")
	}
}

func TestUnavailableVoice(t *testing.T) {
	v := New(t.TempDir(), Settings{100})
	if err := v.Say("Bonjour", false); err == nil || !strings.Contains(err.Error(), "indisponible") {
		t.Fatalf("err = %v", err)
	}
	// Stopping needs nothing installed.
	if err := v.Say("", true); err != nil {
		t.Fatal(err)
	}
}

func TestCleanMakesOneLine(t *testing.T) {
	if got := clean(" Wi-Fi\nactivé\r\x00 "); got != "Wi-Fi activé" {
		t.Fatalf("clean = %q", got)
	}
	if got := clean(strings.Repeat("é", MaxText+10)); len([]rune(got)) != MaxText {
		t.Fatalf("not cut: %d", len([]rune(got)))
	}
}

func TestDecodeWAV(t *testing.T) {
	data := []byte("RIFF\x26\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\xc0\x5d\x00\x00\x80\xbb\x00\x00\x02\x00\x10\x00data\x02\x00\x00\x00\x01\x00")
	got, err := decodeWAV(data)
	if err != nil || got.rate != 24000 || len(got.samples) != 2 {
		t.Fatalf("sound = %+v, %v", got, err)
	}
	binary.LittleEndian.PutUint32(data[40:], 8)
	if _, err := decodeWAV(data); err == nil {
		t.Fatal("accepted truncated sound")
	}
}

func TestTrimPocketLead(t *testing.T) {
	samples := make([]byte, 24000*2)
	onset := 24000 * 2 / 4
	binary.LittleEndian.PutUint16(samples[onset:], 256)
	got := trimPocketLead(sound{rate: 24000, samples: samples})
	if removed := len(samples) - len(got.samples); removed != onset-24000*2*40/1000 {
		t.Fatalf("removed %d bytes", removed)
	}
	clear(samples)
	if got := trimPocketLead(sound{rate: 24000, samples: samples}); len(got.samples) != len(samples) {
		t.Fatal("trimmed a clip without a detected onset")
	}
}

func TestCacheStaysBounded(t *testing.T) {
	var c cache
	big := sound{samples: make([]byte, cacheEntry-100)}
	for i := range 40 {
		c.put(strings.Repeat("x", i+1), big)
	}
	if c.size > cacheBytes {
		t.Fatalf("cache of %d bytes", c.size)
	}
	if _, ok := c.get("x"); ok {
		t.Fatal("the oldest sound was kept")
	}
	c.put("long", sound{samples: make([]byte, cacheEntry+1)})
	if _, ok := c.get("long"); ok {
		t.Fatal("a long announcement was kept")
	}
}

func TestSettingsReloadAndForget(t *testing.T) {
	synth := &fakeSynth{}
	v, _, loads := newFake(synth, time.Hour)
	v.set = Settings{100}
	_ = v.Say("Bonjour", false)
	waitIdle(t, v)
	v.Set(Settings{120})
	v.mu.Lock()
	reset := v.synth == nil && v.cache.index == nil
	v.mu.Unlock()
	if !reset {
		t.Fatal("the former voice was kept")
	}
	_ = v.Say("Bonjour", false)
	waitIdle(t, v)
	// Made again by the new voice, not taken from the cache.
	if *loads != 2 || len(synth.said) != 2 {
		t.Fatalf("loaded %d times, made %q", *loads, synth.said)
	}
}

func TestSignatureIsShortAndBounded(t *testing.T) {
	s := Signature()
	if d := float64(len(s)/2) / signatureRate; d < 0.5 || d > 1.5 {
		t.Fatalf("lasts %.2f s", d)
	}
	top := 0
	for i := 0; i+2 <= len(s); i += 2 {
		v := int(int16(binary.LittleEndian.Uint16(s[i:])))
		top = max(top, v, -v)
	}
	if top < 10000 || top > 14000 {
		t.Fatalf("peak %d", top)
	}
}
