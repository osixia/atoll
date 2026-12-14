// Package speech gives the screen reader of the interface its voice: Pocket TTS,
// a neural voice that runs on the processor, without network
// (ARCHITECTURE.md 10.8). Only the texts of the interface, never what an
// islet shows. Synthesis runs on demand for announcements absent from the cache.
package speech

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"
	"unicode"
)

// MaxText bounds what one sentence says: the name of a control and its state,
// or an announcement of the interface; beyond, it is cut.
const MaxText = 2000

// maxQueue bounds the sentences waiting to be said: announcements that come
// faster than they are said; the oldest are dropped.
const maxQueue = 16

// Rest is how long the synthesizer configuration is kept after the last sentence.
const Rest = time.Minute

// errUnavailable is what the interface says when the voice cannot speak.
var errUnavailable = errors.New("La voix du lecteur d’écran est indisponible.")

// errDropped ends a sentence no longer wanted.
var errDropped = errors.New("speech: dropped")

// sound is one sentence said: mono signed 16-bit samples at rate.
type sound struct {
	rate    int
	samples []byte
}

// synthesizer turns sentences into sound, one at a time; stop frees it.
type synthesizer interface {
	say(ctx context.Context, text string) (sound, error)
	stop()
}

// player plays the sound written to it, at one rate; finish lets it end
// what it was given, kill stops it at once.
type player interface {
	Write(samples []byte) (int, error)
	finish()
	kill()
}

// Voice says the sentences of the screen reader, in order, one at a time.
// Its zero value is not usable: New makes one. Safe for concurrent use.
type Voice struct {
	// ready tells whether the voice is installed, before anything starts.
	ready     func() error
	load      func(Settings) (synthesizer, error)
	newPlayer func(rate int) (player, error)
	rest      time.Duration

	mu      sync.Mutex
	queue   []string
	gen     uint64 // changed when what waits is dropped
	running bool   // a worker says the queue
	synth   synthesizer
	play    player
	rate    int
	// ending is the player that ends the last sentences, and ended closes
	// when it has: the next one waits for it, unless a new focus kills it.
	ending player
	ended  chan struct{}
	idle   *time.Timer
	cache  cache
	cancel context.CancelFunc
	set    Settings
}

// Settings are the choices of the person: how fast.
type Settings struct {
	// Speed is in percent of the natural pace of the voice.
	Speed int
}

// New returns the voice of the screen reader, in French, installed in dir
// (an archive of atoll/pocket-tts), with set.
func New(dir string, set Settings) *Voice {
	p := pocketFiles{dir}
	return &Voice{ready: p.installed, load: p.start, newPlayer: startPlayer, rest: Rest, set: set}
}

// Set changes the playback speed and clears the sounds cached at the old speed.
func (v *Voice) Set(set Settings) {
	v.mu.Lock()
	if v.set == set {
		v.mu.Unlock()
		return
	}
	v.dropLocked()
	v.set = set
	s := v.synth
	v.synth = nil
	v.cache = cache{}
	v.mu.Unlock()
	if s != nil {
		s.stop()
	}
}

// Say speaks text, after stopping what is being said when interrupt is set,
// as for a new focus; otherwise after it, as for an announcement. An empty
// text only stops. It returns at once: the sentence is said in the
// background.
func (v *Voice) Say(text string, interrupt bool) error {
	text = clean(text)
	v.mu.Lock()
	defer v.mu.Unlock()
	if interrupt {
		v.dropLocked()
	}
	if text == "" {
		return nil
	}
	if err := v.ready(); err != nil {
		log.Printf("screen reader: %v", err)
		return errUnavailable
	}
	if len(v.queue) == maxQueue {
		v.queue = v.queue[1:]
	}
	v.queue = append(v.queue, text)
	if v.idle != nil {
		v.idle.Stop()
		v.idle = nil
	}
	if !v.running {
		v.running = true
		go v.run()
	}
	return nil
}

// Close stops the voice and frees it, when the screen reader is turned off.
func (v *Voice) Close() {
	v.mu.Lock()
	v.dropLocked()
	s := v.synth
	v.synth = nil
	v.cache = cache{}
	if v.idle != nil {
		v.idle.Stop()
		v.idle = nil
	}
	v.mu.Unlock()
	if s != nil {
		s.stop()
	}
}

// dropLocked forgets what waits and silences what is being said.
func (v *Voice) dropLocked() {
	v.gen++
	if v.cancel != nil {
		v.cancel()
	}
	v.queue = nil
	if v.play != nil {
		v.play.kill()
		v.play = nil
	}
	if v.ending != nil {
		v.ending.kill()
	}
}

// run says the queue, then lets the player end and waits for the rest.
func (v *Voice) run() {
	for {
		v.mu.Lock()
		if len(v.queue) == 0 {
			v.running = false
			p := v.play
			v.play = nil
			v.idle = time.AfterFunc(v.rest, v.unload)
			var ended chan struct{}
			if p != nil {
				ended = make(chan struct{})
				v.ending, v.ended = p, ended
			}
			v.mu.Unlock()
			if p != nil {
				p.finish()
				v.mu.Lock()
				if v.ending == p {
					v.ending, v.ended = nil, nil
				}
				v.mu.Unlock()
				close(ended)
			}
			return
		}
		text, gen := v.queue[0], v.gen
		v.queue = v.queue[1:]
		s, cached := v.cache.get(text)
		v.mu.Unlock()
		if !cached {
			var err error
			if s, err = v.synthesize(text, gen); err != nil {
				if err != errDropped {
					log.Printf("screen reader: %v", err)
				}
				continue
			}
		}
		v.speak(s, gen)
	}
}

// synthesize makes the sound of text, loading the voice if needed.
func (v *Voice) synthesize(text string, gen uint64) (sound, error) {
	v.mu.Lock()
	synth, set := v.synth, v.set
	v.mu.Unlock()
	if synth == nil {
		loaded, err := v.load(set)
		if err != nil {
			return sound{}, err
		}
		v.mu.Lock()
		dropped := v.gen != gen
		if dropped && len(v.queue) == 0 {
			// Closed or silenced while loading: nothing left to say.
			v.mu.Unlock()
			loaded.stop()
			return sound{}, errDropped
		}
		v.synth = loaded
		v.mu.Unlock()
		if dropped {
			// A new focus came meanwhile: its sentence, not this one.
			return sound{}, errDropped
		}
		synth = loaded
	}
	v.mu.Lock()
	if v.gen != gen || v.set != set {
		v.mu.Unlock()
		return sound{}, errDropped
	}
	ctx, cancel := context.WithCancel(context.Background())
	v.cancel = cancel
	v.mu.Unlock()
	s, err := synth.say(ctx, text)
	cancel()
	v.mu.Lock()
	v.cancel = nil
	dropped := v.gen != gen
	v.mu.Unlock()
	if dropped {
		return sound{}, errDropped
	}
	if err != nil {
		// The next sentence loads the voice again.
		v.mu.Lock()
		if v.synth == synth {
			v.synth = nil
		}
		v.mu.Unlock()
		synth.stop()
		return sound{}, err
	}
	v.mu.Lock()
	if v.set == set {
		v.cache.put(text, s)
	}
	v.mu.Unlock()
	return s, nil
}

// speak plays s, unless what waited was dropped while it was made. It
// returns once the player has taken it, a little before its end: the next
// sentence is made meanwhile.
func (v *Voice) speak(s sound, gen uint64) {
	if len(s.samples) == 0 {
		return
	}
	v.mu.Lock()
	if v.gen != gen {
		v.mu.Unlock()
		return
	}
	p := v.play
	if p != nil && v.rate != s.rate {
		// Another voice: the player of the former one stops.
		p.kill()
		v.play, p = nil, nil
	}
	if p == nil {
		if ended := v.ended; ended != nil {
			v.mu.Unlock()
			<-ended
			v.mu.Lock()
			if v.gen != gen {
				v.mu.Unlock()
				return
			}
		}
		var err error
		if p, err = v.newPlayer(s.rate); err != nil {
			v.mu.Unlock()
			log.Printf("screen reader: %v", err)
			return
		}
		v.play, v.rate = p, s.rate
	}
	v.mu.Unlock()
	// Fails when the player is killed by a new focus: nothing to do.
	_, _ = p.Write(s.samples)
}

// unload frees the voice after its rest, unless it speaks again.
func (v *Voice) unload() {
	v.mu.Lock()
	if v.running {
		v.mu.Unlock()
		return
	}
	s := v.synth
	v.synth, v.idle = nil, nil
	v.mu.Unlock()
	if s != nil {
		s.stop()
	}
}

// clean makes text one safe line: control characters, line breaks among
// them, become spaces, and it is cut at MaxText runes.
func clean(text string) string {
	var b strings.Builder
	n := 0
	for _, r := range text {
		if n == MaxText {
			break
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
