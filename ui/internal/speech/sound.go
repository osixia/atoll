package speech

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/osixia/atoll/ui/internal/oscommand"
)

// decodeWAV validates the complete mono PCM file written by Pocket TTS.
func decodeWAV(data []byte) (sound, error) {
	const header = 44
	le := binary.LittleEndian
	if len(data) < header || string(data[:4]) != "RIFF" || string(data[8:16]) != "WAVEfmt " ||
		le.Uint32(data[4:8]) != uint32(len(data)-8) || le.Uint32(data[16:20]) != 16 ||
		le.Uint16(data[20:22]) != 1 || le.Uint16(data[22:24]) != 1 ||
		le.Uint32(data[24:28]) != 24000 || le.Uint32(data[28:32]) != 48000 ||
		le.Uint16(data[32:34]) != 2 || le.Uint16(data[34:36]) != 16 ||
		string(data[36:40]) != "data" || le.Uint32(data[40:44]) != uint32(len(data)-header) ||
		(len(data)-header)%2 != 0 {
		return sound{}, errors.New("pocket-tts: unexpected sound")
	}
	return sound{rate: 24000, samples: data[header:]}, nil
}

// Pocket TTS can prepend several hundred milliseconds of near-silence.
// Keep 40 ms before the first audible sample to preserve soft onsets.
func trimPocketLead(s sound) sound {
	const threshold = 64
	limit := min(len(s.samples), s.rate*2*350/1000)
	for i := 0; i+1 < limit; i += 2 {
		sample := int16(binary.LittleEndian.Uint16(s.samples[i:]))
		if sample < -threshold || sample > threshold {
			lead := s.rate * 2 * 40 / 1000
			s.samples = s.samples[max(0, i-lead):]
			break
		}
	}
	return s
}

// The sounds of the sentences already said: the same names and states come
// back as the focus moves, said at once the second time.
const (
	cacheBytes = 8 << 20
	// cacheEntry leaves out the long announcements, about six seconds.
	cacheEntry = 512 << 10
)

type cached struct {
	text string
	s    sound
}

// cache keeps the most recently said sounds within cacheBytes. Its zero value
// is empty; not safe for concurrent use (Voice holds its lock).
type cache struct {
	size  int
	order *list.List // most recent first
	index map[string]*list.Element
}

func (c *cache) get(text string) (sound, bool) {
	if c.index == nil {
		return sound{}, false
	}
	e, ok := c.index[text]
	if !ok {
		return sound{}, false
	}
	c.order.MoveToFront(e)
	return e.Value.(cached).s, true
}

func (c *cache) put(text string, s sound) {
	n := len(s.samples) + len(text)
	if n > cacheEntry {
		return
	}
	if c.index == nil {
		c.order, c.index = list.New(), map[string]*list.Element{}
	}
	if e, ok := c.index[text]; ok {
		c.order.MoveToFront(e)
		return
	}
	c.index[text] = c.order.PushFront(cached{text, s})
	c.size += n
	for c.size > cacheBytes {
		e := c.order.Back()
		old := c.order.Remove(e).(cached)
		delete(c.index, old.text)
		c.size -= len(old.s.samples) + len(old.text)
	}
}

// pwPlay plays raw sound through PipeWire, as an accessibility stream.
type pwPlay struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	done chan struct{}
	once sync.Once
}

func startPlayer(rate int) (player, error) {
	cmd := oscommand.Command(context.Background(), "/usr/bin/pw-play", "--raw", "--format", "s16",
		"--rate", strconv.Itoa(rate), "--channels", "1", "--media-role", "Accessibility", "-")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("pw-play: %w", err)
	}
	p := &pwPlay{cmd: cmd, in: in, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *pwPlay) Write(b []byte) (int, error) { return p.in.Write(b) }

// finish lets pw-play end what it was given; bounded, so that a stuck
// player never holds the voice.
func (p *pwPlay) finish() {
	_ = p.in.Close()
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		p.kill()
	}
}

func (p *pwPlay) kill() {
	p.once.Do(func() {
		_ = p.cmd.Process.Kill()
		_ = p.in.Close()
	})
}
