package environments

import (
	"context"
	"log"

	"strconv"
	"sync"

	"github.com/osixia/atoll/ui/internal/audio"
	"github.com/osixia/atoll/ui/internal/capture"
)

// Sound gives each islet the sound and the microphone of the computer it
// may have, in PipeWire, not by muting its streams: its sound goes to a sink
// of its own, present only while it may play (package speaker); its
// microphone comes from a gate fed only while osixia-atoll-agent allows it (package
// capture). Between them and the islet pass the relays osixia-atoll-agent
// starts only while it allows each direction, and stops to cut it
// (managed_audio.go). The guest volume commands neither. A Bluetooth speaker or headset
// is a device of the computer as any other (ARCHITECTURE.md 10.1, 10.4).
type Sound struct {
	// Graph returns the immutable state of the shared persistent audio monitor.
	Graph    func() audio.GraphSnapshot
	Capture  *capture.Manager
	Speakers Speakers
	Manager  *Manager
	// Allowed tells what an environment gets, by identifier.
	Allowed      func(id string) (output, input bool)
	OutputFailed func()
	// UsageChanged runs when an islet starts or stops using its speakers or
	// its microphone (Used), on a goroutine of its own.
	UsageChanged func()

	mu           sync.Mutex
	wake         chan struct{}
	wakeOnce     sync.Once
	streams      map[audioDirection]*audioProcess
	outputFailed bool
}

// Speakers are the sinks of the islets (speaker.Gates).
type Speakers interface {
	Set(allowed map[string]bool, ready bool) error
	Close()
}

// Run applies the rights at each change of the audio graph (an islet
// starting or stopping adds or removes its streams) and at each Wake, until
// ctx ends; nothing in between. Its sinks are removed at the end.
func (s *Sound) Run(ctx context.Context) {
	defer func() { s.mu.Lock(); defer s.mu.Unlock(); s.syncManagedStreams(nil) }()
	wake := s.changes()
	if s.Speakers != nil {
		defer s.Speakers.Close()
	}
	for {
		s.Apply()
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
	}
}

func (s *Sound) changes() chan struct{} {
	s.wakeOnce.Do(func() { s.wake = make(chan struct{}, 1) })
	return s.wake
}

// Wake coalesces bursts from the one shared graph without blocking its reader.
func (s *Sound) Wake() {
	select {
	case s.changes() <- struct{}{}:
	default:
	}
}

// pwObject is what Sound reads of the PipeWire graph (pw-dump).
type pwObject = audio.GraphObject

// number reads a property that pw-dump writes as a number or a string.
func number(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// Apply opens a sink to each islet running that may play, closes the others,
// and feeds the microphone gates. Without islet running, it reads nothing of
// the audio graph.
func (s *Sound) Apply() {
	active := map[string]bool{}
	play := map[string]bool{}
	wanted := map[audioDirection]bool{}
	engine, _ := s.Manager.Engine.(*Libvirt)
	for _, st := range s.Manager.Statuses() {
		if st.State != StateRunning && st.State != StatePaused {
			continue
		}
		active[st.ID] = true
		output, input := s.Allowed(st.ID)
		if engine != nil && engine.IsManaged(st.ID) && st.State == StateRunning {
			if output {
				wanted[audioDirection{id: st.ID}] = true
			}
			if input {
				wanted[audioDirection{id: st.ID, mic: true}] = true
			}
		}
		if output {
			play[st.ID] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(active) == 0 {
		s.outputFailed = false
		s.syncManagedStreams(nil)
		// Revoke before the idle shortcut: closed gates need no graph.
		if s.Capture != nil {
			s.Capture.Targets(nil)
		}
		if s.Speakers != nil {
			_ = s.Speakers.Set(nil, true)
		}
		return
	}
	var graph audio.GraphSnapshot
	if s.Graph != nil {
		graph = s.Graph()
	}
	failed := false
	if s.Speakers != nil {
		if err := s.Speakers.Set(play, graph.Ready); err != nil {
			log.Printf("sound: %v", err)
			failed = true
		}
	}
	if graph.Ready {
		failed = s.syncManagedStreams(wanted) || failed
	} else {
		s.syncManagedStreams(nil)
	}
	if graph.Ready {
		if failed && !s.outputFailed && s.OutputFailed != nil {
			s.OutputFailed()
		}
		s.outputFailed = failed
	}
	if s.Capture == nil {
		return
	}
	if !graph.Ready {
		s.Capture.Targets(nil)
		return
	}
	targets := captureTargets(graph.Objects, graph.AvailableSources)
	for id := range targets {
		if !active[id] {
			delete(targets, id)
		}
	}
	s.Capture.Targets(targets)
}
