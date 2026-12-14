package audio

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPipeWirePartialUpdatesAndNoClientFeedbackLoop(t *testing.T) {
	stream := `[
 {"id":10,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink"}}},
 {"id":11,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"}}
]
[{"id":12,"type":"PipeWire:Interface:Client","info":{"props":{"application.name":"wpctl"}}}]
[{"id":10,"type":"PipeWire:Interface:Node","info":{"params":{"Props":[{"mute":true}]}}}]
[{"id":11,"metadata":[{"key":"default.audio.sink","value":{"name":"other-sink"}}]}]
[{"id":11,"metadata":[{"key":"default.audio.sink","value":{"name":"third-sink"}}]}]
[{"id":10,"info":null}]
[{"id":10,"type":"PipeWire:Interface:Client"}]
`
	updates := 0
	err := watchPipeWire(strings.NewReader(stream), func() { updates++ })
	if !errors.Is(err, io.EOF) || updates != 5 {
		t.Fatalf("updates=%d error=%v", updates, err)
	}
}

func TestPipeWireMalformedAndOversizedInput(t *testing.T) {
	for _, input := range []string{`[{"id":`, `[{"ignored":"` + strings.Repeat("x", 9<<20) + `"}]`} {
		if err := watchPipeWire(strings.NewReader(input), func() { t.Error("invalid dump produced event") }); err == nil {
			t.Fatal("invalid dump accepted")
		}
	}
}

func TestUpdatesHaveMonotonicRevisionsAndOnlyChangedValues(t *testing.T) {
	c := testService()
	var updates []Update
	c.notify = func(update Update) { updates = append(updates, update) }
	publishOutput(c, Level{Volume: 62}, "")
	publishOutput(c, Level{Volume: 40}, "")
	publishOutput(c, Level{Volume: 40}, "")
	publishOutput(c, Level{Volume: 40, Muted: true}, "")
	publishOutput(c, Level{}, "Audio indisponible")
	if len(updates) != 3 || updates[0].Audio.Revision != 1 || updates[2].Audio.Revision != 3 {
		t.Fatalf("invalid revisions: %+v", updates)
	}
	if c.Feedback().Available {
		t.Fatal("unavailable audio leaked stale volume")
	}
}

// Explicit opt-in integration check: reads the current user's real PipeWire
// state and checks monitor shutdown. It never changes volume or mute.
func TestLiveAudioMonitor(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_TEST_LIVE") != "1" {
		t.Skip("requires the host user's PipeWire session")
	}
	c := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan Update, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx, func(update Update) {
			select {
			case updates <- update:
			default:
			}
		})
	}()
	select {
	case update := <-updates:
		if update.Error != "" || update.Audio.Volume < 0 || update.Audio.Volume > 100 {
			t.Fatalf("live audio unavailable: %+v", update)
		}
		t.Logf("live volume=%d%% muted=%t revision=%d", update.Audio.Volume, update.Audio.Muted, update.Audio.Revision)
	case <-time.After(5 * time.Second):
		t.Fatal("live monitor did not produce initial state")
	}
	cancel()
	select {
	case <-done:
		if c.RoutingGraph().Ready {
			t.Fatal("shared routing graph remained usable after monitor cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("monitor leaked after cancellation")
	}
}

func TestLiveSharedRoutingGraph(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_TEST_LIVE") != "1" {
		t.Skip("requires the host user's PipeWire session")
	}
	c := New()
	changed := make(chan struct{}, 1)
	c.GraphChanged = func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx, func(Update) {}) }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for !c.RoutingGraph().Ready {
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatal("shared graph never became ready")
		}
	}
	graph := c.RoutingGraph()
	if len(graph.Objects) == 0 {
		t.Fatal("live routing graph is empty")
	}
	t.Logf("shared objects=%d usable microphones=%d", len(graph.Objects), len(graph.AvailableSources))
	for i := 0; i < 10000; i++ {
		if !c.RoutingGraph().Ready {
			t.Fatal("shared graph became unavailable")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("monitor did not stop")
	}
	if c.RoutingGraph().Ready || len(c.RoutingGraph().Objects) != 0 {
		t.Fatal("stale routing state survived shutdown")
	}
}

func publishOutput(s *Service, level Level, message string) {
	update := s.Current()
	update.Audio, update.Error = level, message
	s.publish(update)
}
