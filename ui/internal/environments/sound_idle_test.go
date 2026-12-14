package environments

import (
	"testing"

	"github.com/osixia/atoll/ui/internal/audio"
	"github.com/osixia/atoll/ui/internal/capture"
)

func TestIdleCaptureDoesNotPollAudioGraph(t *testing.T) {
	for _, state := range []State{StateOff, StateAbsent, StateUnknown} {
		t.Run(string(state), func(t *testing.T) {
			manager := &Manager{states: map[string]State{}}
			for _, e := range List() {
				manager.states[e.ID] = state
			}
			sound := &Sound{
				Manager: manager,
				Capture: &capture.Manager{},
				Graph: func() audio.GraphSnapshot {
					t.Fatal("idle session read the routing graph")
					return audio.GraphSnapshot{}
				},
			}
			sound.Apply()
		})
	}
}
