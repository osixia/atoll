package desktop

import (
	"context"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/pointer"
)

// inputTimeout bounds a change of the keyboard or the mouse given to
// osixia-atoll-agent.
const inputTimeout = 10 * time.Second

// followInput hands the keyboard and the mouse to the computer once
// osixia-atoll-agent says it is our ISO (ARCHITECTURE.md 10.5 and 10.6): the session
// account forgets everything at each start, and the layout serves the whole
// computer. In an added session, they stay with the person (saved.go).
func (a *App) followInput() {
	if a.Agent == nil || a.Agent.Installation() != agentv1.Installation_INSTALLATION_ISO {
		return
	}
	a.inputHanded.Do(func() {
		kept := a.Agent.Input()
		var k *keyboard.Settings
		if kb := kept.GetKeyboard(); kb != nil {
			k = &keyboard.Settings{Layout: kb.Layout, Repeat: kb.Repeat, Delay: int(kb.Delay), Rate: int(kb.Rate)}
		}
		var p *pointer.Settings
		if pt := kept.GetPointer(); pt != nil {
			p = &pointer.Settings{
				LeftHanded: pt.LeftHanded, Speed: pt.Speed, Acceleration: pt.Acceleration, NaturalScroll: pt.NaturalScroll,
				TapToClick: pt.TapToClick, DisableWhileTyping: pt.DisableWhileTyping, DisableWithMouse: pt.DisableWithMouse,
			}
		}
		a.Keyboard.KeepWith(k, func(s keyboard.Settings) error {
			ctx, cancel := context.WithTimeout(context.Background(), inputTimeout)
			defer cancel()
			return a.Agent.SetInput(ctx, &agentv1.InputSettings{Keyboard: &agentv1.KeyboardSettings{Layout: s.Layout, Repeat: s.Repeat, Delay: uint32(s.Delay), Rate: uint32(s.Rate)}})
		})
		a.Pointer.KeepWith(p, func(s pointer.Settings) error {
			ctx, cancel := context.WithTimeout(context.Background(), inputTimeout)
			defer cancel()
			return a.Agent.SetInput(ctx, &agentv1.InputSettings{Pointer: &agentv1.PointerSettings{
				LeftHanded: s.LeftHanded, Speed: s.Speed, Acceleration: s.Acceleration, NaturalScroll: s.NaturalScroll,
				TapToClick: s.TapToClick, DisableWhileTyping: s.DisableWhileTyping, DisableWithMouse: s.DisableWithMouse,
			}})
		})
		a.publishAll()
	})
}
