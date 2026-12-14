// Package volume keeps the audio of the guest session at full volume and
// unmuted: only the settings of the host apply (ARCHITECTURE.md 10.7), and a
// guest never stays silent without a visible cause.
package volume

import (
	"context"
	"time"
)

// Pin sets the default output and input to 100 % and unmutes them. The audio
// of the guest may start after its service: Pin retries for a minute until
// both are set, then returns.
func Pin(ctx context.Context) error {
	var err error
	for i := 0; i < 30; i++ {
		if err = pin(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return err
}
