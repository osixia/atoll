package devhardware

import (
	"context"
	"fmt"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Wait is called by the session account, authenticated by the agent's Unix
// peer credentials. A cold diagnostic reads image manifests, so give a call
// more than one second without launching overlapping retries.
func Wait(ctx context.Context, network bool, call func(context.Context) (*agentv1.Response, error)) error {
	return wait(ctx, network, call, 500*time.Millisecond)
}

func wait(ctx context.Context, network bool, call func(context.Context) (*agentv1.Response, error), interval time.Duration) error {
	var last error
	for {
		if ctx.Err() != nil {
			if last == nil {
				last = ctx.Err()
			}
			return fmt.Errorf("system VMs not ready: %w", last)
		}
		request, done := context.WithTimeout(ctx, 5*time.Second)
		response, err := call(request)
		done()
		// Preserve the last actual component/connection error if the overall
		// deadline interrupts this attempt; don't disguise it as no response.
		if ctx.Err() != nil {
			continue
		}
		if err == nil {
			err = Ready(response, network)
		}
		if err == nil {
			return nil
		}
		last = err
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
