package main

import (
	"context"
	"fmt"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func waitReady(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: osixia-atoll-dev-session wait-ready DURATION")
	}
	timeout, err := time.ParseDuration(args[0])
	if err != nil || timeout <= 0 {
		return fmt.Errorf("expected a positive readiness timeout")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// No network VM is given at installation: none is required.
	err = Wait(ctx, false, func(request context.Context) (*agentv1.Response, error) {
		return (agentipc.Client{}).Call(request, &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})
	})
	if err != nil {
		return fmt.Errorf("%w; inspect sudo journalctl -u osixia-atoll-agent -b -n 50 --no-pager, recovery: make recover-dev", err)
	}
	fmt.Println("System VMs are ready.")
	return nil
}
