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

// The desktop claims the session after the vault opens, or after the first
// start makes it. The time spent typing the code must not count against the
// firewall startup timeout. Without the service of the vaults, nothing to
// wait for: the check of the system VMs tells what is missing.
func waitUnlock(ctx context.Context, call func(context.Context, *agentv1.Request) (*agentv1.Response, error)) error {
	req := &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}
	var unavailable time.Time
	prompted := false
	for {
		r, err := call(ctx, req)
		if ctx.Err() != nil {
			return fmt.Errorf("Délai de déverrouillage dépassé. Déverrouillez Atoll puis relancez make dev.")
		}
		if err != nil {
			// A service restart also interrupts a watch. Start again with
			// a fresh snapshot before counting any firewall startup time.
			if unavailable.IsZero() {
				unavailable = time.Now()
				fmt.Println("En attente de l’agent Atoll…")
			}
			if time.Since(unavailable) >= 30*time.Second {
				return fmt.Errorf("ouverture de session impossible à vérifier : %w", err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
			req = &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}
			continue
		}
		unavailable = time.Time{}
		vault := r.GetVault()
		if vault.GetOpen() || !vault.GetExists() && !vault.GetAvailable() {
			return nil
		}
		if !prompted {
			prompted = true
			if vault.GetExists() {
				fmt.Println("Déverrouillez Atoll dans sa fenêtre pour démarrer le pare-feu (attente maximale de 5 minutes).")
			} else {
				fmt.Println("Terminez le premier démarrage dans la fenêtre Atoll pour démarrer le pare-feu (attente maximale de 5 minutes).")
			}
		}
		req = &agentv1.Request{Action: agentv1.Action_ACTION_WATCH, Instance: r.Instance, Revision: r.Revision}
		// A full set of watchers makes the agent answer immediately.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
