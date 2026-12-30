package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func readyResponse() *agentv1.Response {
	r := &agentv1.Response{}
	for _, id := range []string{"osixia-atoll-agent", "usbvm", "vpnvm", "fwvm", "netvm"} {
		r.Diagnostics = append(r.Diagnostics, &agentv1.DiagnosticComponent{Id: id, State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY})
	}
	return r
}

func TestWaitAllowsColdDiagnosticLongerThanOneSecond(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	calls := 0
	err := Wait(ctx, true, func(request context.Context) (*agentv1.Response, error) {
		calls++
		select {
		case <-time.After(1100 * time.Millisecond):
			return readyResponse(), nil
		case <-request.Done():
			return nil, request.Err()
		}
	})
	if err != nil || calls != 1 {
		t.Fatalf("cold diagnostic: %v, %d calls", err, calls)
	}
}

func TestWaitPreservesComponentFailureAtCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	err := wait(ctx, true, func(request context.Context) (*agentv1.Response, error) {
		calls++
		if calls == 1 {
			r := readyResponse()
			r.Diagnostics[4].State = agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
			return r, nil
		}
		cancel()
		<-request.Done()
		return nil, errors.New("generic connection error during cancellation")
	}, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "netvm: DIAGNOSTIC_STATE_UNAVAILABLE") || strings.Contains(err.Error(), "generic") {
		t.Fatalf("lost actual failure: %v", err)
	}
}

func TestWaitRetriesStartupButRequiresConfiguredNetwork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls := 0
	err := wait(ctx, true, func(context.Context) (*agentv1.Response, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("socket not ready")
		}
		r := readyResponse()
		if calls == 2 {
			r.Diagnostics[4].State = agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
		}
		return r, nil
	}, time.Millisecond)
	if err != nil || calls != 3 {
		t.Fatalf("startup wait: %v, %d calls", err, calls)
	}
}

func TestReadyRequiresConfiguredNetworkAndAllComponents(t *testing.T) {
	r := &agentv1.Response{}
	for _, id := range []string{"osixia-atoll-agent", "usbvm", "vpnvm", "fwvm", "netvm"} {
		r.Diagnostics = append(r.Diagnostics, &agentv1.DiagnosticComponent{Id: id, State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY})
	}
	if err := Ready(r, true); err != nil {
		t.Fatal(err)
	}
	r.Diagnostics[4].State = agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
	if Ready(r, true) == nil {
		t.Fatal("configured network VM accepted as disabled")
	}
	if err := Ready(r, false); err != nil {
		t.Fatal(err)
	}
	r.Diagnostics = r.Diagnostics[:4]
	if Ready(r, false) == nil {
		t.Fatal("missing component accepted")
	}
	r.Diagnostics = append(r.Diagnostics, r.Diagnostics[0])
	if Ready(r, false) == nil {
		t.Fatal("duplicate component accepted")
	}
}

func TestReadyAcceptsSystemVMsHeldByTheComputer(t *testing.T) {
	// usbvm, vpnvm, fwvm: given back from the page Protection.
	for _, i := range []int{1, 2, 3} {
		r := readyResponse()
		r.Diagnostics[i].State = agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
		if err := Ready(r, true); err != nil {
			t.Fatalf("%s held by the computer: %v", r.Diagnostics[i].Id, err)
		}
		for _, state := range []agentv1.DiagnosticState{agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED, agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE, agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING} {
			r.Diagnostics[i].State = state
			if Ready(r, false) == nil {
				t.Fatalf("%s accepted as %s", r.Diagnostics[i].Id, state)
			}
		}
	}
}

func TestWaitUnlockFollowsVault(t *testing.T) {
	calls := 0
	err := waitUnlock(context.Background(), func(_ context.Context, req *agentv1.Request) (*agentv1.Response, error) {
		calls++
		switch calls {
		case 1:
			if req.Action != agentv1.Action_ACTION_SNAPSHOT {
				t.Fatal(req)
			}
		case 2:
			if req.Action != agentv1.Action_ACTION_WATCH || req.Instance != 7 || req.Revision != 3 {
				t.Fatal(req)
			}
		default:
			t.Fatal("continued after unlock")
		}
		return &agentv1.Response{Instance: 7, Revision: 3, Vault: &agentv1.VaultState{Exists: true, Open: calls == 2}}, nil
	})
	if err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
}

// No vault yet, at the first start: waited for until it is made and open.
func TestWaitUnlockFollowsFirstStart(t *testing.T) {
	calls := 0
	err := waitUnlock(context.Background(), func(context.Context, *agentv1.Request) (*agentv1.Response, error) {
		calls++
		return &agentv1.Response{Vault: &agentv1.VaultState{Available: true, Exists: calls == 3, Open: calls == 3}}, nil
	})
	if err != nil || calls != 3 {
		t.Fatal(err, calls)
	}
}

// Without the service of the vaults, no vault will open.
func TestWaitUnlockWithoutVaults(t *testing.T) {
	calls := 0
	err := waitUnlock(context.Background(), func(context.Context, *agentv1.Request) (*agentv1.Response, error) {
		calls++
		return &agentv1.Response{Vault: &agentv1.VaultState{}}, nil
	})
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
}

func TestWaitUnlockAfterAgentRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	calls := 0
	err := waitUnlock(ctx, func(_ context.Context, req *agentv1.Request) (*agentv1.Response, error) {
		calls++
		switch calls {
		case 1:
			return nil, errors.New("agent restarting")
		case 2:
			if req.Action != agentv1.Action_ACTION_SNAPSHOT {
				t.Fatal(req)
			}
			return &agentv1.Response{Vault: &agentv1.VaultState{Exists: true}}, nil
		case 3:
			if req.Action != agentv1.Action_ACTION_WATCH {
				t.Fatal(req)
			}
			return &agentv1.Response{Vault: &agentv1.VaultState{Exists: true, Open: true}}, nil
		default:
			t.Fatal("continued after unlock")
			return nil, nil
		}
	})
	if err != nil || calls != 3 {
		t.Fatal(err, calls)
	}
}
