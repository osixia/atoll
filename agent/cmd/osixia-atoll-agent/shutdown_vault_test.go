package main

import (
	"context"
	"os"
	"syscall"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// At the shutdown, once the service is stopped, the islets left are cut,
// then the vault closed; a vault closed already asks nothing.
func TestCloseVaultAtShutdown(t *testing.T) {
	v, _, _ := testVaults(t)
	ctx := context.Background()
	if _, err := v.RecoveryCode(); err != nil {
		t.Fatal(err)
	}
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if !v.open.Load() {
		t.Fatal("not open")
	}
	stopped := make(chan os.Signal, 1)
	stopped <- syscall.SIGTERM
	cuts := 0
	closeVaultAtShutdown(stopped, v, closeShutdown, func(context.Context) error { cuts++; return nil })
	if v.open.Load() || cuts != 1 {
		t.Fatalf("open %v, cuts %d", v.open.Load(), cuts)
	}
	stopped <- syscall.SIGTERM
	closeVaultAtShutdown(stopped, v, closeShutdown, func(context.Context) error { cuts++; return nil })
	if cuts != 1 {
		t.Fatal("islets cut without a vault open")
	}
}

func TestShutdownWithOpenIslet(t *testing.T) {
	for _, suspended := range []bool{false, true} {
		v, _ := createdVault(t)
		v.suspendOn = true
		layer := withSuspension(v)
		if suspended {
			if err := v.Suspend(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		running := true
		m := &managedIslets{domain: func(context.Context, string, string) (func(context.Context, string) ([]byte, error), error) {
			return func(ctx context.Context, command string) ([]byte, error) {
				if _, ok := ctx.Deadline(); !ok || !v.open.Load() {
					t.Fatal("unbounded stop or vault closed too early")
				}
				switch command {
				case "domstats":
					return []byte("state.state=1\n"), nil
				case "destroy":
					running = false
					return nil, nil
				default:
					t.Fatal(command)
					return nil, nil
				}
			}, nil
		}}
		const id = "islet-00000001"
		if err := m.register(id + "=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee=p1"); err != nil {
			t.Fatal(err)
		}
		m.registered(id).ready.Store(true)
		stopped := make(chan os.Signal, 1)
		stopped <- syscall.SIGTERM
		closeVaultAtShutdown(stopped, v, closeShutdown, func(ctx context.Context) error { return m.cutEvery(ctx, newStationLock(nil, nil, nil)) })
		if running != suspended || layer.isSuspended() != suspended || v.open.Load() != suspended || layer.asked(vaultv1.Operation_OPERATION_RESUME) || layer.asked(vaultv1.Operation_OPERATION_CLOSE) == suspended {
			t.Fatalf("suspended %v, running %v, open %v, operations %v", suspended, running, v.open.Load(), layer.ops)
		}
	}
}
