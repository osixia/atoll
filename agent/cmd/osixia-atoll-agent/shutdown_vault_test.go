package main

import (
	"context"
	"os"
	"syscall"
	"testing"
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
	closeVaultAtShutdown(stopped, v, func(context.Context) error { cuts++; return nil })
	if v.open.Load() || cuts != 1 {
		t.Fatalf("open %v, cuts %d", v.open.Load(), cuts)
	}
	stopped <- syscall.SIGTERM
	closeVaultAtShutdown(stopped, v, func(context.Context) error { cuts++; return nil })
	if cuts != 1 {
		t.Fatal("islets cut without a vault open")
	}
}
