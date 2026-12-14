package main

import (
	"context"
	"errors"
	"testing"
)

func TestCancelRestoreKeepsImportPending(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	v := &VaultAPI{
		view:         VaultView{ImportPending: true, CanCancelImport: true, Moving: true},
		cancelImport: cancel,
	}
	v.CancelRestore()
	if !errors.Is(ctx.Err(), context.Canceled) || v.view.CanCancelImport || !v.view.ImportPending {
		t.Fatal("interrupting the copy lost the pending import or failed to cancel it")
	}
}
