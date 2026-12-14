package main

import (
	"context"
	"errors"
	"strings"
)

type transferRun struct {
	id         string
	cancel     context.CancelFunc
	publishing bool
}

type transferRunKey struct{}

func (t *policyTransfer) beginTransfer(ctx context.Context, id string) (context.Context, func(), error) {
	if id == "" {
		return ctx, func() {}, nil
	}
	if len(id) > 64 {
		return nil, nil, errors.New("Identifiant de transfert invalide.")
	}
	t.runMu.Lock()
	defer t.runMu.Unlock()
	if t.active != nil {
		return nil, nil, errors.New("Un transfert est déjà en cours.")
	}
	ctx, cancel := context.WithCancel(ctx)
	run := &transferRun{id: id, cancel: cancel}
	t.active = run
	return context.WithValue(ctx, transferRunKey{}, run), func() {
		t.runMu.Lock()
		t.active = nil
		cancel()
		t.runMu.Unlock()
	}, nil
}

func (t *policyTransfer) cancelTransfer(id string) error {
	t.runMu.Lock()
	defer t.runMu.Unlock()
	if t.active == nil || t.active.id != id {
		return errors.New("Ce transfert n’est plus en cours.")
	}
	if t.active.publishing {
		return errors.New("Le transfert se termine. Attendez la fin de l’enregistrement.")
	}
	t.active.cancel()
	return nil
}

// cancelForLock cancels the transfer running at the lock, unless it is
// already being recorded, which ends by itself.
func (t *policyTransfer) cancelForLock() {
	t.runMu.Lock()
	defer t.runMu.Unlock()
	if t.active != nil && !t.active.publishing {
		t.active.cancel()
	}
}

func (t *policyTransfer) publishTransfer(ctx context.Context) error {
	t.runMu.Lock()
	defer t.runMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if run, ok := ctx.Value(transferRunKey{}).(*transferRun); ok {
		run.publishing = true
	}
	return nil
}

func transferError(err error) string {
	if errors.Is(err, context.Canceled) {
		return strings.ReplaceAll(err.Error(), context.Canceled.Error(), "Transfert annulé.")
	}
	return err.Error()
}
