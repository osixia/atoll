package agentclient

import (
	"context"
	"errors"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"testing"
	"time"
)

type clipboardIPC struct{ entered, release chan struct{} }

func (i *clipboardIPC) Call(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	if r.Action == agentv1.Action_ACTION_PREPARE_CLIPBOARD {
		close(i.entered)
		select {
		case <-i.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return nil, errors.New("guest unavailable")
	}
	return &agentv1.Response{ClipboardSending: &agentv1.FileSending{Enabled: r.ClipboardSending.GetEnabled()}}, nil
}
func TestClipboardReadDoesNotDelayRevocation(t *testing.T) {
	ipc := &clipboardIPC{entered: make(chan struct{}), release: make(chan struct{})}
	c := &Client{IPC: ipc, state: State{Available: true}, clipboardSending: &agentv1.FileSending{Enabled: true}}
	done := make(chan struct{})
	go func() { _, _ = c.PrepareClipboard(context.Background(), "internet", "travail"); close(done) }()
	<-ipc.entered
	revoked := make(chan error, 1)
	go func() { revoked <- c.SetClipboardSending(context.Background(), &agentv1.FileSending{}) }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		close(ipc.release)
		t.Fatal("revocation queued behind guest read")
	}
	close(ipc.release)
	<-done
}
