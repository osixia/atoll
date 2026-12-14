package desktop

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

type sharingSnapshot struct{ enabled bool }

func (s *sharingSnapshot) Call(context.Context, *agentv1.Request) (*agentv1.Response, error) {
	return &agentv1.Response{ClipboardSending: &agentv1.FileSending{Enabled: s.enabled}}, nil
}

func TestClipboardBarCountsAllInstalledIslets(t *testing.T) {
	t.Cleanup(func() { environments.UseFixtures() })
	ipc := &sharingSnapshot{enabled: true}
	a := &App{Agent: &agentclient.Client{IPC: ipc}, Preferences: preferences.Load(""), Settings: newRadios()}
	refresh := func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a.Agent.Run(ctx, func(bool) { cancel() })
	}
	refresh()
	// No islet is opened: a second installed one must suffice.
	for _, tc := range []struct {
		ids  []string
		want bool
	}{
		{[]string{"debian"}, false},
		{[]string{"debian", "ubuntu"}, true},
		{[]string{"debian"}, false},
	} {
		environments.UseFixtures(tc.ids...)
		if got := a.indicators(environments.Environment{ID: "debian", Name: "Debian"}, a.Settings.Snapshot()).Clipboard; got != tc.want {
			t.Fatalf("%v: icon %v want %v", tc.ids, got, tc.want)
		}
	}
	environments.UseFixtures("debian", "ubuntu")
	ipc.enabled = false
	refresh()
	if a.indicators(environments.Environment{ID: "debian", Name: "Debian"}, a.Settings.Snapshot()).Clipboard {
		t.Fatal("icon visible with sharing off")
	}
}
