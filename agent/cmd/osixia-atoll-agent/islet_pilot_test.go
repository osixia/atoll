package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestIsletVirshFailures(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	const script = `#!/bin/bash
echo "untrusted diagnostic: $5" >&2
exit 42
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	for _, tc := range []struct {
		action               agentv1.Action
		state, command, want string
	}{
		{agentv1.Action_ACTION_MANAGED_ISLET_STATE, "", "domstats", "L’état de cet îlot est indisponible."},
		{agentv1.Action_ACTION_MANAGED_ISLET_START, "5", "start", "Cet îlot n’a pas pu démarrer. Réessayez."},
		{agentv1.Action_ACTION_MANAGED_ISLET_START, "3", "resume", "Impossible de reprendre cet îlot."},
		{agentv1.Action_ACTION_MANAGED_ISLET_PAUSE, "1", "suspend", "Impossible de mettre cet îlot en pause."},
		{agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN, "1", "shutdown", "Impossible de demander à cet îlot de se fermer."},
		{agentv1.Action_ACTION_MANAGED_ISLET_KILL, "1", "destroy", "Impossible de forcer la fermeture de cet îlot."},
	} {
		logs.Reset()
		run := func(ctx context.Context, command string) ([]byte, error) {
			if command == "domstats" && tc.state != "" {
				return []byte("state.state=" + tc.state), nil
			}
			return isletVirsh(ctx, nil, command, "private-argument")
		}
		state, err := managedLifecycle(context.Background(), tc.action, agentv1.StationLock_PHASE_UNSPECIFIED, run)
		var exit *exec.ExitError
		if state != 0 || !errors.As(err, &exit) || exit.ExitCode() != 42 || err.Error() != tc.want {
			t.Fatalf("%s: state %v, error %v", tc.command, state, err)
		}
		if !strings.Contains(logs.String(), "virsh "+tc.command+": exit 42") || strings.Contains(logs.String(), "private-argument") || strings.Contains(logs.String(), "untrusted") {
			t.Fatalf("unexpected diagnostics: %q", logs.String())
		}
	}
	for command, want := range map[string]string{
		"domif-setlink":       "Impossible de modifier la connexion réseau de cet îlot.",
		"attach-device":       "Impossible de connecter ce périphérique à cet îlot.",
		"detach-device-alias": "Impossible de déconnecter ce périphérique de cet îlot.",
		"setvcpus":            "Impossible de régler le nombre de processeurs de cet îlot.",
		"setmem":              "Impossible de régler la mémoire de cet îlot.",
		"define":              "Impossible de préparer cet îlot.",
	} {
		if _, err := isletVirsh(context.Background(), nil, command); err == nil || err.Error() != want {
			t.Fatalf("%s: %v", command, err)
		}
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := isletVirsh(ctx, nil, "domdisplay"); !errors.Is(err, context.DeadlineExceeded) || err.Error() != "Impossible d’afficher cet îlot." {
		t.Fatalf("timeout: %v", err)
	}
}

func TestUnknownIsletStateDoesNotEchoLibvirt(t *testing.T) {
	for _, raw := range []string{"state.state=untrusted", "untrusted"} {
		state, err := readPilotIsletState(context.Background(), func(context.Context, string) ([]byte, error) {
			return []byte(raw), nil
		})
		if state != 0 || err == nil || !strings.HasPrefix(err.Error(), "L’état de cet îlot") || strings.Contains(err.Error(), "untrusted") {
			t.Fatalf("state %v, error %v", state, err)
		}
	}
}
