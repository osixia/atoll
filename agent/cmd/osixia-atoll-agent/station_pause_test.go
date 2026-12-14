package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A successful suspend command alone is not proof that a guest stopped.
// These checks apply both to the disposable pilot and managed islets.
func TestStationPauseConfirmation(t *testing.T) {
	unavailable := errors.New("libvirt unavailable")
	for _, tc := range []struct {
		name, before, after string
		suspendErr, readErr error
		wantErr             bool
		commands            []string
	}{
		{name: "paused", before: "3", commands: []string{"domstats"}},
		{name: "off", before: "5", commands: []string{"domstats"}},
		{name: "confirmed", before: "1", after: "3", commands: []string{"domstats", "suspend", "domstats"}},
		{name: "stopped meanwhile", before: "1", after: "5", commands: []string{"domstats", "suspend", "domstats"}},
		{name: "still running", before: "1", after: "1", wantErr: true, commands: []string{"domstats", "suspend", "domstats"}},
		{name: "suspend failed", before: "1", suspendErr: unavailable, wantErr: true, commands: []string{"domstats", "suspend"}},
		{name: "confirmation unavailable", before: "1", readErr: unavailable, wantErr: true, commands: []string{"domstats", "suspend", "domstats"}},
		{name: "confirmation invalid", before: "1", after: "99", wantErr: true, commands: []string{"domstats", "suspend", "domstats"}},
		{name: "state missing", before: "", wantErr: true, commands: []string{"domstats"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var commands []string
			reads := 0
			err := pausePilotIslet(context.Background(), func(_ context.Context, command string) ([]byte, error) {
				commands = append(commands, command)
				if command == "suspend" {
					return nil, tc.suspendErr
				}
				state := tc.before
				reads++
				if reads > 1 {
					if tc.readErr != nil {
						return nil, tc.readErr
					}
					state = tc.after
				}
				return []byte("state.state=" + state + "\n"), nil
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("pause: %v, want error %v", err, tc.wantErr)
			}
			if !slices.Equal(commands, tc.commands) {
				t.Fatalf("commands: %v, want %v", commands, tc.commands)
			}
		})
	}
}

func TestStationLockRefusesNewBackups(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	var requests []agentv1.Action
	call := withStationLock(func(_ context.Context, request *agentv1.Request) *agentv1.Response {
		requests = append(requests, request.Action)
		return &agentv1.Response{}
	}, l, &vaults{known: true})
	for _, phase := range []agentv1.StationLock_Phase{
		agentv1.StationLock_PHASE_UNSPECIFIED, agentv1.StationLock_PHASE_PAUSED,
		agentv1.StationLock_PHASE_LOCKED, agentv1.StationLock_PHASE_OFF,
	} {
		l.mu.Lock()
		l.set(phase)
		l.mu.Unlock()
		for _, action := range []agentv1.Action{
			agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE,
			agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE,
		} {
			requests = nil
			response := call(context.Background(), &agentv1.Request{Action: action})
			want := action
			if phase != agentv1.StationLock_PHASE_UNSPECIFIED {
				want = agentv1.Action_ACTION_SNAPSHOT
				if response.Error != errStationLocked.Error() {
					t.Fatalf("%s in %s: %q", action, phase, response.Error)
				}
			} else if response.Error != "" {
				t.Fatalf("unlocked: %s", response.Error)
			}
			if !slices.Equal(requests, []agentv1.Action{want}) || response.StationLock.Phase != phase {
				t.Fatalf("%s in %s: requests %v, lock %v", action, phase, requests, response.StationLock)
			}
		}
	}
}
