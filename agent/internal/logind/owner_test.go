package logind

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestOnlyBusCanReplaceOwner(t *testing.T) {
	owner := ":1.2"
	s := &dbus.Signal{Sender: ":1.7", Path: "/org/freedesktop/DBus", Name: bus + ".NameOwnerChanged", Body: []any{service, owner, ":1.7"}}
	if ownerChanged(s, &owner) || owner != ":1.2" {
		t.Fatal("accepted a direct signal")
	}
	s.Sender = bus
	if !ownerChanged(s, &owner) || owner != ":1.7" || ownerChanged(s, &owner) {
		t.Fatal("incorrect owner transition")
	}
}

// Two connections on a private bus take turns playing logind. An actual
// removal and one missed between owners must each end the last session.
func TestSessionsAfterLogindRestart(t *testing.T) {
	for _, missed := range []bool{false, true} {
		name := "new sender"
		if missed {
			name = "gone during restart"
		}
		t.Run(name, func(t *testing.T) {
			daemon, err := exec.LookPath("dbus-daemon")
			if err != nil {
				t.Skip("no dbus-daemon")
			}
			cmd := exec.CommandContext(t.Context(), daemon, "--session", "--nofork", "--print-address=1")
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			address, err := bufio.NewReader(out).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", strings.TrimSpace(address))
			connect := func() *dbus.Conn {
				c, err := dbus.ConnectSystemBus()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			claim := func(c *dbus.Conn) {
				if r, err := c.RequestName(service, dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
					t.Fatalf("claim: %v %v", r, err)
				}
			}
			first, second := connect(), connect()
			claim(first)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			s, err := FollowSessions(ctx, 1234, nil)
			if err != nil {
				t.Fatal(err)
			}
			seat, err := FollowSeat(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer seat.Close()
			session := dbus.ObjectPath("/org/freedesktop/login1/session/_33")
			s.open[session] = true
			ended := make(chan struct{}, 1)
			s.OnEnded(func() { ended <- struct{}{} })
			done := make(chan struct{})
			go func() { defer close(done); s.Run(ctx) }()
			defer func() { cancel(); <-done }()
			read := make(chan struct{}, 1)
			list := func() ([]sessionInfo, *dbus.Error) {
				read <- struct{}{}
				if missed {
					return nil, nil
				}
				return []sessionInfo{{ID: "3", UID: 1234, Seat: "seat0", Path: session}}, nil
			}
			if err := second.ExportMethodTable(map[string]any{"ListSessions": list}, path, manager); err != nil {
				t.Fatal(err)
			}
			if _, err := first.ReleaseName(service); err != nil {
				t.Fatal(err)
			}
			claim(second)
			if !seat.Wait(ctx) {
				t.Fatal("seat not refreshed")
			}
			select {
			case <-read:
			case <-ctx.Done():
				t.Fatal("sessions not checked")
			}
			if !missed {
				if err := second.Emit(path, manager+".SessionRemoved", "3", session); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-ended:
			case <-ctx.Done():
				t.Fatal("session end missed")
			}
			if s.Known() {
				t.Fatal("session still counted")
			}
		})
	}
}
