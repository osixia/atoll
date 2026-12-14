package logind

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestPreparing(t *testing.T) {
	const owner = ":1.4"
	announce := func(sender string, body ...any) *dbus.Signal {
		return &dbus.Signal{Sender: sender, Path: path, Name: manager + ".PrepareForShutdown", Body: body}
	}
	if !Preparing(announce(owner, true), owner) {
		t.Fatal("shutdown announced by logind not seen")
	}
	for name, s := range map[string]*dbus.Signal{
		"cancelled":     announce(owner, false),
		"other sender":  announce(":1.99", true),
		"no argument":   announce(owner),
		"two arguments": announce(owner, true, true),
		"not a boolean": announce(owner, "true"),
		"other signal":  {Sender: owner, Path: path, Name: manager + ".PrepareForSleep", Body: []any{true}},
		"other path":    {Sender: owner, Path: "/org/freedesktop/login1/session/auto", Name: manager + ".PrepareForShutdown", Body: []any{true}},
		"nil":           nil,
	} {
		if Preparing(s, owner) {
			t.Errorf("%s: taken for a shutdown", name)
		}
	}
	if Preparing(announce("", true), "") {
		t.Error("taken for a shutdown without the owner of logind")
	}
}
