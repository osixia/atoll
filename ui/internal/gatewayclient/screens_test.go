package gatewayclient

import (
	"context"
	"testing"
)

func TestLateViewerCannotRestorePreviousLayout(t *testing.T) {
	c := &Client{}
	old, hide := context.WithCancel(t.Context())
	c.SetScreens(old, "islet-1", 2)
	hide()
	c.SetScreens(t.Context(), "islet-1", 1)
	c.SetScreens(old, "islet-1", 2)
	if c.screens["islet-1"] != 1 {
		t.Fatal("late notice restored the hidden viewer's screens")
	}
}
