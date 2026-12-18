package upower

import (
	"github.com/godbus/dbus/v5"
	"testing"
	"time"
)

func TestDrainClosedSignals(t *testing.T) {
	ch := make(chan *dbus.Signal, 2)
	ch <- &dbus.Signal{}
	close(ch)
	done := make(chan bool, 1)
	go func() { done <- drain(ch, nil) }()
	select {
	case open := <-done:
		if open {
			t.Fatal("closed channel reported open")
		}
	case <-time.After(time.Second):
		t.Fatal("closed signal channel spins instead of allowing reconnect")
	}
	open := make(chan *dbus.Signal, 1)
	open <- &dbus.Signal{}
	if !drain(open, nil) || len(open) != 0 {
		t.Fatal("open channel not drained")
	}
}
