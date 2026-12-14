package sysvm

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func controlMessage() *fwvmv1.HostMessage {
	return &fwvmv1.HostMessage{Body: &fwvmv1.HostMessage_Plan{Plan: &fwvmv1.Plan{Closed: true}}}
}

func TestControlWriteCancelsPartialFrame(t *testing.T) {
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	w := &Writer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- w.Write(ctx, host, controlMessage(), 4096) }()
	// The VM accepts a frame header and then stops reading, while its other
	// direction may remain alive. Cancellation must not wait for silence.
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("partial write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("write ignored cancellation")
	}
	if err := w.Write(context.Background(), host, controlMessage(), 4096); err == nil {
		t.Fatal("another frame followed an interrupted frame")
	}
}

func TestControlWriterQueueHasDeadline(t *testing.T) {
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	w := &Writer{}
	first, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- w.Write(first, host, controlMessage(), 4096) }()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	queued, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := w.Write(queued, host, controlMessage(), 4096); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued write did not respect its deadline: %v", err)
	}
	stop()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("first writer did not stop")
	}
}

func TestControlFramesStayWhole(t *testing.T) {
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	w := &Writer{}
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- w.Write(context.Background(), host, controlMessage(), 4096) }()
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	for range 2 {
		var message fwvmv1.HostMessage
		if err := frame.Read(peer, &message, 4096, nil); err != nil || !message.GetPlan().GetClosed() {
			t.Fatalf("interleaved or invalid frames: %v", err)
		}
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestControlWriteHasDefaultDeadline(t *testing.T) {
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	start := time.Now()
	if err := (&Writer{}).Write(context.Background(), host, controlMessage(), 4096); err == nil {
		t.Fatal("non-reading VM accepted a frame")
	}
	if elapsed := time.Since(start); elapsed > WriteTime+time.Second {
		t.Fatalf("write exceeded its default bound: %s", elapsed)
	}
}
