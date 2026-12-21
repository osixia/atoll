package main

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/usbfiles"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// fakeKeyFiles stands for osixia-atoll-vault: it starts the task as asked,
// or refuses it, then serves a store of no key.
func fakeKeyFiles(t *testing.T, outcome vaultv1.Outcome, dials *atomic.Int32) *computerFiles {
	t.Helper()
	empty := t.TempDir()
	return &computerFiles{dial: func(context.Context) (net.Conn, error) {
		dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var request vaultv1.Request
			if err := frame.Read(server, &request, 64, nil); err != nil {
				return
			}
			if !proto.Equal(&request, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_KEY_FILES}) {
				t.Errorf("request %v", &request)
				return
			}
			if err := frame.Write(server, &vaultv1.Response{Outcome: outcome}, 64); err != nil || outcome != vaultv1.Outcome_OUTCOME_DONE {
				return
			}
			_ = usbfiles.ServeHost(server, &usbfiles.Store{Block: empty, Dev: empty, Mounts: empty}, time.Second)
		}()
		return client, nil
	}}
}

// TestComputerFilesTask: the files of the keys of the computer come from
// the task of osixia-atoll-vault, started once for successive requests.
func TestComputerFilesTask(t *testing.T) {
	var dials atomic.Int32
	c := fakeKeyFiles(t, vaultv1.Outcome_OUTCOME_DONE, &dials)
	for range 2 {
		files, unreadable, err := c.Files([]string{".txt"}, 1<<20)
		if err != nil || len(files) != 0 || len(unreadable) != 0 {
			t.Fatalf("files %v %v %v", files, unreadable, err)
		}
	}
	if _, err := c.ReadFile("1-2", "sdb1/a.txt", 1<<10); err == nil {
		t.Fatal("a file of no key read")
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("%d tasks started, want 1", n)
	}
	c.mu.Lock()
	c.close()
	c.mu.Unlock()
}

// TestComputerFilesRefused: a task that does not start reads nothing, and
// a path outside a partition is never asked.
func TestComputerFilesRefused(t *testing.T) {
	var dials atomic.Int32
	c := fakeKeyFiles(t, vaultv1.Outcome_OUTCOME_FAILED, &dials)
	if _, _, err := c.Files([]string{".txt"}, 1<<20); err != errComputerFiles {
		t.Fatalf("error %v, want %v", err, errComputerFiles)
	}
	if _, err := c.ReadFile("1-2", "sdb1/../../etc/passwd", 1<<10); err != errComputerRefused || dials.Load() != 1 {
		t.Fatalf("error %v after %d tasks", err, dials.Load())
	}
}

// TestComputerFilesTransfer: a key being given to an islet is not written.
func TestComputerFilesTransfer(t *testing.T) {
	var dials atomic.Int32
	c := fakeKeyFiles(t, vaultv1.Outcome_OUTCOME_DONE, &dials)
	release, err := c.Transfer("1-2")
	if err != nil {
		t.Fatal(err)
	}
	w, err := c.NewWrite("1-2", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write("a.txt", []byte("a")); err == nil {
		t.Fatal("written on a key given to an islet")
	}
	if dials.Load() != 0 {
		t.Fatal("the task asked for a key given to an islet")
	}
	release()
	if len(c.transferred) != 0 {
		t.Fatal("key still transferred")
	}
}
