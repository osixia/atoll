package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/usbfiles"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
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
	fakeHostUSB(t)("1-2", "4", "A")
	if _, err := c.ReadFile(c.ref("1-2"), "sdb1/a.txt", 1<<10); err == nil {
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
	fakeHostUSB(t)("1-2", "4", "A")
	release, err := c.Transfer("1-2")
	if err != nil {
		t.Fatal(err)
	}
	w, err := c.NewWrite(c.ref("1-2"), "")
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

// TestComputerFilesOfTheKeyShown: another key on the socket of the one the
// person chose, or none, is neither read nor written, a writing begun
// included.
func TestComputerFilesOfTheKeyShown(t *testing.T) {
	var dials atomic.Int32
	c := fakeKeyFiles(t, vaultv1.Outcome_OUTCOME_DONE, &dials)
	plug := fakeHostUSB(t)
	plug("1-2", "4", "")
	shown := c.ref("1-2")
	w, err := c.NewWrite(shown, "")
	if err != nil {
		t.Fatal(err)
	}
	// One that declares the same thing: its address alone differs.
	plug("1-2", "5", "")
	for _, ref := range []string{shown, "1-2", "1-2@"} {
		if _, err := c.ReadFile(ref, "sdb1/a.txt", 1<<10); err != usbvm.ErrOther {
			t.Fatalf("read with %s: %v", ref, err)
		}
		if _, err := c.ReadPart(ref, "sdb1/a.txt", 0, 1); err != usbvm.ErrOther {
			t.Fatalf("part read with %s: %v", ref, err)
		}
		if _, err := c.NewWrite(ref, ""); err != usbvm.ErrOther {
			t.Fatalf("written with %s: %v", ref, err)
		}
	}
	if _, err := w.Write("a.txt", []byte("a")); err != usbvm.ErrOther {
		t.Fatalf("writing begun on the former key: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(hostUSBRoot, "1-2")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadFile(shown, "sdb1/a.txt", 1<<10); err != usbvm.ErrGone {
		t.Fatalf("read without a key: %v", err)
	}
	if dials.Load() != 0 {
		t.Fatal("the task asked for another key")
	}
}

// A file whose name does not print is left out alone, as from the USB VM.
func TestComputerFilesUnprintableName(t *testing.T) {
	fakeHostUSB(t)("1-2", "4", "A")
	client, server := net.Pipe()
	defer server.Close()
	c := &computerFiles{conn: client}
	paths := []string{"sdb1/bon.txt", "sdb1/Rapport\u00a0final.txt"}
	answer := func() {
		var request usbvmv1.HostRequest
		if frame.Read(server, &request, usbvm.MaxFile, nil) != nil {
			return
		}
		list := &usbvmv1.FileList{Done: true}
		for _, p := range paths {
			list.Files = append(list.Files, &usbvmv1.File{BusId: "1-2", Path: p, Size: 1})
		}
		_ = frame.Write(server, list, usbvm.MaxFile)
	}
	go answer()
	files, _, err := c.Files([]string{".txt"}, 10)
	if err != nil || len(files) != 1 || files[0].Path != "sdb1/bon.txt" {
		t.Fatalf("files %v, %v", files, err)
	}
	paths = []string{"sdb1/bon.txt", "sdb1/../autre.txt"}
	go answer()
	if _, _, err := c.Files([]string{".txt"}, 10); err == nil {
		t.Fatal("a path out of its partition accepted")
	}
	c.mu.Lock()
	c.close()
	c.mu.Unlock()
}
