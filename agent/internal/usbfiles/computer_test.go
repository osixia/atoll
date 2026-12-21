package usbfiles

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// TestDiskUsed: a disk the computer uses, by a partition mounted, as swap
// or under another device, is never read for its files.
func TestDiskUsed(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	write := func(name, content string) {
		p := filepath.Join(block, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sda/dev", "8:0\n")
	write("sda/sda1/dev", "8:1\n")
	write("sdb/dev", "8:16\n")
	write("sdb/sdb1/dev", "8:17\n")
	write("sdc/dev", "8:32\n")
	write("sdd/dev", "8:48\n")
	write("sdd/sdd1/dev", "8:49\n")
	if err := os.MkdirAll(filepath.Join(block, "sdd", "sdd1", "holders", "dm-0"), 0o755); err != nil {
		t.Fatal(err)
	}
	mountinfo := filepath.Join(root, "mountinfo")
	swaps := filepath.Join(root, "swaps")
	if err := os.WriteFile(mountinfo, []byte("36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(swaps, []byte("Filename Type Size Used Priority\n/dev/sdc partition 1 0 -2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, used := range map[string]bool{"sda": true, "sdb": false, "sdc": true, "sdd": true, "sde": true} {
		if got := diskUsed(block, mountinfo, swaps, name); got != used {
			t.Errorf("%s: used %v, want %v", name, got, used)
		}
	}
}

// TestServeHost: the task answers listings, readings and writings of files
// one after the other, and ends on any other request.
func TestServeHost(t *testing.T) {
	empty := t.TempDir()
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- ServeHost(server, &Store{Block: empty, Dev: empty, Mounts: empty}, time.Second) }()
	for range 2 {
		var list usbvmv1.FileList
		if err := frame.Write(client, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_ListFiles{ListFiles: &usbvmv1.ListFiles{Extensions: []string{".txt"}, MaxSize: 1}}}, 1<<10); err != nil {
			t.Fatal(err)
		}
		if err := frame.Read(client, &list, 1<<10, nil); err != nil || !list.Done || len(list.Files) != 0 {
			t.Fatalf("list %v: %v", &list, err)
		}
	}
	if err := frame.Write(client, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Redirect{Redirect: &usbvmv1.Redirect{BusId: "1-2"}}}, 1<<10); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("a redirection served")
	}
}
