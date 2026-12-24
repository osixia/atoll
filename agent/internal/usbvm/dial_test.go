package usbvm

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// A VM that does not read holds nobody: the request ends in time. Written,
// its stream lasts past that time.
func TestOpenStreamBounded(t *testing.T) {
	// connect gives one end of a stream, and the other to serve.
	connect := func(serve func(*os.File)) func(context.Context) (*os.File, error) {
		return func(context.Context) (*os.File, error) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				return nil, err
			}
			vm := os.NewFile(uintptr(fds[1]), "vm")
			t.Cleanup(func() { vm.Close() })
			go serve(vm)
			return os.NewFile(uintptr(fds[0]), "host"), nil
		}
	}
	const within = 100 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		_, err := openStream(context.Background(), within, connect(func(*os.File) {}),
			&usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_WriteFile{WriteFile: &usbvmv1.WriteFile{Data: make([]byte, MaxWrite)}}})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a request nobody read is sent")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request waits for ever")
	}
	stream, err := openStream(context.Background(), within, connect(func(vm *os.File) {
		var r usbvmv1.HostRequest
		if frame.Read(vm, &r, MaxFile, nil) == nil {
			time.Sleep(3 * within)
			_, _ = vm.Write([]byte("x"))
		}
	}), &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Clock{Clock: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Read(make([]byte, 1)); err != nil {
		t.Fatalf("stream ended: %v", err)
	}
}

// A file whose name does not print is left out alone; a path out of its
// partition refuses the whole list, whatever its name.
func TestCheckFilesLeavesOutUnprintableNames(t *testing.T) {
	check := func(paths ...string) (string, error) {
		var list []*usbvmv1.File
		for _, p := range paths {
			list = append(list, &usbvmv1.File{BusId: "1-1", Path: p, Size: 1})
		}
		files, err := CheckFiles(list, []string{".txt"}, 10)
		var got []string
		for _, f := range files {
			got = append(got, f.Path)
		}
		return strings.Join(got, "|"), err
	}
	got, err := check("sdb1/bon.txt", "sdb1/Rapport\u00a0final.txt", "sdb1/a\u202egpj.txt", "sdb1/été 2.txt")
	if err != nil || got != "sdb1/bon.txt|sdb1/été 2.txt" {
		t.Fatalf("files %q, %v", got, err)
	}
	for _, bad := range []string{"sdb1/../x.txt", "sdb1/../x\u00a0y.txt", "/x.txt", "sdb1/x.exe"} {
		if _, err := check("sdb1/bon.txt", bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if checkFile("1-1", "sdb1/a\u00a0b.txt") == nil {
		t.Fatal("a name that does not print can be asked")
	}
}
