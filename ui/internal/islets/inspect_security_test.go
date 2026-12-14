package islets

import (
	"bytes"
	"context"
	"github.com/osixia/atoll/contracts/diskimage"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestInspectorCannotReadOrTruncateSessionFiles(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	secret := filepath.Join(dir, "private")
	sentinel := []byte("private session data")
	for _, p := range []string{disk, secret} {
		if err := os.WriteFile(p, sentinel, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	// Positive control: the admitted disk is readable in the real sandbox.
	if _, err := confined(ctx, disk, "info", "-f", "raw", disk); err != nil {
		t.Fatal(err)
	}
	if _, err := confined(ctx, disk, "compare", "-f", "raw", "-F", "raw", disk, secret); err == nil {
		t.Fatal("read unrelated session file")
	}
	if _, err := confinedDisk(ctx, disk, true, "create", "-f", "raw", secret, "0"); err == nil {
		t.Fatal("layer editor wrote unrelated file")
	}
	if got, _ := os.ReadFile(secret); !bytes.Equal(got, sentinel) {
		t.Fatal("editor changed session file")
	}
	for _, p := range []string{secret, disk} {
		if _, err := confined(ctx, disk, "create", "-f", "raw", p, "0"); err == nil {
			t.Fatal("truncated", p)
		}
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, sentinel) {
			t.Fatalf("file changed: %q %v", got, err)
		}
	}
}

func TestInspectorRefusesUntrustedSymlink(t *testing.T) {
	p := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	if _, err := confined(context.Background(), p, "info", "-f", "raw", p); err == nil {
		t.Fatal("followed symlink")
	}
}

// Exercise real kernel restrictions in a disposable child, including the
// architecture-specific legacy process calls. The interface never runs here.
func TestInspectorKernelRestrictions(t *testing.T) {
	if os.Getenv("ATOLL_INSPECT_POLICY_PROBE") == "1" {
		runtime.LockOSThread()
		if err := diskimage.Restrict(3, false); err != nil {
			os.Exit(20)
		}
		for _, family := range []int{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6} {
			fd, err := unix.Socket(family, unix.SOCK_STREAM, 0)
			if err != unix.EPERM {
				if fd >= 0 {
					unix.Close(fd)
				}
				os.Exit(21)
			}
		}
		if err := unix.Kill(os.Getpid(), 0); err != unix.EPERM {
			os.Exit(22)
		}
		if runtime.GOARCH == "amd64" {
			for _, nr := range []uintptr{57, 58} {
				pid, _, errno := syscall.RawSyscall(nr, 0, 0, 0)
				if errno != unix.EPERM {
					if errno == 0 {
						if pid == 0 {
							os.Exit(23)
						}
						var st unix.WaitStatus
						_, _ = unix.Wait4(int(pid), &st, 0, nil)
					}
					os.Exit(24)
				}
			}
		}
		os.Exit(0)
	}
	input, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInspectorKernelRestrictions$")
	cmd.Env = append(os.Environ(), "ATOLL_INSPECT_POLICY_PROBE=1")
	cmd.ExtraFiles = []*os.File{input}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kernel restrictions: %v: %s", err, out)
	}
}
