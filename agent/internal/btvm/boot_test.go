package btvm

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
)

// No host adapter or network. The guest sends its greeting only after
// BlueZ and bluealsa have both registered on its private bus.
func TestBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_BTVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_BTVM_TEST=1 after make dev")
	}
	const image = "../../../bin/btvm/"
	release, err := os.ReadFile(image + "release")
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", "-machine", "q35,accel=kvm,hpet=off",
		"-m", "256", "-nodefaults", "-no-user-config", "-nic", "none", "-display", "none", "-no-reboot",
		"-kernel", image+"vmlinuz", "-initrd", image+"initramfs.cpio", "-append", sysvm.KernelArgs,
		"-device", "virtio-serial-pci", "-chardev", "socket,id=port,path="+addr.Name,
		"-device", "virtserialport,chardev=port,name="+Port)
	qemu.Stderr = os.Stderr
	if err := qemu.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = qemu.Wait() }()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var kernel string
	var status *btvmv1.Status
	err = Read(conn, func(h *btvmv1.Hello) { kernel = h.Kernel }, func(s *btvmv1.Status) {
		status = s
		conn.Close()
	}, func(*btvmv1.Result) {}, func(*btvmv1.Keys) {})
	if kernel == "" || kernel != strings.TrimSpace(string(release)) || status == nil || !status.Ready || status.Adapter {
		t.Fatalf("kernel %q, status %v, read: %v", kernel, status, err)
	}
	t.Logf("Bluetooth VM on kernel %s, no adapter", kernel)
}
