package sysvm

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
)

// TestIsletLibvirtLifecycle exercises a disposable domain through the same system
// libvirt command as osixia-atoll-agent, with a private disk and firmware state.
func TestIsletLibvirtLifecycle(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_ISLET_LIBVIRT") != "1" {
		t.Skip("set OSIXIA_ATOLL_ISLET_LIBVIRT=1 on a development machine with the system VM images installed")
	}
	t.Setenv("LC_ALL", "C")
	t.Run("default", func(t *testing.T) {
		account, err := user.Lookup("libvirt-qemu")
		if err != nil {
			t.Fatal(err)
		}
		testIsletLifecycle(t, "", account.Uid, "", `<tpm model="tpm-crb"><backend type="emulator" version="2.0"/></tpm>`)
	})
	dedicated := func(t *testing.T, tpm bool) {
		const uid = "64991"
		if _, err := user.LookupId(uid); err != user.UnknownUserIdError(64991) {
			t.Fatalf("the test UID must be unused: %v", err)
		}
		group, err := user.LookupGroup("kvm")
		if err != nil {
			t.Fatal(err)
		}
		label := fmt.Sprintf(`<seclabel type="static" model="dac" relabel="yes"><label>+%s:+%s</label></seclabel>`, uid, group.Gid)
		backend := ""
		if tpm {
			backend = "external"
		}
		testIsletLifecycle(t, label, uid, group.Gid, backend)
	}
	t.Run("dedicated", func(t *testing.T) { dedicated(t, false) })
	t.Run("dedicated-tpm", func(t *testing.T) { dedicated(t, true) })
}

func testIsletLifecycle(t *testing.T, label, uid, gid, tpm string) {
	t.Helper()
	dir, err := os.MkdirTemp("/var/tmp", "atoll-islet-probe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	id := "probe-" + strings.ToLower(rand.Text())
	externalTPM := tpm == "external"
	var launchTPM func() <-chan error
	var tpmExited <-chan error
	if externalTPM {
		launchTPM = prepareDedicatedTestTPM(t, ctx, dir, id, uid, gid)
		socket := agentipc.ManagedTPMSocket(id)
		tpm = fmt.Sprintf(`<tpm model="tpm-crb"><backend type="external"><source type="unix" mode="connect" path="%s"/></backend></tpm>`, Escape(socket))
	}
	disk := filepath.Join(dir, "disk.raw")
	diskFormat := "raw"
	serial := ""
	console := filepath.Join(dir, "console.log")
	boot := fmt.Sprintf("<kernel>%s/vmlinuz</kernel><initrd>%s/initramfs.cpio</initrd>", Escape(dir), Escape(dir))
	if source := os.Getenv("OSIXIA_ATOLL_ISLET_PILOT_IMAGE"); source != "" {
		disk, diskFormat, boot = filepath.Join(dir, "disk.qcow2"), "qcow2", "<boot dev='hd'/>"
		serial = fmt.Sprintf(`<serial type="file"><source path="%s"/><target port="0"/></serial>`, Escape(console))
		cmd := exec.CommandContext(ctx, "qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", source, disk)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("copy Linux image: %v: %s", err, out)
		}
		if err := os.Chmod(disk, 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		for _, file := range []string{"vmlinuz", "initramfs.cpio"} {
			if err := copyIsletTestImage(dir, file); err != nil {
				t.Fatal(err)
			}
		}
		image, err := os.OpenFile(disk, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		sizeErr := image.Truncate(16 << 20)
		closeErr := image.Close()
		if sizeErr != nil || closeErr != nil {
			t.Fatalf("create private disk: %v, %v", sizeErr, closeErr)
		}
	}
	vars := filepath.Join(dir, "uefi-vars.fd")
	name := "osixia-atoll-" + id
	devices := makePilotDevices(t, ctx, dir)
	definition := fmt.Sprintf(`<domain type="kvm">
  <name>%s</name>
  <memory unit="MiB">1024</memory>
  <vcpu>1</vcpu>
  <os firmware="efi">
    <type machine="q35">hvm</type>
    <firmware><feature enabled="no" name="secure-boot"/></firmware>
    %s
    <nvram>%s</nvram>
  </os>
  <features><acpi/><apic/></features>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="%s"/>
      <source file="%s"/>
      <target dev="vda" bus="virtio"/>
    </disk>
    <graphics type="spice"><listen type="socket"/></graphics>
    <video><model type="virtio"/></video>
    %s
    %s
    %s
  </devices>
  %s
</domain>`, name, boot, Escape(vars), diskFormat, Escape(disk), devices.xml(), serial, tpm, label)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = Virsh(cleanup, nil, "destroy", name)
		args := []string{"undefine", name, "--nvram"}
		if !externalTPM {
			args = append(args, "--tpm")
		}
		if _, err := Virsh(cleanup, nil, args...); err != nil {
			out, listErr := Virsh(cleanup, nil, "list", "--all", "--name")
			if listErr != nil || strings.Contains(string(out), name) {
				t.Errorf("could not clean up %s: %v", name, err)
			}
		}
	})
	run := func(args ...string) string {
		t.Helper()
		out, err := Virsh(ctx, nil, args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	checkState := func(want string) {
		t.Helper()
		if state := run("domstate", name); state != want {
			t.Fatalf("state %q, expected %q", state, want)
		}
	}
	// The model of a Linux islet, with its TPM (ARCHITECTURE.md 11.1).
	if diskFormat == "qcow2" && uid == "64991" && externalTPM {
		uidNo, uidErr := strconv.Atoi(uid)
		gidNo, gidErr := strconv.Atoi(gid)
		if uidErr != nil || gidErr != nil {
			t.Fatalf("invalid QEMU credentials: %v, %v", uidErr, gidErr)
		}
		domain := isletdomain.Domain{
			ID: id, Name: "Îlot pilote", Disk: disk, NVRAM: vars, Console: console,
			Network: devices.network, MAC: devices.mac, Cache: "none",
			MemoryMiB: 1024, CPUs: 1, Screens: 1, UID: uidNo, GID: gidNo,
			TPMSocket: agentipc.ManagedTPMSocket(id),
		}
		definition, err = domain.Definition("linux")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Virsh(ctx, []byte(definition), "define", "/dev/stdin"); err != nil {
			t.Fatal(err)
		}
	} else if _, err := Virsh(ctx, []byte(definition), "define", "/dev/stdin"); err != nil {
		t.Fatal(err)
	}
	uuid := run("domuuid", name)
	if externalTPM {
		tpmExited = launchTPM()
	}
	run("start", name)
	checkState("running")
	checkIsletCredentials(t, name, uid, gid)
	if devices.mac != "" {
		link := strings.Fields(run("domif-getlink", name, devices.mac))
		if len(link) != 2 || link[1] != "down" {
			t.Fatalf("pilot network did not start disconnected: %v", link)
		}
	}
	if serial != "" && os.Geteuid() == 0 {
		waitForLinux(t, ctx, console)
	}
	if display := run("domdisplay", name, "--type", "spice"); !strings.HasPrefix(display, "spice+unix://") {
		t.Fatalf("expected a local SPICE display, got %q", display)
	} else {
		t.Log(display)
	}
	capture := filepath.Join(dir, "display.ppm")
	run("screenshot", name, capture)
	if info, err := os.Stat(capture); err != nil || info.Size() < 1024 {
		t.Fatalf("empty display capture: %v", err)
	}
	privateFiles := make(map[string]os.FileInfo, 2)
	for _, path := range []string{disk, vars} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("expected a private nonempty file: %s (%v)", path, info.Mode())
		}
		privateFiles[path] = info
	}
	run("suspend", name)
	checkState("paused")
	run("resume", name)
	checkState("running")
	run("destroy", name)
	checkState("shut off")
	if externalTPM {
		select {
		case err := <-tpmExited:
			if err != nil {
				t.Fatalf("first swtpm exit: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("first swtpm still holds the persistent state")
		}
		if info, err := os.Stat(filepath.Join(dir, "tpm", "tpm2-00.permall")); err != nil || info.Size() == 0 {
			t.Fatalf("missing persistent TPM state before second boot: %v", err)
		}
		tpmExited = launchTPM()
	}
	run("start", name)
	checkState("running")
	if current := run("domuuid", name); current != uuid {
		t.Fatalf("the restarted domain changed identity: %s", current)
	}
	for path, before := range privateFiles {
		if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
			t.Fatalf("the restarted domain did not keep %s: %v", path, err)
		}
	}
	run("destroy", name)
	checkState("shut off")
	if externalTPM {
		state := filepath.Join(dir, "tpm", "tpm2-00.permall")
		if info, err := os.Stat(state); err != nil {
			t.Fatal(err)
		} else if stat, ok := info.Sys().(*syscall.Stat_t); !ok ||
			strconv.FormatUint(uint64(stat.Uid), 10) != uid || !info.Mode().IsRegular() ||
			info.Mode().Perm() != 0600 || info.Size() == 0 {
			t.Fatalf("expected private persistent TPM state: %v", info)
		}
	}
	if diskFormat == "qcow2" && os.Geteuid() == 0 && !externalTPM {
		restoreIsletPilotBackup(t, ctx, disk, vars, uid, gid)
		if err := os.Remove(console); err != nil {
			t.Fatal(err)
		}
		run("start", name)
		checkState("running")
		waitForLinux(t, ctx, console)
		run("destroy", name)
		checkState("shut off")
	}
}

func prepareDedicatedTestTPM(t *testing.T, ctx context.Context, dir, id, userID, groupID string) func() <-chan error {
	t.Helper()
	uid, uidErr := strconv.ParseUint(userID, 10, 32)
	gid, gidErr := strconv.ParseUint(groupID, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		t.Fatalf("invalid TPM credentials: %v, %v", uidErr, gidErr)
	}
	private := filepath.Join(dir, "tpm")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(private, int(uid), int(gid)); err != nil {
		t.Fatal(err)
	}
	socket := agentipc.ManagedTPMSocket(id)
	runtime := filepath.Dir(socket)
	parent := filepath.Dir(runtime)
	if err := os.MkdirAll(filepath.Dir(parent), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parent, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(parent); err != nil {
			t.Error(err)
		}
	})
	if err := os.Mkdir(runtime, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(runtime, int(uid), int(gid)); err != nil {
		t.Fatal(err)
	}
	return func() <-chan error {
		t.Helper()
		cmd := exec.CommandContext(ctx, "/usr/bin/swtpm", "socket", "--tpm2", "--terminate",
			"--ctrl", "type=unixio,path="+socket+",mode=0600",
			"--tpmstate", "dir="+private+",mode=0600,lock")
		cmd.Env = []string{"LC_ALL=C"}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Pdeathsig:  syscall.SIGKILL,
			Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait(); close(done) }()
		t.Cleanup(func() {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			<-done
		})
		deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			info, err := os.Lstat(socket)
			if err == nil {
				stat, ok := info.Sys().(*syscall.Stat_t)
				if !ok || stat.Uid != uint32(uid) || stat.Gid != uint32(gid) ||
					info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
					t.Fatal("TPM socket is not private to the dedicated account")
				}
				return done
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				t.Fatalf("swtpm exited before binding its socket: %v", err)
			case <-deadline.Done():
				t.Fatal(deadline.Err())
			case <-tick.C:
			}
		}
	}

}

func restoreIsletPilotBackup(t *testing.T, ctx context.Context, disk, vars, uid, gid string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "qemu-img", args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img %s: %v: %s", args[0], err, out)
		}
	}
	diskCopy := disk + ".backup"
	run("convert", "-f", "qcow2", "-O", "qcow2", disk, diskCopy)
	run("compare", "-f", "qcow2", "-F", "qcow2", disk, diskCopy)
	if binary := os.Getenv("OSIXIA_ATOLL_ISLET_PILOT_BACKUPS"); binary != "" {
		checkAtollBackup(t, ctx, binary, disk, vars, uid, gid)
		run("compare", "-f", "qcow2", "-F", "qcow2", disk, diskCopy)
		return
	}
	varsCopy := vars + ".backup"
	data, err := os.ReadFile(vars)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(varsCopy, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(diskCopy, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{disk, vars} {
		if err := os.Rename(path+".backup", path); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("restored a matching disk copy and the saved UEFI file")
}

func checkAtollBackup(t *testing.T, ctx context.Context, binary, disk, vars, uid, gid string) {
	t.Helper()
	userID, uidErr := strconv.ParseUint(uid, 10, 32)
	groupID, gidErr := strconv.ParseUint(gid, 10, 32)
	if uidErr != nil || gidErr != nil || userID == 0 || groupID == 0 {
		t.Fatal("Atoll backup needs a dedicated non-root UID and GID")
	}
	dir := filepath.Dir(disk)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, disk, vars} {
		if err := os.Chown(path, int(userID), int(groupID)); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		if err := os.Chown(dir, 0, 0); err != nil {
			t.Error(err)
		}
		if err := os.Chmod(dir, 0755); err != nil {
			t.Error(err)
		}
	}()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestIsletPilotBackupStore$", "-test.v")
	cmd.Env = append(os.Environ(), "OSIXIA_ATOLL_ISLET_PILOT_DISK="+disk, "OSIXIA_ATOLL_ISLET_PILOT_NVRAM="+vars)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(userID), Gid: uint32(groupID)}}
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatal(err)
	}
}

func waitForLinux(t *testing.T, ctx context.Context, console string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	for {
		if file, err := os.Open(console); err == nil {
			data, readErr := io.ReadAll(io.LimitReader(file, 256<<10))
			_ = file.Close()
			if readErr == nil && strings.Contains(string(data), "Linux version ") {
				t.Log("Linux kernel reached its serial console")
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("the guest did not report its Linux boot on the console")
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func copyIsletTestImage(dir, name string) error {
	src, err := os.Open(filepath.Join("/usr/lib/osixia-atoll/vm/usbvm", name))
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func checkIsletCredentials(t *testing.T, name, uid, gid string) {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		dir := filepath.Join("/proc", entry.Name())
		cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil || !strings.Contains(string(cmdline), "\x00-name\x00guest="+name+",") {
			continue
		}
		status, err := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil {
			t.Fatal(err)
		}
		credentials := map[string]bool{}
		for line := range strings.SplitSeq(string(status), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 5 || fields[0] != "Uid:" && fields[0] != "Gid:" {
				continue
			}
			want := uid
			if fields[0] == "Gid:" {
				want = gid
				if want == "" {
					want = fields[1]
				}
			}
			for _, value := range fields[1:] {
				if value != want || value == "0" {
					t.Fatalf("unexpected QEMU credentials: %s", line)
				}
			}
			credentials[fields[0]] = true
			t.Logf("QEMU %s %s", fields[0], want)
		}
		if len(credentials) != 2 {
			t.Fatal("could not verify the QEMU UID and GID")
		}
		return
	}
	t.Fatal("could not find the QEMU process of the test VM")
}
