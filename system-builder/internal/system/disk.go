package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
)

// PostCopyName is the name under which the command, copied at the root of
// a test disk, enables fs-verity on its first start (DiskOptions).
const PostCopyName = "osixia-atoll-system-postcopy"

const postCopyDone = "osixia-atoll-system: fs-verity enabled"

// DiskOptions describe a test disk: the last version built, in slot a.
type DiskOptions struct {
	Version string
	Size    string // of the system partition, e.g. 6G
	Output  string
}

// Disk makes a raw disk image to try the system in a virtual machine. The
// installer will enable fs-verity on the computer itself; here a short
// virtual machine does it, which needs neither root nor a mount on the
// computer that builds: the image's own kernel starts the copied command,
// which runs ostree admin post-copy and turns the machine off.
func Disk(ctx context.Context, r *Runner, w Work, o DiskOptions) error {
	if o.Size == "" {
		o.Size = "6G"
	}
	b := w.Builder()
	efi := filepath.Join(w.Host(InOut), installmedia.UKIName(o.Version, "a"))
	if _, err := os.Stat(efi); err != nil {
		return fmt.Errorf("%s: %w", efi, errNoBuild)
	}
	kver, err := kernelVersion(w)
	if err != nil {
		return err
	}
	sysroot := filepath.Join(InDisk, "sysroot")
	repo := filepath.Join(sysroot, "ostree/repo")
	if err := r.RemoveAll(ctx, w.Host(InDisk)); err != nil {
		return err
	}
	steps := [][]string{
		{"mkdir", "-p", sysroot},
		{"ostree", "admin", "init-fs", "--modern", sysroot},
		{"ostree", "admin", "os-init", "--sysroot=" + sysroot, OS},
		{"ostree", "config", "--repo=" + repo, "set", "sysroot.bootloader", "none"},
		{"ostree", "config", "--repo=" + repo, "set", "ex-integrity.composefs", "true"},
		{"ostree", "pull-local", "--repo=" + repo, InRepo, Ref},
		{"ostree", "admin", "deploy", "--sysroot=" + sysroot, "--os=" + OS, "--retain", Ref},
	}
	for _, s := range steps {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	commit, err := r.Output(ctx, b, "ostree", "rev-parse", "--repo="+InRepo, Ref)
	if err != nil {
		return err
	}
	deployment := fmt.Sprintf("deploy/%s/deploy/%s.0", OS, strings.TrimSpace(commit))
	esp := filepath.Join(InDisk, "esp")
	host := w.Host(InDisk)
	for _, s := range [][]string{
		{"ln", "-s", deployment, w.Host(filepath.Join(sysroot, "ostree/root.a"))},
		{"install", "-D", "-m", "644", w.Host("/usr/lib/systemd/boot/efi/systemd-bootx64.efi"), w.Host(filepath.Join(esp, "EFI/BOOT/BOOTX64.EFI"))},
		{"install", "-D", "-m", "644", efi, w.Host(filepath.Join(esp, "EFI/Linux", installmedia.UKIName(o.Version, "a")))},
		{"install", "-m", "755", r.Self, w.Host(filepath.Join(sysroot, PostCopyName))},
	} {
		if err := r.Run(ctx, s...); err != nil {
			return err
		}
	}
	if err := r.installFiles(ctx, w, InDisk, []treeFile{
		{Path: "esp/loader/loader.conf", Content: installmedia.LoaderConf},
		// systemd starts only a root that looks like a system; the command
		// removes it once fs-verity is enabled.
		{Path: "sysroot/etc/os-release", Content: "ID=osixia-atoll-system-postcopy\n"},
		{Path: "defs/10-esp.conf", Content: "[Partition]\nType=esp\nFormat=vfat\nCopyFiles=" + esp + ":/\nSizeMinBytes=1G\nSizeMaxBytes=1G\n"},
		{Path: "defs/20-root.conf", Content: "[Partition]\nType=root-x86-64\nLabel=" + RootLabel + "\nCopyBlocks=" + filepath.Join(InDisk, "root.img") + "\n"},
	}); err != nil {
		return err
	}
	raw := filepath.Join(InDisk, "disk.raw")
	for _, s := range [][]string{
		{"mkfs.ext4", "-q", "-L", RootLabel, "-O", "verity", "-d", sysroot, filepath.Join(InDisk, "root.img"), o.Size},
		{"systemd-repart", "--empty=create", "--size=auto", "--definitions=" + filepath.Join(InDisk, "defs"), "--dry-run=no", raw},
		{"rm", "-f", filepath.Join(InDisk, "root.img")},
	} {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	// The virtual machine runs as the person who builds.
	if err := r.Run(ctx, "chmod", "a+rw", filepath.Join(host, "disk.raw")); err != nil {
		return err
	}
	// dracut leaves the initramfs to root alone; the virtual machine reads
	// a copy.
	modules := filepath.Join(w.Host(InTree), "usr/lib/modules", kver)
	for _, f := range []string{"vmlinuz", "initramfs.img"} {
		if err := r.Run(ctx, "install", "-m", "644", filepath.Join(modules, f), filepath.Join(host, f)); err != nil {
			return err
		}
	}
	if err := enableVerity(ctx, r.Log, filepath.Join(host, "vmlinuz"), filepath.Join(host, "initramfs.img"), filepath.Join(host, "disk.raw")); err != nil {
		return err
	}
	cp := exec.CommandContext(ctx, "cp", "--sparse=always", filepath.Join(host, "disk.raw"), o.Output)
	cp.Stdout, cp.Stderr = r.Log, r.Log
	return cp.Run()
}

func enableVerity(ctx context.Context, log io.Writer, kernel, initramfs, disk string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := []string{"-machine", "q35", "-m", "1536", "-smp", "2", "-nographic", "-no-reboot",
		"-kernel", kernel, "-initrd", initramfs,
		"-append", "root=PARTLABEL=" + RootLabel + " rw init=/" + PostCopyName + " console=ttyS0 panic=-1 loglevel=4",
		"-drive", "file=" + disk + ",format=raw,if=virtio"}
	if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
		f.Close()
		args = append([]string{"-enable-kvm", "-cpu", "host"}, args...)
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	cmd.Stdout = io.MultiWriter(&out, log)
	cmd.Stderr = log
	fmt.Fprintf(log, "$ qemu-system-x86_64 %s\n", strings.Join(args, " "))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("virtual machine enabling fs-verity: %w", err)
	}
	if !strings.Contains(out.String(), postCopyDone) {
		return errors.New("virtual machine enabling fs-verity: did not finish, see the log above")
	}
	return nil
}

// IsPostCopyInit tells whether the command was started by a test disk's
// kernel to enable fs-verity.
func IsPostCopyInit() bool {
	return os.Getpid() == 1 && filepath.Base(os.Args[0]) == PostCopyName
}

// PostCopyInit runs as the first process of the test disk's virtual
// machine, on the system partition mounted as root: in the deployment of
// slot a, it runs ostree admin post-copy on the whole partition, removes
// itself and turns the machine off.
func PostCopyInit() int {
	report := func(format string, a ...any) { fmt.Printf("osixia-atoll-system: "+format+"\n", a...) }
	defer func() {
		syscall.Sync()
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	for _, m := range [][3]string{{"proc", "/proc", "proc"}, {"devtmpfs", "/dev", "devtmpfs"}} {
		os.MkdirAll(m[1], 0o755)
		syscall.Mount(m[0], m[1], m[2], 0, "") // already there after the initramfs: ignored
	}
	link, err := os.Readlink("/ostree/root.a")
	if err != nil {
		report("slot a: %v", err)
		return 1
	}
	d := filepath.Join("/ostree", link)
	for _, m := range [][2]string{{"/", "sysroot"}, {"/proc", "proc"}, {"/dev", "dev"}} {
		if err := syscall.Mount(m[0], filepath.Join(d, m[1]), "", syscall.MS_BIND, ""); err != nil {
			report("bind %s: %v", m[0], err)
			return 1
		}
	}
	cmd := exec.Command("/usr/bin/ostree", "admin", "post-copy", "--sysroot=/sysroot")
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: d}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin"}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stdout
	if err := cmd.Run(); err != nil {
		report("ostree admin post-copy: %v", err)
		return 1
	}
	for _, m := range []string{"dev", "proc", "sysroot"} {
		syscall.Unmount(filepath.Join(d, m), 0)
	}
	os.Remove("/" + PostCopyName)
	os.Remove("/etc/os-release")
	os.Remove("/etc")
	fmt.Println(postCopyDone)
	return 0
}
