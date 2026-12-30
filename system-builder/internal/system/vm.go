package system

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// The build virtual machine of the CI (ARCHITECTURE.md 13.3) starts from
// Debian's official cloud image, named by its address and its fingerprint.
const (
	DefaultVMImage       = "https://cloud.debian.org/images/cloud/forky/daily/20261208-2686/debian-14-generic-amd64-daily-20261208-2686.qcow2"
	DefaultVMImageSHA512 = "0ecdcd5d981bf66e3e225e30ef363ec7881305d4b6ba0106a4b078e55aea3d107658a3e880675aafecf2e1a937885559a1769c15cfa519ee81f4e669d5c2dc97"
)

// The UEFI firmware of the virtual machine, from Debian's ovmf package.
const (
	ovmfCode = "/usr/share/OVMF/OVMF_CODE_4M.fd"
	ovmfVars = "/usr/share/OVMF/OVMF_VARS_4M.fd"
)

// GuestCommand is the hidden first argument with which the command runs
// inside the build virtual machine.
const GuestCommand = "_vm-guest"

// VMOptions describe the build virtual machine.
type VMOptions struct {
	Image       string
	ImageSHA512 string
	Memory      string // e.g. 6G
	WorkSize    string // of its work disk, kept from one build to the next
}

// guestJob is what the virtual machine is asked to do, in its inputs.
type guestJob struct {
	Version     string   `json:"version"`
	Debs        []string `json:"debs"` // names in the inputs' debs directory
	Packages    []string `json:"packages"`
	Mirror      string   `json:"mirror"`
	UpdateTrust []byte   `json:"updateTrust"`
	RevokedUKIs []string `json:"revokedUKIs"`
	UpdateURL   string   `json:"updateURL"`
	KernelArgs  string   `json:"kernelArgs"`
	Development bool     `json:"development"`
	Refresh     bool     `json:"refresh"`
	ISO         bool     `json:"iso"`
	// Test asks only for the test of the inputs' testProgram (TestInVM).
	Test bool `json:"test"`
}

// Paths inside the build virtual machine.
const (
	guestIn   = "/run/in"
	guestOut  = "/run/out"
	guestWork = "/srv/osixia-atoll-system"
	statusOK  = "ok"
)

// The test of the second deployment of osixia-atoll-agent
// (agent/cmd/osixia-atoll-agent/system_stage_test.go), its compiled tests in
// the machine's inputs, and the variable by which a missing tool fails it
// instead of skipping it.
const (
	testProgram  = "osixia-atoll-agent.test"
	testName     = "TestSecondSystemDeployment"
	testRequired = "OSIXIA_ATOLL_TEST_OSTREE=1"
)

// BuildInVM runs Build as root in a forky virtual machine: the computer
// that builds needs /dev/kvm, neither root nor a privileged container, and
// the packages' scripts run only in the machine. The machine's work disk is
// kept in the work directory, with the build tree and the repository, so
// that the next version is published with its delta. The repository and
// the UKIs come out in the work directory's out/repo and out/uki.
func BuildInVM(ctx context.Context, log io.Writer, workDir string, o BuildOptions, v VMOptions) error {
	if err := o.check(); err != nil {
		return err
	}
	return runVM(ctx, log, workDir, v, func(in string) error { return prepareInputs(in, o) })
}

// TestInVM runs the test of the second deployment, from the compiled tests
// of osixia-atoll-agent, in the build tree of the same virtual machine: its
// OSTree, rebuilt, has the Ed25519 signatures that the distributions leave
// out. No key goes into the machine.
func TestInVM(ctx context.Context, log io.Writer, workDir, program, mirror string, v VMOptions) error {
	return runVM(ctx, log, workDir, v, func(in string) error {
		if err := prepareMachine(in); err != nil {
			return err
		}
		if err := copyFile(program, filepath.Join(in, testProgram), 0o755); err != nil {
			return err
		}
		return writeJob(in, guestJob{Mirror: mirror, Test: true})
	})
}

// runVM runs the virtual machine on the inputs prepare writes, until it
// stops, and returns its result.
func runVM(ctx context.Context, log io.Writer, workDir string, v VMOptions, prepare func(in string) error) error {
	if v.Image == "" {
		v.Image, v.ImageSHA512 = DefaultVMImage, DefaultVMImageSHA512
	}
	if v.Memory == "" {
		v.Memory = "6G"
	}
	if v.WorkSize == "" {
		v.WorkSize = "80G"
	}
	// Absolute: qemu-img reads a relative backing file from the directory of
	// the image, not from ours.
	workDir, err := filepath.Abs(workDir)
	if err != nil {
		return err
	}
	dir := filepath.Join(workDir, "vm")
	in, out := filepath.Join(dir, "in"), filepath.Join(workDir, "out")
	for _, d := range []string{dir, out} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	base, err := fetchImage(ctx, log, dir, v.Image, v.ImageSHA512)
	if err != nil {
		return err
	}
	defer os.RemoveAll(in) // the system key, a preparation cut short included
	if err := prepare(in); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(out, "status")); err != nil {
		return err
	}
	system := filepath.Join(dir, "system.qcow2")
	work := filepath.Join(dir, "work.qcow2")
	steps := [][]string{{"qemu-img", "create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", system, "20G"}}
	if _, err := os.Stat(work); os.IsNotExist(err) {
		steps = append(steps, []string{"qemu-img", "create", "-q", "-f", "qcow2", work, v.WorkSize})
	}
	for _, s := range steps {
		cmd := exec.CommandContext(ctx, s[0], s[1:]...)
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(s, " "), err)
		}
	}
	defer os.Remove(system)
	// Debian's cloud images of forky start only in UEFI.
	vars := filepath.Join(dir, "efivars.fd")
	if err := copyFile(ovmfVars, vars, 0o644); err != nil {
		return fmt.Errorf("UEFI firmware (package ovmf): %w", err)
	}
	defer os.Remove(vars)
	args := []string{"-machine", "q35", "-m", v.Memory, "-smp", fmt.Sprint(runtime.NumCPU()),
		"-nographic", "-no-reboot",
		"-drive", "if=pflash,format=raw,readonly=on,file=" + ovmfCode,
		"-drive", "if=pflash,format=raw,file=" + vars,
		"-drive", "file=" + system + ",format=qcow2,if=virtio",
		"-drive", "file=" + work + ",format=qcow2,if=none,id=work",
		"-device", "virtio-blk-pci,drive=work,serial=osixia-atoll-work",
		"-nic", "user,model=virtio-net-pci",
		"-virtfs", "local,path=" + in + ",mount_tag=in,security_model=none,readonly=on",
		"-virtfs", "local,path=" + out + ",mount_tag=out,security_model=none",
	}
	for _, c := range guestCredentials() {
		args = append(args, "-smbios", "type=11,value=io.systemd.credential.binary:"+c)
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("the build virtual machine needs /dev/kvm: %w", err)
	}
	f.Close()
	args = append([]string{"-enable-kvm", "-cpu", "host"}, args...)
	fmt.Fprintf(log, "$ qemu-system-x86_64 %s\n", strings.Join(args, " "))
	ctx, cancel := context.WithTimeout(ctx, 3*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build virtual machine: %w", err)
	}
	status, err := os.ReadFile(filepath.Join(out, "status"))
	if err != nil {
		return errors.New("the build virtual machine stopped without a result, see the log above")
	}
	if s := strings.TrimSpace(string(status)); s != statusOK {
		return fmt.Errorf("build virtual machine: %s", s)
	}
	return nil
}

// guestCredentials are systemd units given to the machine by the
// hypervisor: the two shares mounted, and the service that builds then
// turns the machine off, whatever the result.
func guestCredentials() []string {
	mount := func(tag, where, opts string) string {
		return "[Unit]\nWants=modprobe@9pnet_virtio.service\nAfter=modprobe@9pnet_virtio.service\n\n[Mount]\nWhat=" + tag +
			"\nWhere=" + where + "\nType=9p\nOptions=trans=virtio,version=9p2000.L," + opts + "\n"
	}
	units := []struct{ name, unit string }{
		{"run-in.mount", mount("in", guestIn, "ro")},
		{"run-out.mount", mount("out", guestOut, "rw")},
		{"osixia-atoll-system-build.service", "[Unit]\nDescription=Osixia Atoll: build the system\n" +
			"Requires=run-in.mount run-out.mount\nAfter=run-in.mount run-out.mount network-online.target\n" +
			"Wants=network-online.target\nSuccessAction=poweroff-force\nFailureAction=poweroff-force\n\n" +
			"[Service]\nType=oneshot\nExecStart=" + guestIn + "/osixia-atoll-system " + GuestCommand + "\n" +
			"StandardOutput=journal+console\nStandardError=journal+console\nTimeoutStartSec=infinity\n\n" +
			"[Install]\nWantedBy=multi-user.target\n"},
	}
	var creds []string
	for _, u := range units {
		creds = append(creds, "systemd.extra-unit."+u.name+"="+base64.StdEncoding.EncodeToString([]byte(u.unit)))
	}
	// The [Install] section of a unit given this way is not applied: the
	// target asks for the service itself.
	wants := "[Unit]\nWants=osixia-atoll-system-build.service\n"
	creds = append(creds, "systemd.unit-dropin.multi-user.target="+base64.StdEncoding.EncodeToString([]byte(wants)))
	// Without cloud-init, nothing configures the network of the image:
	// systemd-network-generator takes this one.
	network := "[Match]\nType=ether\n\n[Network]\nDHCP=yes\n"
	return append(creds, "network.network.10-osixia-atoll-system.network="+base64.StdEncoding.EncodeToString([]byte(network)))
}

// prepareMachine makes the directory of the inputs, with this command.
func prepareMachine(in string) error {
	if err := os.RemoveAll(in); err != nil {
		return err
	}
	// The virtual machine reads its inputs as the person who builds: the
	// key stays theirs alone.
	if err := os.MkdirAll(in, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(in, 0o700); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return copyFile(exe, filepath.Join(in, "osixia-atoll-system"), 0o755)
}

func writeJob(in string, job guestJob) error {
	b, err := json.Marshal(job)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(in, "job.json"), b, 0o644)
}

func prepareInputs(in string, o BuildOptions) error {
	if err := prepareMachine(in); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(in, "debs"), 0o700); err != nil {
		return err
	}
	if err := copyFile(o.Key, filepath.Join(in, "system.key"), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(in, SecureBootDir), 0o700); err != nil {
		return err
	}
	// Checked before the virtual machine is made, then again by the build
	// inside. Never the private keys of PK and KEK, were they there.
	writes, err := LoadSignedWrites(o.SecureBoot, o.RevokedUKIs)
	if err != nil {
		return err
	}
	names := []string{"PK.crt", "KEK.crt", "db.crt", "db.key", PCRKeyName, PCRPublicName}
	for _, e := range writes {
		names = append(names, e.file)
	}
	for _, name := range names {
		if err := copyFile(filepath.Join(o.SecureBoot, name), filepath.Join(in, SecureBootDir, name), 0o600); err != nil {
			return err
		}
	}
	job := guestJob{UpdateTrust: o.UpdateTrust, RevokedUKIs: o.RevokedUKIs, UpdateURL: o.UpdateURL, Version: o.Version, Packages: o.Packages, Mirror: o.Mirror, KernelArgs: o.KernelArgs, Development: o.Development, Refresh: o.Refresh, ISO: o.ISO}
	for _, d := range o.Debs {
		if !strings.HasSuffix(d, ".deb") {
			return fmt.Errorf("%s: not a .deb", d)
		}
		name := filepath.Base(d)
		if err := copyFile(d, filepath.Join(in, "debs", name), 0o644); err != nil {
			return err
		}
		job.Debs = append(job.Debs, name)
	}
	return writeJob(in, job)
}

func fetchImage(ctx context.Context, log io.Writer, dir, url, sum string) (string, error) {
	if len(sum) != 128 {
		return "", errors.New("the image needs its SHA-512 fingerprint")
	}
	path := filepath.Join(dir, "base-"+sum[:16]+".qcow2")
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	fmt.Fprintf(log, "downloading %s\n", url)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp(dir, "download-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	h := sha512.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 8<<30)); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return "", fmt.Errorf("%s: fingerprint %s, expected %s", url, got, sum)
	}
	if err := os.Chmod(tmp.Name(), 0o444); err != nil {
		return "", err
	}
	return path, os.Rename(tmp.Name(), path)
}

// GuestMain runs in the build virtual machine as root: it prepares its
// work disk, installs mmdebstrap, builds, and copies the repository and the
// UKIs out. The result is written in out/status.
func GuestMain() int {
	err := guest(context.Background())
	status := statusOK
	if err != nil {
		status = "error: " + err.Error()
		fmt.Fprintln(os.Stderr, "osixia-atoll-system:", err)
	}
	if werr := os.WriteFile(filepath.Join(guestOut, "status"), []byte(status+"\n"), 0o644); werr != nil {
		fmt.Fprintln(os.Stderr, "osixia-atoll-system: status:", werr)
	}
	syscall.Sync()
	if err != nil {
		return 1
	}
	return 0
}

func guest(ctx context.Context) error {
	b, err := os.ReadFile(filepath.Join(guestIn, "job.json"))
	if err != nil {
		return err
	}
	var job guestJob
	if err := json.Unmarshal(b, &job); err != nil {
		return err
	}
	log := os.Stdout
	run := func(args ...string) error {
		fmt.Fprintf(log, "$ %s\n", strings.Join(args, " "))
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stdout, cmd.Stderr = log, log
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		return cmd.Run()
	}
	disk := "/dev/disk/by-id/virtio-osixia-atoll-work"
	var fstype bytes.Buffer
	probe := exec.CommandContext(ctx, "blkid", "-o", "value", "-s", "TYPE", disk)
	probe.Stdout = &fstype
	probe.Run() // nothing on a new disk
	if strings.TrimSpace(fstype.String()) == "" {
		if err := run("mkfs.ext4", "-q", "-L", "osixia-atoll-work", disk); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(guestWork, 0o755); err != nil {
		return err
	}
	if err := run("mount", disk, guestWork); err != nil {
		return err
	}
	if err := run("apt-get", "update", "-q"); err != nil {
		return err
	}
	if err := run("apt-get", "install", "-y", "-q", "mmdebstrap"); err != nil {
		return err
	}
	if job.Test {
		if err := testDeployment(ctx, log, job.Mirror); err != nil {
			return err
		}
		return run("umount", guestWork)
	}
	o := BuildOptions{UpdateTrust: job.UpdateTrust, RevokedUKIs: job.RevokedUKIs, UpdateURL: job.UpdateURL, Version: job.Version, Key: filepath.Join(guestIn, "system.key"), SecureBoot: filepath.Join(guestIn, SecureBootDir), Packages: job.Packages,
		Mirror: job.Mirror, KernelArgs: job.KernelArgs, Development: job.Development, Refresh: job.Refresh, ISO: job.ISO, SignSummary: true}
	for _, d := range job.Debs {
		if d != filepath.Base(d) {
			return fmt.Errorf("package name %q", d)
		}
		o.Debs = append(o.Debs, filepath.Join(guestIn, "debs", d))
	}
	r, err := NewRunner(guestWork, log)
	if err != nil {
		return err
	}
	w := Work{Dir: guestWork}
	if err := Build(ctx, r, w, o); err != nil {
		return err
	}
	for _, d := range [][2]string{{InRepo, "repo"}, {InOut, "uki"}} {
		if err := run("rm", "-rf", filepath.Join(guestOut, d[1])); err != nil {
			return err
		}
		if err := run("cp", "-r", "--no-preserve=ownership", w.Host(d[0]), filepath.Join(guestOut, d[1])); err != nil {
			return err
		}
	}
	if err := run("rm", "-rf", filepath.Join(guestOut, "iso")); err != nil {
		return err
	}
	if job.ISO {
		if err := run("mkdir", filepath.Join(guestOut, "iso")); err != nil {
			return err
		}
		if err := run("cp", "--no-preserve=ownership", w.Host(filepath.Join(InISO, ISOName(job.Version))), filepath.Join(guestOut, "iso")); err != nil {
			return err
		}
	}
	return run("umount", guestWork)
}

// testDeployment makes the build tree, kept for the next build, and runs
// the test in it.
func testDeployment(ctx context.Context, log io.Writer, mirror string) error {
	r, err := NewRunner(guestWork, log)
	if err != nil {
		return err
	}
	w := Work{Dir: guestWork}
	if mirror == "" {
		mirror = DefaultMirror
	}
	if err := EnsureBuilder(ctx, r, w, mirror, "", false); err != nil {
		return err
	}
	in := filepath.Join(InWork, testProgram)
	if err := r.Run(ctx, "install", "-m", "0755", filepath.Join(guestIn, testProgram), w.Host(in)); err != nil {
		return err
	}
	defer r.Run(context.WithoutCancel(ctx), "rm", "-f", w.Host(in))
	out, err := r.commandOutput(ctx, w.Builder(), "env", testRequired, in, "-test.v", "-test.run=^"+testName+"$")
	fmt.Fprint(log, out)
	if err != nil {
		return err
	}
	return checkTestPassed(out)
}

// checkTestPassed refuses a test skipped, or gone from the program: both
// end without an error.
func checkTestPassed(out string) error {
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "--- PASS: "+testName+" (") {
			return nil
		}
	}
	return errors.New(testName + " did not run to its end")
}
