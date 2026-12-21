// Package system assembles the immutable system of Osixia Atoll's ISO
// (ARCHITECTURE.md 13.3): a Debian tree committed and signed into OSTree,
// and the two UKIs that boot it from a stable slot.
//
// Everything that needs root runs inside a forky build tree ("builder"),
// whatever system launches the command: as real root in the CI, or in a
// user namespace given by mmdebstrap otherwise, where no mount reaches the
// computer that builds.
package system

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// ChrootHelper is the hidden first argument with which the command runs
// itself as root to enter a tree: ChrootHelper TREE DIR -- COMMAND...
const ChrootHelper = "_chroot"

// Runner runs commands as root, directly when the process already is root,
// otherwise in a user namespace through mmdebstrap's helper.
type Runner struct {
	Root   bool
	Self   string // a copy of this command reachable by the namespace's root
	Log    io.Writer
	Env    []string
	Prefix string
	// Secrets are replaced in the log and the errors.
	Secrets []string
}

// NewRunner prepares a runner for work: Self is copied into it, because the
// namespace's root may not be able to traverse the directory it was
// launched from.
func NewRunner(work string, log io.Writer) (*Runner, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	self := filepath.Join(work, ".osixia-atoll-system")
	if err := copyFile(exe, self, 0o755); err != nil {
		return nil, fmt.Errorf("copy of the command into %s: %w", work, err)
	}
	return &Runner{Root: os.Geteuid() == 0, Self: self, Log: log}, nil
}

// Run runs a command as root on the computer that builds (in its namespace).
func (r *Runner) Run(ctx context.Context, args ...string) error {
	if !r.Root {
		args = append([]string{"mmdebstrap", "--unshare-helper"}, args...)
	}
	return r.exec(ctx, args)
}

// Chroot runs a command inside tree, from its root directory.
func (r *Runner) Chroot(ctx context.Context, tree string, args ...string) error {
	return r.ChrootIn(ctx, tree, "/", args...)
}

// ChrootIn runs a command inside tree, from dir, with /dev and /proc.
func (r *Runner) ChrootIn(ctx context.Context, tree, dir string, args ...string) error {
	helper := []string{r.Self, ChrootHelper, tree, dir, "--"}
	return r.Run(ctx, append(helper, args...)...)
}

func (r *Runner) exec(ctx context.Context, args []string) error {
	shown := r.redact(strings.Join(args, " "))
	if r.Log != nil {
		fmt.Fprintf(r.Log, "%s$ %s\n", r.Prefix, shown)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = r.Log, r.Log
	cmd.Env = append(os.Environ(), r.Env...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", shown, err)
	}
	return nil
}

// redact hides the secrets given on a command line from the log and the
// errors, which the CI keeps.
func (r *Runner) redact(line string) string {
	for _, s := range r.Secrets {
		if s != "" {
			line = strings.ReplaceAll(line, s, "[secret]")
		}
	}
	return line
}

// Output runs a command as root inside tree and returns what it printed.
func (r *Runner) Output(ctx context.Context, tree string, args ...string) (string, error) {
	out, err := r.commandOutput(ctx, tree, args...)
	if err != nil {
		return "", err
	}
	return out, nil
}

// commandOutput preserves stdout even when the command exits unsuccessfully.
func (r *Runner) commandOutput(ctx context.Context, tree string, args ...string) (string, error) {
	helper := []string{r.Self, ChrootHelper, tree, "/", "--"}
	helper = append(helper, args...)
	if !r.Root {
		helper = append([]string{"mmdebstrap", "--unshare-helper"}, helper...)
	}
	cmd := exec.CommandContext(ctx, helper[0], helper[1:]...)
	cmd.Stderr = r.Log
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

// ChrootMain is the helper's side: already root, it enters its own mount
// namespace, so that nothing it mounts outlives it, mounts /dev and /proc
// in the tree, then becomes the command, from dir.
func ChrootMain(args []string) int {
	tree, dir, command, err := parseChroot(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "osixia-atoll-system:", err)
		return 2
	}
	runtime.LockOSThread()
	fail := func(what string, err error) int {
		fmt.Fprintf(os.Stderr, "osixia-atoll-system: %s: %v\n", what, err)
		return 1
	}
	if err := syscall.Unshare(syscall.CLONE_NEWNS); err != nil {
		return fail("mount namespace", err)
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fail("private mounts", err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "dev"), 0o755); err != nil {
		return fail("/dev", err)
	}
	if err := syscall.Mount("/dev", filepath.Join(tree, "dev"), "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fail("bind /dev", err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "proc"), 0o555); err != nil {
		return fail("/proc", err)
	}
	if err := syscall.Mount("proc", filepath.Join(tree, "proc"), "proc", 0, ""); err != nil {
		return fail("mount /proc", err)
	}
	if err := syscall.Chroot(tree); err != nil {
		return fail("chroot "+tree, err)
	}
	if err := os.Chdir(dir); err != nil {
		return fail("chdir", err)
	}
	path, err := lookPath(command[0])
	if err != nil {
		return fail("command", err)
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "DEBIAN_FRONTEND=noninteractive", "HOME=/root"}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "DEB_") {
			env = append(env, kv)
		}
	}
	return fail("exec "+path, syscall.Exec(path, command, env))
}

func parseChroot(args []string) (tree, dir string, command []string, err error) {
	if len(args) < 4 || args[2] != "--" || !filepath.IsAbs(args[0]) || !filepath.IsAbs(args[1]) {
		return "", "", nil, fmt.Errorf("usage: %s TREE DIR -- COMMAND...", ChrootHelper)
	}
	return args[0], args[1], args[3:], nil
}

func lookPath(name string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in the tree", name)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// RemoveAll removes a tree that may belong partly to the person who builds
// (directories mmdebstrap created before it failed) and partly to the
// namespace's root: each removes what it may, the other the rest.
func (r *Runner) RemoveAll(ctx context.Context, path string) error {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	nsErr := r.Run(ctx, "rm", "-rf", path)
	if r.Root {
		return nsErr
	}
	if err := os.RemoveAll(path); err != nil {
		if err := r.Run(ctx, "rm", "-rf", path); err != nil {
			return err
		}
		return os.RemoveAll(path)
	}
	return nil
}
