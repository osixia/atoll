package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Suite is the Debian version the system is assembled from.
const Suite = "forky"

// DefaultMirror is Debian's archive.
const DefaultMirror = "http://deb.debian.org/debian"

// Tools of the build tree: OSTree, the initramfs, the UKI and the disk.
// ostree itself is replaced by the rebuild below.
var builderPackages = []string{
	"ostree", "composefs", "dracut", "systemd-ukify", "systemd-tpm", "systemd-boot-efi",
	"systemd-repart", "e2fsprogs", "dosfstools", "mtools", "fsverity",
	"kmod", "xz-utils", "binutils", "ca-certificates", "dpkg-dev",
	"build-essential", "locales",
}

// rebuiltPackages are the binary packages of the ostree rebuild that the
// system and the build tree install.
var rebuiltPackages = []string{"libostree-1-1", "ostree", "ostree-boot"}

// Work is the layout of a work directory. The build tree is created by
// mmdebstrap and belongs to the root of its namespace: everything that
// writes in it goes through the Runner. Paths starting with In are seen
// from inside the build tree.
type Work struct {
	Dir string
}

func (w Work) Builder() string       { return filepath.Join(w.Dir, "builder") }
func (w Work) Host(in string) string { return filepath.Join(w.Builder(), in) }
func (w Work) Stage() string         { return filepath.Join(w.Dir, "stage") }
func (w Work) state(name string) string {
	return filepath.Join(w.Dir, "state", name)
}

// Inside the build tree.
const (
	InWork   = "/work"
	InOstree = "/work/ostree"
	InTree   = "/work/tree"
	InRepo   = "/work/repo"
	InOut    = "/work/out"
	InDisk   = "/work/disk"
	InKeys   = "/work/keys"

	// InKeyring is Debian's archive keyring of the build tree, which the
	// system's tree is checked with.
	InKeyring = "/usr/share/keyrings/debian-archive-keyring.gpg"
)

// mmdebstrapMode is root when the process is root, unshare otherwise.
func (r *Runner) mmdebstrapMode() string {
	if r.Root {
		return "--mode=root"
	}
	return "--mode=unshare"
}

// EnsureBuilder creates the build tree once, with the ostree rebuilt with
// OpenSSL (ARCHITECTURE.md 13.3): Debian builds it without ed25519, so
// without the signed tree checked by the initramfs.
// keyring is Debian's archive keyring to start with, when the computer
// that builds has none recent enough (not Debian); empty for its own.
func EnsureBuilder(ctx context.Context, r *Runner, w Work, mirror, keyring string, refresh bool) error {
	ready := w.state("builder-ready")
	packages := strings.Join(builderPackages, ",")
	if !refresh {
		if have, err := os.ReadFile(ready); err == nil && string(have) == packages {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(ready), 0o755); err != nil {
		return err
	}
	os.Remove(ready)
	if err := r.RemoveAll(ctx, w.Builder()); err != nil {
		return err
	}
	args := []string{"mmdebstrap", r.mmdebstrapMode(), "--variant=apt",
		"--include=" + packages + ",debian-archive-keyring"}
	if keyring != "" {
		args = append(args, "--keyring="+keyring)
	}
	if err := r.exec(ctx, append(args, Suite, w.Builder(),
		"deb "+mirror+" "+Suite+" main", "deb-src "+mirror+" "+Suite+" main")); err != nil {
		return err
	}
	if err := rebuildOstree(ctx, r, w); err != nil {
		return err
	}
	return os.WriteFile(ready, []byte(packages), 0o644)
}

func rebuildOstree(ctx context.Context, r *Runner, w Work) error {
	b := w.Builder()
	steps := [][]string{
		{"mkdir", "-p", InOstree},
		{"apt-get", "update", "-q"},
		{"apt-get", "build-dep", "-y", "-q", "ostree"},
	}
	for _, s := range steps {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	if err := r.ChrootIn(ctx, b, InOstree, "apt-get", "source", "-q", "ostree"); err != nil {
		return err
	}
	src, err := sourceDir(w.Host(InOstree))
	if err != nil {
		return err
	}
	inSrc := filepath.Join(InOstree, filepath.Base(src))
	rules, err := os.ReadFile(filepath.Join(src, "debian/rules"))
	if err != nil {
		return err
	}
	patched, err := patchRules(string(rules))
	if err != nil {
		return err
	}
	changelog, err := os.ReadFile(filepath.Join(src, "debian/changelog"))
	if err != nil {
		return err
	}
	version, entry, err := changelogEntry(string(changelog))
	if err != nil {
		return err
	}
	if err := r.install(ctx, w, filepath.Join(inSrc, "debian/rules"), []byte(patched), 0o755); err != nil {
		return err
	}
	if err := r.install(ctx, w, filepath.Join(inSrc, "debian/changelog"), []byte(entry+string(changelog)), 0o644); err != nil {
		return err
	}
	r.Env = append(r.Env, fmt.Sprintf("DEB_BUILD_OPTIONS=nocheck nodoc parallel=%d", runtime.NumCPU()))
	defer func() { r.Env = r.Env[:len(r.Env)-1] }()
	if err := r.ChrootIn(ctx, b, inSrc, "dpkg-buildpackage", "-us", "-uc", "-b"); err != nil {
		return err
	}
	debs := RebuiltDebs(version)
	install := []string{"apt-get", "install", "-y", "-q", "--allow-downgrades"}
	for _, d := range debs {
		install = append(install, filepath.Join(InOstree, d))
	}
	if err := r.Chroot(ctx, b, install...); err != nil {
		return err
	}
	out, err := r.Output(ctx, b, "ostree", "--version")
	if err != nil {
		return err
	}
	if !strings.Contains(out, "sign-ed25519") {
		return errors.New("the rebuilt ostree has no ed25519 signature")
	}
	return os.WriteFile(w.state("ostree-version"), []byte(version+"\n"), 0o644)
}

// RebuiltDebs names the files of the rebuilt packages, in the build tree's
// ostree directory.
func RebuiltDebs(version string) []string {
	var debs []string
	for _, p := range rebuiltPackages {
		debs = append(debs, fmt.Sprintf("%s_%s_amd64.deb", p, version))
	}
	return debs
}

// RebuiltVersion is the version of the rebuilt ostree.
func RebuiltVersion(w Work) (string, error) {
	b, err := os.ReadFile(w.state("ostree-version"))
	return strings.TrimSpace(string(b)), err
}

func sourceDir(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "ostree-") {
			return filepath.Join(dir, e.Name()), nil
		}
	}
	return "", fmt.Errorf("no ostree source in %s", dir)
}

// patchRules adds --with-openssl, and only that, to Debian's options.
func patchRules(rules string) (string, error) {
	if strings.Contains(rules, "--with-openssl") {
		return rules, nil
	}
	const anchor = "\t--with-libsystemd \\\n"
	if strings.Count(rules, anchor) != 1 {
		return "", errors.New("debian/rules of ostree changed: --with-libsystemd not found once")
	}
	return strings.Replace(rules, anchor, anchor+"\t--with-openssl \\\n", 1), nil
}

var changelogHead = regexp.MustCompile(`^ostree \(([^)\s]+)\) (\S+);`)

// changelogEntry returns the version of the rebuild and the changelog entry
// that names it, above Debian's.
func changelogEntry(changelog string) (version, entry string, err error) {
	m := changelogHead.FindStringSubmatch(changelog)
	if m == nil {
		return "", "", errors.New("debian/changelog of ostree: first line not understood")
	}
	if strings.Contains(m[1], "+osixia") {
		return "", "", errors.New("debian/changelog of ostree: already rebuilt")
	}
	version = m[1] + "+osixia1"
	entry = fmt.Sprintf("ostree (%s) %s; urgency=medium\n\n"+
		"  * Built with --with-openssl: ed25519 signatures and signed composefs\n"+
		"    checked by the initramfs (Osixia Atoll).\n\n"+
		" -- Osixia Atoll <atoll@osixia.net>  Thu, 01 Jan 1970 00:00:00 +0000\n\n", version, m[2])
	return version, entry, nil
}

// install writes content to path inside the build tree, owned by its root.
func (r *Runner) install(ctx context.Context, w Work, in string, content []byte, mode os.FileMode) error {
	if err := os.MkdirAll(w.Stage(), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(w.Stage(), "file-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return r.Run(ctx, "install", "-D", "-m", fmt.Sprintf("%o", mode), tmp.Name(), w.Host(in))
}
