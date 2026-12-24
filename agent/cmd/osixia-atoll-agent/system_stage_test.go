package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

func TestSystemInventory(t *testing.T) {
	obj := func(sum byte, kind byte) string {
		var b strings.Builder
		for range 32 {
			fmt.Fprintf(&b, "0x%02x, ", sum)
		}
		return fmt.Sprintf("%s0x80, 0x01, 0x01, 0x%02x]", b.String(), kind)
	}
	s := "[[byte " + obj(1, 1) + ", [" + obj(2, 2) + ", [" + obj(3, 3) + "]\n"
	got, err := systemInventory(strings.NewReader(s))
	if err != nil || len(got) != 3 || got[0].archived != 128 || got[1].ext != "dirtree" || got[2].ext != "dirmeta" || !strings.HasSuffix(got[0].installedName(), ".file") {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", s + "x", s[:len(s)-3], strings.Replace(s, obj(2, 2), obj(1, 1), 1), "[[byte " + obj(1, 4) + "]\n", "[[byte 0x00]]\n", strings.Repeat("x", 700)} {
		if _, err := systemInventory(strings.NewReader(bad)); err == nil {
			t.Fatal("invalid inventory accepted")
		}
	}
}

func TestSystemObjectBounds(t *testing.T) {
	src := systemSource(func(context.Context, string, int64) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("content")), nil
	})
	for _, limit := range []int64{0, 6, 7} {
		if err := src.fetchTo(t.Context(), t.TempDir(), "file", limit, strings.Repeat("0", 64)); err == nil {
			t.Fatal("bad object accepted")
		}
	}
}

// A disposable sysroot only. The development system may ship an OSTree
// without Ed25519; the ISO's build has it, where the CI runs this test
// (osixia-atoll-system test, OSIXIA_ATOLL_TEST_OSTREE=1: never skipped).
func TestSecondSystemDeployment(t *testing.T) {
	missing := t.Skip
	if os.Getenv("OSIXIA_ATOLL_TEST_OSTREE") == "1" {
		missing = t.Fatal
	}
	version, err := exec.Command("ostree", "--version").Output()
	if err != nil || !bytes.Contains(version, []byte("sign-ed25519")) {
		missing("requires OSTree with Ed25519")
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		missing("requires systemd-analyze")
	}
	ctx := t.Context()
	dir := t.TempDir()
	path := func(rel string) string { return filepath.Join(dir, rel) }
	write := func(rel string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(path(rel)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(rel), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "ostree", args...)
		var msg bytes.Buffer
		cmd.Stderr = &msg
		b, err := cmd.Output()
		if err != nil {
			t.Fatal(args[0], err, msg.String())
		}
		return strings.TrimSpace(string(b))
	}
	const ref = "osixia-atoll/forky/x86_64"
	const osname = "osixia-atoll"
	public, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	write("key", []byte(base64.StdEncoding.EncodeToString(priv)+"\n"))
	for _, d := range []string{"var", "boot", "sysroot", "ostree"} {
		if err := os.MkdirAll(path("tree/"+d), 0755); err != nil {
			t.Fatal(err)
		}
	}
	write("tree/usr/lib/modules/1/vmlinuz", []byte("kernel"))
	write("tree/usr/lib/modules/1/initramfs.img", []byte("initramfs"))
	write("tree/usr/etc/defaults", []byte("original"))
	sys, repo, src := path("system"), path("system/ostree/repo"), path("repo")
	if err := os.Mkdir(sys, 0755); err != nil {
		t.Fatal(err)
	}
	run("init", "--repo="+src, "--mode=archive")
	run("admin", "init-fs", "--modern", sys)
	run("admin", "os-init", "--sysroot="+sys, osname)
	run("config", "--repo="+repo, "set", "sysroot.bootloader", "none")
	run("config", "--repo="+repo, "set", "ex-integrity.composefs", "true")
	commit := func(v string) string {
		write("tree/usr/lib/os-release", []byte("ID=osixia-atoll\nIMAGE_ID="+osname+"\nIMAGE_VERSION="+v+"\n"))
		return run("commit", "--repo="+src, "--branch="+ref, "--tree=dir="+path("tree"), "--generate-composefs-metadata", "--generate-sizes", "--sign-from-file="+path("key"), "--sign-type=ed25519", "--subject=test", "--add-metadata-string=version="+v)
	}
	// OSTree protects deployed directories as immutable on supported
	// filesystems. Have it release those in this temporary sysroot first.
	t.Cleanup(func() {
		for _, index := range []string{"1", "0"} {
			_ = exec.Command("ostree", "admin", "undeploy", "--sysroot="+sys, index).Run()
		}
	})
	first := commit("1")
	original, err := filepath.Glob(filepath.Join(src, "objects", "*", "*.filez"))
	if err != nil || len(original) == 0 {
		t.Fatal("missing initial content", err)
	}
	run("pull-local", "--untrusted", "--repo="+repo, src, first)
	run("admin", "deploy", "--sysroot="+sys, "--os="+osname, "--retain", first)
	// As left by an installer that kept the ref of its commit.
	run("refs", "--repo="+repo, "--create="+ref, first)
	deployment := "deploy/" + osname + "/deploy/"
	active := deployment + first + ".0"
	if err := os.Symlink(active, path("system/ostree/root.a")); err != nil {
		t.Fatal(err)
	}
	write("system/ostree/"+active+"/etc/local-setting", []byte("preserved"))
	second := commit("2")
	m := installmedia.Manifest{Version: "2", OS: osname, Ref: ref, Commit: second, UKIs: map[string]installmedia.UKI{}}
	for _, s := range []string{"a", "b"} {
		data := []byte("boot " + s)
		sum := sha256.Sum256(data)
		name := installmedia.UKIName(m.Version, s)
		m.UKIs[s] = installmedia.UKI{Name: name, SHA256: hex.EncodeToString(sum[:])}
		write("uki/"+name, data)
	}
	doc, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	write("uki/manifest.json", doc)
	write("uki/manifest.sig", ed25519.Sign(priv, doc))
	p := systemUpdatePolicy{trusted: public, authorizedRef: ref, currentVersion: "1"}
	t.Run("signed resume", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "resume")
		source := func(_ context.Context, name string, _ int64) (io.ReadCloser, error) { return os.Open(path(name)) }
		calls := map[string]int{}
		var broken string
		var resumed bool
		get := func(_ context.Context, name string, limit, offset int64) (io.ReadCloser, int64, error) {
			calls[name]++
			b, err := os.ReadFile(path(name))
			if err != nil {
				t.Fatal(err)
			}
			if name == "uki/"+m.UKIs["b"].Name {
				if broken == "" {
					broken = name
					return io.NopCloser(io.MultiReader(bytes.NewReader(b[:3]), interruptedSystemReader{})), 0, nil
				}
				if offset != 3 {
					t.Fatal("lost partial image", offset)
				}
				resumed = true
			} else if calls[name] > 1 {
				t.Fatal("repeated full object", name)
			}
			return io.NopCloser(bytes.NewReader(b[offset:])), offset, nil
		}
		stage := func(src systemSource) (*systemStage, error) {
			r := &systemResume{root: root, get: get, valid: func() bool { return true }}
			return p.stage(ctx, dir, src, stageTarget{resume: r, forKey: true})
		}
		if _, err := stage(source); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal(err)
		}
		bad := func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
			if name == "uki/manifest.sig" {
				return io.NopCloser(bytes.NewReader(make([]byte, ed25519.SignatureSize))), nil
			}
			return source(ctx, name, limit)
		}
		if _, err := stage(bad); err == nil || resumed {
			t.Fatal("unverified resume")
		}
		full, err := stage(source)
		if err != nil || !resumed {
			t.Fatal("resume", err)
		}
		// A key that fails to be written keeps the download for a retry.
		if err := os.RemoveAll(full.dir); err != nil {
			t.Fatal(err)
		}
		get = func(_ context.Context, name string, _, _ int64) (io.ReadCloser, int64, error) {
			t.Fatal("download restarted", name)
			return nil, 0, nil
		}
		if full, err = stage(source); err != nil {
			t.Fatal("retry from cache", err)
		}
		defer os.RemoveAll(full.dir)
		if err := full.copySystemKey(&recordSystemKey{}, func() bool { return true }); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("complete key", func(t *testing.T) {
		source := func(_ context.Context, name string, _ int64) (io.ReadCloser, error) {
			return os.Open(path(name))
		}
		if _, err := p.stage(ctx, dir, source, stageTarget{active: "a", installed: repo, expected: "3"}); !errors.Is(err, errSystemChanged) {
			t.Fatal("wrong version prepared", err)
		}
		same := p
		same.currentVersion = m.Version
		if _, err := same.stageSystem(ctx, dir, repo, "a", source); !errors.Is(err, errSystemCurrent) {
			t.Fatal("same version allowed for installation", err)
		}
		full, err := same.stage(ctx, dir, source, stageTarget{forKey: true})
		if err != nil {
			t.Fatal(err)
		}
		key := &recordSystemKey{}
		if err := full.copySystemKey(key, func() bool { return true }); err != nil {
			t.Fatal(err)
		}
		if len(key.files) != len(full.keyObjects)+6 || key.files[len(key.files)-1] != "uki/manifest.json" {
			t.Fatal("incomplete or early publication", key.files)
		}
		offline, err := key.source()
		if err != nil {
			t.Fatal(err)
		}
		for _, active := range []string{"a", "b"} {
			got, err := p.stage(ctx, dir, offline, stageTarget{active: active, installed: t.TempDir(), expected: m.Version})
			if err != nil || got.manifest.Commit != m.Commit || got.slot == active {
				t.Fatal("could not prepare from the key alone", active, err)
			}
		}
		tampered := func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
			if strings.HasSuffix(name, ".filez") {
				return io.NopCloser(strings.NewReader("bad")), nil
			}
			return source(ctx, name, limit)
		}
		if _, err := same.stage(ctx, dir, tampered, stageTarget{forKey: true}); err == nil {
			t.Fatal("export accepted damaged compressed content")
		}
	})
	for _, suffix := range []string{".commit", ".commitmeta", installmedia.UKIName("2", "b")} {
		parent := t.TempDir()
		replaced := false
		tampered := func(_ context.Context, name string, _ int64) (io.ReadCloser, error) {
			if strings.HasSuffix(name, suffix) {
				replaced = true
				return io.NopCloser(strings.NewReader("altered")), nil
			}
			return os.Open(path(name))
		}
		if _, err := p.stageSystem(ctx, parent, repo, "a", tampered); err == nil || !replaced {
			t.Fatalf("expected rejection of altered %s, got %v", suffix, err)
		}
		if files, err := os.ReadDir(parent); err != nil || len(files) != 0 {
			t.Fatalf("failed transfer left files: %v %v", files, err)
		}
	}
	var fetched int
	var changed string
	source := func(_ context.Context, name string, _ int64) (io.ReadCloser, error) {
		if strings.HasSuffix(name, ".filez") {
			fetched++
			changed = name
		}
		return os.Open(path(name))
	}
	stage, err := p.stageSystem(ctx, dir, repo, "a", source)
	if err != nil {
		t.Fatal(err)
	}
	if stage.slot != "b" || fetched != 1 {
		t.Fatalf("slot %s, fetched %d content objects", stage.slot, fetched)
	}
	// Even a well-formed file from the previous signed version must
	// fail if substituted after download under the new object's name.
	check := func() error { return nil }
	confirmed := func(active string, stage *systemStage) []byte {
		t.Helper()
		plan, err := planSlots(ctx, sys, active, p.currentVersion, stage.manifest)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := plan.receipt()
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	firstReceipt := confirmed("a", stage)
	denied := errors.New("authorization revoked")
	if _, err := stage.deploy(ctx, sys, "a", p, firstReceipt, func() error { return denied }); !errors.Is(err, denied) {
		t.Fatal("deployment ignored policy change", err)
	}
	if _, err := stage.deploy(ctx, sys, "b", p, firstReceipt, check); err == nil {
		t.Fatal("deployment accepted the active slot as its target")
	}
	inactive := path("system/ostree/root.b")
	for _, target := range []string{active, deployment + second + ".0"} {
		if err := os.Symlink(target, inactive); err != nil {
			t.Fatal(err)
		}
		if _, err := stage.deploy(ctx, sys, "a", p, firstReceipt, check); err == nil {
			t.Fatal("deployment accepted a linked slot", target)
		}
		if got, err := os.Readlink(inactive); err != nil || got != target {
			t.Fatal("preparation changed a boot link", got, err)
		}
		if err := os.Remove(inactive); err != nil {
			t.Fatal(err)
		}
	}
	replace := func(from string) {
		t.Helper()
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stage.dir, changed), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	replace(original[0])
	if _, err := stage.deploy(ctx, sys, "a", p, firstReceipt, check); err == nil {
		t.Fatal("OSTree accepted a substituted content object")
	}
	if status := run("admin", "status", "--sysroot="+sys); !strings.Contains(status, first) || strings.Contains(status, second) {
		t.Fatal(status)
	}
	replace(path(changed))
	// Stop after importing and authenticating the commit. A retry must
	// still deploy it, without publishing a boot slot in either attempt.
	checks := 0
	_, err = stage.deploy(ctx, sys, "a", p, firstReceipt, func() error {
		checks++
		if checks == 2 {
			return context.Canceled
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("expected interruption before deployment", err)
	}
	if got, err := verifySystemCommit(ctx, repo, stage.manifest, p.trusted); err != nil || got != stage.composeDigest {
		t.Fatal("missing imported commit", got, err)
	}
	if list, err := stage.deployments(ctx, sys, "a", p.currentVersion); err != nil || len(list) != 1 {
		t.Fatal("interruption changed deployments", list, err)
	}
	if _, err := os.Lstat(path("system/ostree/root.b")); !os.IsNotExist(err) {
		t.Fatal("interruption published a boot slot", err)
	}
	next, err := stage.deploy(ctx, sys, "a", p, firstReceipt, check)
	if err != nil {
		t.Fatal(err)
	}
	if resumed, err := stage.deploy(ctx, sys, "a", p, confirmed("a", stage), check); err != nil || resumed != next {
		t.Fatal("unexpected deployment on retry", resumed, err)
	}
	if b, err := os.ReadFile(filepath.Join(next, "etc/local-setting")); err != nil || string(b) != "preserved" {
		t.Fatal("local settings lost", err)
	}
	if target, err := os.Readlink(path("system/ostree/root.a")); err != nil || target != active {
		t.Fatal("running slot changed", err)
	}
	if _, err := os.Lstat(path("system/ostree/root.b")); !os.IsNotExist(err) {
		t.Fatal("boot slot published too early")
	}
	if status := run("admin", "status", "--sysroot="+sys); !strings.Contains(status, second) || strings.Index(status, first) < 0 || strings.Index(status, first) > strings.Index(status, second) {
		t.Fatal(status)
	}
	if os.Getenv("ATOLL_TEST_FSVERITY") == "1" {
		if err := stage.verifyDeployment(ctx, next); err != nil {
			t.Fatal(err)
		}
		stage.composeDigest = strings.Repeat("0", 64)
		if err := stage.verifyDeployment(ctx, next); err == nil {
			t.Fatal("wrong composefs digest accepted")
		}
	}
	// Simulate a confirmed boot of slot B, still second in OSTree order.
	if err := stage.linkDeployment(sys, next); err != nil {
		t.Fatal(err)
	}
	third := commit("3")
	m.Version, m.Commit = "3", third
	for _, slot := range []string{"a", "b"} {
		u := m.UKIs[slot]
		u.Name = installmedia.UKIName("3", slot)
		m.UKIs[slot] = u
		write("uki/"+u.Name, []byte("boot "+slot))
	}
	doc, err = m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	write("uki/manifest.json", doc)
	write("uki/manifest.sig", ed25519.Sign(priv, doc))
	p.currentVersion = "2"
	thirdStage, err := p.stageSystem(ctx, dir, repo, "b", source)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSlots(ctx, sys, "b", "2", thirdStage.manifest)
	if err != nil || plan.Index != 0 || !plan.Linked || plan.Current.Checksum != second {
		t.Fatal("wrong deployment selected", plan, err)
	}
	receipt, err := plan.receipt()
	if err != nil {
		t.Fatal(err)
	}
	if err := thirdStage.reuseSlot(ctx, sys, "b", p, nil, check); err == nil {
		t.Fatal("accepted missing confirmation")
	}
	if err := thirdStage.reuseSlot(ctx, sys, "b", p, receipt, func() error { return denied }); !errors.Is(err, denied) {
		t.Fatal(err)
	}
	if link, err := os.Readlink(path("system/ostree/root.a")); err != nil || link != active {
		t.Fatal("refusal changed slot", link, err)
	}
	checks = 0
	if err := thirdStage.reuseSlot(ctx, sys, "b", p, receipt, func() error {
		checks++
		if checks == 3 {
			return context.Canceled
		}
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("missing interruption", err)
	}
	if err := thirdStage.reuseSlot(ctx, sys, "b", p, receipt, check); err == nil {
		t.Fatal("accepted stale confirmation")
	}
	plan, err = planSlots(ctx, sys, "b", "2", thirdStage.manifest)
	if err != nil || plan.Linked {
		t.Fatal("cannot resume release", err)
	}
	receipt, err = plan.receipt()
	if err != nil {
		t.Fatal(err)
	}
	if err := thirdStage.reuseSlot(ctx, sys, "b", p, receipt, check); err != nil {
		t.Fatal(err)
	}
	if list, err := systemDeployments(ctx, sys); err != nil || len(list) != 1 || list[0].Checksum != second {
		t.Fatal("lost running deployment", list, err)
	}
	// OSTree can retain its own deployment refs. Only the running
	// deployment and the candidate may still be referenced.
	if got := run("rev-parse", "--repo="+repo, "atoll-preparing"); got != third {
		t.Fatal("wrong preparation ref", got)
	}
	for _, ref := range strings.Fields(run("refs", "--repo="+repo)) {
		if ref == "atoll-preparing" {
			continue
		}
		if !strings.HasPrefix(ref, "ostree/") || run("rev-parse", "--repo="+repo, ref) != second {
			t.Fatal("unexpected deployment ref", ref)
		}
	}
	if err := exec.Command("ostree", "show", "--repo="+repo, first).Run(); err == nil {
		t.Fatal("released installation commit kept")
	}
	if _, err := thirdStage.deploy(ctx, sys, "b", p, confirmed("b", thirdStage), check); err != nil {
		t.Fatal(err)
	}
	if list, err := systemDeployments(ctx, sys); err != nil || len(list) != 2 || list[0].Checksum != second || list[1].Checksum != third {
		t.Fatal("unexpected deployments", list, err)
	}
	if link, err := os.Readlink(inactive); err != nil || link != deployment+second+".0" {
		t.Fatal("active link changed", link, err)
	}
}
