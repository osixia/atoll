package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
)

type testUpdateKey struct {
	t            *testing.T
	iso, removed bool
	doc, sig     []byte
}

func (k *testUpdateKey) ReadISOPart(bus, file, member string, offset uint64, limit uint32) ([]byte, error) {
	if !k.iso || file != "part/update.iso" || bus != "1-2" {
		k.t.Fatal("unexpected ISO read")
	}
	return k.read(strings.TrimPrefix(member, "uki/"), uint64(limit))
}
func (k *testUpdateKey) ReadPart(bus, file string, offset uint64, limit uint32) ([]byte, error) {
	if k.iso || !strings.HasPrefix(file, "part/update/uki/") || bus != "1-2" {
		k.t.Fatal("unexpected file read")
	}
	return k.read(strings.TrimPrefix(file, "part/update/uki/"), uint64(limit))
}
func (k *testUpdateKey) read(member string, limit uint64) ([]byte, error) {
	switch member {
	case "manifest.json":
		if limit != 4097 {
			k.t.Fatal(limit)
		}
		return k.doc, nil
	case "manifest.sig":
		if limit != 65 {
			k.t.Fatal(limit)
		}
		if k.removed {
			return nil, errors.New("key removed")
		}
		return k.sig, nil
	default:
		k.t.Fatal(member)
		return nil, nil
	}
}

func TestInstalledSystemSources(t *testing.T) {
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze unavailable")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	usr := t.TempDir()
	write := func(name, value string) {
		dst := filepath.Join(usr, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const ref = "osixia-atoll/forky/x86_64"
	write("lib/os-release", "IMAGE_ID=osixia-atoll\nIMAGE_VERSION=2026.12.1")
	write("lib/osixia-atoll/system.ref", ref)
	write("etc/ostree/initramfs-root-binding.key", base64.StdEncoding.EncodeToString(pub))
	p, err := installedUpdatePolicy(usr, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := installmedia.Manifest{Version: "2026.12.2", OS: "osixia-atoll", Ref: ref, Commit: strings.Repeat("c", 64), UKIs: map[string]installmedia.UKI{}}
	for _, s := range []string{"a", "b"} {
		m.UKIs[s] = installmedia.UKI{Name: installmedia.UKIName(m.Version, s), SHA256: strings.Repeat(s, 64)}
	}
	boot := []byte("boot")
	m.UKIs["b"] = installmedia.UKI{Name: installmedia.UKIName(m.Version, "b"), SHA256: fmt.Sprintf("%x", sha256.Sum256(boot))}
	doc, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, doc)
	ctx := t.Context()
	files := map[string][]byte{"uki/manifest.json": doc, "uki/manifest.sig": sig, "uki/" + m.UKIs["b"].Name: boot}
	src := func(_ context.Context, name string, _ int64) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(files[name])), nil
	}
	if got := preparedVersion(ctx, p, "a", src); got != m.Version {
		t.Fatal(got)
	}
	boot[0] ^= 1
	if preparedVersion(ctx, p, "a", src) != "" {
		t.Fatal("corrupt boot image reported ready")
	}
	for _, name := range []string{"part/update.iso", "part/update/uki/manifest.json"} {
		k := &testUpdateKey{t: t, iso: strings.HasSuffix(name, ".iso"), doc: doc, sig: sig}
		req := &agentv1.Request{UsbFile: &agentv1.UsbFile{BusId: "1-2", Path: name}}
		src, err := usbSystemSource(req.UsbFile, k)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := p.checkSource(ctx, src); err != nil || got.Commit != m.Commit {
			t.Fatal(got, err)
		}
		k.removed = true
		if _, err := p.checkSource(ctx, src); err == nil {
			t.Fatal("missing signature ignored")
		}
		k.removed = false
		_, other, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		k.sig = ed25519.Sign(other, doc)
		if _, err := p.checkSource(ctx, src); err == nil {
			t.Fatal("untrusted signer accepted")
		}
	}
	write("lib/os-release", "IMAGE_VERSION=1\nIMAGE_VERSION=2")
	if _, err := installedUpdatePolicy(usr, nil); err == nil {
		t.Fatal("ambiguous version accepted")
	}
}

func TestCheckSystemUpdateUnavailable(t *testing.T) {
	snapshot := func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			t.Fatal(r.Action)
		}
		return &agentv1.Response{}
	}
	for _, iso := range []bool{false, true} {
		call := (&systemOperations{}).wrap(t.Context(), snapshot, iso, func() bool { return !iso }, nil, nil, nil, nil, nil)
		for _, action := range []agentv1.Action{agentv1.Action_ACTION_ISLET_AUTHORITIES, agentv1.Action_ACTION_USB_FILES, agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE, agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY} {
			r := call(t.Context(), &agentv1.Request{Action: action, FileKind: agentv1.FileKind_FILE_KIND_SYSTEM_UPDATE})
			if r.Error == "" {
				t.Fatal("allowed in added session or closed space")
			}
		}
	}
}

func TestSystemOperationCancellation(t *testing.T) {
	var ops systemOperations
	ctx, finish, ok := ops.begin(t.Context(), time.Hour, false)
	if !ok {
		t.Fatal("first operation refused")
	}
	if _, _, ok := ops.begin(t.Context(), time.Hour, false); ok {
		t.Fatal("overlapping operation")
	}
	ops.stop()
	if ctx.Err() == nil {
		t.Fatal("continued after closure")
	}
	finish()
	_, end, ok := ops.begin(t.Context(), time.Hour, false)
	if !ok {
		t.Fatal("new operation refused")
	}
	end()
}

// A deployment already prepared is recorded even if the request ended.
func TestSystemPreparedResultKept(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	for _, c := range []struct {
		prepared, valid, revoked, withheld bool
	}{
		{true, false, false, false},
		{true, true, true, true},
		{false, false, false, true},
		{false, true, true, false},
	} {
		valid, revoked := no, no
		if c.valid {
			valid = yes
		}
		if c.revoked {
			revoked = yes
		}
		if got := systemResultWithheld(c.prepared, valid, revoked); got != c.withheld {
			t.Fatal(c, got)
		}
	}
}

func TestSystemKeyRefusedBeforeNetwork(t *testing.T) {
	snapshot := func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			t.Fatal(r.Action)
		}
		return &agentv1.Response{}
	}
	rules := policy.Policy{PrepareUpdateKey: &policy.Setting[bool]{Value: false}}
	call := (&systemOperations{}).wrap(t.Context(), snapshot, true, func() bool { return true }, nil, nil, nil, func() policy.Computer { return policy.Computer{} }, func() policy.Policy { return rules })
	r := &agentv1.Request{Action: agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY, UsbDevice: "1-2"}
	if reply := call(t.Context(), r); !strings.Contains(reply.Error, "par l’administrateur") {
		t.Fatal(reply)
	}
	rules.Locked = map[string]policy.Lock{"prepareUpdateKey": policy.LockAll}
	if reply := call(t.Context(), r); reply.Error != "La création d’une clé de mise à jour est interdite par votre organisation." {
		t.Fatal(reply)
	}
	rules.PrepareUpdateKey.Value = true
	r.UsbFile = &agentv1.UsbFile{BusId: "1-2", Path: "part/update.iso"}
	if reply := call(t.Context(), r); reply.Error == "" {
		t.Fatal("accepted a caller-selected source for export")
	}
	r.UsbDevice, r.UsbFile = "../", nil
	if reply := call(t.Context(), r); reply.Error == "" {
		t.Fatal("accepted an invalid destination")
	}
	if reply := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE}); reply.Error == "" {
		t.Fatal("accepted preparation without a confirmed version")
	}
}

func TestSystemProgress(t *testing.T) {
	notices := 0
	s := systemOperations{changed: func() { notices++ }, planned: policy.UpdateSource{URL: "https://miroir.example.org/atoll"}}
	_, end, ok := s.begin(t.Context(), time.Minute, true)
	if !ok {
		t.Fatal("busy")
	}
	now := time.Now()
	s.advance(10, 0, now)
	s.advance(20, 0, now.Add(time.Millisecond))
	s.advance(30, 0, now.Add(time.Second))
	s.advance(0, 20, now.Add(time.Second))
	s.advance(0, 10, now.Add(time.Second))
	if notices != 3 || s.readBytes != 60 || s.keyBytes != 30 {
		t.Fatal(notices, s.readBytes, s.keyBytes)
	}
	open := true
	snapshot := s.withProgress(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, func() bool { return open }, func() policy.Computer { return policy.Computer{} })
	if r := snapshot(t.Context(), nil); r.SystemReadBytes != 60 || r.SystemKeyBytes != 30 || r.SystemSource != "miroir.example.org" {
		t.Fatal(r)
	}
	open = false
	if r := snapshot(t.Context(), nil); r.SystemReadBytes != 0 || r.SystemKeyBytes != 0 || r.SystemSource != "" {
		t.Fatal("closed space")
	}
	end()
	if s.readBytes != 0 || s.keyBytes != 0 || !s.lastNotice.IsZero() {
		t.Fatal("stale transfer")
	}
}
