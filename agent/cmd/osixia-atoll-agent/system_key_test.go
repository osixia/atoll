package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

type recordSystemKey struct {
	files []string
	data  map[string][]byte
}

func (k *recordSystemKey) WriteReader(name string, r io.Reader, size int64) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if int64(len(data)) != size {
		return "", io.ErrUnexpectedEOF
	}
	if k.data == nil {
		k.data = make(map[string][]byte)
	}
	k.data[name] = data
	k.files = append(k.files, name)
	return name, nil
}

func (k *recordSystemKey) ReadPart(bus, name string, offset uint64, limit uint32) ([]byte, error) {
	member, ok := strings.CutPrefix(name, "part/version/")
	b := k.data[member]
	if !ok || bus != "1-2" || b == nil || offset > uint64(len(b)) {
		return nil, os.ErrNotExist
	}
	return b[offset:min(offset+uint64(limit), uint64(len(b)))], nil
}

func (*recordSystemKey) ReadISOPart(string, string, string, uint64, uint32) ([]byte, error) {
	return nil, errors.New("unexpected ISO read")
}

func (k *recordSystemKey) source() (systemSource, error) {
	return usbSystemSource(&agentv1.UsbFile{BusId: "1-2", Path: "part/version/uki/manifest.json", Size: uint64(len(k.data["uki/manifest.json"]))}, k)
}

func TestSystemKeyPublishesOnlyCompleteVersion(t *testing.T) {
	m := installmedia.Manifest{Version: "1", OS: "osixia-atoll", Ref: "test", Commit: strings.Repeat("c", 64), UKIs: map[string]installmedia.UKI{}}
	for _, s := range []string{"a", "b"} {
		m.UKIs[s] = installmedia.UKI{Name: installmedia.UKIName(m.Version, s), SHA256: strings.Repeat(s, 64)}
	}
	obj := systemObject{sum: strings.Repeat("d", 64), ext: "filez"}
	stage := systemStage{publication: []byte("verified"), dir: t.TempDir(), manifest: m, keyObjects: []systemObject{obj}}
	commit := "repo/objects/cc/" + m.Commit[2:] + ".commit"
	files := []string{commit, commit + "meta", "repo/" + obj.relative(), "uki/trust.json", "uki/" + m.UKIs["a"].Name, "uki/" + m.UKIs["b"].Name, "uki/manifest.sig", "uki/manifest.json"}
	for _, name := range append(slices.Clone(files), "repo/config", "uki/local", "personal") {
		dest := filepath.Join(stage.dir, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var key recordSystemKey
	if err := stage.copySystemKey(&key, func() bool { return true }); err != nil || !slices.Equal(key.files, files) {
		t.Fatal(key.files, err)
	}
	if string(key.data["uki/trust.json"]) != "verified" {
		t.Fatal("unverified local file copied")
	}
	key.files = nil
	if err := stage.copySystemKey(&key, func() bool { return len(key.files) < len(files)-1 }); !errors.Is(err, context.Canceled) || !slices.Equal(key.files, files[:len(files)-1]) {
		t.Fatal("published despite revocation", key.files, err)
	}
}
