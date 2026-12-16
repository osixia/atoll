package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

func TestStageAndSelectBoot(t *testing.T) {
	dir := t.TempDir()
	const data = "test boot image"
	uki := installmedia.UKI{Name: installmedia.UKIName("2", "b"), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data)))}
	src := func(_ context.Context, name string, limit int64) (io.ReadCloser, error) {
		if name != "uki/"+uki.Name || limit != maxSystemUKI {
			t.Fatal(name)
		}
		return io.NopCloser(strings.NewReader(data)), nil
	}
	base := filepath.Join(dir, bootBase("2", "b"))
	pending, trial := base+".pending", base+"+1.efi"
	if err := stageBootFile(t.Context(), dir, src, uki); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(trial); !os.IsNotExist(err) {
		t.Fatal("published too early")
	}
	if err := stageBootFile(t.Context(), dir, src, uki); err == nil {
		t.Fatal("overwrote entry")
	}
	if err := os.WriteFile(pending, []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishTrial(dir, uki); err == nil {
		t.Fatal("altered boot image accepted")
	}
	if err := os.WriteFile(pending, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trial, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishTrial(dir, uki); err == nil {
		t.Fatal("trial overwritten")
	}
	if err := os.Remove(trial); err != nil {
		t.Fatal(err)
	}
	if err := publishTrial(dir, uki); err != nil {
		t.Fatal(err)
	}
	if err := bootFileMatches(trial, uki.SHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("pending file still present")
	}
	if err := publishTrial(dir, uki); err == nil {
		t.Fatal("trial repeated")
	}
}
