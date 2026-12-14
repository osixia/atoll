package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
)

// pathFiles keeps the settings of a person in a plain folder, for the tests:
// a file named as the store names it, beside path.
type pathFiles struct{ dir string }

func (p pathFiles) Read(name string, max int64) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(p.dir, name))
	if err == nil && int64(len(b)) > max {
		return nil, os.ErrInvalid
	}
	return b, err
}

func (p pathFiles) Write(name string, data []byte) error {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(p.dir, name), data, 0o600)
}

// testFiles is the folder of the settings beside path.
func testFiles(t *testing.T, path string) personaldir.Files {
	t.Helper()
	return pathFiles{filepath.Dir(path)}
}
