package vpn

import (
	"os"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/personaldir"
)

// dirFiles keeps the part of the person beside the state, for the tests.
type dirFiles struct{ dir string }

func (d dirFiles) Read(name string, max int64) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.dir, name))
}

func (d dirFiles) Write(name string, data []byte) error {
	return os.WriteFile(filepath.Join(d.dir, name), data, 0o600)
}

func init() {
	openPersonal = func(path string) personaldir.Files { return dirFiles{filepath.Dir(path)} }
}
