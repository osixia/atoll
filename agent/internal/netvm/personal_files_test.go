package netvm

import (
	"errors"
	"os"
	"path/filepath"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
)

// dirFiles keeps the part of the person beside the store, for the tests.
type dirFiles struct{ dir string }

func (d dirFiles) Read(name string, max int64) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.dir, name))
}

func (d dirFiles) Write(name string, data []byte) error {
	return os.WriteFile(filepath.Join(d.dir, name), data, 0o600)
}

func init() {
	openPersonal = func(store string) personaldir.Files { return dirFiles{filepath.Dir(store)} }
}

// readAll reads the store of the computer and the part of the person beside
// it, as the VM gets them; no store of the computer yet, an empty one.
func readAll(store string) (*netvmv1.Config, error) {
	c, err := readStore(store)
	if errors.Is(err, os.ErrNotExist) {
		c, err = &netvmv1.Config{}, nil
	}
	if err != nil {
		return c, err
	}
	return mergeConfig(c, readPersonal(dirFiles{filepath.Dir(store)})), nil
}
