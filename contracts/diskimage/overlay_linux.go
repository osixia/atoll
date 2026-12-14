package diskimage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
)

// CreateOverlay creates a private QCOW2 layer without opening its parent.
// The caller must have already validated the backing chain and must own the
// directory of the new disk. An existing disk is never replaced.
func CreateOverlay(ctx context.Context, reference, disk string, capacity int64) error {
	if !filepath.IsAbs(reference) || !filepath.IsAbs(disk) || filepath.Clean(reference) == filepath.Clean(disk) || capacity <= 0 {
		return errors.New("invalid overlay paths or capacity")
	}
	file, err := os.CreateTemp(filepath.Dir(disk), ".overlay-")
	if err != nil {
		return err
	}
	staged := file.Name()
	defer os.Remove(staged)
	if err := file.Close(); err != nil {
		return err
	}

	// -u writes the declared parent into the new header without parsing it.
	cmd := exec.CommandContext(ctx, qemuImg, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-u", "-b", reference, staged, strconv.FormatInt(capacity, 10))
	cmd.Env = []string{"LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	var stderr boundedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %.300s", err, stderr.Bytes())
	}
	if err := os.Chmod(staged, 0600); err != nil {
		return err
	}
	file, err = os.Open(staged)
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	if err := errors.Join(syncErr, file.Close()); err != nil {
		return err
	}
	return os.Link(staged, disk)
}
