package backups

import (
	"context"

	"github.com/osixia/atoll/contracts/diskimage"
)

// runConfined runs qemu-img with Landlock and seccomp (diskimage): it reads
// the file at path alone, writes it only when edit, and opens no socket; it
// is killed with the worker, never keeping a disk open after it.
func runConfined(ctx context.Context, path string, edit bool, args ...string) (string, error) {
	out, err := diskimage.Tools{}.ConfinedDisk(ctx, path, edit, args...)
	return string(out), err
}
