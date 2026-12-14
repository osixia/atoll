package islets

import (
	"context"
	"github.com/osixia/atoll/contracts/diskimage"
	"time"
)

const (
	qemuImg       = "/usr/bin/qemu-img"
	prlimit       = "/usr/bin/prlimit"
	inspectWithin = 15 * time.Minute
)

type inspection = diskimage.Inspection

func Inspect(ctx context.Context, path string, capacity int64) error {
	return (diskimage.Tools{}).Inspect(ctx, path, capacity)
}

func confinedDisk(ctx context.Context, input string, edit bool, args ...string) ([]byte, error) {
	return (diskimage.Tools{}).ConfinedDisk(ctx, input, edit, args...)
}

func confined(ctx context.Context, input string, args ...string) ([]byte, error) {
	return (diskimage.Tools{}).Confined(ctx, input, args...)
}
