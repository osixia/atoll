//go:build !linux

package backups

import (
	"context"
	"errors"
)

// runConfined has no confinement here: disks are read on Linux only.
func runConfined(context.Context, string, bool, ...string) (string, error) {
	return "", errors.New("disk tools require Linux")
}
