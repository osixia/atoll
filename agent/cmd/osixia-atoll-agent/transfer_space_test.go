package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTransferSpaceRespectsAvailableBlocks(t *testing.T) {
	space := unix.Statfs_t{Frsize: 4096, Bavail: 2, Bfree: 100}
	if err := checkTransferFree(space, 8192); err != nil {
		t.Fatal(err)
	}
	if err := checkTransferFree(space, 8193); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("expected insufficient space, got %v", err)
	}
}
