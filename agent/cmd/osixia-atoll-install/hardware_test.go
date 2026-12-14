package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

func TestCheckIOMMU(t *testing.T) {
	old := iommuGroups
	defer func() { iommuGroups = old }()
	iommuGroups = t.TempDir()
	var s *stopError
	if err := checkIOMMU(); !errors.As(err, &s) || s.Kind != installv1.StopKind_STOP_KIND_HARDWARE {
		t.Fatalf("no IOMMU group: %v", err)
	}
	iommuGroups = filepath.Join(t.TempDir(), "absent")
	if err := checkIOMMU(); !errors.As(err, &s) {
		t.Fatalf("no directory: %v", err)
	}
	iommuGroups = t.TempDir()
	os.Mkdir(filepath.Join(iommuGroups, "0"), 0o755)
	if err := checkIOMMU(); err != nil {
		t.Fatal(err)
	}
}
