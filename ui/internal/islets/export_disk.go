package islets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"syscall"

	"github.com/osixia/atoll/contracts/portable"
)

// PrepareExportDisk reconstructs the current disk in the open personal
// space, leaving its source and its snapshots available to the person.
func (s *Store) PrepareExportDisk(ctx context.Context, id, transfer string) (func(), error) {
	record, ok := s.find(id)
	stageName := portable.ExportStage(transfer)
	if !ok || stageName == "" || !validPrint.MatchString(record.Image) {
		return nil, ErrRefused
	}
	// Its account writes the disk and the firmware in its own directory,
	// where osixia-atoll-agent reads them (ARCHITECTURE.md 11.1).
	if s.ExportStage == nil {
		return nil, ErrRefused
	}
	if err := s.ExportStage(ctx, id, transfer, true); err != nil {
		return nil, err
	}
	return func() {
		if err := s.ExportStage(context.WithoutCancel(ctx), id, transfer, false); err != nil {
			log.Printf("islets: export stage of %s: %v", id, err)
		}
	}, nil
}

func exportFrozenParent(path string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrRefused
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	var layer frozen
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &layer) != nil || !validPrint.MatchString(layer.Parent) {
		return "", ErrRefused
	}
	return layer.Parent, nil
}
