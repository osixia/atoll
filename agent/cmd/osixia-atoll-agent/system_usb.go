package main

import (
	"context"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

type systemUSBReader interface {
	ReadPart(busID, filePath string, offset uint64, length uint32) ([]byte, error)
	ReadISOPart(busID, filePath, member string, offset uint64, length uint32) ([]byte, error)
}

// The selection names either an ISO or the manifest of a copied repository.
// Only the USB VM opens the files. Each subsequent name comes from stageSystem.
func usbSystemSource(file *agentv1.UsbFile, reader systemUSBReader) (systemSource, error) {
	if file == nil || reader == nil || usbvm.CheckFile(file.BusId, file.Path) != nil || !updateFile(file.Path, file.Size) {
		return nil, errors.New("invalid system update source")
	}
	bus, name := file.BusId, file.Path
	iso := strings.EqualFold(path.Ext(name), ".iso")
	base := strings.TrimSuffix(name, "/"+installmedia.UKIDir+"/"+installmedia.ManifestName)
	return func(ctx context.Context, member string, limit int64) (io.ReadCloser, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !usbvm.ValidUpdateMember(member) || limit <= 0 || limit > 1<<32 {
			return nil, errors.New("invalid system update member")
		}
		filename := base + "/" + member
		if !iso {
			if err := usbvm.CheckFile(bus, filename); err != nil {
				return nil, err
			}
		}
		return io.NopCloser(&usbSystemStream{ctx: ctx, limit: uint64(limit), part: func(offset uint64, length uint32) ([]byte, error) {
			if iso {
				return reader.ReadISOPart(bus, name, member, offset, length)
			}
			return reader.ReadPart(bus, filename, offset, length)
		}}), nil
	}, nil
}

// Pull whole frames even when the caller uses a small copy buffer. A short
// response is EOF. Ask for one extra byte to catch oversized inputs.
type usbSystemStream struct {
	ctx           context.Context
	part          func(uint64, uint32) ([]byte, error)
	offset, limit uint64
	pending       []byte
	end           bool
}

func (s *usbSystemStream) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.pending) == 0 {
		if s.end {
			return 0, io.EOF
		}
		want := min(usbvm.MaxFile-1024, s.limit-s.offset+1)
		b, err := s.part(s.offset, uint32(want))
		if err != nil {
			return 0, err
		}
		if err := s.ctx.Err(); err != nil {
			return 0, err
		}
		if uint64(len(b)) > want || uint64(len(b)) > s.limit-s.offset {
			return 0, errors.New("oversized system update member")
		}
		s.end = uint64(len(b)) < want
		if len(b) == 0 {
			return 0, io.EOF
		}
		s.offset += uint64(len(b))
		s.pending = b
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}
