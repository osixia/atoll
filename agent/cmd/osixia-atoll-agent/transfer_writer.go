package main

import (
	"context"
	"io"

	"github.com/osixia/atoll/agent/internal/usbvm"
)

type exportWriter interface {
	Write(context.Context, string, io.Reader, int64) error
	Dir() string
}
type keyExport struct{ w *usbvm.Write }

func (w keyExport) Dir() string { return w.w.Dir() }
func (w keyExport) Write(ctx context.Context, name string, r io.Reader, size int64) error {
	_, err := w.w.WriteReader(name, contextReader{ctx: ctx, r: r}, size)
	return err
}
func (k usbKeys) BeginExport(busID, dir string) (exportWriter, error) {
	w, err := k.NewWrite(busID, dir)
	if err != nil {
		return nil, err
	}
	return keyExport{w}, nil
}
