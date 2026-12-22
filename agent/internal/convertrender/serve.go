package convertrender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
)

// Port is the name of the virtio-serial port of the conversion VM.
const Port = "net.osixia.atoll.convertvm"

// MaxFrame bounds a frame of the port in both directions: a full chunk with
// its encoding.
const MaxFrame = files.MaxFrame

// Serve answers the relay on port until it closes: Hello, then for each
// Document, its pages as pixels, or why it is not converted. The document is
// kept in work, as document, and removed once converted.
func Serve(ctx context.Context, port io.ReadWriter, kernel string, work string, t Tools) error {
	send := func(m *convertvmv1.VmMessage) error { return frame.Write(port, m, MaxFrame) }
	if err := send(&convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Hello{Hello: &convertvmv1.Hello{Kernel: kernel}}}); err != nil {
		return err
	}
	path := filepath.Join(work, "document")
	for {
		err := receive(port, path)
		if err != nil {
			_ = os.Remove(path)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		err = convert(ctx, port, path, t, send)
		_ = os.Remove(path)
		if err != nil {
			return err
		}
	}
}

// receive writes the next document to path; io.EOF when the relay closed
// between two.
func receive(port io.Reader, path string) error {
	var m convertvmv1.HostMessage
	if err := frame.Read(port, &m, MaxFrame, nil); err != nil {
		return err
	}
	doc := m.GetDocument()
	if doc == nil || doc.GetSize() == 0 || doc.GetSize() > files.MaxDocumentSize {
		return errors.New("expected a document")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	for left := doc.GetSize(); left > 0; {
		var d convertvmv1.HostMessage
		if err := frame.Read(port, &d, MaxFrame, nil); err != nil {
			return fmt.Errorf("document cut: %v", err)
		}
		chunk := d.GetData().GetChunk()
		if d.GetData() == nil || len(chunk) == 0 || uint64(len(chunk)) > left {
			return errors.New("expected data of the document")
		}
		if _, err := f.Write(chunk); err != nil {
			return err
		}
		left -= uint64(len(chunk))
	}
	return f.Close()
}

// convert sends the pages of the document of path, or Failed.
func convert(ctx context.Context, port io.Writer, path string, t Tools, send func(*convertvmv1.VmMessage) error) error {
	failed := func(err error) error {
		return send(&convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Failed{Failed: &convertvmv1.Failed{Reason: Reason(err)}}})
	}
	doc, err := Open(ctx, path, t)
	if err != nil {
		return failed(err)
	}
	defer doc.Close()
	if err := send(&convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Pages{Pages: &convertvmv1.Pages{Count: uint32(doc.Pages())}}}); err != nil {
		return err
	}
	for i := range doc.Pages() {
		w, h, pixels, err := doc.Page(ctx, i)
		if err != nil {
			// After Pages, Failed ends the send: the relay stops it.
			return failed(err)
		}
		err = sendPage(w, h, pixels, send)
		pixels.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// sendPage sends a page and exactly its pixels.
func sendPage(w, h uint32, pixels io.Reader, send func(*convertvmv1.VmMessage) error) error {
	if err := send(&convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Page{Page: &convertvmv1.Page{Width: w, Height: h}}}); err != nil {
		return err
	}
	buf := make([]byte, files.MaxChunk)
	for left := files.PageBytes(w, h); left > 0; {
		n, err := io.ReadFull(pixels, buf[:min(uint64(len(buf)), left)])
		if err != nil {
			return fmt.Errorf("pixels cut: %w", err)
		}
		if err := send(&convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Pixels{Pixels: &convertvmv1.Pixels{Chunk: buf[:n]}}}); err != nil {
			return err
		}
		left -= uint64(n)
	}
	return nil
}
