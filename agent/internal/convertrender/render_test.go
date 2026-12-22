package convertrender

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
)

func TestPDFInfo(t *testing.T) {
	if n, err := infoPages([]byte("Title: x\nPages:           3\n")); n != 3 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	for out, reason := range map[string]convertvmv1.Failed_Reason{
		"Pages: 1001\n": reasonTooLarge, "Pages: 0\n": reasonInvalid, "Pages: x\n": reasonInvalid, "Title: x\n": reasonInvalid,
	} {
		if _, err := infoPages([]byte(out)); Reason(err) != reason {
			t.Errorf("%q: %v", out, err)
		}
	}
	sizes, err := infoSizes([]byte("Page    1 size: 612 x 792 pts (letter)\nPage    1 rot:  0\nPage    2 size: 595.28 x 841.89 pts (A4)\n"), 2)
	if err != nil || sizes[1] != [2]float64{595.28, 841.89} {
		t.Fatalf("%v %v", sizes, err)
	}
	if _, err := infoSizes([]byte("Page    1 size: 612 x 792 pts\n"), 2); err == nil {
		t.Fatal("a page without size")
	}
	if _, err := infoSizes([]byte("Page    3 size: 612 x 792 pts\n"), 2); err == nil {
		t.Fatal("a page beyond the count")
	}
}

// The resolution keeps every page within the contract.
func TestResolution(t *testing.T) {
	if r := Resolution(595, 842); r != files.PageDPI {
		t.Fatalf("A4 at %v", r)
	}
	for _, s := range [][2]float64{{14400, 14400}, {200000, 10}, {1e5, 1e5}} {
		r := Resolution(s[0], s[1])
		w, h := uint32(s[0]/72*r), uint32(s[1]/72*r)
		if files.CheckPage(max(w, 1), max(h, 1)) != nil {
			t.Errorf("%v at %v: %d × %d", s, r, w, h)
		}
	}
}

func ppm(t *testing.T, header string, pixels int) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "p.ppm")
	if err := os.WriteFile(path, append([]byte(header), make([]byte, pixels)...), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestPPMHeader(t *testing.T) {
	if w, h, err := readPPMHeader(ppm(t, "P6\n2 1\n255\n", 6)); w != 2 || h != 1 || err != nil {
		t.Fatalf("%d %d %v", w, h, err)
	}
	if _, _, err := readPPMHeader(ppm(t, "P6\n20000 1\n255\n", 3)); err == nil {
		t.Fatal("page too wide")
	} else if _, big := err.(tooBig); !big {
		t.Fatalf("%v", err)
	}
	for _, bad := range []struct {
		header string
		n      int
	}{{"P6\n2 1\n255\n", 5}, {"P5\n2 1\n255\n", 2}, {"P6\n2 1\n65535\n", 12}, {"P6\n-2 1\n255\n", 6}} {
		if _, _, err := readPPMHeader(ppm(t, bad.header, bad.n)); err == nil {
			t.Errorf("%q accepted", bad.header)
		}
	}
}

func writePNG(t *testing.T, img image.Image) string {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// An image is one page, what is transparent drawn over white.
func TestImage(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 2, 1))
	img.Set(0, 0, color.NRGBA{R: 255, A: 255})
	img.Set(1, 0, color.NRGBA{})
	doc, err := Open(context.Background(), writePNG(t, img), Tools{})
	if err != nil {
		t.Fatal(err)
	}
	w, h, r, err := doc.Page(context.Background(), 0)
	if err != nil || w != 2 || h != 1 {
		t.Fatal(w, h, err)
	}
	var got bytes.Buffer
	_, _ = got.ReadFrom(r)
	if !bytes.Equal(got.Bytes(), []byte{255, 0, 0, 255, 255, 255}) {
		t.Fatalf("pixels %v", got.Bytes())
	}
}

// An image announcing a size beyond the contract is refused from its header,
// before anything is decoded.
func TestImageTooLarge(t *testing.T) {
	path := writePNG(t, image.NewGray(image.Rect(0, 0, 1, 1)))
	b, _ := os.ReadFile(path)
	// IHDR: length, type, width, height… then its CRC.
	binary.BigEndian.PutUint32(b[16:], 60000)
	binary.BigEndian.PutUint32(b[20:], 60000)
	binary.BigEndian.PutUint32(b[29:], crc32.ChecksumIEEE(b[12:29]))
	_ = os.WriteFile(path, b, 0o600)
	if _, err := Open(context.Background(), path, Tools{}); Reason(err) != reasonTooLarge {
		t.Fatalf("%v", err)
	}
	_ = os.WriteFile(path, []byte("MZ\x90\x00 not a document"), 0o600)
	if _, err := Open(context.Background(), path, Tools{}); Reason(err) != reasonUnsupported {
		t.Fatalf("%v", err)
	}
}

const testPDF = "%PDF-1.1\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj 3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 144 72]>>endobj\ntrailer<</Root 1 0 R>>\n"

func pair(t *testing.T) (*os.File, net.Conn) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	a := os.NewFile(uintptr(fds[0]), "vm")
	f := os.NewFile(uintptr(fds[1]), "host")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); c.Close() })
	return a, c
}

// The VM answers a PDF with its pages as pixels, drawn by pdftoppm, and an
// unknown document with Failed; then waits for the next.
func TestServe(t *testing.T) {
	info, err1 := exec.LookPath("pdfinfo")
	toppm, err2 := exec.LookPath("pdftoppm")
	if err1 != nil || err2 != nil {
		t.Skip("poppler-utils absent: try it in the VM")
	}
	work := t.TempDir()
	vm, host := pair(t)
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), vm, "6.1.0-test", work, Tools{PDFInfo: info, PDFToPPM: toppm, Work: work, Timeout: 30 * time.Second})
	}()
	read := func() *convertvmv1.VmMessage {
		_ = host.SetReadDeadline(time.Now().Add(30 * time.Second))
		var m convertvmv1.VmMessage
		if err := frame.Read(host, &m, MaxFrame, nil); err != nil {
			t.Fatal(err)
		}
		return &m
	}
	send := func(doc string) {
		_ = frame.Write(host, &convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Document{Document: &convertvmv1.Document{Size: uint64(len(doc))}}}, MaxFrame)
		_ = frame.Write(host, &convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Data{Data: &convertvmv1.Data{Chunk: []byte(doc)}}}, MaxFrame)
	}
	if read().GetHello().GetKernel() != "6.1.0-test" {
		t.Fatal("no hello")
	}
	send(testPDF)
	if n := read().GetPages().GetCount(); n != 1 {
		t.Fatalf("pages %d", n)
	}
	p := read().GetPage()
	if p.GetWidth() != 300 || p.GetHeight() != 150 {
		t.Fatalf("page %v", p)
	}
	var got uint64
	for got < files.PageBytes(p.GetWidth(), p.GetHeight()) {
		got += uint64(len(read().GetPixels().GetChunk()))
	}
	send("plain text, no document")
	if read().GetFailed().GetReason() != reasonUnsupported {
		t.Fatal("unknown document converted")
	}
	// A document cut ends the VM.
	_ = frame.Write(host, &convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Document{Document: &convertvmv1.Document{Size: 10}}}, MaxFrame)
	host.Close()
	if err := <-done; err == nil {
		t.Fatal("document cut accepted")
	}
	if entries, _ := os.ReadDir(work); len(entries) != 0 {
		t.Fatalf("left in the VM: %v", entries)
	}
}
