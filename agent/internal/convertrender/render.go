// Package convertrender is the conversion inside the disposable VM of a send
// made safe (ARCHITECTURE.md 11.7, « Rendre sûr »), on the model of the
// server of « Convert to trusted PDF » in Qubes OS and of Dangerzone: it
// receives a document, draws each of its pages and sends back nothing but
// their pixels, bounded as the contract says (contracts/files).
//
// The document is untrusted and may take this VM over: nothing here is a
// protection for the computer, only the bounds the relay checks again and the
// VM, destroyed after the send, are.
package convertrender

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif" // the formats an image may be in
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/contracts/files"
)

// Reasons a document is not converted.
const (
	reasonUnsupported = convertvmv1.Failed_REASON_UNSUPPORTED
	reasonInvalid     = convertvmv1.Failed_REASON_INVALID
	reasonTooLarge    = convertvmv1.Failed_REASON_TOO_LARGE
)

// failure is a document not converted, for its reason.
type failure struct {
	reason convertvmv1.Failed_Reason
	err    error
}

func (f failure) Error() string { return f.reason.String() + ": " + f.err.Error() }

func fail(reason convertvmv1.Failed_Reason, format string, args ...any) error {
	return failure{reason, fmt.Errorf(format, args...)}
}

// Reason is the reason of err to give the relay.
func Reason(err error) convertvmv1.Failed_Reason {
	var f failure
	if errors.As(err, &f) {
		return f.reason
	}
	return reasonInvalid
}

// Document is a document opened for conversion.
type Document interface {
	// Pages is its number of pages, 1 to files.MaxPages.
	Pages() int
	// Page draws page i, from 0: its size, checked by files.CheckPage, and
	// its pixels, files.PageBytes of them, rows from the top, RGB.
	Page(ctx context.Context, i int) (width, height uint32, pixels io.ReadCloser, err error)
	Close()
}

// Tools are the programs of poppler-utils that open a PDF, and how they run.
type Tools struct {
	PDFInfo, PDFToPPM string
	// Work is the folder of the pages being drawn, writable by Credential.
	Work string
	// Credential, when set, is the account the tools run as.
	Credential *syscall.Credential
	// Timeout bounds each run of a tool.
	Timeout time.Duration
	// Office, when set, converts the office documents.
	Office *OfficeTools
}

// VMTools are those of the image (scripts/build-convertvm.sh), with
// LibreOffice when its image is mounted (office).
func VMTools(work string, uid uint32, office *OfficeTools) Tools {
	return Tools{PDFInfo: "/usr/bin/pdfinfo", PDFToPPM: "/usr/bin/pdftoppm", Work: work,
		Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}, Timeout: 2 * time.Minute, Office: office}
}

// Open opens the document of path, by what its content says it is: an
// office document (officeFormat), told from the signature of its container
// at its start, a PDF, or a PNG, JPEG or GIF image. Anything else is not
// converted.
func Open(ctx context.Context, path string, t Tools) (Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 1024)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	f.Close()
	switch {
	case officeHead(head):
		kind, err := officeFormat(path)
		if err != nil {
			return nil, err
		}
		return openOffice(ctx, path, kind, t)
	case bytes.Contains(head, []byte("%PDF-")):
		return openPDF(ctx, path, t)
	case bytes.HasPrefix(head, []byte("\x89PNG\r\n\x1a\n")), bytes.HasPrefix(head, []byte("\xff\xd8\xff")),
		bytes.HasPrefix(head, []byte("GIF87a")), bytes.HasPrefix(head, []byte("GIF89a")):
		return openImage(path)
	}
	return nil, fail(reasonUnsupported, "unknown format")
}

// imageDocument is an image, one page.
type imageDocument struct{ path string }

func openImage(path string) (Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The size first: an image is decoded only within the bounds, never a
	// small file that would fill the memory once decoded.
	c, _, err := image.DecodeConfig(bufio.NewReader(f))
	if err != nil {
		return nil, fail(reasonInvalid, "image: %v", err)
	}
	if c.Width <= 0 || c.Height <= 0 || c.Width > files.MaxPageSide || c.Height > files.MaxPageSide {
		return nil, fail(reasonTooLarge, "image of %d × %d", c.Width, c.Height)
	}
	if err := files.CheckPage(uint32(c.Width), uint32(c.Height)); err != nil {
		return nil, fail(reasonTooLarge, "%v", err)
	}
	return imageDocument{path}, nil
}

func (imageDocument) Pages() int { return 1 }
func (imageDocument) Close()     {}

func (d imageDocument) Page(_ context.Context, i int) (uint32, uint32, io.ReadCloser, error) {
	if i != 0 {
		return 0, 0, nil, errors.New("an image has one page")
	}
	f, err := os.Open(d.path)
	if err != nil {
		return 0, 0, nil, err
	}
	defer f.Close()
	img, err := decode(f)
	if err != nil {
		return 0, 0, nil, fail(reasonInvalid, "image: %v", err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 || w > files.MaxPageSide || h > files.MaxPageSide || files.CheckPage(uint32(w), uint32(h)) != nil {
		return 0, 0, nil, fail(reasonTooLarge, "image of %d × %d", w, h)
	}
	return uint32(w), uint32(h), io.NopCloser(&rows{img: img, y: b.Min.Y}), nil
}

// decode decodes an image, a panic of a decoder taken as a damaged image.
func decode(r io.Reader) (img image.Image, err error) {
	defer func() {
		if recover() != nil {
			img, err = nil, errors.New("decoder failed")
		}
	}()
	img, _, err = image.Decode(bufio.NewReader(r))
	return img, err
}

// rows gives the pixels of an image row by row, as RGB, what is transparent
// over white, as viewers show it.
type rows struct {
	img image.Image
	y   int
	buf []byte
}

func (r *rows) Read(p []byte) (int, error) {
	b := r.img.Bounds()
	for len(r.buf) == 0 {
		if r.y >= b.Max.Y {
			return 0, io.EOF
		}
		row := make([]byte, 0, 3*b.Dx())
		for x := b.Min.X; x < b.Max.X; x++ {
			c := color.NRGBAModel.Convert(r.img.At(x, r.y)).(color.NRGBA)
			over := func(v uint8) byte { return byte((uint32(v)*uint32(c.A) + 255*(255-uint32(c.A)) + 127) / 255) }
			row = append(row, over(c.R), over(c.G), over(c.B))
		}
		r.buf = row
		r.y++
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// pdfDocument is a PDF, drawn page by page by pdftoppm.
type pdfDocument struct {
	path  string
	t     Tools
	sizes [][2]float64 // of each page, in points
}

// maxToolOutput bounds what pdfinfo says, read in memory.
const maxToolOutput = 1 << 20

func openPDF(ctx context.Context, path string, t Tools) (Document, error) {
	out, err := t.run(ctx, t.PDFInfo, path)
	if err != nil {
		return nil, fail(reasonInvalid, "pdfinfo: %v", err)
	}
	pages, err := infoPages(out)
	if err != nil {
		return nil, err
	}
	out, err = t.run(ctx, t.PDFInfo, "-f", "1", "-l", strconv.Itoa(pages), path)
	if err != nil {
		return nil, fail(reasonInvalid, "pdfinfo: %v", err)
	}
	sizes, err := infoSizes(out, pages)
	if err != nil {
		return nil, err
	}
	return &pdfDocument{path: path, t: t, sizes: sizes}, nil
}

// infoPages reads the number of pages pdfinfo gives, within the contract.
func infoPages(out []byte) (int, error) {
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(line, "Pages:"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			switch {
			case err != nil || n < 0:
				return 0, fail(reasonInvalid, "pages %q", strings.TrimSpace(v))
			case n == 0:
				return 0, fail(reasonInvalid, "no page")
			case n > files.MaxPages:
				return 0, fail(reasonTooLarge, "%d pages", n)
			}
			return n, nil
		}
	}
	return 0, fail(reasonInvalid, "no number of pages")
}

// infoSizes reads the size of each page, « Page    1 size: 612 x 792 pts ».
func infoSizes(out []byte, pages int) ([][2]float64, error) {
	sizes := make([][2]float64, pages)
	seen := 0
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != "Page" || f[2] != "size:" || f[4] != "x" {
			continue
		}
		i, err1 := strconv.Atoi(f[1])
		w, err2 := strconv.ParseFloat(f[3], 64)
		h, err3 := strconv.ParseFloat(f[5], 64)
		if err1 != nil || err2 != nil || err3 != nil || i < 1 || i > pages || !(w > 0 && h > 0 && w < 1e6 && h < 1e6) {
			return nil, fail(reasonInvalid, "page size %q", strings.TrimSpace(line))
		}
		if sizes[i-1] == [2]float64{} {
			seen++
		}
		sizes[i-1] = [2]float64{w, h}
	}
	if seen != pages {
		return nil, fail(reasonInvalid, "%d page sizes for %d pages", seen, pages)
	}
	return sizes, nil
}

// Resolution is that a page of w × h points is drawn at: files.PageDPI, less
// for a page that would go beyond the bounds of the contract, never less
// than 1.
func Resolution(w, h float64) float64 {
	dpi := float64(files.PageDPI)
	side := max(w, h) / 72
	dpi = min(dpi, float64(files.MaxPageSide)*0.98/side)
	area := w / 72 * h / 72
	dpi = min(dpi, math.Sqrt(float64(files.MaxPagePixels)*0.98/area))
	return max(dpi, 1)
}

func (d *pdfDocument) Pages() int { return len(d.sizes) }
func (d *pdfDocument) Close()     {}

func (d *pdfDocument) Page(ctx context.Context, i int) (uint32, uint32, io.ReadCloser, error) {
	if i < 0 || i >= len(d.sizes) {
		return 0, 0, nil, errors.New("no such page")
	}
	dpi := Resolution(d.sizes[i][0], d.sizes[i][1])
	// Drawn again smaller, once, if the page box pdftoppm draws is larger
	// than the size pdfinfo told.
	for try := 0; ; try++ {
		w, h, r, err := d.draw(ctx, i, dpi)
		if err == nil || try > 0 {
			return w, h, r, err
		}
		var big tooBig
		if !errors.As(err, &big) {
			return 0, 0, nil, err
		}
		dpi = max(1, dpi*min(float64(files.MaxPageSide)*0.98/float64(max(big.w, big.h)), math.Sqrt(float64(files.MaxPagePixels)*0.98/(float64(big.w)*float64(big.h)))))
	}
}

type tooBig struct{ w, h uint64 }

func (b tooBig) Error() string { return fmt.Sprintf("page of %d × %d pixels", b.w, b.h) }

func (d *pdfDocument) draw(ctx context.Context, i int, dpi float64) (uint32, uint32, io.ReadCloser, error) {
	root := filepath.Join(d.t.Work, "page")
	out := root + ".ppm"
	_ = os.Remove(out)
	page := strconv.Itoa(i + 1)
	if _, err := d.t.run(ctx, d.t.PDFToPPM, "-f", page, "-l", page, "-r", strconv.FormatFloat(dpi, 'f', 3, 64), "-singlefile", d.path, root); err != nil {
		_ = os.Remove(out)
		return 0, 0, nil, fail(reasonInvalid, "pdftoppm: %v", err)
	}
	f, err := os.Open(out)
	if err != nil {
		return 0, 0, nil, err
	}
	// Gone from the folder at once: only this process still reads it.
	_ = os.Remove(out)
	w, h, err := readPPMHeader(f)
	if err != nil {
		f.Close()
		return 0, 0, nil, err
	}
	return w, h, f, nil
}

// readPPMHeader reads the header of a binary PPM of 8 bits per channel and
// leaves r at its pixels; a page beyond the bounds is a tooBig.
func readPPMHeader(f *os.File) (uint32, uint32, error) {
	br := bufio.NewReaderSize(f, 64)
	var fields []string
	var consumed int64
	token := []byte{}
	for len(fields) < 4 {
		c, err := br.ReadByte()
		if err != nil {
			return 0, 0, fail(reasonInvalid, "ppm header")
		}
		consumed++
		if consumed > 64 {
			return 0, 0, fail(reasonInvalid, "ppm header too long")
		}
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			if len(token) > 0 {
				fields = append(fields, string(token))
				token = token[:0]
			}
			continue
		}
		token = append(token, c)
	}
	if fields[0] != "P6" || fields[3] != "255" {
		return 0, 0, fail(reasonInvalid, "not a ppm of 8 bits")
	}
	w, err1 := strconv.ParseUint(fields[1], 10, 32)
	h, err2 := strconv.ParseUint(fields[2], 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, fail(reasonInvalid, "ppm size")
	}
	if files.CheckPage(uint32(min(w, 1<<31)), uint32(min(h, 1<<31))) != nil || w > files.MaxPageSide || h > files.MaxPageSide {
		return 0, 0, tooBig{w, h}
	}
	// The pixels follow the single whitespace after the maximum value.
	if _, err := f.Seek(consumed, io.SeekStart); err != nil {
		return 0, 0, err
	}
	info, err := f.Stat()
	if err != nil || uint64(info.Size()-consumed) != files.PageBytes(uint32(w), uint32(h)) {
		return 0, 0, fail(reasonInvalid, "ppm of the wrong size")
	}
	return uint32(w), uint32(h), nil
}

// run runs a tool, bounded in time and in what it says.
func (t Tools) run(ctx context.Context, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = t.Work
	cmd.Env = []string{"HOME=" + t.Work, "LC_ALL=C"}
	if t.Credential != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: t.Credential, Setsid: true}
	}
	var out limited
	out.max = maxToolOutput
	cmd.Stdout = &out
	err := cmd.Run()
	return out.b.Bytes(), err
}

// limited keeps the first max bytes written to it.
type limited struct {
	b   bytes.Buffer
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		l.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
