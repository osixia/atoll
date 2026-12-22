package transfer

import (
	"bufio"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/files"
)

// pdfWriter rebuilds a document made safe (ARCHITECTURE.md 11.7, « Rendre
// sûr ») as a PDF of one image per page, as it arrives: each page an image
// of the pixels received, compressed, drawn over the whole page at
// files.PageDPI. It writes nothing it did not make itself: no text, font,
// link, form, script or file of the source, only the numbers of the pixels.
//
// Objects: 1 the catalog, 2 the tree of the pages, then for page i (from 0)
// 3+4i its image, 4+4i the length of the image, 5+4i its contents, 6+4i the
// page.
type pdfWriter struct {
	w      *bufio.Writer
	offset int64
	// offsets of the objects, by number, 0 unused.
	offsets []int64
	pages   int
	page    int // pages begun
	// The page being received.
	width, height uint32
	image         *zlib.Writer
	imageStart    int64
	left          uint64
}

func newPDFWriter(w io.Writer, pages int) (*pdfWriter, error) {
	if pages <= 0 || pages > files.MaxPages {
		return nil, errors.New("pdf: pages out of bounds")
	}
	p := &pdfWriter{w: bufio.NewWriterSize(w, 64<<10), pages: pages, offsets: make([]int64, 3+4*pages)}
	p.write("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	p.object(1, "<< /Type /Catalog /Pages 2 0 R >>")
	return p, nil
}

func (p *pdfWriter) write(s string) {
	n, _ := p.w.WriteString(s)
	p.offset += int64(n)
}

func (p *pdfWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.offset += int64(n)
	return n, err
}

func (p *pdfWriter) object(n int, body string) {
	p.offsets[n] = p.offset
	p.write(strconv.Itoa(n) + " 0 obj\n" + body + "\nendobj\n")
}

// beginPage starts the next page, of width × height pixels already checked
// by the stream.
func (p *pdfWriter) beginPage(width, height uint32) error {
	if p.page >= p.pages || p.left != 0 {
		return errors.New("pdf: page out of order")
	}
	if err := files.CheckPage(width, height); err != nil {
		return err
	}
	p.width, p.height, p.left = width, height, files.PageBytes(width, height)
	n := 3 + 4*p.page
	p.offsets[n] = p.offset
	p.write(fmt.Sprintf("%d 0 obj\n<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length %d 0 R >>\nstream\n",
		n, width, height, n+1))
	p.imageStart = p.offset
	p.image = zlib.NewWriter(p)
	return nil
}

// pixels adds pixels of the current page; the page ends with its last one.
func (p *pdfWriter) pixels(b []byte) error {
	if p.image == nil || uint64(len(b)) > p.left {
		return errors.New("pdf: pixels beyond the page")
	}
	if _, err := p.image.Write(b); err != nil {
		return err
	}
	if p.left -= uint64(len(b)); p.left == 0 {
		return p.endPage()
	}
	return nil
}

func (p *pdfWriter) endPage() error {
	if err := p.image.Close(); err != nil {
		return err
	}
	p.image = nil
	n := 3 + 4*p.page
	length := p.offset - p.imageStart
	p.write("\nendstream\nendobj\n")
	p.object(n+1, strconv.FormatInt(length, 10))
	// The page measures its pixels at files.PageDPI, in points.
	w := float64(p.width) * 72 / files.PageDPI
	h := float64(p.height) * 72 / files.PageDPI
	contents := fmt.Sprintf("q %s 0 0 %s 0 0 cm /I Do Q", num(w), num(h))
	p.object(n+2, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(contents), contents))
	p.object(n+3, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /XObject << /I %d 0 R >> >> /Contents %d 0 R >>",
		num(w), num(h), n, n+2))
	p.page++
	return p.w.Flush()
}

func num(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

// finish ends the PDF once every page arrived.
func (p *pdfWriter) finish() error {
	if p.page != p.pages || p.left != 0 {
		return errors.New("pdf: pages missing")
	}
	kids := make([]string, p.pages)
	for i := range kids {
		kids[i] = strconv.Itoa(6+4*i) + " 0 R"
	}
	p.object(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), p.pages))
	xref := p.offset
	var b strings.Builder
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(p.offsets))
	for _, o := range p.offsets[1:] {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(p.offsets), xref)
	p.write(b.String())
	return p.w.Flush()
}
