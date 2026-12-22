package transfer

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/osixia/atoll/contracts/files"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

// receiveSafe receives a send made safe of one document of the pages
// given, as w, h and their pixels, and returns the PDF rebuilt.
func receiveSafe(t *testing.T, sizes [][2]uint32, pixels [][]byte) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	in := &filesv1.Incoming{SourceName: "Reçu de Internet", ItemCount: 1, FileCount: 1, TotalSize: 10, Converted: true}
	rc, _, err := (&Receiver{Dir: dir}).prepare(dir, in)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.close()
	steps := func() error {
		if err := rc.entry(&filesv1.Entry{Path: []string{"facture.pdf"}, Kind: filesv1.Entry_KIND_PAGES, Size: uint64(len(sizes))}); err != nil {
			return err
		}
		for i, s := range sizes {
			if err := rc.page(&filesv1.Page{Width: s[0], Height: s[1]}); err != nil {
				return err
			}
			for p := pixels[i]; len(p) > 0; {
				n := min(len(p), 7)
				if err := rc.data(&filesv1.Data{Chunk: p[:n]}); err != nil {
					return err
				}
				p = p[n:]
			}
		}
		return rc.done()
	}
	if err := steps(); err != nil {
		rc.abort()
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "Reçu de Internet", "facture.pdf"))
}

func checkXref(t *testing.T, pdf []byte) {
	t.Helper()
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(pdf)
	if m == nil {
		t.Fatalf("no startxref: %q", pdf[max(0, len(pdf)-80):])
	}
	at, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(pdf[at:], []byte("xref\n0 ")) {
		t.Fatal("startxref does not lead to the table")
	}
	for i, line := range regexp.MustCompile(`(\d{10}) 00000 n `).FindAllSubmatch(pdf[at:], -1) {
		off, _ := strconv.Atoi(string(line[1]))
		if !bytes.HasPrefix(pdf[off:], []byte(strconv.Itoa(i+1)+" 0 obj\n")) {
			t.Fatalf("object %d not at %d", i+1, off)
		}
	}
}

// The destination rebuilds a PDF of one image per page, of the pixels
// received only, that a reader opens and draws back to the same pixels.
func TestSafeDocumentRebuilt(t *testing.T) {
	red := bytes.Repeat([]byte{255, 0, 0}, 4*3)
	blue := bytes.Repeat([]byte{0, 0, 255}, 2*5)
	pdf, err := receiveSafe(t, [][2]uint32{{4, 3}, {2, 5}}, [][]byte{red, blue})
	if err != nil {
		t.Fatal(err)
	}
	checkXref(t, pdf)
	if bytes.Contains(pdf, []byte("/JavaScript")) || !bytes.Contains(pdf, []byte("/Count 2")) {
		t.Fatal("unexpected content")
	}
	tool, err := exec.LookPath("pdftoppm")
	if err != nil {
		t.Skip("pdftoppm absent: the PDF is not drawn back")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "a.pdf")
	if err := os.WriteFile(path, pdf, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(tool, "-f", "2", "-l", "2", "-r", strconv.Itoa(files.PageDPI), "-singlefile", path, filepath.Join(dir, "p")).CombinedOutput()
	if err != nil {
		t.Fatalf("pdftoppm: %v %s", err, out)
	}
	ppm, err := os.ReadFile(filepath.Join(dir, "p.ppm"))
	if err != nil || !bytes.HasPrefix(ppm, []byte("P6\n2 5\n255\n")) || !bytes.Equal(ppm[len("P6\n2 5\n255\n"):], blue) {
		t.Fatalf("page drawn back: %v %q", err, ppm)
	}
}

// Pixels beyond a page, a page out of bounds, a file in a send made safe,
// or pages missing at the end leave nothing.
func TestSafeHostile(t *testing.T) {
	for name, c := range map[string]struct {
		sizes  [][2]uint32
		pixels [][]byte
	}{
		"beyond":     {[][2]uint32{{1, 1}}, [][]byte{make([]byte, 4)}},
		"too wide":   {[][2]uint32{{files.MaxPageSide + 1, 1}}, [][]byte{nil}},
		"short page": {[][2]uint32{{2, 1}}, [][]byte{make([]byte, 3)}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := receiveSafe(t, c.sizes, c.pixels); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	dir := t.TempDir()
	rc, _, err := (&Receiver{Dir: dir}).prepare(dir, &filesv1.Incoming{SourceName: "Reçu de Internet", ItemCount: 1, FileCount: 1, TotalSize: 1, Converted: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.close()
	if err := rc.entry(&filesv1.Entry{Path: []string{"a.exe"}, Kind: filesv1.Entry_KIND_FILE, Size: 1}); err == nil {
		t.Fatal("a file of the source in a send made safe")
	}
}
