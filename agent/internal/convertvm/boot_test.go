package convertvm

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"hash/crc32"
	picture "image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/convertrender"
	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
)

// TestBootImage starts the image of scripts/build-convertvm.sh under QEMU,
// without libvirt nor root, with the memory and the kernel arguments of a
// send, and gives it documents near files.MaxDocumentSize, those that hold
// the most in its memory. Each comes back whole, each answer within the wait
// of the relay (filerelay, 2 minutes).
func TestBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_CONVERTVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_CONVERTVM_TEST=1 after make dev")
	}
	dir, _ := filepath.Abs("../../../bin/convertvm")
	if d := os.Getenv("OSIXIA_ATOLL_CONVERTVM_IMAGE"); d != "" {
		dir = d
	}
	photo := photoJPEG(t, 2400, 1800, 95)
	photos := (files.MaxDocumentSize - 1<<20) / len(photo)
	for _, c := range []struct {
		name  string
		make  func() []byte
		pages int
	}{
		{"small PDF", func() []byte { return photosPDF(photo, 1) }, 1},
		{"PDF of photos", func() []byte { return photosPDF(photo, photos) }, photos},
		{"Word document of photos", func() []byte { return photosDocx(t, photo, photos) }, photos},
		{"PNG of 16 bits per channel", func() []byte { return noisePNG(t, 4000, 3900) }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := c.make()
			if len(doc) > files.MaxDocumentSize {
				t.Fatalf("document of %d bytes", len(doc))
			}
			vm := bootImage(t, &Manager{Dir: dir})
			start := time.Now()
			pages, first := vm.convert(t, doc)
			t.Logf("%d MiB, %d pages: first answer after %v, done after %v, QEMU at most %d MiB", len(doc)>>20, pages, first.Round(time.Millisecond), time.Since(start).Round(time.Millisecond), vm.peak(t))
			if pages != c.pages {
				t.Fatalf("%d pages, want %d", pages, c.pages)
			}
		})
	}
}

type bootedVM struct {
	conn    net.Conn
	pid     int
	console string
}

func bootImage(t *testing.T, m *Manager) bootedVM {
	t.Helper()
	dir := t.TempDir()
	// Short: a Unix socket path holds 108 bytes.
	run, err := os.MkdirTemp("", "convertvm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	socket, console := filepath.Join(run, "s"), filepath.Join(dir, "console.log")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	start := time.Now()
	qemu := exec.CommandContext(ctx, "qemu-system-x86_64", "-machine", "q35,accel=kvm,hpet=off", "-cpu", "host", "-smp", "1", "-m", strconv.Itoa(MemoryMiB),
		"-nodefaults", "-no-user-config", "-display", "none", "-no-reboot",
		"-kernel", m.kernel(), "-initrd", m.initramfs(), "-append", sysvm.KernelArgs, "-serial", "file:"+console,
		"-drive", "file="+m.office()+",format=raw,if=none,id=office,readonly=on", "-device", "virtio-blk-pci,drive=office",
		"-object", "rng-random,id=rng,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng",
		"-device", "virtio-serial-pci", "-chardev", "socket,id=port,path="+socket+",server=on,wait=off",
		"-device", "virtserialport,chardev=port,name="+convertrender.Port)
	if err := qemu.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qemu.Process.Kill(); _ = qemu.Wait() })
	var conn net.Conn
	for deadline := time.Now().Add(BootTime); conn == nil; time.Sleep(20 * time.Millisecond) {
		if conn, err = net.Dial("unix", socket); err != nil && time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { conn.Close() })
	vm := bootedVM{conn: conn, pid: qemu.Process.Pid, console: console}
	helloCtx, stop := context.WithTimeout(ctx, BootTime)
	defer stop()
	if err := hello(helloCtx, conn.(*net.UnixConn)); err != nil {
		t.Fatalf("%v; console:\n%s", err, vm.log())
	}
	t.Logf("ready after %v", time.Since(start).Round(time.Millisecond))
	return vm
}

func (vm bootedVM) log() string { b, _ := os.ReadFile(vm.console); return string(b) }

// peak is the most memory QEMU held, in MiB.
func (vm bootedVM) peak(t *testing.T) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", vm.pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			kb, _ := strconv.Atoi(strings.Fields(v)[0])
			return kb >> 10
		}
	}
	return 0
}

// convert gives a document and reads its pages as the relay does.
func (vm bootedVM) convert(t *testing.T, doc []byte) (pages int, first time.Duration) {
	t.Helper()
	fatal := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"; console:\n%s", append(args, vm.log())...)
	}
	send := func(m *convertvmv1.HostMessage) {
		if err := frame.Write(vm.conn, m, convertrender.MaxFrame); err != nil {
			fatal("send: %v", err)
		}
	}
	send(&convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Document{Document: &convertvmv1.Document{Size: uint64(len(doc))}}})
	for r := bytes.NewReader(doc); r.Len() > 0; {
		chunk := make([]byte, min(files.MaxChunk, r.Len()))
		_, _ = io.ReadFull(r, chunk)
		send(&convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Data{Data: &convertvmv1.Data{Chunk: chunk}}})
	}
	given := time.Now()
	read := func() *convertvmv1.VmMessage {
		_ = vm.conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		var m convertvmv1.VmMessage
		if err := frame.Read(vm.conn, &m, convertrender.MaxFrame, nil); err != nil {
			fatal("answer: %v", err)
		}
		if m.GetFailed() != nil {
			fatal("not converted after %v: %v", time.Since(given), m.GetFailed().GetReason())
		}
		return &m
	}
	count := read().GetPages()
	first = time.Since(given)
	if count == nil {
		fatal("no number of pages")
	}
	for range count.GetCount() {
		page := read().GetPage()
		if page == nil || files.CheckPage(page.GetWidth(), page.GetHeight()) != nil {
			fatal("page %v", page)
		}
		for left := files.PageBytes(page.GetWidth(), page.GetHeight()); left > 0; {
			n := uint64(len(read().GetPixels().GetChunk()))
			if n == 0 || n > left {
				fatal("pixels")
			}
			left -= n
		}
	}
	return int(count.GetCount()), first
}

// photoJPEG is an image that compresses as badly as a detailed photo.
func photoJPEG(t *testing.T, w, h, quality int) []byte {
	img := picture.NewRGBA(picture.Rect(0, 0, w, h))
	r := rand.New(rand.NewPCG(1, 2))
	for i := range img.Pix {
		img.Pix[i] = byte(r.Uint32())
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func noisePNG(t *testing.T, w, h int) []byte {
	img := picture.NewNRGBA64(picture.Rect(0, 0, w, h))
	r := rand.New(rand.NewPCG(3, 4))
	for y := range h {
		for x := range w {
			v := r.Uint64()
			img.SetNRGBA64(x, y, color.NRGBA64{R: uint16(v), G: uint16(v >> 16), B: uint16(v >> 32), A: uint16(v >> 48)})
		}
	}
	var b bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.NoCompression}).Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// photosPDF is a PDF of n landscape A4 pages, each its own copy of a photo.
func photosPDF(photo []byte, n int) []byte {
	var b bytes.Buffer
	var offsets []int
	object := func(format string, args ...any) {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n", len(offsets))
		fmt.Fprintf(&b, format, args...)
		b.WriteString("\nendobj\n")
	}
	b.WriteString("%PDF-1.4\n")
	object("<< /Type /Catalog /Pages 2 0 R >>")
	kids := ""
	for i := range n {
		kids += fmt.Sprintf("%d 0 R ", 3+3*i)
	}
	object("<< /Type /Pages /Count %d /Kids [%s] >>", n, kids)
	const draw = "q 842 0 0 595 0 0 cm /I Do Q"
	for i := range n {
		object("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Resources << /XObject << /I %d 0 R >> >> /Contents %d 0 R >>", 5+3*i, 4+3*i)
		object("<< /Length %d >>\nstream\n%s\nendstream", len(draw), draw)
		object("<< /Type /XObject /Subtype /Image /Width 2400 /Height 1800 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n%s\nendstream", len(photo), photo)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return b.Bytes()
}

// photosDocx is a Word document of n pages, each its own photo: one bit
// differs in each, so that LibreOffice keeps them all.
func photosDocx(t *testing.T, photo []byte, n int) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	add := func(name string, content []byte) {
		// Its sizes in its header: LibreOffice refuses a stored entry
		// whose sizes follow it.
		w, err := z.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(content), CompressedSize64: uint64(len(content)), UncompressedSize64: uint64(len(content))})
		if err == nil {
			_, err = w.Write(content)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	add("[Content_Types].xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="jpg" ContentType="image/jpeg"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`))
	const rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	add("_rels/.rels", []byte(`<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="`+rel+`/officeDocument" Target="word/document.xml"/></Relationships>`))
	var body, rels strings.Builder
	for i := 1; i <= n; i++ {
		own := bytes.Clone(photo)
		// In the entropy-coded data, away from its markers.
		at := len(own)/2 + 64*i
		for own[at] == 0xff || own[at-1] == 0xff || own[at]^1 == 0xff {
			at++
		}
		own[at] ^= 1
		add(fmt.Sprintf("word/media/image%d.jpg", i), own)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="%s/image" Target="media/image%d.jpg"/>`, i, rel, i)
		page := ""
		if i > 1 {
			page = "<w:pPr><w:pageBreakBefore/></w:pPr>"
		}
		fmt.Fprintf(&body, `<w:p>%s<w:r><w:drawing><wp:inline><wp:extent cx="5760000" cy="4320000"/><wp:docPr id="%d" name="p%d"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="%d" name="p%d"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId%d"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="5760000" cy="4320000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`, page, i, i, i, i, i)
	}
	add("word/_rels/document.xml.rels", []byte(`<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`+rels.String()+`</Relationships>`))
	add("word/document.xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="`+rel+`" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>`+body.String()+`<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr></w:body></w:document>`))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
