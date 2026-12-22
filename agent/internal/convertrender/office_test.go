package convertrender

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"

	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	"github.com/osixia/atoll/contracts/files"
)

type entry struct {
	name, body string
	stored     bool
}

func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, e := range entries {
		// Stored, as an OpenDocument writes its mimetype: its sizes in its
		// local header, no data descriptor after it.
		var w io.Writer
		var err error
		if e.stored {
			w, err = z.CreateRaw(&zip.FileHeader{Name: e.name, Method: zip.Store, CRC32: crc32.ChecksumIEEE([]byte(e.body)),
				CompressedSize64: uint64(len(e.body)), UncompressedSize64: uint64(len(e.body))})
		} else {
			w, err = z.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate})
		}
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(e.body))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func odf(t *testing.T, mimetype string) []byte {
	return zipOf(t, entry{"mimetype", mimetype, true}, entry{"content.xml", "<office:document-content/>", false})
}

func ooxml(t *testing.T, contentType, part string) []byte {
	types := `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/` + part + `" ContentType="` + contentType + `"/></Types>`
	return zipOf(t, entry{"[Content_Types].xml", types, false}, entry{part, "<x/>", false})
}

// cfb is a compound file of version 3 whose root holds streams of these
// names: its header, one sector of allocation, one of directory.
func cfb(names ...string) []byte {
	b := make([]byte, 512*3)
	le := binary.LittleEndian
	copy(b, oleSignature)
	le.PutUint16(b[0x18:], 0x3e)
	le.PutUint16(b[0x1a:], 3)
	le.PutUint16(b[0x1c:], 0xfffe)
	le.PutUint16(b[0x1e:], 9)
	le.PutUint16(b[0x20:], 6)
	le.PutUint32(b[0x2c:], 1)             // one sector of allocation
	le.PutUint32(b[0x30:], 1)             // the directory in sector 1
	le.PutUint32(b[0x38:], 4096)          // mini stream cutoff
	le.PutUint32(b[0x3c:], cfbEndOfChain) // no mini allocation
	le.PutUint32(b[0x44:], cfbEndOfChain) // no more allocation sectors
	for i := 0; i < 109; i++ {
		le.PutUint32(b[0x4c+4*i:], 0xffffffff)
	}
	le.PutUint32(b[0x4c:], 0) // the allocation in sector 0
	fat := b[512:1024]
	for i := 0; i < 128; i++ {
		le.PutUint32(fat[4*i:], 0xffffffff)
	}
	le.PutUint32(fat[0:], 0xfffffffd) // sector 0: allocation
	le.PutUint32(fat[4:], cfbEndOfChain)
	dir := b[1024:]
	put := func(i int, name string, kind byte) {
		e := dir[128*i:]
		u := utf16.Encode([]rune(name))
		for j, c := range u {
			le.PutUint16(e[2*j:], c)
		}
		le.PutUint16(e[0x40:], uint16(2*len(u)+2))
		e[0x42] = kind
	}
	put(0, "Root Entry", 5)
	for i, n := range names {
		put(i+1, n, 2)
	}
	return b
}

func recognized(t *testing.T, b []byte) (Office, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "document")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return officeFormat(path)
}

// The office documents are told by their content, strictly.
func TestOfficeFormat(t *testing.T) {
	const (
		docx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
		xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
		pptx = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
	)
	for name, c := range map[string]struct {
		b    []byte
		want Office
	}{
		"odt":       {odf(t, "application/vnd.oasis.opendocument.text"), OfficeODT},
		"ods":       {odf(t, "application/vnd.oasis.opendocument.spreadsheet"), OfficeODS},
		"odp":       {odf(t, "application/vnd.oasis.opendocument.presentation"), OfficeODP},
		"docx":      {ooxml(t, docx, "word/document.xml"), OfficeDOCX},
		"xlsx":      {ooxml(t, xlsx, "xl/workbook.xml"), OfficeXLSX},
		"pptx":      {ooxml(t, pptx, "ppt/presentation.xml"), OfficePPTX},
		"doc":       {cfb("WordDocument", "1Table"), OfficeDOC},
		"xls":       {cfb("Workbook"), OfficeXLS},
		"xls of 95": {cfb("Book"), OfficeXLS},
		"ppt":       {cfb("PowerPoint Document", "Current User"), OfficePPT},
		"rtf":       {[]byte(`{\rtf1\ansi Bonjour}`), OfficeRTF},
		"ott":       {odf(t, "application/vnd.oasis.opendocument.text-template"), OfficeOTT},
		"ots":       {odf(t, "application/vnd.oasis.opendocument.spreadsheet-template"), OfficeOTS},
		"otp":       {odf(t, "application/vnd.oasis.opendocument.presentation-template"), OfficeOTP},
		"docm":      {ooxml(t, "application/vnd.ms-word.document.macroEnabled.main+xml", "word/document.xml"), OfficeDOCM},
		"xlsm":      {ooxml(t, "application/vnd.ms-excel.sheet.macroEnabled.main+xml", "xl/workbook.xml"), OfficeXLSM},
		"pptm":      {ooxml(t, "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml", "ppt/presentation.xml"), OfficePPTM},
		"dotx":      {ooxml(t, "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml", "word/document.xml"), OfficeDOTX},
		"xltx":      {ooxml(t, "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml", "xl/workbook.xml"), OfficeXLTX},
		"potx":      {ooxml(t, "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml", "ppt/presentation.xml"), OfficePOTX},
		"dotm":      {ooxml(t, "application/vnd.ms-word.template.macroEnabledTemplate.main+xml", "word/document.xml"), OfficeDOTM},
		"xltm":      {ooxml(t, "application/vnd.ms-excel.template.macroEnabled.main+xml", "xl/workbook.xml"), OfficeXLTM},
		"potm":      {ooxml(t, "application/vnd.ms-powerpoint.template.macroEnabled.main+xml", "ppt/presentation.xml"), OfficePOTM},
	} {
		if got, err := recognized(t, c.b); got != c.want || err != nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	for name, b := range map[string][]byte{
		"any zip":                 zipOf(t, entry{"photo.jpg", "x", false}, entry{"notes.txt", "y", false}),
		"odg":                     odf(t, "application/vnd.oasis.opendocument.graphics"),
		"mimetype compressed":     zipOf(t, entry{"mimetype", "application/vnd.oasis.opendocument.text", false}),
		"xlam add-in":             ooxml(t, "application/vnd.ms-excel.addin.macroEnabled.main+xml", "xl/workbook.xml"),
		"ppsx slide show":         ooxml(t, "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml", "ppt/presentation.xml"),
		"odt master":              odf(t, "application/vnd.oasis.opendocument.text-master"),
		"main part missing":       zipOf(t, entry{"[Content_Types].xml", `<Types><Override PartName="/word/document.xml" ContentType="` + docx + `"/></Types>`, false}),
		"two main parts":          zipOf(t, entry{"[Content_Types].xml", `<Types><Override PartName="/a.xml" ContentType="` + docx + `"/><Override PartName="/b.xml" ContentType="` + xlsx + `"/></Types>`, false}, entry{"a.xml", "", false}, entry{"b.xml", "", false}),
		"content types not xml":   zipOf(t, entry{"[Content_Types].xml", "<Types><Override", false}),
		"content types too large": zipOf(t, entry{"[Content_Types].xml", "<Types>" + strings.Repeat(" ", maxContentTypes) + "</Types>", false}),
		"zip header alone":        []byte("PK\x03\x04 not a zip at all"),
		"ole of no document":      cfb("__properties_version1.0", "__substg1.0_0037001F"),
		"ole encrypted":           cfb("EncryptionInfo", "EncryptedPackage"),
		"ole two documents":       cfb("WordDocument", "Workbook"),
		"ole header alone":        append(append([]byte{}, oleSignature...), make([]byte, 600)...),
		"ole cut":                 cfb("WordDocument")[:1024],
		"rtf without brace":       []byte(`\rtf1 Bonjour`),
		"text":                    []byte("Bonjour"),
	} {
		if got, err := recognized(t, b); got != notOffice || err == nil {
			t.Errorf("%s: recognized as %v", name, got)
		}
	}
	// A directory that loops on itself is refused, not followed forever.
	b := cfb("Other")
	binary.LittleEndian.PutUint32(b[512+4:], 1)
	if _, err := recognized(t, b); err == nil {
		t.Error("looping directory")
	}
}

// fakeOffice is a LibreOffice that runs script with the folder of the PDF
// in $out, the profile in $profile.
func fakeOffice(t *testing.T, script string) *OfficeTools {
	t.Helper()
	path := filepath.Join(t.TempDir(), "soffice")
	body := "#!/bin/sh\nfor a; do case \"$prev\" in --outdir) out=$a;; esac; case \"$a\" in -env:UserInstallation=file://*) profile=${a#-env:UserInstallation=file://};; esac; prev=$a; done\n" + script + "\n"
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return &OfficeTools{Program: path, Timeout: 10 * time.Second}
}

func poppler(t *testing.T, work string) Tools {
	t.Helper()
	info, err1 := exec.LookPath("pdfinfo")
	toppm, err2 := exec.LookPath("pdftoppm")
	if err1 != nil || err2 != nil {
		t.Skip("poppler-utils absent: try it in the VM")
	}
	return Tools{PDFInfo: info, PDFToPPM: toppm, Work: work, Timeout: 30 * time.Second}
}

func pdfOf(pages int) string {
	var kids strings.Builder
	var b strings.Builder
	b.WriteString("%PDF-1.1\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n")
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", i+3)
	}
	fmt.Fprintf(&b, "2 0 obj<</Type/Pages/Kids[%s]/Count %d>>endobj\n", kids.String(), pages)
	for i := range pages {
		fmt.Fprintf(&b, "%d 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 144 72]>>endobj\n", i+3)
	}
	b.WriteString("trailer<</Root 1 0 R>>\n")
	return b.String()
}

// The PDF LibreOffice makes is drawn within the same bounds as any PDF,
// with a profile that runs no macro; it and the profile go once closed.
func TestOfficeBounds(t *testing.T) {
	work := t.TempDir()
	tools := poppler(t, work)
	doc := filepath.Join(work, "document")
	_ = os.WriteFile(doc, []byte(`{\rtf1 Bonjour}`), 0o600)
	fixtures := t.TempDir()
	small, big := filepath.Join(fixtures, "small.pdf"), filepath.Join(fixtures, "big.pdf")
	_ = os.WriteFile(small, []byte(pdfOf(2)), 0o600)
	_ = os.WriteFile(big, []byte(pdfOf(files.MaxPages+1)), 0o600)
	settings := filepath.Join(fixtures, "settings")

	tools.Office = fakeOffice(t, "cp "+small+" \"$out/document.pdf\"; cp \"$profile/user/registrymodifications.xcu\" "+settings)
	d, err := Open(t.Context(), doc, tools)
	if err != nil || d.Pages() != 2 {
		t.Fatal(err)
	}
	if w, h, r, err := d.Page(t.Context(), 1); err != nil || w != 300 || h != 150 {
		t.Fatal(w, h, err)
	} else {
		r.Close()
	}
	d.Close()
	if _, err := os.Stat(filepath.Join(work, "office")); !os.IsNotExist(err) {
		t.Fatal("PDF or profile left after the document")
	}
	if b, _ := os.ReadFile(settings); !bytes.Contains(b, []byte(`"DisableMacrosExecution" oor:op="fuse"><value>true`)) {
		t.Fatalf("profile without its settings: %s", b)
	}

	for name, c := range map[string]struct {
		script string
		reason convertvmv1.Failed_Reason
	}{
		"too many pages": {"cp " + big + " \"$out/document.pdf\"", reasonTooLarge},
		"no PDF":         {"exit 0", reasonInvalid},
		"failed":         {"cp " + small + " \"$out/document.pdf\"; exit 1", reasonInvalid},
		"two files":      {"cp " + small + " \"$out/document.pdf\"; cp " + small + " \"$out/other.pdf\"", reasonInvalid},
		"a link":         {"ln -s " + small + " \"$out/document.pdf\"", reasonInvalid},
		"not a PDF":      {"echo nothing >\"$out/document.pdf\"", reasonInvalid},
	} {
		tools.Office = fakeOffice(t, c.script)
		if _, err := Open(t.Context(), doc, tools); Reason(err) != c.reason {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(work, "office")); !os.IsNotExist(err) {
			t.Errorf("%s: left after the failure", name)
		}
	}
	// Without LibreOffice, an office document is not converted.
	tools.Office = nil
	if _, err := Open(t.Context(), doc, tools); Reason(err) != reasonUnsupported {
		t.Fatal(err)
	}
}

// A LibreOffice that does not answer is stopped at the end of its time,
// with what it started.
func TestOfficeTimeout(t *testing.T) {
	work := t.TempDir()
	doc := filepath.Join(work, "document")
	_ = os.WriteFile(doc, []byte(`{\rtf1 Bonjour}`), 0o600)
	pid := filepath.Join(t.TempDir(), "pid")
	office := fakeOffice(t, "sleep 60 & echo $! >"+pid+"; wait")
	office.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, err := Open(t.Context(), doc, Tools{Work: work, Timeout: time.Second, Office: office})
	if Reason(err) != reasonInvalid || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	b, _ := os.ReadFile(pid)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if n <= 0 {
		t.Fatal("no child")
	}
	for deadline := time.Now().Add(3 * time.Second); syscall.Kill(n, 0) == nil; time.Sleep(20 * time.Millisecond) {
		// A zombie waits for its reaper; its state tells it is gone.
		if stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", n)); bytes.Contains(stat, []byte(") Z ")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the child of LibreOffice still runs")
		}
	}
}

// libreOffice is the LibreOffice of this computer, if any.
func libreOffice(t *testing.T) *OfficeTools {
	t.Helper()
	soffice, err := exec.LookPath("soffice")
	if err != nil {
		t.Skip("LibreOffice absent: try it in the VM")
	}
	real, err := filepath.EvalSymlinks(soffice)
	if err != nil {
		t.Skip(err)
	}
	program := filepath.Join(filepath.Dir(real), "oosplash")
	if _, err := os.Stat(program); err != nil {
		t.Skip("no oosplash beside soffice")
	}
	return &OfficeTools{Program: program, Timeout: 90 * time.Second}
}

// withMacroTemplate gives the template of b, an Office Open XML template,
// its main part told as a template with macros.
func withMacroTemplate(t *testing.T, b []byte) []byte {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out []entry
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(r)
		r.Close()
		if f.Name == "[Content_Types].xml" {
			s := string(body)
			for from, to := range map[string]string{
				"application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml": "application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
				"application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml":    "application/vnd.ms-excel.template.macroEnabled.main+xml",
				"application/vnd.openxmlformats-officedocument.presentationml.template.main+xml":   "application/vnd.ms-powerpoint.template.macroEnabled.main+xml",
			} {
				s = strings.ReplaceAll(s, from, to)
			}
			body = []byte(s)
		}
		out = append(out, entry{f.Name, string(body), false})
	}
	return zipOf(t, out...)
}

// flatPresentation is a presentation of one slide, in the flat XML of
// OpenDocument, which LibreOffice opens as a presentation.
const flatPresentation = `<?xml version="1.0" encoding="UTF-8"?>
<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" office:version="1.3" office:mimetype="application/vnd.oasis.opendocument.presentation">
<office:body><office:presentation><draw:page draw:name="p1"><draw:frame svg:x="2cm" svg:y="2cm" svg:width="10cm" svg:height="3cm"><draw:text-box><text:p>Bonjour</text:p></draw:text-box></draw:frame></draw:page></office:presentation></office:body></office:document>
`

// Each family made by a real LibreOffice is recognized and converted into
// pages, from end to end.
func TestOfficeWithLibreOffice(t *testing.T) {
	office := libreOffice(t)
	source := t.TempDir()
	text := filepath.Join(source, "page.txt")
	_ = os.WriteFile(text, []byte("Bonjour\n"), 0o600)
	table := filepath.Join(source, "table.csv")
	_ = os.WriteFile(table, []byte("a,b\n1,2\n"), 0o600)
	convert := func(t *testing.T, from, to string) string {
		out := t.TempDir()
		cmd := exec.Command(office.Program, "--headless", "--norestore", "-env:UserInstallation=file://"+t.TempDir(), "--convert-to", to, "--outdir", out, from)
		cmd.Env = []string{"HOME=" + t.TempDir(), "SAL_USE_VCLPLUGIN=svp", "PATH=/usr/bin"}
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", to, err, b)
		}
		m, _ := filepath.Glob(filepath.Join(out, "*"))
		if len(m) != 1 {
			t.Fatalf("%s: %v", to, m)
		}
		return m[0]
	}
	slides := filepath.Join(source, "slides.fodp")
	_ = os.WriteFile(slides, []byte(flatPresentation), 0o600)
	for _, c := range []struct {
		from, to string
		want     Office
	}{
		{text, "odt", OfficeODT}, {text, "docx", OfficeDOCX}, {text, "doc", OfficeDOC}, {text, "rtf", OfficeRTF},
		{table, "ods", OfficeODS}, {table, "xlsx", OfficeXLSX}, {table, "xls", OfficeXLS},
		{slides, "pptx", OfficePPTX}, {slides, "ppt", OfficePPT}, {slides, "odp", OfficeODP},
		{text, "docm:MS Word 2007 XML VBA", OfficeDOCM}, {table, "xlsm:Calc MS Excel 2007 VBA XML", OfficeXLSM},
		{slides, "pptm:Impress MS PowerPoint 2007 XML VBA", OfficePPTM},
		{text, "dotx:MS Word 2007 XML Template", OfficeDOTX}, {table, "xltx:Calc MS Excel 2007 XML Template", OfficeXLTX},
		{slides, "potx:Impress MS PowerPoint 2007 XML Template", OfficePOTX},
		{text, "ott:writer8_template", OfficeOTT}, {table, "ots:calc8_template", OfficeOTS}, {slides, "otp:impress8_template", OfficeOTP},
		// LibreOffice writes no template with macros: one without, its
		// main part told as with them.
		{text, "dotx:MS Word 2007 XML Template", OfficeDOTM}, {table, "xltx:Calc MS Excel 2007 XML Template", OfficeXLTM},
		{slides, "potx:Impress MS PowerPoint 2007 XML Template", OfficePOTM},
	} {
		// The name is that of the format told, and makes the folder of the
		// profile, a URL: no « # » of a name given twice.
		t.Run(strconv.Itoa(int(c.want)), func(t *testing.T) {
			path := convert(t, c.from, c.to)
			b, _ := os.ReadFile(path)
			if c.want == OfficeDOTM || c.want == OfficeXLTM || c.want == OfficePOTM {
				b = withMacroTemplate(t, b)
			}
			work := t.TempDir()
			doc := filepath.Join(work, "document")
			_ = os.WriteFile(doc, b, 0o600)
			if got, err := officeFormat(doc); got != c.want || err != nil {
				t.Fatalf("recognized as %v: %v", got, err)
			}
			tools := poppler(t, work)
			tools.Office = office
			d, err := Open(context.Background(), doc, tools)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			w, h, r, err := d.Page(context.Background(), 0)
			if err != nil || files.CheckPage(w, h) != nil {
				t.Fatal(w, h, err)
			}
			r.Close()
		})
	}
}
