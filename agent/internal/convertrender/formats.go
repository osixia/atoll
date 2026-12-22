package convertrender

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf16"
)

// Office is an office document format the VM converts with LibreOffice,
// told by the content of the file, never by its name.
type Office int

const (
	notOffice Office = iota
	OfficeODT
	OfficeODS
	OfficeODP
	OfficeOTT
	OfficeOTS
	OfficeOTP
	OfficeDOCX
	OfficeXLSX
	OfficePPTX
	OfficeDOCM
	OfficeXLSM
	OfficePPTM
	OfficeDOTX
	OfficeXLTX
	OfficePOTX
	OfficeDOTM
	OfficeXLTM
	OfficePOTM
	OfficeDOC
	OfficeXLS
	OfficePPT
	OfficeRTF
)

// filter is the import filter of LibreOffice for the format: the document
// is opened by this one alone, never by what LibreOffice would detect. A
// document or a template with macros opens as any other: the profile runs
// no macro (profileSettings).
func (o Office) filter() string {
	return map[Office]string{
		OfficeODT: "writer8", OfficeODS: "calc8", OfficeODP: "impress8",
		OfficeOTT: "writer8_template", OfficeOTS: "calc8_template", OfficeOTP: "impress8_template",
		OfficeDOCX: "MS Word 2007 XML", OfficeXLSX: "Calc MS Excel 2007 XML", OfficePPTX: "Impress MS PowerPoint 2007 XML",
		OfficeDOCM: "MS Word 2007 XML VBA", OfficeXLSM: "Calc MS Excel 2007 VBA XML", OfficePPTM: "Impress MS PowerPoint 2007 XML VBA",
		OfficeDOTX: "MS Word 2007 XML Template", OfficeXLTX: "Calc MS Excel 2007 XML Template", OfficePOTX: "Impress MS PowerPoint 2007 XML Template",
		OfficeDOTM: "MS Word 2007 XML Template", OfficeXLTM: "Calc MS Excel 2007 XML Template", OfficePOTM: "Impress MS PowerPoint 2007 XML Template",
		OfficeDOC: "MS Word 97", OfficeXLS: "MS Excel 97", OfficePPT: "MS PowerPoint 97",
		OfficeRTF: "Rich Text Format",
	}[o]
}

// Signatures of the containers of the office documents.
var (
	zipSignature = []byte("PK\x03\x04")
	oleSignature = []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	rtfSignature = []byte(`{\rtf`)
)

// officeHead tells whether the first bytes are those of a container of
// office documents; the format itself is told by officeFormat.
func officeHead(head []byte) bool {
	return bytes.HasPrefix(head, zipSignature) || bytes.HasPrefix(head, oleSignature) || bytes.HasPrefix(head, rtfSignature)
}

// officeFormat tells the format of the office document of path, strictly:
// an OpenDocument whose first entry is its stored mimetype, an Office Open
// XML whose [Content_Types].xml names exactly one main part, present, of a
// document, a workbook or a presentation, or of their templates, with or
// without macros, an OLE compound file with the
// stream of a Word, Excel or PowerPoint document, or RTF. Anything else,
// any zip, is not converted.
func officeFormat(path string) (Office, error) {
	f, err := os.Open(path)
	if err != nil {
		return notOffice, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return notOffice, err
	}
	head := make([]byte, 8)
	if _, err := io.ReadFull(f, head); err != nil {
		return notOffice, fail(reasonUnsupported, "too short")
	}
	switch {
	case bytes.HasPrefix(head, rtfSignature):
		return OfficeRTF, nil
	case bytes.HasPrefix(head, zipSignature):
		if o, err := openDocument(f); err != nil || o != notOffice {
			return o, err
		}
		return officeOpenXML(f, info.Size())
	case bytes.HasPrefix(head, oleSignature):
		return compoundFile(f, info.Size())
	}
	return notOffice, fail(reasonUnsupported, "unknown format")
}

// openDocument reads the first entry of a zip: an OpenDocument starts with
// its mimetype, stored, without extra field (OpenDocument 1.3, part 2, 3.3).
func openDocument(f io.ReaderAt) (Office, error) {
	const header = 30
	h := make([]byte, header+len("mimetype")+64)
	n, _ := f.ReadAt(h, 0)
	h = h[:n]
	if len(h) < header+len("mimetype") || string(h[header:header+len("mimetype")]) != "mimetype" ||
		binary.LittleEndian.Uint16(h[26:]) != uint16(len("mimetype")) {
		return notOffice, nil
	}
	method, size, stored, extra := binary.LittleEndian.Uint16(h[8:]), binary.LittleEndian.Uint32(h[18:]), binary.LittleEndian.Uint32(h[22:]), binary.LittleEndian.Uint16(h[28:])
	if method != 0 || size != stored || extra != 0 || size > 64 || len(h) < header+len("mimetype")+int(size) {
		return notOffice, fail(reasonUnsupported, "mimetype of an OpenDocument")
	}
	body := header + len("mimetype")
	if kind, ok := openDocumentTypes[string(h[body:body+int(size)])]; ok {
		return kind, nil
	}
	return notOffice, fail(reasonUnsupported, "OpenDocument of another kind")
}

// maxContentTypes bounds [Content_Types].xml, read in memory.
const maxContentTypes = 1 << 20

// The mimetypes of the OpenDocument converted: texts, spreadsheets and
// presentations, and their templates.
var openDocumentTypes = map[string]Office{
	"application/vnd.oasis.opendocument.text":                  OfficeODT,
	"application/vnd.oasis.opendocument.spreadsheet":           OfficeODS,
	"application/vnd.oasis.opendocument.presentation":          OfficeODP,
	"application/vnd.oasis.opendocument.text-template":         OfficeOTT,
	"application/vnd.oasis.opendocument.spreadsheet-template":  OfficeOTS,
	"application/vnd.oasis.opendocument.presentation-template": OfficeOTP,
}

// The content types of the main part of the documents converted (ECMA-376,
// part 1, 11.3.10, 12.3.23, 13.3.6; [MS-OFFMACRO2]): documents, workbooks
// and presentations, with or without macros, and their templates.
var mainParts = map[string]Office{
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml":   OfficeDOCX,
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml":         OfficeXLSX,
	"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml": OfficePPTX,
	"application/vnd.ms-word.document.macroEnabled.main+xml":                             OfficeDOCM,
	"application/vnd.ms-excel.sheet.macroEnabled.main+xml":                               OfficeXLSM,
	"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml":                   OfficePPTM,
	"application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml":   OfficeDOTX,
	"application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml":      OfficeXLTX,
	"application/vnd.openxmlformats-officedocument.presentationml.template.main+xml":     OfficePOTX,
	"application/vnd.ms-word.template.macroEnabledTemplate.main+xml":                     OfficeDOTM,
	"application/vnd.ms-excel.template.macroEnabled.main+xml":                            OfficeXLTM,
	"application/vnd.ms-powerpoint.template.macroEnabled.main+xml":                       OfficePOTM,
}

func officeOpenXML(f io.ReaderAt, size int64) (Office, error) {
	z, err := zip.NewReader(f, size)
	if err != nil {
		return notOffice, fail(reasonUnsupported, "zip: %v", err)
	}
	names := make(map[string]bool, len(z.File))
	var types *zip.File
	for _, e := range z.File {
		if names[e.Name] {
			return notOffice, fail(reasonInvalid, "entry %q twice", e.Name)
		}
		names[e.Name] = true
		if e.Name == "[Content_Types].xml" {
			types = e
		}
	}
	if types == nil {
		return notOffice, fail(reasonUnsupported, "zip of no office document")
	}
	r, err := types.Open()
	if err != nil {
		return notOffice, fail(reasonInvalid, "content types: %v", err)
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, maxContentTypes+1))
	if err != nil || len(b) > maxContentTypes {
		return notOffice, fail(reasonInvalid, "content types unreadable or too large")
	}
	var doc struct {
		Overrides []struct {
			PartName    string `xml:"PartName,attr"`
			ContentType string `xml:"ContentType,attr"`
		} `xml:"Override"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		return notOffice, fail(reasonInvalid, "content types: %v", err)
	}
	found := notOffice
	for _, o := range doc.Overrides {
		kind, ok := mainParts[strings.TrimSpace(o.ContentType)]
		if !ok {
			continue
		}
		if found != notOffice {
			return notOffice, fail(reasonInvalid, "several main parts")
		}
		part, ok := strings.CutPrefix(o.PartName, "/")
		if !ok || !names[part] {
			return notOffice, fail(reasonInvalid, "main part %q missing", o.PartName)
		}
		found = kind
	}
	if found == notOffice {
		return notOffice, fail(reasonUnsupported, "Office Open XML of another kind")
	}
	return found, nil
}

// Values of the sectors of a compound file ([MS-CFB] 2.1).
const (
	cfbMaxRegular = 0xfffffffa
	cfbEndOfChain = 0xfffffffe
)

// compoundFile tells a Word, Excel or PowerPoint document of the binary
// formats by the streams of its compound file ([MS-CFB]): its directory is
// read, bounded by the size of the file; nothing else.
func compoundFile(f io.ReaderAt, size int64) (Office, error) {
	h := make([]byte, 512)
	if _, err := f.ReadAt(h, 0); err != nil {
		return notOffice, fail(reasonInvalid, "compound file header")
	}
	le := binary.LittleEndian
	major, order, shift := le.Uint16(h[0x1a:]), le.Uint16(h[0x1c:]), le.Uint16(h[0x1e:])
	if order != 0xfffe || !(major == 3 && shift == 9 || major == 4 && shift == 12) {
		return notOffice, fail(reasonInvalid, "compound file header")
	}
	sector := int64(1) << shift
	sectors := size/sector - 1
	if sectors <= 0 || sectors > cfbMaxRegular {
		return notOffice, fail(reasonInvalid, "compound file size")
	}
	read32 := func(off int64) (uint32, error) {
		var b [4]byte
		if off < 0 || off+4 > size {
			return 0, errors.New("beyond the file")
		}
		_, err := f.ReadAt(b[:], off)
		return le.Uint32(b[:]), err
	}
	at := func(s uint32) (int64, error) {
		if int64(s) >= sectors {
			return 0, errors.New("sector beyond the file")
		}
		return (int64(s) + 1) * sector, nil
	}
	// The sectors of the allocation table, from the header and the chain of
	// its own sectors, no more than the file holds.
	fatSectors := int64(le.Uint32(h[0x2c:]))
	if fatSectors == 0 || fatSectors > sectors {
		return notOffice, fail(reasonInvalid, "compound file allocation")
	}
	fat := make([]uint32, 0, fatSectors)
	for i := 0; i < 109 && int64(len(fat)) < fatSectors; i++ {
		fat = append(fat, le.Uint32(h[0x4c+4*i:]))
	}
	perSector := sector / 4
	next := le.Uint32(h[0x44:])
	for steps := int64(0); int64(len(fat)) < fatSectors; steps++ {
		off, err := at(next)
		if err != nil || steps > sectors {
			return notOffice, fail(reasonInvalid, "compound file allocation")
		}
		for i := int64(0); i < perSector-1 && int64(len(fat)) < fatSectors; i++ {
			v, err := read32(off + 4*i)
			if err != nil {
				return notOffice, fail(reasonInvalid, "compound file allocation")
			}
			fat = append(fat, v)
		}
		if next, err = read32(off + sector - 4); err != nil {
			return notOffice, fail(reasonInvalid, "compound file allocation")
		}
	}
	following := func(s uint32) (uint32, error) {
		i := int64(s) / perSector
		if i >= int64(len(fat)) {
			return 0, errors.New("sector beyond the allocation")
		}
		off, err := at(fat[i])
		if err != nil {
			return 0, err
		}
		return read32(off + 4*(int64(s)%perSector))
	}
	// The directory, its entries read for their names alone.
	streams := map[string]bool{}
	s := le.Uint32(h[0x30:])
	entry := make([]byte, 128)
	for steps := int64(0); s != cfbEndOfChain; steps++ {
		off, err := at(s)
		if err != nil || s > cfbMaxRegular || steps > sectors {
			return notOffice, fail(reasonInvalid, "compound file directory")
		}
		for e := int64(0); e < sector/128; e++ {
			if _, err := f.ReadAt(entry, off+128*e); err != nil {
				return notOffice, fail(reasonInvalid, "compound file directory")
			}
			n := int(le.Uint16(entry[0x40:]))
			if kind := entry[0x42]; (kind != 1 && kind != 2) || n < 2 || n > 64 || n%2 != 0 {
				continue
			}
			units := make([]uint16, n/2-1)
			for i := range units {
				units[i] = le.Uint16(entry[2*i:])
			}
			switch name := string(utf16.Decode(units)); name {
			case "WordDocument", "Workbook", "Book", "PowerPoint Document", "EncryptedPackage":
				streams[name] = true
			}
		}
		if s, err = following(s); err != nil {
			return notOffice, fail(reasonInvalid, "compound file directory")
		}
	}
	if streams["EncryptedPackage"] {
		return notOffice, fail(reasonInvalid, "protected by a password")
	}
	var found []Office
	if streams["WordDocument"] {
		found = append(found, OfficeDOC)
	}
	if streams["Workbook"] || streams["Book"] {
		found = append(found, OfficeXLS)
	}
	if streams["PowerPoint Document"] {
		found = append(found, OfficePPT)
	}
	switch len(found) {
	case 0:
		return notOffice, fail(reasonUnsupported, "compound file of no office document")
	case 1:
		return found[0], nil
	}
	return notOffice, fail(reasonInvalid, "compound file of several documents")
}
