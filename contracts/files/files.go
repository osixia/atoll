// Package files checks what travels in a send between islets
// (ARCHITECTURE.md 11.7): the offer on the guest agent channel, then the entries on
// the files port.
//
// Both ends of a send are untrusted guests. The relay of the host and the
// receiving guest run the same checks, so that a name, a path or a stream that
// one of them refuses never reaches a disk.
package files

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

const (
	// ProtocolVersion is the version of osixia.atoll.files.v1 spoken here.
	ProtocolVersion = 1

	// MaxChunk bounds the chunk of a Data message.
	MaxChunk = 64 << 10
	// MaxFrame bounds a frame of the files port in both directions: a full
	// chunk or the longest Entry, with their encoding.
	MaxFrame = MaxChunk + 1024

	// MaxNameBytes bounds a name, in bytes of UTF-8.
	MaxNameBytes = 255
	// MaxDepth bounds the number of names in a path.
	MaxDepth = 32
	// MaxPathBytes bounds the names of a path together.
	MaxPathBytes = 4096
	// MaxEntries bounds the folders and files of a send.
	MaxEntries = 10000
	// MaxTotalPathBytes bounds the paths of a send together, which the
	// receiver keeps in memory to refuse duplicates.
	MaxTotalPathBytes = 4 << 20
	// MaxTotalSize is the ceiling of the contract; the policy sets a lower
	// limit, DefaultMaxTotalSize when it says nothing.
	MaxTotalSize        = 64 << 30
	DefaultMaxTotalSize = 4 << 30
)

// Bounds of a send made safe (ARCHITECTURE.md 11.7, « Rendre sûr »), on the
// model of Qubes OS and Dangerzone: the conversion VM sends only pixels,
// which the relay and the destination check the same way.
const (
	// MaxDocumentSize bounds a document given to the conversion VM, which
	// keeps it in its memory.
	MaxDocumentSize = 128 << 20
	// MaxPages bounds the pages of a document.
	MaxPages = 1000
	// MaxPageSide bounds the width and the height of a page, in pixels, as
	// Qubes OS and Dangerzone do.
	MaxPageSide = 10000
	// MaxPagePixels bounds the pixels of a page: 25 million, an A4 page at
	// 600 dpi, 75 MB of pixels.
	MaxPagePixels = 25_000_000
	// MaxConvertedSize bounds the pixels of a whole send.
	MaxConvertedSize = 16 << 30
	// PageDPI is the resolution the pages are drawn at, and the one the
	// destination gives them back in the PDF.
	PageDPI = 150
)

// CheckPage bounds the size of a page.
func CheckPage(width, height uint32) error {
	switch {
	case width == 0 || height == 0 || width > MaxPageSide || height > MaxPageSide:
		return invalid("page of %d × %d pixels", width, height)
	case uint64(width)*uint64(height) > MaxPagePixels:
		return invalid("page of %d pixels", uint64(width)*uint64(height))
	}
	return nil
}

// PageBytes is the size of the pixels of a page already checked.
func PageBytes(width, height uint32) uint64 { return uint64(width) * uint64(height) * 3 }

// ConvertedName is the name a document made safe is stored under: its own,
// its extension replaced by .pdf, kept acceptable to CheckName.
func ConvertedName(name string) string {
	base := name
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		base = name[:i]
	}
	base = strings.TrimRightFunc(truncate(base, MaxNameBytes-len(".pdf")), func(r rune) bool { return r == '.' || unicode.IsSpace(r) })
	if base == "" {
		base = "document"
	}
	return base + ".pdf"
}

// ErrInvalid wraps every refusal of this package.
var ErrInvalid = errors.New("invalid send")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// CheckName accepts a name that every supported guest can store as is and
// that the bar can show without misleading: valid UTF-8, at most
// MaxNameBytes, no separator, no control, format or bidirectional character,
// none of the characters or device names Windows refuses, no space at either
// end and no dot at the end.
func CheckName(name string) error {
	switch {
	case name == "":
		return invalid("empty name")
	case len(name) > MaxNameBytes:
		return invalid("name of %d bytes", len(name))
	case !utf8.ValidString(name):
		return invalid("name not UTF-8")
	case name == "." || name == "..":
		return invalid("name %q", name)
	}
	for _, r := range name {
		if !allowed(r) {
			return invalid("character %U in a name", r)
		}
	}
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	if unicode.IsSpace(first) || unicode.IsSpace(last) || last == '.' {
		return invalid("name %q starts or ends badly", name)
	}
	if reservedOnWindows(name) {
		return invalid("name %q reserved by Windows", name)
	}
	return nil
}

// allowed refuses separators, the characters Windows forbids in a name, and
// the characters that do not show or change how the rest shows: controls,
// formats (bidirectional marks, zero widths), line and paragraph separators.
func allowed(r rune) bool {
	switch {
	case r == utf8.RuneError:
		return false
	case strings.ContainsRune(`/\<>:"|?*`, r):
		return false
	case unicode.Is(unicode.Cc, r), unicode.Is(unicode.Cf, r),
		unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
		return false
	}
	return true
}

// reservedOnWindows reports the device names of Windows, with or without an
// extension, whatever their case: CON, PRN, AUX, NUL, COM0 to COM9 and LPT0 to
// LPT9 (with the superscript digits too), CONIN$ and CONOUT$.
func reservedOnWindows(name string) bool {
	base, _, _ := strings.Cut(name, ".")
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(base) > 3 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		switch base[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return true
		}
	}
	return false
}

// SafeName turns a local name into one that CheckName accepts, for the
// sending guest: characters refused are dropped or replaced by "_", spaces
// and final dots trimmed, a device name of Windows prefixed by "_", a long
// name shortened keeping its extension. It never fails; the host still checks
// what it receives.
func SafeName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(name, "_") {
		switch {
		case r == utf8.RuneError || strings.ContainsRune(`/\<>:"|?*`, r):
			b.WriteRune('_')
		case allowed(r):
			b.WriteRune(r)
		}
	}
	s := strings.TrimLeftFunc(b.String(), unicode.IsSpace)
	s = strings.TrimRightFunc(s, func(r rune) bool { return r == '.' || unicode.IsSpace(r) })
	if reservedOnWindows(s) {
		s = "_" + s
	}
	if len(s) > MaxNameBytes {
		ext := ""
		if i := strings.LastIndexByte(s, '.'); i > 0 && len(s)-i <= 32 {
			ext = s[i:]
		}
		s = truncate(s[:len(s)-len(ext)], MaxNameBytes-len(ext))
		s = strings.TrimRightFunc(s, func(r rune) bool { return r == '.' || unicode.IsSpace(r) }) + ext
	}
	if s == "" || s == "." || s == ".." {
		return "_"
	}
	return s
}

// truncate cuts s to at most n bytes on a character boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Totals are what an offer announces and a stream must match exactly.
type Totals struct {
	Items, Files, Folders uint32
	Size                  uint64
}

// Check bounds totals; max is the limit of the policy, at most MaxTotalSize.
func (t Totals) Check(max uint64) error {
	entries := uint64(t.Files) + uint64(t.Folders)
	switch {
	case t.Items == 0:
		return invalid("nothing to send")
	case uint64(t.Items) > entries:
		return invalid("%d items for %d entries", t.Items, entries)
	case entries > MaxEntries:
		return invalid("%d entries", entries)
	case t.Size > max || t.Size > MaxTotalSize:
		return invalid("%d bytes", t.Size)
	case t.Files == 0 && t.Size != 0:
		return invalid("%d bytes without a file", t.Size)
	}
	return nil
}

// CheckOffer checks an offer of the guest agent channel and returns its totals.
func CheckOffer(o *guestagentv1.SendOffer, max uint64) (Totals, error) {
	if o.GetOfferId() == 0 {
		return Totals{}, invalid("offer without identifier")
	}
	if err := CheckName(o.GetName()); err != nil {
		return Totals{}, err
	}
	t := Totals{Items: o.GetItemCount(), Files: o.GetFileCount(), Folders: o.GetFolderCount(), Size: o.GetTotalSize()}
	return t, t.Check(max)
}

// CheckIncoming checks the announce the destination receives and returns its
// totals.
func CheckIncoming(in *filesv1.Incoming, max uint64) (Totals, error) {
	if err := CheckName(in.GetSourceName()); err != nil {
		return Totals{}, err
	}
	t := Totals{Items: in.GetItemCount(), Files: in.GetFileCount(), Folders: in.GetFolderCount(), Size: in.GetTotalSize()}
	return t, t.Check(max)
}

// NewConvertedStream follows a send made safe, announced with want, already
// checked: entries of kind KIND_PAGES instead of files, each followed by its
// pages; the files and items announced are bounds, a document that could
// not be converted being left out, and want.Size, that of the originals, is
// not that of the pixels, bounded by MaxConvertedSize.
func NewConvertedStream(want Totals) *Stream {
	return &Stream{want: want, seen: make(map[string]bool), converted: true}
}

// Stream follows the entries of a send and refuses the first one out of the
// contract: a bad name or path, a parent not sent before as a folder, a path
// sent twice, a chunk beyond its file, more than announced, or a Done before
// everything was sent. Once refused or done, it refuses everything.
type Stream struct {
	want, got Totals
	seen      map[string]bool // path → is a folder
	pathBytes int
	remaining uint64 // bytes still due for the current file or page
	closed    bool
	// converted: a send made safe (NewConvertedStream); pages are those
	// still due for the current document, page the one being received.
	converted   bool
	pages, page uint64
}

// Page returns the page being received in the current document, from 1, and
// how many it has; zero outside a document made safe.
func (s *Stream) Page() (page, pages uint64) {
	if !s.converted || s.page == 0 {
		return 0, 0
	}
	return s.page, s.page + s.pages
}

// NewStream follows a send announced with want, already checked.
func NewStream(want Totals) *Stream {
	return &Stream{want: want, seen: make(map[string]bool)}
}

// Sent returns what the stream carried so far, for the progress.
func (s *Stream) Sent() Totals { return s.got }

// Entry checks the start of a folder or a file and returns its path.
func (s *Stream) Entry(e *filesv1.Entry) ([]string, error) {
	if err := s.entry(e); err != nil {
		s.closed = true
		return nil, err
	}
	return e.GetPath(), nil
}

func (s *Stream) entry(e *filesv1.Entry) error {
	if s.closed {
		return invalid("entry after the end")
	}
	if s.remaining != 0 || s.pages != 0 {
		return invalid("entry before the end of a file")
	}
	s.page = 0
	path := e.GetPath()
	if len(path) == 0 || len(path) > MaxDepth {
		return invalid("path of %d names", len(path))
	}
	n := 0
	for _, name := range path {
		if err := CheckName(name); err != nil {
			return err
		}
		n += len(name)
	}
	if n > MaxPathBytes {
		return invalid("path of %d bytes", n)
	}
	if s.pathBytes += n; s.pathBytes > MaxTotalPathBytes {
		return invalid("paths of %d bytes", s.pathBytes)
	}
	key := strings.Join(path, "/")
	if _, dup := s.seen[key]; dup {
		return invalid("path sent twice")
	}
	if len(path) > 1 {
		if folder := s.seen[strings.Join(path[:len(path)-1], "/")]; !folder {
			return invalid("parent not sent as a folder")
		}
	} else if s.got.Items++; s.got.Items > s.want.Items {
		return invalid("more items than announced")
	}
	switch e.GetKind() {
	case filesv1.Entry_KIND_FOLDER:
		if e.GetSize() != 0 {
			return invalid("folder with a size")
		}
		if s.got.Folders++; s.got.Folders > s.want.Folders {
			return invalid("more folders than announced")
		}
		s.seen[key] = true
	case filesv1.Entry_KIND_PAGES:
		if !s.converted {
			return invalid("pages outside a send made safe")
		}
		if s.got.Files++; s.got.Files > s.want.Files {
			return invalid("more files than announced")
		}
		if e.GetSize() == 0 || e.GetSize() > MaxPages {
			return invalid("document of %d pages", e.GetSize())
		}
		s.seen[key] = false
		s.pages = e.GetSize()
	case filesv1.Entry_KIND_FILE:
		if s.converted {
			return invalid("file in a send made safe")
		}
		if s.got.Files++; s.got.Files > s.want.Files {
			return invalid("more files than announced")
		}
		if e.GetSize() > s.want.Size-s.got.Size {
			return invalid("more bytes than announced")
		}
		s.seen[key] = false
		s.remaining = e.GetSize()
	default:
		return invalid("entry of kind %v", e.GetKind())
	}
	return nil
}

// NextPage checks the start of the next page of the current document made
// safe; its pixels follow (Data).
func (s *Stream) NextPage(p *filesv1.Page) error {
	err := s.nextPage(p.GetWidth(), p.GetHeight())
	if err != nil {
		s.closed = true
	}
	return err
}

func (s *Stream) nextPage(width, height uint32) error {
	switch {
	case s.closed:
		return invalid("page after the end")
	case !s.converted || s.pages == 0:
		return invalid("page outside a document")
	case s.remaining != 0:
		return invalid("page before the end of the one before")
	}
	if err := CheckPage(width, height); err != nil {
		return err
	}
	n := PageBytes(width, height)
	if n > MaxConvertedSize-s.got.Size {
		return invalid("more pixels than a send made safe carries")
	}
	s.pages--
	s.page++
	s.remaining = n
	return nil
}

// Data checks a chunk of the current file, or of the current page.
func (s *Stream) Data(d *filesv1.Data) error {
	n := uint64(len(d.GetChunk()))
	switch {
	case s.closed:
		s.closed = true
		return invalid("data after the end")
	case n == 0 || n > MaxChunk:
		s.closed = true
		return invalid("chunk of %d bytes", n)
	case n > s.remaining:
		s.closed = true
		return invalid("chunk beyond its file")
	}
	s.remaining -= n
	s.got.Size += n
	return nil
}

// Done checks that everything announced was sent; the stream is then closed.
func (s *Stream) Done() error {
	closed := s.closed
	s.closed = true
	switch {
	case closed:
		return invalid("end after the end")
	case s.remaining != 0 || s.pages != 0:
		return invalid("end before the end of a file")
	case s.converted && (s.got.Items > s.want.Items || s.got.Files > s.want.Files || s.got.Folders != s.want.Folders):
		return invalid("sent %+v, announced %+v", s.got, s.want)
	case !s.converted && s.got != s.want:
		return invalid("sent %+v, announced %+v", s.got, s.want)
	}
	return nil
}

// FileDone tells whether the current file, or the current document made
// safe, has received all its bytes, or all its pages.
func (s *Stream) FileDone() bool { return s.remaining == 0 && s.pages == 0 }
