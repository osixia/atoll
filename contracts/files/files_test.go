package files

import (
	"bytes"
	"errors"

	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

func TestCheckName(t *testing.T) {
	good := []string{
		"facture.pdf", "Factures 2026", "été à Noël.odt", "日本語.txt", ".bashrc",
		"a..b", "COM10", "console.txt", "LPT", strings.Repeat("é", 127), "emoji 🙂.png",
	}
	for _, name := range good {
		if err := CheckName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	bad := []string{
		"", ".", "..", "a/b", `a\b`, "a:b", "a*b", "a?b", `a"b`, "a<b", "a>b", "a|b",
		"a\x00b", "a\nb", "a\x7fb", "a\u0085b", "\xff",
		"facture\u202efdp.exe", "a\u2066b", "a\u200bb", "a\u200fb", "\ufeffa", "a\u2028b", "a\u00adb",
		" a", "a ", "a.", "a\u00a0",
		"CON", "con", "Nul.txt", "aux .txt", "COM1", "lpt9.doc", "COM¹", "CONIN$",
		strings.Repeat("a", 256),
	}
	for _, name := range bad {
		if err := CheckName(name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: accepted", name)
		}
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{
		"facture.pdf":          "facture.pdf",
		"Réunion: notes?.txt":  "Réunion_ notes_.txt",
		"  rapport final.  ":   "rapport final",
		"CON.txt":              "_CON.txt",
		"facture\u202efdp.exe": "facturefdp.exe",
		"..":                   "_",
		"":                     "_",
		"\xffa":                "_a",
		"a/b":                  "a_b",
	}
	for in, want := range cases {
		if got := SafeName(in); got != want {
			t.Errorf("SafeName(%q) = %q, want %q", in, got, want)
		}
	}
	long := SafeName(strings.Repeat("é", 200) + ".pdf")
	if len(long) > MaxNameBytes || !strings.HasSuffix(long, ".pdf") || CheckName(long) != nil {
		t.Errorf("long name %q (%d bytes)", long, len(long))
	}
}

func FuzzSafeName(f *testing.F) {
	for _, s := range []string{"a", "CON.", " .x", "\u202e", strings.Repeat("ü", 300) + ".abcdef", "a..."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		safe := SafeName(name)
		if err := CheckName(safe); err != nil {
			t.Fatalf("SafeName(%q) = %q: %v", name, safe, err)
		}
		if CheckName(name) == nil && safe != name {
			t.Fatalf("SafeName changed the valid %q into %q", name, safe)
		}
	})
}

func TestTotals(t *testing.T) {
	ok := Totals{Items: 1, Files: 2, Folders: 1, Size: 10}
	if err := ok.Check(DefaultMaxTotalSize); err != nil {
		t.Fatal(err)
	}
	bad := []Totals{
		{},
		{Items: 3, Files: 1, Folders: 1},
		{Items: 1, Files: MaxEntries, Folders: 1},
		{Items: 1, Files: 1, Size: DefaultMaxTotalSize + 1},
		{Items: 1, Folders: 1, Size: 1},
	}
	for _, tt := range bad {
		if err := tt.Check(DefaultMaxTotalSize); err == nil {
			t.Errorf("%+v accepted", tt)
		}
	}
	if _, err := CheckOffer(&guestagentv1.SendOffer{OfferId: 0, Name: "a", ItemCount: 1, FileCount: 1}, DefaultMaxTotalSize); err == nil {
		t.Error("offer without identifier accepted")
	}
	if _, err := CheckOffer(&guestagentv1.SendOffer{OfferId: 7, Name: "a\u202e", ItemCount: 1, FileCount: 1}, DefaultMaxTotalSize); err == nil {
		t.Error("offer with a bidirectional name accepted")
	}
	if _, err := CheckIncoming(&filesv1.Incoming{SourceName: "../Travail", ItemCount: 1, FileCount: 1}, DefaultMaxTotalSize); err == nil {
		t.Error("incoming with a path as source accepted")
	}
}

func folder(path ...string) *filesv1.Entry {
	return &filesv1.Entry{Path: path, Kind: filesv1.Entry_KIND_FOLDER}
}

func file(size uint64, path ...string) *filesv1.Entry {
	return &filesv1.Entry{Path: path, Kind: filesv1.Entry_KIND_FILE, Size: size}
}

func data(n int) *filesv1.Data { return &filesv1.Data{Chunk: bytes.Repeat([]byte{'x'}, n)} }

// step is an Entry, a Data or a Done (nil).
type step any

func run(want Totals, steps []step) error {
	s := NewStream(want)
	for _, st := range steps {
		var err error
		switch m := st.(type) {
		case *filesv1.Entry:
			_, err = s.Entry(m)
		case *filesv1.Data:
			err = s.Data(m)
		case nil:
			err = s.Done()
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func TestStream(t *testing.T) {
	want := Totals{Items: 2, Files: 2, Folders: 2, Size: 7}
	valid := []step{
		folder("Factures"), folder("Factures", "2026"), file(5, "Factures", "2026", "a.pdf"),
		data(3), data(2), file(2, "note.txt"), data(2), nil,
	}
	if err := run(want, valid); err != nil {
		t.Fatal(err)
	}
	empty := Totals{Items: 1, Files: 1}
	if err := run(empty, []step{file(0, "vide.txt"), nil}); err != nil {
		t.Fatalf("empty file: %v", err)
	}

	cases := map[string]struct {
		want  Totals
		steps []step
	}{
		"parent missing":      {want, []step{file(1, "Factures", "a.pdf")}},
		"parent is a file":    {want, []step{file(1, "a"), data(1), file(1, "a", "b")}},
		"duplicate":           {want, []step{folder("a"), folder("a")}},
		"escape":              {want, []step{folder("..")}},
		"separator":           {want, []step{folder("a/b")}},
		"empty path":          {want, []step{folder()}},
		"too deep":            {want, []step{folder(strings.Split(strings.Repeat("a/", MaxDepth)+"a", "/")...)}},
		"folder with size":    {want, []step{&filesv1.Entry{Path: []string{"a"}, Kind: filesv1.Entry_KIND_FOLDER, Size: 1}}},
		"unknown kind":        {want, []step{&filesv1.Entry{Path: []string{"a"}}}},
		"too many items":      {Totals{Items: 1, Files: 2}, []step{file(0, "a"), file(0, "b")}},
		"too many files":      {Totals{Items: 1, Files: 1, Folders: 1}, []step{folder("a"), file(0, "a", "b"), file(0, "a", "c")}},
		"too many bytes":      {Totals{Items: 1, Files: 1, Size: 1}, []step{file(2, "a")}},
		"chunk beyond file":   {want, []step{file(1, "a"), data(2)}},
		"data without file":   {want, []step{data(1)}},
		"empty chunk":         {want, []step{file(1, "a"), &filesv1.Data{}}},
		"chunk too big":       {Totals{Items: 1, Files: 1, Size: MaxChunk + 1}, []step{file(MaxChunk+1, "a"), data(MaxChunk + 1)}},
		"entry inside a file": {want, []step{file(2, "a"), data(1), file(0, "b")}},
		"done inside a file":  {want, []step{file(2, "a"), data(1), nil}},
		"done short":          {want, []step{folder("a"), nil}},
		"after done":          {Totals{Items: 1, Folders: 1}, []step{folder("a"), nil, folder("b")}},
		"done twice":          {Totals{Items: 1, Folders: 1}, []step{folder("a"), nil, nil}},
	}
	for name, c := range cases {
		if err := run(c.want, c.steps); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStreamPathBytes(t *testing.T) {
	name := strings.Repeat("a", 200)
	path := make([]string, 21) // 4200 bytes
	for i := range path {
		path[i] = name
	}
	if err := run(Totals{Items: 1, Folders: 1}, []step{folder(path...)}); err == nil {
		t.Fatal("path over MaxPathBytes accepted")
	}
	// Many distinct long paths go over the total kept in memory.
	s := NewStream(Totals{Items: MaxEntries, Folders: MaxEntries})
	var err error
	for i := 0; err == nil && i < MaxEntries; i++ {
		_, err = s.Entry(folder(strings.Repeat("b", 250) + strings.Repeat("c", i%5) + string(rune('A'+i%26)) + itoa(i)))
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("total path bytes not bounded: %v", err)
	}
}

func itoa(i int) string {
	var b []byte
	for {
		b = append([]byte{byte('0' + i%10)}, b...)
		if i /= 10; i == 0 {
			return string(b)
		}
	}
}

func TestFrameFitsLargestMessages(t *testing.T) {
	var b bytes.Buffer
	chunk := &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Data{Data: data(MaxChunk)}}
	if err := frame.Write(&b, chunk, MaxFrame); err != nil {
		t.Fatalf("full chunk: %v", err)
	}
	path := make([]string, 16)
	for i := range path {
		path[i] = strings.Repeat("é", 128) // 256 bytes each: 4096 in all
	}
	path[0] = path[0][:254]
	entry := &filesv1.HostMessage{Message: &filesv1.HostMessage_Entry{Entry: file(MaxTotalSize, path...)}}
	if err := frame.Write(&b, entry, MaxFrame); err != nil {
		t.Fatalf("longest entry: %v", err)
	}
}

// FuzzStream decodes frames as guest messages and feeds them to a stream: it
// must never panic, and a stream it lets through matches its totals.
func FuzzStream(f *testing.F) {
	var b bytes.Buffer
	for _, m := range []*filesv1.GuestMessage{
		{Message: &filesv1.GuestMessage_Entry{Entry: folder("a")}},
		{Message: &filesv1.GuestMessage_Entry{Entry: file(3, "a", "b")}},
		{Message: &filesv1.GuestMessage_Data{Data: data(3)}},
		{Message: &filesv1.GuestMessage_Done{Done: &filesv1.Done{}}},
	} {
		_ = frame.Write(&b, m, MaxFrame)
	}
	f.Add(b.Bytes())
	f.Add([]byte{0, 0, 0, 2, 0x22, 0})
	f.Fuzz(func(t *testing.T, input []byte) {
		want := Totals{Items: 1, Files: 1, Folders: 1, Size: 3}
		s := NewStream(want)
		r := bytes.NewReader(input)
		for {
			var m filesv1.GuestMessage
			if err := frame.Read(r, &m, MaxFrame, nil); err != nil {
				return
			}
			var err error
			switch {
			case m.GetEntry() != nil:
				_, err = s.Entry(m.GetEntry())
			case m.GetData() != nil:
				err = s.Data(m.GetData())
			case m.GetDone() != nil:
				if err = s.Done(); err == nil && s.Sent() != want {
					t.Fatalf("done with %+v", s.Sent())
				}
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("unclassified error: %v", err)
			}
		}
	})
}

func TestStreamStaysClosedAfterError(t *testing.T) {
	s := NewStream(Totals{Items: 1, Folders: 1})
	if _, err := s.Entry(folder("..")); err == nil {
		t.Fatal("accepted")
	}
	if _, err := s.Entry(folder("a")); err == nil {
		t.Fatal("entry accepted after an error")
	}
	if err := s.Done(); err == nil {
		t.Fatal("done accepted after an error")
	}
}

// A send made safe carries only pages within the bounds of the contract,
// each exactly its pixels; files counted in the announce may be left out.
func TestConvertedStream(t *testing.T) {
	want := Totals{Items: 2, Files: 2, Folders: 1, Size: 10}
	folder := &filesv1.Entry{Path: []string{"F"}, Kind: filesv1.Entry_KIND_FOLDER}
	doc := func(pages uint64) *filesv1.Entry {
		return &filesv1.Entry{Path: []string{"F", "a.pdf"}, Kind: filesv1.Entry_KIND_PAGES, Size: pages}
	}
	s := NewConvertedStream(want)
	if _, err := s.Entry(folder); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Entry(doc(2)); err != nil {
		t.Fatal(err)
	}
	if err := s.NextPage(&filesv1.Page{Width: 2, Height: 1}); err != nil {
		t.Fatal(err)
	}
	if p, n := s.Page(); p != 1 || n != 2 {
		t.Fatalf("page %d of %d", p, n)
	}
	if err := s.Data(&filesv1.Data{Chunk: make([]byte, 6)}); err != nil || s.FileDone() {
		t.Fatalf("pixels: %v, done %v", err, s.FileDone())
	}
	if err := s.NextPage(&filesv1.Page{Width: 1, Height: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Data(&filesv1.Data{Chunk: make([]byte, 3)}); err != nil || !s.FileDone() {
		t.Fatalf("pixels: %v, done %v", err, s.FileDone())
	}
	// One of the two files left out: the end is still conform.
	if err := s.Done(); err != nil {
		t.Fatal(err)
	}

	refused := map[string]func(*Stream) error{
		"file": func(s *Stream) error {
			_, err := s.Entry(&filesv1.Entry{Path: []string{"a"}, Kind: filesv1.Entry_KIND_FILE, Size: 1})
			return err
		},
		"no page": func(s *Stream) error {
			_, err := s.Entry(&filesv1.Entry{Path: []string{"a.pdf"}, Kind: filesv1.Entry_KIND_PAGES})
			return err
		},
		"too many": func(s *Stream) error {
			_, err := s.Entry(&filesv1.Entry{Path: []string{"a.pdf"}, Kind: filesv1.Entry_KIND_PAGES, Size: MaxPages + 1})
			return err
		},
		"page alone": func(s *Stream) error { return s.NextPage(&filesv1.Page{Width: 1, Height: 1}) },
		"wide": func(s *Stream) error {
			s.Entry(doc(1))
			return s.NextPage(&filesv1.Page{Width: MaxPageSide + 1, Height: 1})
		},
		"empty":  func(s *Stream) error { s.Entry(doc(1)); return s.NextPage(&filesv1.Page{Width: 0, Height: 1}) },
		"pixels": func(s *Stream) error { s.Entry(doc(1)); return s.NextPage(&filesv1.Page{Width: 6000, Height: 6000}) },
		"beyond": func(s *Stream) error {
			s.Entry(doc(1))
			s.NextPage(&filesv1.Page{Width: 1, Height: 1})
			return s.Data(&filesv1.Data{Chunk: make([]byte, 4)})
		},
		"page too soon": func(s *Stream) error {
			s.Entry(doc(2))
			s.NextPage(&filesv1.Page{Width: 1, Height: 1})
			return s.NextPage(&filesv1.Page{Width: 1, Height: 1})
		},
		"cut": func(s *Stream) error {
			s.Entry(doc(2))
			s.NextPage(&filesv1.Page{Width: 1, Height: 1})
			s.Data(&filesv1.Data{Chunk: make([]byte, 3)})
			return s.Done()
		},
		"entry in a document": func(s *Stream) error {
			s.Entry(doc(1))
			_, err := s.Entry(&filesv1.Entry{Path: []string{"b.pdf"}, Kind: filesv1.Entry_KIND_PAGES, Size: 1})
			return err
		},
		"send too large": func(s *Stream) error {
			s.Entry(doc(1))
			s.got.Size = MaxConvertedSize - 2
			return s.NextPage(&filesv1.Page{Width: 1, Height: 1})
		},
	}
	for name, step := range refused {
		s := NewConvertedStream(Totals{Items: 2, Files: 2, Folders: 1, Size: 10})
		if _, err := s.Entry(folder); name != "file" && name != "no page" && name != "too many" && err != nil {
			t.Fatal(err)
		}
		if err := step(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Pages outside a send made safe are refused.
	if _, err := NewStream(want).Entry(&filesv1.Entry{Path: []string{"a.pdf"}, Kind: filesv1.Entry_KIND_PAGES, Size: 1}); err == nil {
		t.Error("pages in an ordinary send")
	}
}

func TestConvertedName(t *testing.T) {
	for in, want := range map[string]string{"facture.docx": "facture.pdf", "a.pdf": "a.pdf", "photo": "photo.pdf", ".bashrc": ".bashrc.pdf", strings.Repeat("é", 200) + ".png": strings.Repeat("é", 125) + ".pdf"} {
		if got := ConvertedName(in); got != want || CheckName(got) != nil {
			t.Errorf("%q: %q", in, got)
		}
	}
}
