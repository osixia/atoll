package usbfiles

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

type testMembers struct{ f io.ReaderAt }

func (m testMembers) Member(name string) (*io.SectionReader, error) {
	return io.NewSectionReader(m.f, 2, 5), nil
}

func TestUpdateParts(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]string{"image.iso": "--first--", "other.iso": "--other--", "short.iso": "--bad", "file": "test"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	s := &Store{OpenISO: func(f io.ReaderAt) (ISOMembers, error) {
		opens++
		return testMembers{f}, nil
	}}
	k := &s.kept
	k.partition, k.busID, k.root = "part", "1-2", root
	k.timer = time.AfterFunc(time.Hour, func() {})
	k.close = func() { _ = root.Close() }
	defer s.closeKept()
	read := func(file, member string, offset uint64) *usbvmv1.FileContent {
		return s.Read(&usbvmv1.ReadFile{BusId: k.busID, Path: "part/" + file, IsoMember: member, Offset: offset, Length: 100})
	}
	const member = "uki/manifest.json"
	check := func(file, member string, offset uint64, want string) {
		t.Helper()
		got := read(file, member, offset)
		if got.Error != "" || string(got.Data) != want {
			t.Fatal(got)
		}
	}
	check("image.iso", member, 0, "first")
	check("image.iso", member, 2, "rst")
	check("image.iso", member, 5, "")
	if opens != 1 {
		t.Fatal("index reopened")
	}
	check("other.iso", member, 0, "other")
	if opens != 2 {
		t.Fatal("index retained on new file")
	}
	check("file", "", 0, "test")
	if read("short.iso", member, 0).Error == "" || k.root != nil {
		t.Fatal("truncation ignored")
	}
}
