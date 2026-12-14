package usbfiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// A file is written new, never over another nor through a link: the next
// free name is taken.
func TestWriteIn(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	one := func(data string) (string, error) {
		return writeIn(dir, &usbvmv1.WriteFile{Name: "demande.csr", Data: []byte(data), Last: true})
	}
	if name, err := one("a"); err != nil || name != "demande.csr" {
		t.Fatalf("%s %v", name, err)
	}
	if err := os.Symlink(filepath.Join(outside, "x"), filepath.Join(dir, "demande-2.csr")); err != nil {
		t.Fatal(err)
	}
	if name, err := one("b"); err != nil || name != "demande-3.csr" {
		t.Fatalf("%s %v", name, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "demande.csr")); string(b) != "a" {
		t.Fatal("written over")
	}
	if _, err := os.Stat(filepath.Join(outside, "x")); err == nil {
		t.Fatal("written through a link")
	}
	for i := 4; i <= 9; i++ {
		if _, err := one("c"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := one("d"); err == nil {
		t.Fatal("a tenth file")
	}
}

// A file in parts in a new folder: hidden until its last part, which only
// the offset where it is continues; the folder is new, a name taken giving
// the next.
func TestWriteInParts(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "export"), 0o755); err != nil {
		t.Fatal(err)
	}
	first, err := writeIn(dir, &usbvmv1.WriteFile{Dir: "export", NewDir: true, Name: "fond.file", Data: []byte("abc")})
	if err != nil || first != "export-2/fond.file" {
		t.Fatalf("%s %v", first, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "export-2", "fond.file")); err == nil {
		t.Fatal("whole before its last part")
	}
	if _, err := writeIn(dir, &usbvmv1.WriteFile{Dir: "export-2", Name: "fond.file", Data: []byte("x"), Offset: 1}); err == nil {
		t.Fatal("a part at another offset")
	}
	if _, err := writeIn(dir, &usbvmv1.WriteFile{Dir: "export-2", Name: "fond.file", Data: []byte("def"), Offset: 3, Last: true}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "export-2", "fond.file")); err != nil || string(b) != "abcdef" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "export-2", ".fond.file.part")); err == nil {
		t.Fatal("hidden file left")
	}
	if _, err := writeIn(dir, &usbvmv1.WriteFile{Dir: "absent", Name: "a.file", Data: []byte("a"), Last: true}); err == nil {
		t.Fatal("in a folder never made")
	}
}

// What osixia-atoll-agent may ask: names without path, bounded parts.
func TestWriteRefused(t *testing.T) {
	for name, r := range map[string]*usbvmv1.WriteFile{
		"path":      {BusId: "1-2", Name: "../x.csr", Data: []byte("a")},
		"hidden":    {BusId: "1-2", Name: ".x.csr", Data: []byte("a")},
		"no ext":    {BusId: "1-2", Name: "demande", Data: []byte("a")},
		"dir path":  {BusId: "1-2", Dir: "a/b", Name: "a.csr", Data: []byte("a")},
		"new dir":   {BusId: "1-2", NewDir: true, Name: "a.csr", Data: []byte("a")},
		"bus":       {BusId: "x", Name: "a.csr", Data: []byte("a")},
		"empty":     {BusId: "1-2", Name: "a.csr"},
		"too large": {BusId: "1-2", Name: "a.csr", Data: make([]byte, usbvm.MaxWrite+1)},
		"too far":   {BusId: "1-2", Name: "a.csr", Data: []byte("a"), Offset: usbvm.MaxWritten},
	} {
		if _, err := (&Store{}).write(r); err == nil || err.Error() != "invalid request" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
