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
		"dir path":  {BusId: "1-2", Dir: "a/b", NewDir: true, Name: "a.csr", Data: []byte("a")},
		"new dir":   {BusId: "1-2", NewDir: true, Name: "a.csr", Data: []byte("a")},
		"bus":       {BusId: "x", Name: "a.csr", Data: []byte("a")},
		"empty":     {BusId: "1-2", Name: "a.csr"},
		"too large": {BusId: "1-2", Name: "a.csr", Data: make([]byte, usbvm.MaxWrite+1)},
		"too far":   {BusId: "1-2", Name: "a.csr", Data: []byte("a"), Offset: usbvm.MaxWritten},
	} {
		if r.Offset == 0 {
			r.ChoosePartition = true
		} else {
			r.Partition, r.DiskSequence = "sdb1", 42
		}
		if _, _, err := (&Store{}).write(r, nil); err == nil || err.Error() != "invalid request" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestWriteKeepsPartition(t *testing.T) {
	for _, tc := range []string{"folder", "root", "removed", "replaced", "changed reply", "changed disk", "changed file", "changed folder", "old reply"} {
		t.Run(tc, func(t *testing.T) {
			s := &Store{Block: t.TempDir()}
			disk := filepath.Join(t.TempDir(), "1-2", "sdb")
			for _, name := range []string{"sdb1", "sdb2"} {
				if err := os.MkdirAll(filepath.Join(disk, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(disk, filepath.Join(s.Block, "sdb")); err != nil {
				t.Fatal(err)
			}
			seq := filepath.Join(disk, "diskseq")
			if err := os.WriteFile(seq, []byte("42\n"), 0600); err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			dir := "export"
			if tc == "root" {
				dir = ""
			} else if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
				t.Fatal(err)
			}
			calls := 0
			write := func(p Partition, r *usbvmv1.WriteFile, sequence uint64) (string, error) {
				if p.Name == "sdb1" && calls == 0 {
					return "", os.ErrPermission
				}
				if p.Name != "sdb2" || sequence != 42 || calls > 0 && (tc == "removed" || tc == "replaced") {
					t.Fatalf("unexpected destination %v, sequence %d", p, sequence)
				}
				calls++
				return writeIn(root, r)
			}
			send := func(r *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) {
				if calls > 0 && (r.ChoosePartition || r.Partition != "sdb2" || r.DiskSequence != 42) {
					t.Fatal("lost destination")
				}
				path, sequence, err := s.write(r, write)
				if err != nil {
					return nil, err
				}
				if calls == 1 {
					switch tc {
					case "removed":
						err = os.Remove(filepath.Join(disk, "sdb2"))
					case "replaced":
						err = os.WriteFile(seq, []byte("43\n"), 0600)
					case "old reply":
						sequence = 0
					}
					if err != nil {
						t.Fatal(err)
					}
				} else {
					switch tc {
					case "changed reply":
						path = "sdb1/export-2/a.file"
					case "changed disk":
						sequence++
					case "changed file":
						path = "sdb2/export-2/a-2.file"
					case "changed folder":
						path = "sdb2/export/a.file"
					}
				}
				return &usbvmv1.FileWritten{Path: path, DiskSequence: sequence}, nil
			}
			w, err := usbvm.NewWrite(send, func() bool { return false }, "1-2", dir)
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.Write("a.file", make([]byte, usbvm.MaxWrite+1))
			if tc != "folder" && tc != "root" {
				if err == nil {
					t.Fatal("destination change accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "sdb2"
			if dir != "" {
				want += "/export-2"
			}
			if path, err := w.Write("b.file", []byte("ok")); err != nil || path != want+"/b.file" || w.Dir() != want || calls != 3 {
				t.Fatalf("next file %q, directory %q, %d calls, %v", path, w.Dir(), calls, err)
			}
		})
	}
}

func TestWriteRequiresPartitionSelection(t *testing.T) {
	for _, r := range []*usbvmv1.WriteFile{
		{},
		{ChoosePartition: true, Offset: 1},
		{ChoosePartition: true, Dir: "export"},
		{Partition: "sdb2"},
		{DiskSequence: 42},
		{ChoosePartition: true, Partition: "sdb2", DiskSequence: 42},
	} {
		r.BusId, r.Name, r.Data = "1-2", "a.file", []byte("a")
		s := &Store{Wake: func() { t.Fatal("invalid destination reached device enumeration") }}
		if s.Write(r).Error == "" {
			t.Fatal("invalid destination accepted")
		}
	}
}
