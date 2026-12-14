package builder

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSlugs(t *testing.T) {
	for name, want := range map[string]string{
		"Travail":                "travail",
		"Mon Îlot 2":             "mon-ilot-2",
		"Été à Noël":             "ete-a-noel",
		"Œuvres de Gaëlle":       "oeuvres-de-gaelle",
		"../../etc":              "etc",
		"日本語":                    "ilot",
		"  a--b  ":               "a-b",
		strings.Repeat("x", 100): strings.Repeat("x", 40),
	} {
		if got := slugOf(name); got != want || !slugPattern.MatchString(got) {
			t.Errorf("%q: %q", name, got)
		}
	}
}

func TestSlugsCannotLeaveTheFolder(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	for _, slug := range []string{"..", "../x", "a/b", "", ".hidden", "A"} {
		if _, err := s.Get(slug); !errors.Is(err, ErrUnknown) {
			t.Errorf("%q: %v", slug, err)
		}
		if err := s.Delete(slug); !errors.Is(err, ErrUnknown) {
			t.Errorf("delete %q: %v", slug, err)
		}
	}
}

func TestEscapeOption(t *testing.T) {
	if got := escapeOption("/a,b,,c"); got != "/a,,b,,,,c" {
		t.Fatal(got)
	}
}

func TestArguments(t *testing.T) {
	linux := Project{Name: "Essai", System: "linux", MemoryMiB: 4096, CPUs: 4, Install: "/i.iso"}
	args := strings.Join(arguments(linux, "/d,x", "/r", []string{"/i,1.iso", "/t.iso"}, "", "", false), " ")
	for _, want := range []string{"file=/d,,x/disk.qcow2", "file=/i,,1.iso", "bootindex=10", "gtk,show-menubar=off,window-close=off", "format=qcow2", "vmx=off,svm=off", "resourcecontrol=deny", "-vga virtio", "-nic user"} {
		if !strings.Contains(args, want) {
			t.Errorf("no %q in %s", want, args)
		}
	}
	for _, not := range []string{"virtfs", "9p", "clipboard", "tpm-crb", "hostfwd"} {
		if strings.Contains(args, not) {
			t.Errorf("%q in %s", not, args)
		}
	}
	windows := Project{Name: "W", System: "windows", MemoryMiB: 6144, CPUs: 4}
	args = strings.Join(arguments(windows, "/d", "/r", nil, "/f.iso", "/r/tpm.sock", true), " ")
	for _, want := range []string{"tpm-crb", "property=secure,value=on", "-vga qxl", "hv_relaxed", "-display none", "base=localtime", "file=/f.iso", windowsCode} {
		if !strings.Contains(args, want) {
			t.Errorf("no %q in %s", want, args)
		}
	}
	// Being built, without its TPM: no Secure Boot either.
	args = strings.Join(arguments(windows, "/d", "/r", nil, "", "", true), " ")
	if strings.Contains(args, "tpm-crb") || strings.Contains(args, "property=secure") || strings.Contains(args, windowsCode) || !strings.Contains(args, linuxCode) || !strings.Contains(args, "-vga qxl") {
		t.Errorf("Windows being built: %s", args)
	}
}

// A disk as GPT lays it out, whose second partition may be BitLocker.
func fakeDisk(mark string) func(lba, count int64) ([]byte, error) {
	sectors := map[int64][]byte{}
	header := make([]byte, sector)
	copy(header, "EFI PART")
	binary.LittleEndian.PutUint64(header[72:], 2)
	binary.LittleEndian.PutUint32(header[80:], 128)
	binary.LittleEndian.PutUint32(header[84:], 128)
	sectors[1] = header
	table := make([]byte, 128*128)
	binary.LittleEndian.PutUint64(table[32:], 2048)
	binary.LittleEndian.PutUint64(table[128+32:], 4096)
	sectors[2] = table
	boot := make([]byte, sector)
	copy(boot[3:], "NTFS    ")
	sectors[2048] = boot
	second := make([]byte, sector)
	copy(second[3:], mark)
	sectors[4096] = second
	return func(lba, _ int64) ([]byte, error) { return sectors[lba], nil }
}

func TestBitLockerIn(t *testing.T) {
	if found, err := bitLockerIn(fakeDisk("-FVE-FS-")); err != nil || !found {
		t.Fatalf("%v, %v", found, err)
	}
	if found, err := bitLockerIn(fakeDisk("NTFS    ")); err != nil || found {
		t.Fatalf("%v, %v", found, err)
	}
	// Whatever is not a GPT is left alone, its sizes bounded.
	blank := func(int64, int64) ([]byte, error) { return make([]byte, sector), nil }
	if found, err := bitLockerIn(blank); err != nil || found {
		t.Fatalf("%v, %v", found, err)
	}
	huge := func(lba, _ int64) ([]byte, error) {
		header := make([]byte, sector)
		copy(header, "EFI PART")
		binary.LittleEndian.PutUint64(header[72:], 2)
		binary.LittleEndian.PutUint32(header[80:], 1<<30)
		binary.LittleEndian.PutUint32(header[84:], 1<<30)
		return header, nil
	}
	if found, err := bitLockerIn(huge); err != nil || found {
		t.Fatalf("%v, %v", found, err)
	}
}

func TestNewRefusals(t *testing.T) {
	if _, err := Check(); err != nil {
		t.Skip(err)
	}
	s := &Store{Dir: t.TempDir()}
	iso := filepath.Join(t.TempDir(), "i.iso")
	if err := os.WriteFile(iso, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]Options{
		"no name":      {System: "linux", Install: iso},
		"long name":    {Name: strings.Repeat("x", 65), System: "linux", Install: iso},
		"line break":   {Name: "a\nb", System: "linux", Install: iso},
		"other system": {Name: "x", System: "plan9", Install: iso},
		"no medium":    {Name: "x", System: "linux"},
		"folder":       {Name: "x", System: "linux", Install: filepath.Dir(iso)},
		"absent":       {Name: "x", System: "linux", Install: iso + ".no"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.New(context.Background(), o); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if entries, _ := os.ReadDir(s.Dir); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

func TestLock(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock(dir); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	unlock()
	again, err := lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	again()
}

func TestPackRefusals(t *testing.T) {
	if _, err := Check(); err != nil {
		t.Skip(err)
	}
	// From a disk: an installation asks for more room than a test may have.
	from := filepath.Join(t.TempDir(), "d.qcow2")
	if out, err := exec.Command(qemuImg, "create", "-q", "-f", "qcow2", from, "1G").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	s := &Store{Dir: t.TempDir()}
	p, err := s.New(context.Background(), Options{Name: "Essai", System: "linux", Disk: from})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "x.atoll")
	if err := s.Pack(context.Background(), p.Slug, PackOptions{Out: out}, nil); !errors.Is(err, ErrNoGuestAgent) {
		t.Fatalf("got %v", err)
	}
	if err := s.Pack(context.Background(), p.Slug, PackOptions{Out: out + ".tar", WithoutGuestAgent: true}, nil); err == nil {
		t.Fatal("other extension accepted")
	}
	if err := s.Pack(context.Background(), p.Slug, PackOptions{Out: out, WithoutGuestAgent: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Pack(context.Background(), p.Slug, PackOptions{Out: out + "2.atoll", WithoutGuestAgent: true, Publisher: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Dir(out)); err != nil || len(entries) != 2 {
		t.Fatalf("%v, %v", entries, err)
	}
	if err := s.Delete(p.Slug); err != nil {
		t.Fatal(err)
	}
	if projects, err := s.List(); err != nil || len(projects) != 0 {
		t.Fatalf("%v, %v", projects, err)
	}
}

func TestFreeBytes(t *testing.T) {
	dir := t.TempDir()
	free, ok := freeBytes(filepath.Join(dir, "pas", "encore"))
	if !ok || free == 0 {
		t.Fatalf("%d %v", free, ok)
	}
	if got := gigabytes(12_345_000_000); got != "12,3 Go" {
		t.Error(got)
	}
	if full(dir) {
		t.Error("full with room")
	}
}

// The portal image held by another QEMU, as QEMU says it; a word that only
// holds "lock", such as "block" or "clock", is not.
func TestImageLocked(t *testing.T) {
	for _, text := range []string{
		`qemu-system-x86_64: -drive file=system.qcow2,if=virtio: Failed to get "write" lock` + "\nIs another process using the image [portal.qcow2]?\n",
		`qemu-system-x86_64: -drive file=system.qcow2: Failed to get shared "write" lock`,
		`Failed to get "consistent read" lock`,
	} {
		if !imageLocked.MatchString(text) {
			t.Errorf("not seen: %q", text)
		}
	}
	for _, text := range []string{"qemu-system-x86_64: block device not found", "clock skew", "Failed to lock byte 100"} {
		if imageLocked.MatchString(text) {
			t.Errorf("seen: %q", text)
		}
	}
}

func TestTooLittle(t *testing.T) {
	dir := t.TempDir()
	if _, short := tooLittle(dir, 1); short {
		t.Error("room for one byte")
	}
	if free, short := tooLittle(dir, math.MaxUint64); !short || free == 0 {
		t.Errorf("%d %v", free, short)
	}
	file := filepath.Join(dir, "fichier")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, short := tooLittle(filepath.Join(file, "x"), math.MaxUint64); short {
		t.Error("a size it cannot read blocks nothing")
	}
}

func TestCheckName(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(s.Dir, "mon-travail"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckName("Autre"); err != nil {
		t.Error(err)
	}
	if err := s.CheckName("  Mon Travail "); !errors.Is(err, ErrExists) {
		t.Errorf("same folder: %v", err)
	}
	for _, name := range []string{"", "   ", strings.Repeat("x", 65), "a\nb"} {
		if err := s.CheckName(name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
	if entries, _ := os.ReadDir(s.Dir); len(entries) != 1 {
		t.Errorf("left %v", entries)
	}
}
