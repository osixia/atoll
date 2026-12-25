package backups

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// mountImage mounts the file system of image through a new loop device, as the
// space of a person gets another device number at each opening.
func mountImage(t *testing.T, image, dir string) {
	t.Helper()
	loop := strings.TrimSpace(tool(t, "losetup", "--find", "--show", image))
	t.Cleanup(func() { tool(t, "losetup", "-d", loop) })
	if err := syscall.Mount(loop, dir, "ext4", 0, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })
}

func device(t *testing.T, path string) uint64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return uint64(st.Dev)
}

func TestPointsOutliveTheDeviceNumber(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting needs root")
	}
	if _, err := os.Stat("/dev/loop-control"); err != nil {
		t.Skip("no loop device")
	}
	ctx, work := context.Background(), t.TempDir()
	image, dir := filepath.Join(work, "space.img"), filepath.Join(work, "space")
	if err := os.WriteFile(image, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(image, 512<<20); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tool(t, "mkfs.ext4", "-q", image)
	mountImage(t, image, dir)
	base := filepath.Join(dir, "base.qcow2")
	s := &Store{Disk: filepath.Join(dir, "disk.qcow2"), NVRAM: filepath.Join(dir, "nvram"), Machine: "test-vm:firmware"}
	tool(t, "qemu-img", "create", "-f", "qcow2", base, "16M")
	tool(t, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, s.Disk)
	writeState(t, s, "0x11", "firmware A")
	point, err := s.Create(ctx, "Hier")
	if err != nil {
		t.Fatal(err)
	}
	writeState(t, s, "0x22", "firmware B")
	before := device(t, s.Disk)

	if err := syscall.Unmount(dir, 0); err != nil {
		t.Fatal(err)
	}
	// The first loop device is still attached, so this one is another.
	mountImage(t, image, dir)
	if device(t, s.Disk) == before {
		t.Fatal("the device number did not change")
	}
	if points, err := s.List(); err != nil || len(points) != 1 {
		t.Fatalf("points %+v, %v", points, err)
	}
	if err := s.Restore(ctx, point.ID); err != nil {
		t.Fatal(err)
	}
	checkState(t, s, "0x11", "firmware A")
	if _, err := s.ResetCapacity(ctx, base); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, point.ID); err != nil {
		t.Fatal(err)
	}
}

// The identity of a point holds no device number, but still tells apart
// another disk, another file system and another reference.
func TestReplacedFilesAreNotTheOnesOfThePoint(t *testing.T) {
	ctx := context.Background()
	replace := func(path string) func(*testing.T, *Store, string) {
		return func(t *testing.T, s *Store, base string) {
			file := map[string]string{"disk": s.Disk, "base": base}[path]
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file+".new", b, 0o600); err != nil {
				t.Fatal(err)
			}
			// Same size and date: the file alone tells them apart.
			if err := os.Chtimes(file+".new", info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(file+".new", file); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, change := range map[string]func(*testing.T, *Store, string){
		"disk":      replace("disk"),
		"reference": replace("base"),
		"file system": func(t *testing.T, s *Store, _ string) {
			entries, err := filepath.Glob(filepath.Join(s.root(), "*", "point.json"))
			if err != nil || len(entries) != 1 {
				t.Fatal(entries, err)
			}
			b, err := os.ReadFile(entries[0])
			if err != nil {
				t.Fatal(err)
			}
			var r record
			if err := json.Unmarshal(b, &r); err != nil {
				t.Fatal(err)
			}
			r.Disk.FileSystem++
			if err := writeJSON(entries[0], r); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, base := testStore(t)
			point, err := s.Create(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			change(t, s, base)
			writeState(t, s, "0x22", "firmware B")
			if err := s.Restore(ctx, point.ID); err == nil {
				t.Fatal("restored a point of other files")
			}
			checkState(t, s, "0x22", "firmware B")
		})
	}
}
