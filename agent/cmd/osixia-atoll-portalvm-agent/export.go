package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/vminit"
	"golang.org/x/sys/unix"
)

// The browser of islet creation (ARCHITECTURE.md 12.8,
// ui/internal/builder/browser.go) downloads on a disk of its own; the first
// file complete goes, its bytes alone, on the raw disk of the computer,
// followed at its end by a header of its size and name, then the VM stops.
const (
	scratchSerial = "osixia-atoll-scratch"
	fileSerial    = "osixia-atoll-file"
	mkfs          = "/usr/sbin/mkfs.ext4"
	headerSize    = 4096
	headerMagic   = "osixia-atoll-file 1"
	// chunk is what is copied before it is freed on the disk of the
	// downloads: the file takes its room once.
	chunk = 64 << 20
	// settled is how long the size of a file must stay before it is taken.
	settled = 2 * time.Second
)

func export() {
	if err := exportFile(); err != nil {
		log.Printf("export: %v", err)
	}
}

func exportFile() error {
	scratch, err := findDisk(scratchSerial, 30*time.Second)
	if err != nil {
		return err
	}
	out, err := findDisk(fileSerial, 30*time.Second)
	if err != nil {
		return err
	}
	cmd := exec.Command(mkfs, "-q", "-F", "-m", "0", "-E", "nodiscard", scratch)
	cmd.Env = []string{}
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mkfs: %w: %.200s", err, b)
	}
	if err := syscall.Mount(scratch, downloadsDir, "ext4", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "discard"); err != nil {
		return fmt.Errorf("mount %s: %w", downloadsDir, err)
	}
	if err := os.Chown(downloadsDir, vminit.WorkerUID, vminit.WorkerUID); err != nil {
		return err
	}
	disk, err := os.OpenFile(out, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer disk.Close()
	size, err := disk.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	limit := size - headerSize
	if limit <= 0 {
		return errors.New("disk of the file too small")
	}
	log.Print("export: waiting for a download")
	name, length := waitDownload(context.Background(), downloadsDir, time.Second, settled)
	header := []string{"error=too-big"}
	if length <= limit {
		if err := copyFile(disk, filepath.Join(downloadsDir, name), length); err != nil {
			return err
		}
		header = []string{fmt.Sprintf("size=%d", length), "name=" + plainName(name)}
	}
	// The header comes once the bytes are on the disk: without it, the
	// computer takes nothing.
	if err := disk.Sync(); err != nil {
		return err
	}
	if _, err := disk.WriteAt(headerBlock(header), limit); err != nil {
		return err
	}
	if err := disk.Sync(); err != nil {
		return err
	}
	log.Print("export: done")
	unix.Sync()
	return unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
}

// waitDownload waits for the first file complete of dir: not empty, without
// the .part Firefox writes beside it, of a size that no longer changes.
func waitDownload(ctx context.Context, dir string, period, settle time.Duration) (string, int64) {
	for ctx.Err() == nil {
		time.Sleep(period)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			before, ok := complete(dir, e.Name())
			if !ok {
				continue
			}
			time.Sleep(settle)
			if after, ok := complete(dir, e.Name()); ok && after == before {
				return e.Name(), after
			}
		}
	}
	return "", 0
}

func complete(dir, name string) (int64, bool) {
	if strings.HasSuffix(name, ".part") {
		return 0, false
	}
	info, err := os.Lstat(filepath.Join(dir, name))
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return 0, false
	}
	_, err = os.Lstat(filepath.Join(dir, name+".part"))
	return info.Size(), errors.Is(err, os.ErrNotExist)
}

// copyFile copies the size bytes of path at the start of disk, freeing them
// on the way.
func copyFile(disk io.WriterAt, path string, size int64) error {
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	for at := int64(0); at < size; at += chunk {
		part := min(chunk, size-at)
		if _, err := io.CopyN(io.NewOffsetWriter(disk, at), io.NewSectionReader(f, at, part), part); err != nil {
			return err
		}
		// Only the room of the VM: a file system that cannot keeps it.
		_ = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, at, part)
	}
	return nil
}

// plainName keeps of a name what the computer accepts (fileName).
func plainName(name string) string {
	plain := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r) {
			return r
		}
		return '-'
	}, name)
	if len(plain) > 96 {
		// The end says what the file is.
		plain = plain[len(plain)-96:]
	}
	return plain
}

func headerBlock(lines []string) []byte {
	b := make([]byte, headerSize)
	copy(b, headerMagic+"\n"+strings.Join(lines, "\n")+"\n")
	return b
}
