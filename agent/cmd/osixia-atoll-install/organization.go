package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
)

// An organization's ISO seals its organization file in a partition of its
// own, opened only by dm-verity against the root hash of the installation
// UKI's command line (ARCHITECTURE.md 6.0, « Installation depuis notre
// ISO »): a byte changed and it does not read, and the installation stops
// before writing anything.

const (
	orgVolume     = "osixia-atoll-organization"
	veritySetup   = "/usr/lib/systemd/systemd-veritysetup"
	byPartUUIDDir = "/dev/disk/by-partuuid"
)

// candidate is an organization file, checked, and as it came.
type candidate struct {
	*orgfile.File
	Raw []byte
}

// read checks an organization file.
func readCandidate(path string) (*candidate, error) {
	raw, err := readBounded(path, orgfile.Max)
	if err != nil {
		return nil, err
	}
	f, err := orgfile.Accept(raw, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &candidate{f, raw}, nil
}

// sealed is the organization's partition, opened, and its file, checked.
type sealed struct {
	Dir  string
	File *candidate
	stop func()
}

func (s *sealed) Close() {
	if s != nil {
		s.stop()
	}
}

// openSealed opens the organization's partition on the ISO's disk: nil on
// Osixia's ISO, whose place holds zeros.
func openSealed(ctx context.Context, cmdline, isoDisk string) (*sealed, error) {
	hash, err := installmedia.OrganizationHash(cmdline)
	if err != nil || hash == "" {
		return nil, err
	}
	dataUUID, verityUUID := installmedia.PartitionUUIDs(hash)
	data, err := isoPartition(dataUUID, isoDisk)
	if err != nil {
		return nil, err
	}
	tree, err := isoPartition(verityUUID, isoDisk)
	if err != nil {
		return nil, err
	}
	if err := runCmd(ctx, veritySetup, "attach", orgVolume, data, tree, hash); err != nil {
		return nil, fmt.Errorf("the organization's partition does not match the ISO: %w", err)
	}
	detach := func() { runCmd(context.Background(), veritySetup, "detach", orgVolume) }
	dir := filepath.Join(work, "organization")
	if err := mount(ctx, "/dev/mapper/"+orgVolume, dir, "erofs", "ro,nodev,nosuid,noexec"); err != nil {
		detach()
		return nil, err
	}
	s := &sealed{Dir: dir, stop: func() { unmount(dir); detach() }}
	if s.File, err = readCandidate(filepath.Join(dir, orgfile.Name)); err != nil {
		s.Close()
		return nil, fmt.Errorf("sealed organization file: %w", err)
	}
	return s, nil
}

// isoPartition is the partition of a UUID, refused elsewhere than on the
// ISO's disk.
func isoPartition(uuid, isoDisk string) (string, error) {
	dev, err := filepath.EvalSymlinks(filepath.Join(byPartUUIDDir, uuid))
	if err != nil {
		return "", fmt.Errorf("the organization's partition is missing: %w", err)
	}
	disk, err := diskOf(filepath.Base(dev))
	if err != nil {
		return "", err
	}
	if disk != isoDisk {
		return "", fmt.Errorf("the organization's partition %s is not on the ISO's disk", dev)
	}
	return dev, nil
}

// organizationFor is the organization file the installation follows: the
// one beside the ISO replaces the sealed one only if signed by the key the
// sealed one names, or by a new key itself signed by that one, and not
// older; otherwise the installation stops before writing anything.
func organizationFor(sealed, beside *candidate) (*candidate, error) {
	switch {
	case beside == nil:
		return sealed, nil
	case sealed == nil:
		return beside, nil
	case beside.Continues(sealed.File):
		return beside, nil
	default:
		return nil, errors.New("the organization file beside the ISO is not signed by the organization the ISO seals, or is older than its own")
	}
}

// errSeveralFiles: two keys carry an organization file.
var errSeveralFiles = errors.New("several organization files")

// keyFilesystems are those of a key the installer reads.
var keyFilesystems = map[string]bool{"vfat": true, "exfat": true}

// besideFile looks for the organization file at the root of the keys
// plugged in, other than the ISO's, mounted read-only: nil without; two
// stop the installation rather than one be chosen.
func besideFile(ctx context.Context, sysBlock, isoDisk string, sources *catalogSources) (*candidate, error) {
	entries, err := os.ReadDir(sysBlock)
	if err != nil {
		return nil, err
	}
	var found []string
	var file *candidate
	for _, e := range entries {
		disk := e.Name()
		if disk == isoDisk || skipped(disk) {
			continue
		}
		if key, known := keyStatus(filepath.Join(sysBlock, disk)); !known || !key {
			continue
		}
		sequence := filepath.Join(sysBlock, disk, "diskseq")
		seq := readInt(sequence)
		for _, vol := range volumes(sysBlock, disk) {
			out, err := exec.CommandContext(ctx, "blkid", "-o", "value", "-s", "TYPE", "/dev/"+vol).Output()
			fstype := strings.TrimSpace(string(out))
			if err != nil || !keyFilesystems[fstype] {
				continue
			}
			dir := filepath.Join(work, "keys", vol)
			if err := mount(ctx, "/dev/"+vol, dir, fstype, "ro,nodev,nosuid,noexec"); err != nil {
				continue
			}
			c, err := readCandidate(filepath.Join(dir, orgfile.Name))
			before := len(sources.copies)
			if sources.scanErr == nil {
				sources.scanErr = sources.scan(dir)
			}
			if len(sources.copies) == before {
				unmount(dir)
				os.Remove(dir)
			} else {
				sources.mounts = append(sources.mounts, dir)
				if sources.sequences == nil {
					sources.sequences = make(map[string]int64)
				}
				sources.sequences[sequence] = seq
			}
			if sources.scanErr == nil {
				sources.scanErr = sources.present()
			}
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("organization file on /dev/%s: %w", vol, err)
			}
			found = append(found, "/dev/"+vol)
			file = c
		}
	}
	if len(found) > 1 {
		return nil, fmt.Errorf("%w (%s): leave one", errSeveralFiles, strings.Join(found, ", "))
	}
	return file, nil
}

// A disk that cannot be classified must not become an installation target.
func keyStatus(dir string) (key, known bool) {
	switch readInt(filepath.Join(dir, "removable")) {
	case 1:
		return true, true
	case 0:
		path, err := filepath.EvalSymlinks(dir)
		return strings.Contains(path, "/usb"), err == nil
	default:
		return false, false
	}
}

// volumes are the partitions of a disk, or the disk itself without.
func volumes(sysBlock, disk string) []string {
	entries, _ := os.ReadDir(filepath.Join(sysBlock, disk))
	var parts []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), disk) {
			parts = append(parts, e.Name())
		}
	}
	if len(parts) == 0 {
		return []string{disk}
	}
	return parts
}

// keepOrganization leaves in data, for the first start, the organization
// file followed and the ISO's export folder. Catalogues are staged separately.
func keepOrganization(data string, org *candidate, sealedDir string) error {
	dir := filepath.Join(data, installmedia.OrganizationDataDir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), org.Raw, 0o600); err != nil {
		return err
	}
	if sealedDir == "" {
		return nil
	}
	src := filepath.Join(sealedDir, installmedia.OrganizationExportDir)
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return copyTree(src, filepath.Join(dir, installmedia.OrganizationExportDir))
}

// copyTree copies a folder of regular files and folders, refusing anything
// else.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.Mkdir(target, 0o700)
		case d.Type().IsRegular():
			return copyFile(path, target)
		default:
			return fmt.Errorf("%s: neither a file nor a folder", path)
		}
	})
}

// readBounded reads a regular file of at most max bytes.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, nil
}
