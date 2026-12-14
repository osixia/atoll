package system

import (
	"bytes"
	"context"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
)

// An organization's ISO (ARCHITECTURE.md 6.0, « Installation depuis notre
// ISO ») is Osixia's, the system of the installation unchanged, with a
// partition of the organization: an erofs image of its organization file,
// catalogues and export folder, and its dm-verity tree, whose root hash
// takes the place kept for it on the installation UKI's command line. It
// is made by osixia-atoll-org, without root nor ukify, with xorriso,
// mkfs.erofs, veritysetup, mtools and sfdisk.

// OrganizationISOTools are the commands SealOrganization runs.
var OrganizationISOTools = []string{"xorriso", "mkfs.erofs", "veritysetup", "mcopy", "sfdisk"}

// espType is the GPT type of the EFI partition.
const espType = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

// ukiPath is the UKI in the ISO's EFI partition.
const ukiPath = "::EFI/BOOT/BOOTX64.EFI"

// Organization is what an organization's ISO seals: its organization file,
// already checked, and the folders of its catalogues and export, if any.
type Organization struct {
	File     []byte
	Catalogs string
	Export   string
}

// SealOrganization makes out, an organization's ISO, from in, Osixia's.
func SealOrganization(ctx context.Context, in, out string, org Organization, log io.Writer) error {
	in, err := filepath.Abs(in)
	if err != nil {
		return err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	for _, tool := range OrganizationISOTools {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s is missing (packages xorriso, erofs-utils, cryptsetup-bin, mtools, fdisk)", tool)
		}
	}
	run := func(args ...string) error {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stdout, cmd.Stderr = log, log
		cmd.Env = append(os.Environ(), "MTOOLS_SKIP_CHECK=1")
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", args[0], err)
		}
		return nil
	}
	parts, err := isoPartitions(ctx, in)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(out), ".osixia-atoll-org-")
	if err != nil {
		return err
	}
	defer removeWritable(work)

	// The installation UKI, from a copy of the EFI partition.
	esp := filepath.Join(work, "esp.img")
	if err := copyRange(in, esp, parts.esp); err != nil {
		return err
	}
	ukiFile := filepath.Join(work, "install.efi")
	if err := run("mcopy", "-n", "-i", esp, ukiPath, ukiFile); err != nil {
		return err
	}
	uki, err := os.ReadFile(ukiFile)
	if err != nil {
		return err
	}
	cmdline, err := ukiCommandLine(uki)
	if err != nil {
		return err
	}
	rootHash := ""
	for _, arg := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(arg, "roothash="); ok {
			rootHash = v
		}
	}
	if !rootHashPattern.MatchString(rootHash) {
		return errors.New("not an ISO of Osixia Atoll: no root hash")
	}
	if !strings.Contains(" "+cmdline+" ", " "+installmedia.OrganizationArg+installmedia.NoOrganization+" ") {
		return errors.New("installation UKI without a place for an organization: start from Osixia's ISO")
	}

	// The organization's partition.
	content := filepath.Join(work, "organization")
	if err := os.Mkdir(content, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(content, orgfile.Name), org.File, 0o644); err != nil {
		return err
	}
	for dir, src := range map[string]string{installmedia.OrganizationCatalogsDir: org.Catalogs, installmedia.OrganizationExportDir: org.Export} {
		if src != "" {
			if err := copyTree(src, filepath.Join(content, dir)); err != nil {
				return err
			}
		}
	}
	image := filepath.Join(work, "organization.erofs")
	tree := filepath.Join(work, "organization.verity")
	hashFile := filepath.Join(work, "organization.hash")
	if err := run("mkfs.erofs", "--all-root", "-T0", "-zlz4hc", image, content); err != nil {
		return err
	}
	if err := run("veritysetup", "format", "--root-hash-file="+hashFile, image, tree); err != nil {
		return err
	}
	b, err := os.ReadFile(hashFile)
	if err != nil {
		return err
	}
	orgHash := strings.TrimSpace(string(b))
	if !rootHashPattern.MatchString(orgHash) {
		return fmt.Errorf("organization root hash %q", orgHash)
	}

	// Its root hash in the UKI, at the place kept for it.
	if err := sealCommandLine(uki, orgHash); err != nil {
		return err
	}
	if err := os.WriteFile(ukiFile, uki, 0o644); err != nil {
		return err
	}
	if err := run("mcopy", "-o", "-i", esp, ukiFile, ukiPath); err != nil {
		return err
	}

	// The ISO 9660 filesystem as it is, its boot catalogue made again.
	files := filepath.Join(work, "files")
	if err := run("xorriso", "-osirrox", "on", "-indev", in, "-extract", "/", files); err != nil {
		return err
	}
	if err := os.Chmod(files, 0o755); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(files, "boot.catalog")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if st, err := os.Stat(filepath.Join(files, installmedia.RepoDir)); err != nil || !st.IsDir() {
		return errors.New("not an ISO of Osixia Atoll: no repository")
	}

	tmp := out + ".tmp"
	os.Remove(tmp)
	rootUUID, verityUUID := installmedia.PartitionUUIDs(rootHash)
	orgUUID, orgVerityUUID := installmedia.PartitionUUIDs(orgHash)
	for _, args := range [][]string{
		isoCommand(tmp, files, []isoPartition{
			{2, "0xef", esp},
			{3, rootTypeX86, parts.root.interval(in)},
			{4, rootVerityTypeX86, parts.verity.interval(in)},
		}),
		{"sfdisk", "--part-uuid", tmp, "3", rootUUID},
		{"sfdisk", "--part-uuid", tmp, "4", verityUUID},
	} {
		if err := run(args...); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	// xorriso appends four partitions at most, which Osixia's ISO takes:
	// the organization's go after its end, in its GPT.
	table, err := appendFiles(tmp, []string{image, tree})
	if err == nil {
		table = append(table, "") // sfdisk's script ends with a newline
		table[0] = fmt.Sprintf("%s, type=%s, uuid=%s", table[0], installmedia.OrganizationType, orgUUID)
		table[1] = fmt.Sprintf("%s, type=%s, uuid=%s", table[1], installmedia.OrganizationType, orgVerityUUID)
		err = run("sfdisk", "--relocate", "gpt-bak-std", tmp)
	}
	if err == nil {
		cmd := exec.CommandContext(ctx, "sfdisk", "--append", "--no-reread", "--no-tell-kernel", tmp)
		cmd.Stdin = strings.NewReader(strings.Join(table, "\n"))
		cmd.Stdout, cmd.Stderr = log, log
		if err = cmd.Run(); err != nil {
			err = fmt.Errorf("sfdisk: %w", err)
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, out)
}

// appendFiles writes files after the end of an image, each aligned on a
// MiB, and leaves a MiB for the GPT's backup: the sfdisk lines of their
// partitions, without type.
func appendFiles(path string, files []string) ([]string, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const align = 2048 // sectors of 512 bytes
	end := (st.Size()/512 + align - 1) / align * align
	var lines []string
	for _, name := range files {
		src, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		n, err := io.Copy(io.NewOffsetWriter(f, end*512), src)
		src.Close()
		if err != nil {
			return nil, err
		}
		if n == 0 || n%512 != 0 {
			return nil, fmt.Errorf("%s: %d bytes, not whole sectors", name, n)
		}
		lines = append(lines, fmt.Sprintf("start=%d, size=%d", end, n/512))
		end = (end + n/512 + align - 1) / align * align
	}
	if err := f.Truncate((end + align) * 512); err != nil {
		return nil, err
	}
	return lines, f.Close()
}

// sectorRange is a partition, in sectors of 512 bytes.
type sectorRange struct{ start, size int64 }

func (r sectorRange) interval(path string) string {
	return fmt.Sprintf("--interval:local_fs:%dd-%dd::%s", r.start, r.start+r.size-1, path)
}

type isoParts struct{ esp, root, verity sectorRange }

// isoPartitions finds the partitions of Osixia's ISO by their types, and
// refuses an ISO that already has an organization's.
func isoPartitions(ctx context.Context, iso string) (isoParts, error) {
	out, err := exec.CommandContext(ctx, "sfdisk", "-J", iso).Output()
	if err != nil {
		return isoParts{}, fmt.Errorf("sfdisk: %w", err)
	}
	var table struct {
		PartitionTable struct {
			SectorSize int64 `json:"sectorsize"`
			Partitions []struct {
				Start int64  `json:"start"`
				Size  int64  `json:"size"`
				Type  string `json:"type"`
			} `json:"partitions"`
		} `json:"partitiontable"`
	}
	if err := json.Unmarshal(out, &table); err != nil {
		return isoParts{}, err
	}
	if table.PartitionTable.SectorSize != 512 {
		return isoParts{}, errors.New("not an ISO of Osixia Atoll: sectors")
	}
	var p isoParts
	found := map[string]int{}
	for _, part := range table.PartitionTable.Partitions {
		r := sectorRange{part.Start, part.Size}
		t := strings.ToLower(part.Type)
		found[t]++
		switch t {
		case espType:
			p.esp = r
		case rootTypeX86:
			p.root = r
		case rootVerityTypeX86:
			p.verity = r
		case installmedia.OrganizationType:
			return isoParts{}, errors.New("this ISO already seals an organization: start from Osixia's")
		}
	}
	if found[espType] != 1 || found[rootTypeX86] != 1 || found[rootVerityTypeX86] != 1 {
		return isoParts{}, errors.New("not an ISO of Osixia Atoll: partitions")
	}
	return p, nil
}

// ukiCommandLine is the content of a UKI's .cmdline section.
func ukiCommandLine(uki []byte) (string, error) {
	data, err := cmdlineSection(uki)
	if err != nil {
		return "", err
	}
	return string(bytes.TrimRight(data, "\x00")), nil
}

// cmdlineSection is the .cmdline section of a UKI, within uki.
func cmdlineSection(uki []byte) ([]byte, error) {
	f, err := pe.NewFile(bytes.NewReader(uki))
	if err != nil {
		return nil, fmt.Errorf("installation UKI: %w", err)
	}
	s := f.Section(".cmdline")
	if s == nil {
		return nil, errors.New("installation UKI without a command line")
	}
	size := min(s.Size, s.VirtualSize)
	if uint64(s.Offset)+uint64(size) > uint64(len(uki)) {
		return nil, errors.New("installation UKI truncated")
	}
	return uki[s.Offset : s.Offset+size], nil
}

// sealCommandLine writes the organization's root hash in place of the zeros
// on the UKI's command line, at the same length, so that nothing else in
// the UKI moves.
func sealCommandLine(uki []byte, hash string) error {
	if !rootHashPattern.MatchString(hash) {
		return fmt.Errorf("root hash %q", hash)
	}
	data, err := cmdlineSection(uki)
	if err != nil {
		return err
	}
	place := []byte(" " + installmedia.OrganizationArg + installmedia.NoOrganization)
	i := bytes.Index(data, place)
	if i < 0 || bytes.Count(data, []byte(installmedia.OrganizationArg)) != 1 {
		return errors.New("installation UKI without a place for an organization: start from Osixia's ISO")
	}
	end := i + len(place)
	if end < len(data) && data[end] != ' ' && data[end] != 0 && data[end] != '\n' {
		return errors.New("installation UKI: malformed place for an organization")
	}
	copy(data[end-len(hash):end], hash)
	got, err := installmedia.OrganizationHash(string(bytes.TrimRight(data, "\x00")))
	if err != nil || got != hash {
		return errors.New("installation UKI: root hash not written")
	}
	return nil
}

// copyRange copies a partition of a file into a new file.
func copyRange(src, dst string, r sectorRange) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.NewSectionReader(in, r.start*512, r.size*512))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// copyTree copies a folder of regular files, refusing anything else, which
// the ISO would carry to every computer it installs.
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
			return os.Mkdir(target, 0o755)
		case d.Type().IsRegular():
			return copyFile(path, target, 0o644)
		default:
			return fmt.Errorf("%s: neither a file nor a folder", path)
		}
	})
}

// removeWritable removes a folder that xorriso may have extracted read-only.
func removeWritable(dir string) {
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			os.Chmod(path, 0o755)
		}
		return nil
	})
	os.RemoveAll(dir)
}
