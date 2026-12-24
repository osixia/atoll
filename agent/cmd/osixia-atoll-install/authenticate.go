package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The authenticated disk (ARCHITECTURE.md 6.0.1, « Chiffrement
// authentifié »), only when the organization file followed asks for it:
// root and data in LUKS2 with integrity, each sector encrypted in AES-XTS
// and authenticated by HMAC-SHA256, its tag kept by dm-integrity with its
// journal. systemd-repart, which has no setting for it, only makes their
// partitions: cryptsetup formats them, then writes every tag, without
// which a sector never written does not read. That takes the time of
// writing the whole disk.

// authenticatedFormat are the options of cryptsetup for such a volume,
// which osixia-atoll-agent --check-disks expects at each start.
var authenticatedFormat = []string{"--type=luks2", "--cipher=aes-xts-plain64", "--key-size=512", "--integrity=hmac-sha256", "--sector-size=4096"}

// unfinishedLabel is the LUKS2 label of root from the first write of an
// installation with an authenticated disk to its end: an installation cut
// there, much longer than another, begins again by itself (unfinished).
const unfinishedLabel = "osixia-atoll-unfinished"

// authenticate tells whether the disk is authenticated: asked by the
// organization file, on a computer with the strengthened chain. Without
// it, whose disk stays in clear, the installation goes on all the same
// and its window says so (authenticated_disk_missing); osixia-atoll-agent
// then says that it is asked and absent, in Administration and to the MDM,
// which judges the computer.
func authenticate(asked, strong bool, why string) bool {
	if asked && !strong {
		say("authenticated disk asked by the organization file, not possible here (%s): installed without", why)
	}
	return asked && strong
}

// authenticatedDiskMissing tells the window that the organization asks for
// an authenticated disk, installed here without.
func authenticatedDiskMissing(org *candidate, strong bool) bool {
	return org != nil && org.AuthenticatedDisk && !strong
}

// partitionAuthenticated is partitionEncrypted with root and data
// authenticated, opened by the contents of keyFile; progress is told how
// far it is, in percent, and the minutes left.
func partitionAuthenticated(ctx context.Context, disk, keyFile string, progress func(percent int, minutes uint32)) (map[string]part, error) {
	if keyFile == "" {
		return nil, errors.New("no key file")
	}
	parts, err := repart(ctx, disk, "", true)
	if err != nil {
		return nil, err
	}
	sizes := map[string]int64{}
	var total int64
	for _, l := range []string{rootLabel, dataLabel} {
		size := readInt(filepath.Join("/sys/class/block", filepath.Base(parts[l].Node), "size")) * 512
		if size <= 0 {
			return nil, fmt.Errorf("size of %s unknown", parts[l].Node)
		}
		sizes[l] = size
		total += size
	}
	pace := newPace(total, time.Now, progress)
	defer progress(-1, 0)
	// root first, marked unfinished: what a cut leaves is told by it.
	for _, l := range []string{rootLabel, dataLabel} {
		label := l
		if l == rootLabel {
			label = unfinishedLabel
		}
		if err := formatAuthenticated(ctx, parts[l].Node, label, keyFile, pace.at); err != nil {
			return nil, err
		}
		pace.done(sizes[l])
	}
	return parts, nil
}

// formatAuthenticated formats node and writes every tag; the key slot by
// PBKDF2 at its lowest, since the key is random (enrollKeyFile).
func formatAuthenticated(ctx context.Context, node, label, keyFile string, at func(bytes int64)) error {
	args := append([]string{"luksFormat", "--batch-mode"}, authenticatedFormat...)
	args = append(args, "--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000", "--label="+label, "--key-file="+keyFile,
		"--progress-json", "--progress-frequency=2", node)
	cmd := exec.CommandContext(ctx, "cryptsetup", args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	readWipe(out, at)
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("cryptsetup luksFormat %s: %w", node, err)
	}
	return nil
}

// readWipe follows the progress cryptsetup writes, a JSON object a line;
// a line it does not know is passed over, its end alone telling whether it
// succeeded.
func readWipe(out io.Reader, at func(bytes int64)) {
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		var p struct {
			Bytes string `json:"device_bytes"`
		}
		if json.Unmarshal(lines.Bytes(), &p) != nil {
			continue
		}
		if n, err := strconv.ParseInt(p.Bytes, 10, 64); err == nil && n >= 0 {
			at(n)
		}
	}
	// A line too long ends the scan: the rest read, for cryptsetup never to
	// wait for a reader.
	_, _ = io.Copy(io.Discard, out)
}

// pace turns the bytes written into a percentage and the minutes left at
// the average speed so far, unknown during the first ten seconds.
type pace struct {
	total, before int64
	begun         time.Time
	now           func() time.Time
	tell          func(percent int, minutes uint32)
}

func newPace(total int64, now func() time.Time, tell func(int, uint32)) *pace {
	p := &pace{total: total, begun: now(), now: now, tell: tell}
	tell(0, 0)
	return p
}

// at: bytes of the volume under way written.
func (p *pace) at(bytes int64) {
	written := min(p.before+bytes, p.total)
	minutes := uint32(0)
	if spent := p.now().Sub(p.begun); written > 0 && spent >= 10*time.Second {
		left := time.Duration(float64(spent) * float64(p.total-written) / float64(written))
		minutes = uint32(left/time.Minute) + 1
	}
	p.tell(int(written*100/p.total), minutes)
}

// done: the volume under way, of size bytes, over.
func (p *pace) done(size int64) {
	p.before += size
	p.at(0)
}

// finished gives root its own label, once the installation holds: a disk
// never begun again without a question after it.
func finished(ctx context.Context, node string) error {
	return runCmd(ctx, "cryptsetup", "config", "--label="+rootLabel, node)
}

// unfinished tells whether disk holds nothing but an installation with an
// authenticated disk that a cut stopped before its end: the four
// partitions of repart, by their names and nothing else, and root still
// labelled unfinished. Osixia Atoll never started from it, nobody's work
// is on it: an installation by an organization file erases it without a
// question, as the empty disk it was.
func unfinished(ctx context.Context, sysBlock, disk string) bool {
	entries, err := os.ReadDir(filepath.Join(sysBlock, disk))
	if err != nil {
		return false
	}
	nodes := map[string]string{}
	count := 0
	for _, e := range entries {
		if !partitionOf(disk, e.Name()) {
			continue
		}
		count++
		uevent, err := readBounded(filepath.Join(sysBlock, disk, e.Name(), "uevent"), 4<<10)
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(uevent), "\n") {
			if name, ok := strings.CutPrefix(line, "PARTNAME="); ok {
				nodes[name] = "/dev/" + e.Name()
			}
		}
	}
	if count != 4 || nodes[rootLabel] == "" || nodes[dataLabel] == "" || nodes[swapLabel] == "" {
		return false
	}
	return labelledUnfinished(ctx, nodes[rootLabel])
}

func labelledUnfinished(ctx context.Context, node string) bool {
	out, err := outputBounded(ctx, 4<<10, "blkid", "-p", "-o", "export", node)
	if err != nil {
		return false
	}
	lines := strings.Split(string(out), "\n")
	has := func(want string) bool {
		for _, l := range lines {
			if l == want {
				return true
			}
		}
		return false
	}
	return has("TYPE=crypto_LUKS") && has("VERSION=2") && has("LABEL="+unfinishedLabel)
}
