// Package diskimage runs qemu-img with file-specific Landlock and seccomp restrictions.
package diskimage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const qemuImg = "/usr/bin/qemu-img"
const inspectWithin = 15 * time.Minute
const maxInspection = 1 << 20

type Tools struct {
	Credential *syscall.Credential
}

// inspection is what qemu-img says of a disk.
type Inspection struct {
	Format              string          `json:"format"`
	VirtualSize         int64           `json:"virtual-size"`
	Encrypted           bool            `json:"encrypted"`
	DirtyFlag           bool            `json:"dirty-flag"`
	BackingFilename     string          `json:"backing-filename"`
	FullBackingFilename string          `json:"full-backing-filename"`
	BackingFormat       string          `json:"backing-filename-format"`
	Snapshots           json.RawMessage `json:"snapshots"`
	FormatSpecific      struct {
		Type string `json:"type"`
		Data struct {
			Corrupt  bool            `json:"corrupt"`
			DataFile string          `json:"data-file"`
			Encrypt  json.RawMessage `json:"encrypt"`
		} `json:"data"`
	} `json:"format-specific"`
}

// Inspect checks an imported disk (ARCHITECTURE.md 12.5): a qcow2 of the
// capacity announced, standing alone, with no parent nor data file, nothing to
// repair and nothing it would run or read elsewhere. The format is imposed,
// never detected. qemu-img, which parses these bytes, runs confined.
func (t Tools) Inspect(ctx context.Context, path string, capacity int64) error {
	ctx, cancel := context.WithTimeout(ctx, inspectWithin)
	defer cancel()
	out, err := t.Confined(ctx, path, "info", "--output=json", "-f", "qcow2", path)
	if err != nil {
		return fmt.Errorf("info: %w", err)
	}
	var info Inspection
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("info: %w", err)
	}
	if err := info.Check(capacity); err != nil {
		return err
	}
	if _, err := t.Confined(ctx, path, "check", "-q", "-f", "qcow2", path); err != nil {
		return fmt.Errorf("check: %w", err)
	}
	return nil
}

func (i Inspection) Check(capacity int64) error {
	switch {
	case i.Format != "qcow2" || i.FormatSpecific.Type != "qcow2":
		return fmt.Errorf("format %q", i.Format)
	case i.VirtualSize != capacity:
		return fmt.Errorf("capacity %d, the manifest says %d", i.VirtualSize, capacity)
	case i.BackingFilename != "" || i.FullBackingFilename != "":
		return errors.New("a parent file")
	case i.FormatSpecific.Data.DataFile != "":
		return errors.New("an external data file")
	case i.Encrypted || len(i.FormatSpecific.Data.Encrypt) > 0:
		return errors.New("encrypted")
	case i.DirtyFlag || i.FormatSpecific.Data.Corrupt:
		return errors.New("not cleanly closed")
	case len(i.Snapshots) > 0 && string(i.Snapshots) != "null" && string(i.Snapshots) != "[]":
		return errors.New("internal snapshots")
	}
	return nil
}

// InspectBacking gives the parent the header of a stopped islet disk names,
// as written there, "" without one: the disk is written by its islet, and
// what it names is only compared, never opened nor followed. A disk of
// another format, with an external data file or encrypted is refused.
func (t Tools) InspectBacking(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, inspectWithin)
	defer cancel()
	out, err := t.Confined(ctx, path, "info", "--output=json", "-f", "qcow2", path)
	if err != nil {
		return "", fmt.Errorf("info: %w", err)
	}
	var info Inspection
	if err := json.Unmarshal(out, &info); err != nil {
		return "", fmt.Errorf("info: %w", err)
	}
	switch {
	case info.Format != "qcow2" || info.FormatSpecific.Type != "qcow2":
		return "", fmt.Errorf("format %q", info.Format)
	case info.FormatSpecific.Data.DataFile != "":
		return "", errors.New("an external data file")
	case info.Encrypted || len(info.FormatSpecific.Data.Encrypt) > 0:
		return "", errors.New("encrypted")
	case info.BackingFilename != "" && info.BackingFormat != "qcow2":
		return "", errors.New("a parent of another format")
	}
	return info.BackingFilename, nil
}

// confined gives the child a read-only descriptor of the one inspected disk.
// Landlock and seccomp are mandatory; there is no unconfined fallback.
func (t Tools) Confined(ctx context.Context, input string, args ...string) ([]byte, error) {
	return t.ConfinedDisk(ctx, input, false, args...)
}

// InspectReference checks, as Inspect, the disk of an image open in f, whose
// parent is named exactly backing, empty for none: that parent is only
// compared, never followed nor opened. The confined process reads f itself
// through its descriptor, never a path, so that what is checked is the file
// the caller holds.
func (t Tools) InspectReference(ctx context.Context, f *os.File, capacity int64, backing string) error {
	ctx, cancel := context.WithTimeout(ctx, inspectWithin)
	defer cancel()
	const disk = "/proc/self/fd/3"
	out, err := t.confinedFile(ctx, f, false, "info", "--output=json", "-f", "qcow2", disk)
	if err != nil {
		return fmt.Errorf("info: %w", err)
	}
	var info Inspection
	if err := json.Unmarshal(out, &info); err != nil {
		return fmt.Errorf("info: %w", err)
	}
	if info.BackingFilename != backing || backing != "" && info.BackingFormat != "qcow2" {
		return fmt.Errorf("a parent %.300q, not the one of its manifest", info.BackingFilename)
	}
	info.BackingFilename, info.FullBackingFilename = "", ""
	if err := info.Check(capacity); err != nil {
		return err
	}
	// Its parent null: qemu-img opens the disk alone.
	options, err := json.Marshal(map[string]any{"driver": "qcow2", "backing": nil, "file": map[string]string{"driver": "file", "filename": disk}})
	if err != nil {
		return err
	}
	if _, err := t.confinedFile(ctx, f, false, "check", "-q", "json:"+string(options)); err != nil {
		return fmt.Errorf("check: %w", err)
	}
	return nil
}

// Editing grants writes to this temporary layer alone, never its parent.
func (t Tools) ConfinedDisk(ctx context.Context, input string, edit bool, args ...string) ([]byte, error) {
	mode := os.O_RDONLY
	if edit {
		mode = os.O_RDWR
	}
	f, err := os.OpenFile(input, mode|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return t.confinedFile(ctx, f, edit, args...)
}

func (t Tools) confinedFile(ctx context.Context, f *os.File, edit bool, args ...string) ([]byte, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("inspection requires a regular disk")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = []string{inspectChild + "=1"}
	if edit {
		cmd.Env = append(cmd.Env, inspectEdit+"=1")
	}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{f}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Credential: t.Credential}
	var out, stderr boundedBuffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("inspection unavailable or refused: %w: %.300s", err, stderr.Bytes())
	}
	return out.Bytes(), nil
}

// boundedBuffer keeps the start of what it receives, within maxInspection.
type boundedBuffer struct{ bytes.Buffer }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if left := maxInspection - b.Len(); left > 0 {
		b.Buffer.Write(p[:min(left, len(p))])
	}
	return len(p), nil
}
