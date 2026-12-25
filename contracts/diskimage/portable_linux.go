package diskimage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// InspectPortableLayer validates a stopped incoming disk without following
// its old backing path. Snapshots may be present: conversion keeps only its
// current state, as the existing local freeze operation does.
var errNonPortable = errors.New("Le disque ne peut pas être transféré.")

const MaxPortableCapacity = 8<<40 - (128 << 20)

func (t Tools) InspectLayer(ctx context.Context, input string, minCapacity, maxCapacity int64) (int64, error) {
	out, err := t.Confined(ctx, input, "info", "--output=json", "-f", "qcow2", input)
	if err != nil {
		return 0, err
	}
	var info Inspection
	if err := json.Unmarshal(out, &info); err != nil {
		return 0, err
	}
	if info.VirtualSize < minCapacity || info.VirtualSize > maxCapacity {
		return 0, errors.New("la taille du disque n’est pas prise en charge")
	}
	if info.BackingFilename != "" && info.BackingFormat != "qcow2" {
		return 0, errors.New("format du disque parent inconnu")
	}
	info.BackingFilename, info.FullBackingFilename = "", ""
	info.Snapshots = nil
	if err := info.Check(info.VirtualSize); err != nil {
		return 0, err
	}
	options, err := json.Marshal(map[string]any{"driver": "qcow2", "backing": nil, "file": map[string]string{"driver": "file", "filename": input}})
	if err != nil {
		return 0, err
	}
	_, err = t.Confined(ctx, input, "check", "-q", "json:"+string(options))
	return info.VirtualSize, err
}
func (t Tools) Rebase(ctx context.Context, input, parent string, baseCapacity int64) (int64, error) {
	capacity, err := t.InspectLayer(ctx, input, baseCapacity, MaxPortableCapacity)
	if err != nil {
		return 0, err
	}
	_, err = t.ConfinedDisk(ctx, input, true, "rebase", "-u", "-q", "-f", "qcow2", "-F", "qcow2", "-b", parent, input)
	return capacity, err
}

// convertPortable strips snapshots and writes a fresh layer over the exact
// signed base. QEMU sees only this disk, the explicitly allowed ancestors and
// the one output file; no home directory, sockets or network are admitted.
func (t Tools) Convert(ctx context.Context, input, output, base string, parents []string, capacity int64) error {
	if len(parents) > maxConvertParents || capacity <= 0 || capacity > MaxPortableCapacity {
		return errNonPortable
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	var files []*os.File
	closeFiles := func() {
		for _, f := range files {
			f.Close()
		}
	}
	defer closeFiles()
	open := func(path string, flags int) (*os.File, error) {
		f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		if err != nil {
			return nil, err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			return nil, errNonPortable
		}
		return f, nil
	}
	source, err := open(input, os.O_RDONLY)
	if err != nil {
		return err
	}
	files = append(files, source)
	target, err := open(output, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	files = append(files, target)
	if t.Credential != nil {
		if err := target.Chown(-1, int(t.Credential.Gid)); err != nil {
			return err
		}
		if err := target.Chmod(0660); err != nil {
			return err
		}
	}

	for _, name := range parents {
		f, err := open(name, os.O_RDONLY)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// QEMU convert -B assumes the new parent has the same contents as the
	// original parent. Keep the original parent for conversion, then let
	// safe rebase copy the differences when the final parent differs.
	raw, err := t.Confined(ctx, input, "info", "--output=json", "-f", "qcow2", input)
	if err != nil {
		return err
	}
	var sourceInfo Inspection
	if err := json.Unmarshal(raw, &sourceInfo); err != nil {
		return err
	}
	originalParent := sourceInfo.FullBackingFilename
	if sourceInfo.BackingFilename != "" && (!slices.Contains(parents, originalParent) || sourceInfo.BackingFormat != "qcow2") {
		return errNonPortable
	}
	run := func(args ...string) error {
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Env = []string{inspectChild + "=1", inspectConvert + "=1", inspectParents + "=" + strconv.Itoa(len(parents)), inspectOutputLimit + "=" + strconv.FormatInt(capacity+(128<<20), 10)}
		cmd.Dir = "/"
		cmd.ExtraFiles = files
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Credential: t.Credential}
		var stderr boundedBuffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			if strings.Contains(stderr.String(), "No space left on device") || strings.Contains(stderr.String(), "Disk quota exceeded") {
				return fmt.Errorf("conversion confinée : %w", syscall.ENOSPC)
			}
			return fmt.Errorf("conversion confinée : %w : %.300s", err, stderr.Bytes())
		}
		return nil
	}
	args := []string{"convert", "-q", "-f", "qcow2", "-O", "qcow2"}
	if originalParent != "" {
		args = append(args, "-B", originalParent, "-F", "qcow2")
	}
	if err := run(append(args, input, output)...); err != nil {
		return err
	}
	if originalParent != base {
		if err := run("rebase", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, output); err != nil {
			return err
		}
	}
	if err := target.Sync(); err != nil {
		return err
	}
	// The result must have precisely the one parent we chose and no snapshot
	// or secondary data file, irrespective of what the source requested.
	raw, err = t.Confined(ctx, output, "info", "--output=json", "-f", "qcow2", output)
	if err != nil {
		return err
	}
	var info Inspection
	if err := json.Unmarshal(raw, &info); err != nil {
		return err
	}
	if info.BackingFilename != base || info.BackingFormat != "qcow2" {
		return errNonPortable
	}
	info.BackingFilename, info.FullBackingFilename = "", ""
	if err := info.Check(capacity); err != nil {
		return err
	}
	return nil
}
