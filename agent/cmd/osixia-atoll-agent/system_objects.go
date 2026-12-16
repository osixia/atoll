package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// OSTree's --generate-sizes includes the inventory in the signed commit.
// Each entry is a SHA-256, two unsigned varints and an OSTree object type.
// Only these three types can be requested from the source.
type systemObject struct {
	sum                string
	ext                string
	archived, unpacked int64
}

func (o systemObject) relative() string {
	return "objects/" + o.sum[:2] + "/" + o.sum[2:] + "." + o.ext
}

var errSystemInventory = errors.New("invalid OSTree object inventory")

func parseSystemObject(raw []byte) (systemObject, error) {
	if len(raw) < sha256.Size+3 {
		return systemObject{}, errSystemInventory
	}
	a, n := binary.Uvarint(raw[sha256.Size:])
	if n <= 0 || a == 0 || a > 1<<32 {
		return systemObject{}, errSystemInventory
	}
	u, m := binary.Uvarint(raw[sha256.Size+n:])
	if m <= 0 || u > 1<<32 || len(raw) != sha256.Size+n+m+1 {
		return systemObject{}, errSystemInventory
	}
	var ext string
	switch raw[len(raw)-1] {
	case 1:
		ext = "filez"
	case 2:
		ext = "dirtree"
	case 3:
		ext = "dirmeta"
	default:
		return systemObject{}, errSystemInventory
	}
	return systemObject{hex.EncodeToString(raw[:sha256.Size]), ext, int64(a), int64(u)}, nil
}

// Read the aay printed by ostree show, one bounded byte array at a time.
// The CLI annotates the first byte of the first entry with its type.
func systemInventory(r io.Reader) ([]systemObject, error) {
	const maxObjects = 250000
	in := bufio.NewReaderSize(r, 512)
	var objects []systemObject
	for {
		entry, err := in.ReadSlice(']')
		if err != nil || len(objects) >= maxObjects {
			return nil, errSystemInventory
		}
		prefix := ", ["
		if len(objects) == 0 {
			prefix = "[[byte "
		}
		b, ok := bytes.CutPrefix(entry[:len(entry)-1], []byte(prefix))
		if !ok {
			return nil, errSystemInventory
		}
		var raw [sha256.Size + 2*binary.MaxVarintLen64 + 1]byte
		size := 0
		for {
			if size >= len(raw) || len(b) < 4 || b[0] != '0' || b[1] != 'x' {
				return nil, errSystemInventory
			}
			if _, err := hex.Decode(raw[size:size+1], b[2:4]); err != nil {
				return nil, errSystemInventory
			}
			size++
			if len(b) == 4 {
				break
			}
			b, ok = bytes.CutPrefix(b[4:], []byte(", "))
			if !ok {
				return nil, errSystemInventory
			}
		}
		obj, err := parseSystemObject(raw[:size])
		if err != nil || (len(objects) > 0 && objects[len(objects)-1].sum >= obj.sum) {
			return nil, errSystemInventory
		}
		objects = append(objects, obj)
		next, err := in.Peek(1)
		if err != nil {
			return nil, errSystemInventory
		}
		if next[0] == ']' {
			tail, err := io.ReadAll(io.LimitReader(in, 3))
			if err != nil || !bytes.Equal(tail, []byte("]\n")) {
				return nil, errSystemInventory
			}
			return objects, nil
		}
	}
}

// Never interpret metadata until the commit has passed both its digest
// and its native signature check.
func signedInventory(ctx context.Context, repo, commit string) ([]systemObject, error) {
	cmd := exec.CommandContext(ctx, "ostree", "show", "--repo="+repo, "--print-metadata-key=ostree.sizes", commit)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	objects, err := systemInventory(out)
	out.Close()
	wait := cmd.Wait()
	if err != nil || wait != nil {
		return nil, fmt.Errorf("reading OSTree inventory: %w", errors.Join(err, wait))
	}
	return objects, nil
}

// Metadata use their stored digest directly. For filez the checksum is
// over the unpacked content and attributes, checked by pull-local --untrusted.
func (o systemObject) installedName() string {
	if o.ext == "filez" {
		return strings.TrimSuffix(o.relative(), "z")
	}
	return o.relative()
}
