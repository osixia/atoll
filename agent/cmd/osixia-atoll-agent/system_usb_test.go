package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type testSystemChunks struct {
	t         *testing.T
	iso       bool
	name      string
	data      []byte
	calls     int
	removed   bool
	oversized bool
}

func (k *testSystemChunks) ReadPart(bus, filename string, offset uint64, length uint32) ([]byte, error) {
	if k.iso || filename != "part/update/"+k.name {
		k.t.Fatal("unexpected file", filename)
	}
	return k.read(bus, offset, length)
}

func (k *testSystemChunks) ReadISOPart(bus, filename, member string, offset uint64, length uint32) ([]byte, error) {
	if !k.iso || filename != "part/update.ISO" || member != k.name {
		k.t.Fatal("unexpected member", filename, member)
	}
	return k.read(bus, offset, length)
}

func (k *testSystemChunks) read(bus string, offset uint64, length uint32) ([]byte, error) {
	k.calls++
	if bus != "1-2" || length == 0 || length > usbvm.MaxFile-1024 || offset > uint64(len(k.data)) {
		k.t.Fatal(bus, offset, length)
	}
	if k.removed && offset > 0 {
		return nil, errors.New("removed")
	}
	if k.oversized {
		return make([]byte, length+1), nil
	}
	return k.data[offset:min(offset+uint64(length), uint64(len(k.data)))], nil
}

func TestUSBSystemStream(t *testing.T) {
	const chunk = usbvm.MaxFile - 1024
	ctx := t.Context()
	for _, iso := range []bool{false, true} {
		file := &agentv1.UsbFile{BusId: "1-2", Path: "part/update/uki/manifest.json", Size: 100}
		if iso {
			file.Path = "part/update.ISO"
		}
		k := &testSystemChunks{t: t, iso: iso, name: "repo/objects/ff/" + strings.Repeat("a", 62) + ".filez"}
		source, err := usbSystemSource(file, k)
		if err != nil {
			t.Fatal(err)
		}
		// The selected source is fixed for the duration of the operation.
		file.Path = "part/other.iso"
		for _, name := range []string{"../uki/manifest.json", "uki/../organization.atollorg", "organization.atollorg", k.name + ".other", "repo/objects/not-a-hash.filez"} {
			if _, err := source(ctx, name, 65536); err == nil {
				t.Fatalf("invalid member %s", name)
			}
		}
		if k.calls != 0 {
			t.Fatal("read an invalid member")
		}
		k.data = bytes.Repeat([]byte{7}, chunk+7)
		read := func(limit int) ([]byte, error) {
			k.calls = 0
			r, err := source(ctx, k.name, int64(limit))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			return io.ReadAll(r)
		}
		got, err := read(len(k.data))
		if err != nil || !bytes.Equal(got, k.data) || k.calls != 2 {
			t.Fatal(err, len(got), k.calls)
		}
		if _, err := read(chunk); err == nil || k.calls != 2 {
			t.Fatal("accepted oversized member", k.calls)
		}
		k.removed = true
		if _, err := read(len(k.data)); err == nil {
			t.Fatal("ignored removal")
		}
		k.removed = false
		k.oversized = true
		if _, err := read(len(k.data)); err == nil {
			t.Fatal("accepted oversized frame")
		}
		k.oversized = false
		cancelCtx, cancel := context.WithCancel(ctx)
		r, err := source(cancelCtx, k.name, int64(len(k.data)))
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := r.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, err := r.Read(b[:]); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		r.Close()
	}
}
