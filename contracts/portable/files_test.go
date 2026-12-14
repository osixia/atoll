package portable

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSparseRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data := []byte("headerend")
	sum := sha256.Sum256(data)
	description := File{Path: "disk", Print: hex.EncodeToString(sum[:]), Size: 64 << 30, Sparse: true, Extents: []Range{{Offset: 0, Length: 6}, {Offset: (64 << 30) - 3, Length: 3}}}
	if err := Validate([]File{description}); err != nil {
		t.Fatal(err)
	}
	writer := NewWriter(f, description)
	if _, err := io.Copy(writer, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Finish(); err != nil {
		t.Fatal(err)
	}
	info, _ := f.Stat()
	if info.Size() != description.Size {
		t.Fatal("logical disk size lost")
	}
	restored, err := io.ReadAll(description.Reader(f))
	if err != nil || !bytes.Equal(restored, data) {
		t.Fatalf("data: %q %v", restored, err)
	}
	if description.StoredSize() != int64(len(data)) {
		t.Fatal("empty zones included")
	}
	var hole [1]byte
	if _, err := f.ReadAt(hole[:], 32<<30); err != nil || hole[0] != 0 {
		t.Fatal("hole not restored")
	}
}
func TestSparseRangesRefused(t *testing.T) {
	sum := sha256.Sum256(nil)
	base := File{Path: "file", Size: 100, Sparse: true, Print: hex.EncodeToString(sum[:])}
	for _, ranges := range [][]Range{{{Offset: -1, Length: 1}}, {{Offset: 0, Length: 0}}, {{Offset: 0, Length: 101}}, {{Offset: 20, Length: 20}, {Offset: 30, Length: 20}}, {{Offset: 99, Length: 1 << 62}}} {
		f := base
		f.Extents = ranges
		if Validate([]File{f}) == nil {
			t.Fatalf("bad extents: %+v", ranges)
		}
	}
}
