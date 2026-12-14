package portable

import (
	"strings"
	"testing"
)

func TestPortablePackageRejectsDuplicateLayerInOneIslet(t *testing.T) {
	print := strings.Repeat("a", 64)
	p := Package{
		Format: PackageFormat, PackageID: print,
		SourceIslets: map[string]string{"first": "islet-1", "second": "islet-2"},
		SourceLayers: map[string][]string{"first": {print}, "second": {print}},
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("shared layer refused: %v", err)
	}
	p.SourceLayers["first"] = []string{print, print}
	if err := p.Validate(); err == nil {
		t.Fatal("cycle represented by repeated layer accepted")
	}
}

func TestRestoreCopiesKeepsPackageAndOnlyOneDiskPreparation(t *testing.T) {
	p := Package{
		SourceIslets: map[string]string{"first": "islet-1", "second": "islet-2"},
		SourceLayers: map[string][]string{"first": {"frozen"}, "second": {"frozen"}},
		Files: []File{
			{Path: "Documents/file", Size: 30},
			{Path: "islets/islet-1/disk.qcow2", Size: 1 << 30, Sparse: true, Extents: []Range{{Offset: 100, Length: 8}}},
			{Path: "islets/islet-1/uefi-vars.fd", Size: 5},
			{Path: "islets/islet-2/disk.qcow2", Size: 10},
			{Path: "islets/images/frozen/reference.qcow2", Size: 20},
		},
	}
	payload, scratch := p.RestoreCopies()
	if payload != 73 || scratch != 33 {
		t.Fatalf("payload and maximum copy = %d and %d", payload, scratch)
	}
	p.Files[0].Size = 40
	if _, scratch := p.RestoreCopies(); scratch != 40 {
		t.Fatalf("restoring the documents takes %d bytes", scratch)
	}
}
