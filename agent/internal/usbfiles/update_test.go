package usbfiles

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

const testUpdateFolder = "osixia-atoll-1.0-abcdef0123456789"

var testUpdateObject = "repo/objects/ab/" + strings.Repeat("c", 62) + ".filez"

func testUpdateStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	u, err := newUpdateWrite(root, testUpdateFolder)
	if err != nil {
		t.Fatal(err)
	}
	u.seqPath, u.sequence = filepath.Join(t.TempDir(), "sequence"), "1"
	if err := os.WriteFile(u.seqPath, []byte(u.sequence), 0600); err != nil {
		t.Fatal(err)
	}
	u.p = Partition{"1-2", "part"}
	u.unmount = func() error { return nil }
	s := &Store{UpdateWrites: true, update: u}
	t.Cleanup(func() { s.mu.Lock(); defer s.mu.Unlock(); _ = s.closeUpdate() })
	return s, root
}

func updatePart(name string) *usbvmv1.WriteFile {
	return &usbvmv1.WriteFile{BusId: "1-2", Dir: testUpdateFolder, Name: name, Data: []byte("abc"), Last: true}
}

func TestUpdateFolderPublishedOnce(t *testing.T) {
	s, root := testUpdateStore(t)
	r := updatePart(testUpdateObject)
	r.Last = false
	if got := s.Write(r); got.Error != "" {
		t.Fatal(got)
	}
	r.Last, r.Offset = true, 3
	if got := s.Write(r); got.Error != "" {
		t.Fatal(got)
	}
	if _, err := os.Stat(filepath.Join(root, testUpdateFolder)); !os.IsNotExist(err) {
		t.Fatal("visible before manifest")
	}
	if got := s.Write(updatePart(usbvm.UpdateManifest)); got.Error != "" || s.update != nil {
		t.Fatal(got)
	}
	if b, err := os.ReadFile(filepath.Join(root, testUpdateFolder, testUpdateObject)); err != nil || string(b) != "abcabc" {
		t.Fatal(string(b), err)
	}
	if _, err := newUpdateWrite(root, testUpdateFolder); err == nil {
		t.Fatal("reused folder")
	}
	if got := s.Write(r); got.Error == "" {
		t.Fatal("resumed after publication")
	}
}

func TestUpdateRefusesUnsafeWrites(t *testing.T) {
	for _, test := range []string{"link", "traversal", "duplicate", "changed", "removed", "destination", "overflow", "offset", "wrong version", "size", "outside VM"} {
		t.Run(test, func(t *testing.T) {
			s, root := testUpdateStore(t)
			r := updatePart(testUpdateObject)
			var err error
			switch test {
			case "link":
				err = os.Symlink(t.TempDir(), filepath.Join(root, partial(r.Dir), "repo"))
			case "traversal":
				r.Name = "uki/../manifest.json"
			case "duplicate":
				if got := s.Write(r); got.Error != "" {
					t.Fatal(got)
				}
			case "changed":
				err = os.WriteFile(s.update.seqPath, []byte("2"), 0600)
				r.Name = usbvm.UpdateManifest
			case "removed":
				err = os.Remove(s.update.seqPath)
			case "destination":
				err = os.Mkdir(filepath.Join(root, r.Dir), 0755)
				r.Name = usbvm.UpdateManifest
			case "overflow":
				r.Offset = ^uint64(0)
			case "offset":
				r.Offset = 1
			case "wrong version":
				r.Name = "uki/osixia-atoll-2.0-a.efi"
			case "size":
				r.Name = "uki/manifest.sig"
				r.Data = make([]byte, 65)
			case "outside VM":
				s.UpdateWrites = false
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Write(r); got.Error == "" {
				t.Fatal("accepted", got)
			}
			if _, err := os.Stat(filepath.Join(root, r.Dir, usbvm.UpdateManifest)); !os.IsNotExist(err) {
				t.Fatal("published")
			}
		})
	}
}

func TestUpdateExcludesTransfer(t *testing.T) {
	s, _ := testUpdateStore(t)
	if _, err := s.Transfer("1-2"); err == nil {
		t.Fatal("transferred while mounted")
	}
	release, err := s.Transfer("1-3")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	r := updatePart(testUpdateObject)
	r.NewDir, r.BusId = true, "1-3"
	s.Wake = func() { t.Fatal("woke a transferred disk") }
	if err := s.closeUpdate(); err != nil {
		t.Fatal(err)
	}
	if got := s.Write(r); got.Error == "" {
		t.Fatal("mounted during transfer")
	}
}

func TestUpdateMountReserved(t *testing.T) {
	s, _ := testUpdateStore(t)
	s.Block = t.TempDir()
	s.List(&usbvmv1.ListFiles{})
	for _, bus := range []string{"1-2", "1-3"} {
		if r := s.Read(&usbvmv1.ReadFile{BusId: bus, Path: "part/x"}); r.Error != errUpdate.Error() {
			t.Fatal(r)
		}
	}
	if got := s.Write(updatePart(testUpdateObject)); got.Error != "" {
		t.Fatal(got)
	}
}
