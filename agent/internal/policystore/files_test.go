package policystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

func put(t *testing.T, s *Store, data []byte) string {
	t.Helper()
	sum := sha256.Sum256(data)
	print := hex.EncodeToString(sum[:])
	for offset := 0; offset < len(data); offset += FilePart {
		done, err := s.PutFile(print, uint64(offset), uint64(len(data)), data[offset:min(offset+FilePart, len(data))])
		if err != nil || done != (offset+FilePart >= len(data)) {
			t.Fatalf("part at %d: %v %v", offset, done, err)
		}
	}
	return print
}

// A file is added by parts in order, kept under its print once it matches;
// a policy refers only to files kept; the file is read by parts, for the
// policy that refers to it; it goes when no policy refers to it any more.
func TestFilesOfThePolicy(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	picture := bytes.Repeat([]byte("picture "), 40000)
	missing := policy.Organization{Background: policy.FileRef(hex.EncodeToString(make([]byte, 32)))}
	if _, err := s.SetOrganization(missing); err == nil {
		t.Fatal("a policy without its file kept")
	}
	print := put(t, s, picture)
	with := policy.Organization{Background: policy.FileRef(print)}
	if _, err := s.SetOrganization(with); err != nil {
		t.Fatal(err)
	}
	var read []byte
	for {
		part, size, err := s.ReadFile("p1", print, uint64(len(read)))
		if err != nil || size != uint64(len(picture)) {
			t.Fatalf("read at %d: %v", len(read), err)
		}
		if read = append(read, part...); len(read) == len(picture) {
			break
		}
	}
	if !bytes.Equal(read, picture) {
		t.Fatal("read back another file")
	}
	// Out of order, or not matching its print, nothing is kept.
	if _, err := s.PutFile(print, 5, 10, []byte("x")); err == nil {
		t.Fatal("a part out of order accepted")
	}
	other := hex.EncodeToString(make([]byte, 32))
	if done, err := s.PutFile(other, 0, 3, []byte("abc")); done || err == nil {
		t.Fatal("a file not matching its print kept")
	}
	if _, _, err := s.ReadFile("p1", other, 0); err == nil {
		t.Fatal("a file no policy refers to read")
	}
	if _, err := s.SetOrganization(policy.Organization{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, filesDir, print)); err == nil {
		// Kept as the last one added, which a policy may refer to next.
		put(t, s, []byte("another"))
		if _, err := s.SetOrganization(policy.Organization{Name: "Atelier"}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, filesDir, print)); err == nil {
			t.Fatal("a file no policy refers to kept")
		}
	}
	// One changed by hand under its print is refused.
	tampered := put(t, s, []byte("tampered"))
	if _, err := s.SetOrganization(policy.Organization{Background: policy.FileRef(tampered)}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, filesDir, tampered), []byte("changed!"), 0o600)
	if _, _, err := s.ReadFile("p1", tampered, 0); err == nil {
		t.Fatal("a file changed by hand read")
	}
}
