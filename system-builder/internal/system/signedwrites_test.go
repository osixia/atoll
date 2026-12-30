package system

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var enrollTime = time.Date(2026, 12, 13, 10, 11, 12, 0, time.UTC)

// offlineKeys are PK and KEK in a directory of their own, and the directory
// of a build: the db key and its certificate alone, before enroll.
func offlineKeys(t *testing.T) (offline, build string) {
	t.Helper()
	offline, build = t.TempDir(), t.TempDir()
	for _, name := range []string{"PK", "KEK"} {
		if err := NewSecureBootKey(offline, name, "Example"); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewSecureBootKey(build, "db", "Example"); err != nil {
		t.Fatal(err)
	}
	return offline, build
}

func mustEnroll(t *testing.T, o EnrollOptions) []string {
	t.Helper()
	if o.At.IsZero() {
		o.At = enrollTime
	}
	written, err := Enroll(o)
	if err != nil {
		t.Fatal(err)
	}
	return written
}

// The build has all it needs without the private keys of PK and KEK, which
// neither its directory nor that of its virtual machine ever holds; enroll
// signs nothing again that is already signed.
func TestBuildWithoutOfflineKeys(t *testing.T) {
	offline, build := offlineKeys(t)
	if _, err := LoadSignedWrites(build, nil); err == nil {
		t.Fatal("a build without the signed writes")
	}
	if got := strings.Join(mustEnroll(t, EnrollOptions{Dir: build, Keys: offline}), " "); got != "PK.crt PK.auth KEK.crt KEK.auth db.auth" {
		t.Fatal(got)
	}
	if got := mustEnroll(t, EnrollOptions{Dir: build, Keys: offline, At: enrollTime.Add(time.Hour)}); len(got) != 0 {
		t.Fatalf("signed again: %v", got)
	}
	writes, err := LoadSignedWrites(build, nil)
	if err != nil || len(writes) != 3 {
		t.Fatalf("%d writes, %v", len(writes), err)
	}
	if err := RefuseOfflineKeys(build); err != nil {
		t.Fatal(err)
	}
	if err := NewPCRPolicyKey(build); err != nil {
		t.Fatal(err)
	}

	// Were they there, they would stay out of the virtual machine.
	for _, name := range []string{"PK.key", "KEK.key"} {
		if err := copyFile(filepath.Join(offline, name), filepath.Join(build, name), 0o600); err != nil {
			t.Fatal(err)
		}
		if RefuseOfflineKeys(build) == nil {
			t.Fatalf("a version to publish built beside %s", name)
		}
		in := t.TempDir()
		key := filepath.Join(in, "key")
		os.WriteFile(key, []byte("key"), 0o600)
		into := filepath.Join(in, "in")
		if err := os.Mkdir(into, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := prepareInputs(into, BuildOptions{Key: key, SecureBoot: build}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(into, SecureBootDir, name)); err == nil {
			t.Fatalf("%s in the virtual machine of the build", name)
		}
		if _, err := LoadSignedWrites(filepath.Join(into, SecureBootDir), nil); err != nil {
			t.Fatalf("the build of the virtual machine: %v", err)
		}
		os.Remove(filepath.Join(build, name))
	}
}

// Everything that is not what was signed for this db key and these UKIs
// stops the build.
func TestLoadSignedWritesRefuses(t *testing.T) {
	offline, build := offlineKeys(t)
	a, b := strings.Repeat("ab", 32), strings.Repeat("01", 32)
	mustEnroll(t, EnrollOptions{Dir: build, Keys: offline, Revoked: []string{a}})
	if _, err := LoadSignedWrites(build, []string{a}); err != nil {
		t.Fatal(err)
	}
	other, otherBuild := offlineKeys(t)
	mustEnroll(t, EnrollOptions{Dir: otherBuild, Keys: other, Revoked: []string{a}})

	for _, revoked := range [][]string{nil, {b}, {a, b}} {
		if _, err := LoadSignedWrites(build, revoked); err == nil || !strings.Contains(err.Error(), "enroll -revoked-ukis") {
			t.Errorf("revoked %v: %v", revoked, err)
		}
	}
	swap := func(name string, content []byte) {
		t.Helper()
		path := filepath.Join(build, name)
		old, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if content == nil {
			os.Remove(path)
		} else {
			os.WriteFile(path, content, 0o600)
		}
		if _, err := LoadSignedWrites(build, []string{a}); err == nil {
			t.Errorf("%s changed: accepted", name)
		}
		os.WriteFile(path, old, 0o600)
	}
	read := func(dir, name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, name := range []string{"PK.auth", "KEK.auth", "db.auth", "dbx.auth"} {
		swap(name, nil)                    // missing
		swap(name, read(otherBuild, name)) // signed by other keys
		good := read(build, name)
		for _, at := range []int{0, 5, 20, 45, len(good) / 2, len(good) - 1} {
			bad := bytes.Clone(good)
			bad[at] ^= 1
			swap(name, bad)
		}
		swap(name, append(bytes.Clone(good), 0))
		swap(name, good[:30])
	}
	swap("dbx.auth", read(build, "db.auth")) // a write of another variable
	swap("db.auth", read(build, "KEK.auth"))
	swap("PK.crt", read(offline, "KEK.crt"))

	// Another db key than the one enrolled.
	swap("db.key", read(otherBuild, "db.key"))
	next := t.TempDir()
	if err := NewSecureBootKey(next, "db", "Example"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"db.key", "db.crt"} {
		os.WriteFile(filepath.Join(build, name), read(next, name), 0o600)
	}
	if _, err := LoadSignedWrites(build, []string{a}); err == nil || !strings.Contains(err.Error(), "db.auth does not hold db.crt") {
		t.Fatalf("a db no computer knows: %v", err)
	}
}

// db goes from the old key to both, then to the new one, each list kept
// with its write, later than the one before; never from one to the other
// at once, nor dbx to a shorter list.
func TestEnrollReplacesDB(t *testing.T) {
	offline, build := offlineKeys(t)
	mustEnroll(t, EnrollOptions{Dir: build, Keys: offline})
	first, err := os.ReadFile(filepath.Join(build, "db.auth"))
	if err != nil {
		t.Fatal(err)
	}
	next := t.TempDir()
	if err := NewSecureBootKey(next, "db", "Example"); err != nil {
		t.Fatal(err)
	}
	old, new := filepath.Join(build, "db.crt"), filepath.Join(next, "db.crt")
	if _, err := Enroll(EnrollOptions{Dir: build, Keys: offline, DB: []string{new}, At: enrollTime}); err == nil {
		t.Fatal("the old key taken away before the new one is there")
	}
	if _, err := Enroll(EnrollOptions{Dir: build, Keys: offline, DB: []string{old, old}, At: enrollTime}); err == nil {
		t.Fatal("a certificate twice")
	}
	// At the same second: later all the same.
	if got := strings.Join(mustEnroll(t, EnrollOptions{Dir: build, Keys: offline, DB: []string{old, new}}), " "); got != "db-1.auth db.auth" {
		t.Fatal(got)
	}
	if kept, _ := os.ReadFile(filepath.Join(build, "db-1.auth")); !bytes.Equal(kept, first) {
		t.Fatal("the write of the list before is not kept")
	}
	// Both sign a version; without -db, the list stays.
	a := strings.Repeat("ab", 32)
	if got := strings.Join(mustEnroll(t, EnrollOptions{Dir: build, Keys: offline, Revoked: []string{a}}), " "); got != "dbx.auth" {
		t.Fatal(got)
	}
	for _, name := range []string{"db.key", "db.crt"} {
		b, err := os.ReadFile(filepath.Join(next, name))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(build, name), b, 0o600)
	}
	if _, err := LoadSignedWrites(build, []string{a}); err != nil {
		t.Fatal(err)
	}
	mustEnroll(t, EnrollOptions{Dir: build, Keys: offline, DB: []string{new}})
	writes, err := LoadSignedWrites(build, []string{a})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range enrollmentFiles(writes) {
		names = append(names, filepath.Base(f.Path))
	}
	if got := strings.Join(names, " "); got != "db-1.auth db-2.auth db.auth KEK.auth PK.auth dbx.auth" {
		t.Fatal(got)
	}
	if !writes[2].at.After(writes[1].at) || !writes[1].at.After(writes[0].at) {
		t.Fatal("times of the writes of db")
	}
	if _, err := Enroll(EnrollOptions{Dir: build, Keys: offline, Revoked: []string{strings.Repeat("01", 32)}, At: enrollTime}); err == nil {
		t.Fatal("dbx shortened")
	}
	// A gap in the lists.
	if err := os.Remove(filepath.Join(build, "db-1.auth")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSignedWrites(build, []string{a}); err == nil {
		t.Fatal("a list of db missing accepted")
	}
}
