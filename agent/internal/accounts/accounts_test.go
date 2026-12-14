package accounts

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

// An account of userdb alone is found by its record, the one by number a
// link to the one by name; a record that lies, is not its owner's or
// leaves the folder is refused; an unknown number stays unknown.
func TestLookupIdUserdb(t *testing.T) {
	dir := t.TempDir()
	Dir, owner = dir, uint32(os.Getuid())
	t.Cleanup(func() { Dir, owner = "/run/userdb", 0 })
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("osixia-atoll-p1.user", `{"userName":"osixia-atoll-p1","uid":39990,"gid":39990,"disposition":"regular","locked":true,"shell":"/usr/sbin/nologin","homeDirectory":"/var/lib/osixia-atoll/people/39990/home"}`)
	if err := os.Symlink("osixia-atoll-p1.user", filepath.Join(dir, "39990.user")); err != nil {
		t.Fatal(err)
	}
	u, err := LookupId("39990")
	if err != nil || u.Username != "osixia-atoll-p1" || u.Gid != "39990" || u.HomeDir != "/var/lib/osixia-atoll/people/39990/home" {
		t.Fatalf("found %+v, %v", u, err)
	}
	var unknown user.UnknownUserIdError
	if _, err := LookupId("39991"); !errors.As(err, &unknown) {
		t.Fatalf("unknown: %v", err)
	}
	write("39992.user", `{"userName":"x","uid":1,"gid":1}`)
	if _, err := LookupId("39992"); err == nil {
		t.Fatal("a record of another number accepted")
	}
	outside := filepath.Join(t.TempDir(), "x.user")
	if err := os.WriteFile(outside, []byte(`{"userName":"x","uid":39993,"gid":39993}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "39993.user")); err != nil {
		t.Fatal(err)
	}
	if _, err := LookupId("39993"); err == nil {
		t.Fatal("a record outside the folder accepted")
	}
	owner = uint32(os.Getuid()) + 1
	if _, err := LookupId("39990"); err == nil {
		t.Fatal("a record of another owner accepted")
	}
	if _, err := LookupId("039990"); err == nil {
		t.Fatal("a number written otherwise accepted")
	}
}
