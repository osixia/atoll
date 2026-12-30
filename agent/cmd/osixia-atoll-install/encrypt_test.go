package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func chainFixture(t *testing.T, tpm string, setup byte) chainPaths {
	dir := t.TempDir()
	c := chainPaths{efivars: filepath.Join(dir, "efivars"), tpm: filepath.Join(dir, "tpm"), enroll: filepath.Join(dir, "enroll")}
	for _, d := range []string{c.efivars, filepath.Join(c.tpm, "tpm0"), c.enroll} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(c.tpm, "tpm0/tpm_version_major"), []byte(tpm+"\n"), 0o644)
	os.WriteFile(filepath.Join(c.efivars, "SetupMode-"+efiGlobal), []byte{6, 0, 0, 0, setup}, 0o644)
	for _, e := range enrollments {
		os.WriteFile(filepath.Join(c.enroll, e.name+".auth"), []byte("auth of "+e.name), 0o644)
	}
	return c
}

func TestStrongChain(t *testing.T) {
	if ok, why := chainFixture(t, "2", 1).strong(); !ok {
		t.Fatal(why)
	}
	for _, c := range []struct {
		tpm   string
		setup byte
		why   string
	}{{"1", 1, "TPM"}, {"2", 0, "Setup mode"}} {
		if ok, why := chainFixture(t, c.tpm, c.setup).strong(); ok || !strings.Contains(why, c.why) {
			t.Fatalf("%+v: %v %q", c, ok, why)
		}
	}
	c := chainFixture(t, "2", 1)
	os.Remove(filepath.Join(c.enroll, "KEK.auth"))
	if ok, _ := c.strong(); ok {
		t.Fatal("strong without the KEK")
	}
}

// Each variable written once with its attributes; a firmware still in
// Setup mode after PK is an error.
func TestEnroll(t *testing.T) {
	c := chainFixture(t, "2", 0)
	if err := c.enrollKeys(c.versionDB()); err != nil {
		t.Fatal(err)
	}
	for _, e := range enrollments {
		b, err := os.ReadFile(filepath.Join(c.efivars, e.name+"-"+e.guid))
		if err != nil || !bytes.Equal(b, append([]byte{0x27, 0, 0, 0}, "auth of "+e.name...)) {
			t.Fatalf("%s: %q %v", e.name, b, err)
		}
	}
	// A repair enrolls the db root was bound to, not that of the version.
	before := filepath.Join(c.enroll, "db-1.auth")
	os.WriteFile(before, []byte("the db enrolled before"), 0o644)
	if err := c.enrollKeys(before); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(c.efivars, enrollments[0].name+"-"+enrollments[0].guid)); !bytes.HasSuffix(b, []byte("the db enrolled before")) {
		t.Fatalf("%q", b)
	}
	if err := chainFixture(t, "2", 1).enrollKeys("/dev/null"); err == nil {
		t.Fatal("Setup mode after PK not seen")
	}
}

// A firmware that refuses a key stops there: PK, which leaves Setup mode,
// is never written over a db or a KEK it did not take.
func TestEnrollRefused(t *testing.T) {
	for i, refused := range enrollments {
		c := chainFixture(t, "2", 1)
		// A directory in its place: the write fails.
		os.Mkdir(filepath.Join(c.efivars, refused.name+"-"+refused.guid), 0o755)
		if err := c.enrollKeys(c.versionDB()); err == nil || !strings.Contains(err.Error(), "Secure Boot "+refused.name) {
			t.Fatalf("%s refused: %v", refused.name, err)
		}
		for _, e := range enrollments[i+1:] {
			if _, err := os.Stat(filepath.Join(c.efivars, e.name+"-"+e.guid)); !os.IsNotExist(err) {
				t.Fatalf("%s written after %s refused", e.name, refused.name)
			}
		}
	}
}

func TestStartKey(t *testing.T) {
	dir := t.TempDir()
	file, err := startKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if st, _ := os.Stat(file); len(b) != 32 || st.Mode().Perm() != 0o600 {
		t.Fatalf("%d bytes", len(b))
	}
	wipeFile(file)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("key file left")
	}
}

// The key of data: random, in the /etc of root, readable by root alone,
// never written over.
func TestDataKey(t *testing.T) {
	etc := t.TempDir()
	file, err := dataKey(etc)
	if err != nil {
		t.Fatal(err)
	}
	if file != filepath.Join(etc, "cryptsetup-keys.d/osixia-atoll-data.key") {
		t.Fatal(file)
	}
	b, _ := os.ReadFile(file)
	st, _ := os.Stat(file)
	dir, _ := os.Stat(filepath.Dir(file))
	if len(b) != 32 || st.Mode().Perm() != 0o400 || dir.Mode().Perm() != 0o700 {
		t.Fatalf("%d bytes, %v, %v", len(b), st.Mode(), dir.Mode())
	}
	if _, err := dataKey(etc); err == nil {
		t.Fatal("key written over")
	}
}

func TestDataCrypttab(t *testing.T) {
	etc := t.TempDir()
	if err := dataMountEncrypted(etc, "33333333-3333-4333-8333-333333333333"); err != nil {
		t.Fatal(err)
	}
	tab, _ := os.ReadFile(filepath.Join(etc, "crypttab"))
	// By its key in root, never by the TPM.
	if !strings.Contains(string(tab), "\nosixia-atoll-data /dev/disk/by-partuuid/33333333-3333-4333-8333-333333333333 /etc/cryptsetup-keys.d/osixia-atoll-data.key headless\n") ||
		strings.Contains(string(tab), "tpm2") {
		t.Fatalf("%s", tab)
	}
	unit, _ := os.ReadFile(filepath.Join(etc, "systemd/system", dataUnit))
	if !strings.Contains(string(unit), "What=/dev/mapper/osixia-atoll-data\n") {
		t.Fatalf("%s", unit)
	}
}

func TestLocaleIn(t *testing.T) {
	tree := t.TempDir()
	if got := localeIn(tree, "fr"); got != "C.UTF-8" {
		t.Fatal(got)
	}
	for language, base := range map[string]string{"fr": "fr_FR", "en": "en_GB"} {
		dir := filepath.Join(tree, "usr/lib/locale", base+".utf8")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if got := localeIn(tree, language); got != "C.UTF-8" {
			t.Fatalf("empty directory accepted: %s", got)
		}
		if err := os.WriteFile(filepath.Join(dir, "LC_CTYPE"), []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := localeIn(tree, language); got != base+".UTF-8" {
			t.Fatal(got)
		}
	}
	if got := localeIn(tree, "de"); got != "C.UTF-8" {
		t.Fatal(got)
	}
}

// The key of root: random, beside that of data, readable by root alone,
// never written over.
func TestRootKey(t *testing.T) {
	etc := t.TempDir()
	data, _ := dataKey(etc)
	file, err := rootKey(etc)
	if err != nil {
		t.Fatal(err)
	}
	if file != filepath.Join(etc, "cryptsetup-keys.d/osixia-atoll-root.key") {
		t.Fatal(file)
	}
	b, _ := os.ReadFile(file)
	d, _ := os.ReadFile(data)
	st, _ := os.Stat(file)
	if len(b) != 32 || bytes.Equal(b, d) || st.Mode().Perm() != 0o400 {
		t.Fatalf("%d bytes, %v", len(b), st.Mode())
	}
	if _, err := rootKey(etc); err == nil {
		t.Fatal("key written over")
	}
}
