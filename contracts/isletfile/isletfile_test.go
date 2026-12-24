package isletfile

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

var (
	testPublic, testPrivate = testKey(1)
	testKeys                = []Key{{Publisher: "osixia", Public: testPublic}}
	testDisk                = []byte("not really a qcow2 disk")
)

func testKey(seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return private.Public().(ed25519.PublicKey), private
}

func testManifest() Manifest {
	sum := sha256.Sum256(testDisk)
	return Manifest{
		Format: Format, Name: "Debian", Description: "Un ordinateur Debian.", Version: "2026.11.1",
		System: "linux", Architecture: "amd64", Created: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC),
		Publisher: &Publisher{ID: "osixia", Islet: "debian"},
		Disk:      Disk{Size: int64(len(testDisk)), Capacity: 40 << 30, SHA256: hex.EncodeToString(sum[:])},
		Wishes:    Wishes{MemoryMiB: 4096, CPUs: 4, Screens: 2, Graphics3D: true, Backups: true},
	}
}

func encode(t testing.TB, m Manifest) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sign(raw []byte, public ed25519.PublicKey, private ed25519.PrivateKey) []byte {
	id := KeyID(public)
	return append(id[:], ed25519.Sign(private, signedBytes(raw))...)
}

type entry struct {
	name string
	data []byte
	edit func(*tar.Header)
}

func archive(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.data)), Typeflag: tar.TypeReg}
		if e.edit != nil {
			e.edit(h)
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func signedFile(t testing.TB, m Manifest) []byte {
	t.Helper()
	raw := encode(t, m)
	return archive(t, entry{name: entryManifest, data: raw},
		entry{name: entrySignature, data: sign(raw, testPublic, testPrivate)},
		entry{name: entryDisk, data: testDisk})
}

func unsignedFile(t testing.TB, m Manifest) []byte {
	t.Helper()
	return archive(t, entry{name: entryManifest, data: encode(t, m)}, entry{name: entryDisk, data: testDisk})
}

func readAll(t *testing.T, data []byte) *File {
	t.Helper()
	f, err := Open(bytes.NewReader(data), testKeys)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(f.Disk())
	if err != nil || !bytes.Equal(got, testDisk) {
		t.Fatalf("disk: %q, %v", got, err)
	}
	if err := f.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return f
}

func TestSignedFile(t *testing.T) {
	f := readAll(t, signedFile(t, testManifest()))
	if !f.Verified || f.Manifest.Publisher == nil || f.Manifest.Publisher.Islet != "debian" {
		t.Fatalf("verified %v, publisher %+v", f.Verified, f.Manifest.Publisher)
	}
}

// What the file forbids is read as written, signed or not; a file that
// forbids nothing says nothing of it, as those made before.
func TestLimits(t *testing.T) {
	m := testManifest()
	if raw := encode(t, m); bytes.Contains(raw, []byte("noRe")) {
		t.Fatalf("limits written: %s", raw)
	}
	m.Wishes.Limits = Limits{NoRemoval: true}
	for _, data := range [][]byte{signedFile(t, m), unsignedFile(t, m)} {
		if got := readAll(t, data).Manifest.Wishes.Limits; got != m.Wishes.Limits {
			t.Fatalf("limits %+v", got)
		}
	}
	raw := bytes.Replace(encode(t, m), []byte("noRemoval"), []byte("NoRemoval"), 1)
	if _, _, err := VerifyManifest(raw, nil, testKeys); err == nil {
		t.Fatal("a misspelled limit accepted")
	}
}

func TestUnsignedFileNamesNobody(t *testing.T) {
	f := readAll(t, unsignedFile(t, testManifest()))
	if f.Verified || f.Manifest.Publisher != nil {
		t.Fatalf("verified %v, publisher %+v", f.Verified, f.Manifest.Publisher)
	}
}

func TestUnknownKeyIsUnverified(t *testing.T) {
	public, private := testKey(2)
	raw := encode(t, testManifest())
	f := readAll(t, archive(t, entry{name: entryManifest, data: raw},
		entry{name: entrySignature, data: sign(raw, public, private)},
		entry{name: entryDisk, data: testDisk}))
	if f.Verified || f.Manifest.Publisher != nil {
		t.Fatalf("verified %v, publisher %+v", f.Verified, f.Manifest.Publisher)
	}
}

func TestSignatures(t *testing.T) {
	raw := encode(t, testManifest())
	good := sign(raw, testPublic, testPrivate)

	other := testManifest()
	other.Name = "Autre"
	tampered := encode(t, other)

	wrongID := bytes.Clone(good)
	_, private := testKey(2)
	copy(wrongID[keyIDSize:], ed25519.Sign(private, signedBytes(raw)))

	noDomain := bytes.Clone(good)
	copy(noDomain[keyIDSize:], ed25519.Sign(testPrivate, raw))

	for name, c := range map[string]struct{ manifest, sig []byte }{
		"manifest changed after signing": {tampered, good},
		"another key under a known id":   {raw, wrongID},
		"signature without the domain":   {raw, noDomain},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Open(bytes.NewReader(archive(t, entry{name: entryManifest, data: c.manifest},
				entry{name: entrySignature, data: c.sig}, entry{name: entryDisk, data: testDisk})), testKeys)
			if !errors.Is(err, ErrBadSignature) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestKeySpeaksOnlyForItsPublisher(t *testing.T) {
	for name, publisher := range map[string]*Publisher{
		"another publisher": {ID: "someone", Islet: "debian"},
		"no publisher":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			m := testManifest()
			m.Publisher = publisher
			if _, err := Open(bytes.NewReader(signedFile(t, m)), testKeys); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestArchiveShape(t *testing.T) {
	raw := encode(t, testManifest())
	sig := sign(raw, testPublic, testPrivate)
	manifest := entry{name: entryManifest, data: raw}
	disk := entry{name: entryDisk, data: testDisk}
	for name, entries := range map[string][]entry{
		"disk first":         {disk, manifest},
		"signature first":    {{name: entrySignature, data: sig}, manifest, disk},
		"path in a name":     {{name: "../" + entryManifest, data: raw}, disk},
		"directory prefix":   {manifest, {name: "./" + entryDisk, data: testDisk}},
		"other entry":        {manifest, {name: "extra", data: []byte("x")}, disk},
		"two signatures":     {manifest, {name: entrySignature, data: sig}, {name: entrySignature, data: sig}, disk},
		"short signature":    {manifest, {name: entrySignature, data: sig[:10]}, disk},
		"oversized manifest": {{name: entryManifest, data: make([]byte, MaxManifest+1)}, disk},
		"missing disk":       {manifest},
		"symbolic link":      {manifest, {name: entryDisk, edit: func(h *tar.Header) { h.Typeflag = tar.TypeSymlink; h.Linkname = "/etc/shadow"; h.Size = 0 }}},
		"hard link":          {manifest, {name: entryDisk, edit: func(h *tar.Header) { h.Typeflag = tar.TypeLink; h.Linkname = entryManifest; h.Size = 0 }}},
		"directory":          {manifest, {name: entryDisk, edit: func(h *tar.Header) { h.Typeflag = tar.TypeDir; h.Size = 0 }}},
		"PAX path":           {manifest, {name: entryDisk, data: testDisk, edit: func(h *tar.Header) { h.Format = tar.FormatPAX; h.PAXRecords = map[string]string{"path": entryDisk} }}},
		"GNU format":         {manifest, {name: entryDisk, data: testDisk, edit: func(h *tar.Header) { h.Format = tar.FormatGNU }}},
		"disk size mismatch": {manifest, {name: entryDisk, data: append(bytes.Clone(testDisk), 'x')}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(bytes.NewReader(archive(t, entries...)), testKeys); !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestTrailing(t *testing.T) {
	file := unsignedFile(t, testManifest())
	end := func(data []byte) error {
		f, err := Open(bytes.NewReader(data), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, f.Disk()); err != nil {
			t.Fatal(err)
		}
		return f.Finish()
	}
	if err := end(append(bytes.Clone(file), make([]byte, 10<<10)...)); err != nil {
		t.Errorf("zero padding: %v", err)
	}
	if err := end(append(bytes.Clone(file), "hidden"...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("hidden data: %v", err)
	}
	if err := end(append(bytes.Clone(file), make([]byte, maxPadding+1<<10)...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("endless padding: %v", err)
	}
	extra := archive(t, entry{name: entryManifest, data: encode(t, testManifest())},
		entry{name: entryDisk, data: testDisk}, entry{name: "extra", data: []byte("x")})
	if err := end(extra); !errors.Is(err, ErrInvalid) {
		t.Errorf("entry after the disk: %v", err)
	}
}

func TestFinishNeedsTheWholeDisk(t *testing.T) {
	f, err := Open(bytes.NewReader(unsignedFile(t, testManifest())), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(f.Disk(), make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if err := f.Finish(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

// A disk over the 8 GiB of ustar goes through PAX, which is accepted for its
// size alone; here the file then ends early, as a truncated download does.
func TestLargeDiskTruncated(t *testing.T) {
	m := testManifest()
	m.Disk.Size = 9 << 30
	raw := encode(t, m)
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, h := range []*tar.Header{
		{Name: entryManifest, Mode: 0o600, Size: int64(len(raw)), Typeflag: tar.TypeReg},
		{Name: entryDisk, Mode: 0o600, Size: m.Disk.Size, Typeflag: tar.TypeReg},
	} {
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Name == entryManifest {
			if _, err := w.Write(raw); err != nil {
				t.Fatal(err)
			}
		}
	}
	f, err := Open(bytes.NewReader(buf.Bytes()), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := io.Copy(io.Discard, f.Disk()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("disk: %v", err)
	}
	if err := f.Finish(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Finish: %v", err)
	}
}

func TestManifestValues(t *testing.T) {
	for name, edit := range map[string]func(*Manifest){
		"newer format": func(m *Manifest) { m.Format = Format + 1 },
		"older format": func(m *Manifest) { m.Format = Format - 1 },
		"from of another size": func(m *Manifest) {
			m.From = &Parent{Name: "Debian", Version: "13", SHA256: strings.Repeat("a", 64), Capacity: m.Disk.Capacity + 1}
		},
		"from without print": func(m *Manifest) {
			m.From = &Parent{Name: "Debian", Version: "13", Capacity: m.Disk.Capacity}
		},
		"from itself": func(m *Manifest) {
			m.From = &Parent{Name: "Debian", Version: "13", SHA256: m.Disk.SHA256, Capacity: m.Disk.Capacity}
		},
		"no name":             func(m *Manifest) { m.Name = "" },
		"long name":           func(m *Manifest) { m.Name = strings.Repeat("a", 65) },
		"name on two lines":   func(m *Manifest) { m.Name = "De\nbian" },
		"spaces around":       func(m *Manifest) { m.Name = " Debian" },
		"long description":    func(m *Manifest) { m.Description = strings.Repeat("a", 281) },
		"version with a path": func(m *Manifest) { m.Version = "../1" },
		"unknown system":      func(m *Manifest) { m.System = "plan9" },
		"other architecture":  func(m *Manifest) { m.Architecture = "riscv64" },
		"no date":             func(m *Manifest) { m.Created = time.Time{} },
		"publisher with path": func(m *Manifest) { m.Publisher.Islet = "../debian" },
		"empty publisher":     func(m *Manifest) { m.Publisher = &Publisher{} },
		"negative disk":       func(m *Manifest) { m.Disk.Size = -1 },
		"disk too large":      func(m *Manifest) { m.Disk.Size = MaxDisk + 1 },
		"capacity too large":  func(m *Manifest) { m.Disk.Capacity = MaxCapacity + 1 },
		"no capacity":         func(m *Manifest) { m.Disk.Capacity = 0 },
		"short sha256":        func(m *Manifest) { m.Disk.SHA256 = "abc" },
		"uppercase sha256":    func(m *Manifest) { m.Disk.SHA256 = strings.ToUpper(m.Disk.SHA256) },
		"too little memory":   func(m *Manifest) { m.Wishes.MemoryMiB = 1 },
		"no processor":        func(m *Manifest) { m.Wishes.CPUs = 0 },
		"no screen":           func(m *Manifest) { m.Wishes.Screens = 0 },
		"too many screens":    func(m *Manifest) { m.Wishes.Screens = 17 },
		"ephemeral backups":   func(m *Manifest) { m.Wishes.Ephemeral = true },
	} {
		t.Run(name, func(t *testing.T) {
			m := testManifest()
			edit(&m)
			if _, err := ParseManifest(encode(t, m)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestManifestDecoding(t *testing.T) {
	good := string(encode(t, testManifest()))
	if _, err := ParseManifest([]byte(good)); err != nil {
		t.Fatal(err)
	}
	body := strings.TrimPrefix(good, "{")
	for name, raw := range map[string]string{
		"unknown name":         `{"devices":["/dev/sda"],` + body,
		"unknown nested":       strings.Replace(good, `"disk":{`, `"disk":{"backing":"/etc/shadow",`, 1),
		"misplaced name":       strings.Replace(good, `"disk":{`, `"disk":{"name":"x",`, 1),
		"other case":           strings.Replace(good, `"name":`, `"NAME":`, 1),
		"name given once more": `{"name":"Autre",` + body,
		"nested twice":         strings.Replace(good, `"disk":{`, `"disk":{"size":1,`, 1),
		"second value":         good + good,
		"trailing text":        good + "x",
		"array":                "[" + good + "]",
		"not JSON":             "tar",
		"empty":                "",
		"invalid UTF-8":        strings.Replace(good, "Debian", "Deb\xffian", 1),
		"string number":        strings.Replace(good, `"format":3`, `"format":"1"`, 1),
		"float number":         strings.Replace(good, `"format":3`, `"format":1.5`, 1),
		"huge number":          strings.Replace(good, `"format":3`, `"format":1e400`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(raw)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func FuzzOpen(f *testing.F) {
	f.Add(signedFile(f, testManifest()))
	f.Add(unsignedFile(f, testManifest()))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Open(bytes.NewReader(data), testKeys)
		if err != nil {
			if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrBadSignature) {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		if file.Verified != (file.Manifest.Publisher != nil) {
			t.Fatalf("verified %v, publisher %+v", file.Verified, file.Manifest.Publisher)
		}
		_, _ = io.Copy(io.Discard, file.Disk())
		_ = file.Finish()
	})
}

func FuzzParseManifest(f *testing.F) {
	f.Add(encode(f, testManifest()))
	f.Add([]byte(`{"a":[{"b":1},[]],"c":{}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if _, err := ParseManifest(raw); err != nil && !errors.Is(err, ErrInvalid) {
			t.Fatalf("unclassified error: %v", err)
		}
	})
}

// The tar writer of Go drops the sparse records of GNU, so this file is forged:
// an entry turned into a PAX header that names them. Reading the disk through
// them would give other bytes than the ones the manifest signs.
func TestPAXSparseRefused(t *testing.T) {
	records := ""
	for _, record := range []string{"GNU.sparse.major=0", "GNU.sparse.minor=1", "GNU.sparse.size=23", "GNU.sparse.numblocks=1", "GNU.sparse.map=0,23"} {
		// The length of a record counts itself; all of these take two digits.
		records += fmt.Sprintf("%d %s\n", len(record)+4, record)
	}
	raw := encode(t, testManifest())
	data := archive(t, entry{name: entryManifest, data: raw}, entry{name: "pax", data: []byte(records)}, entry{name: entryDisk, data: testDisk})

	// The header of the second entry follows the manifest and its padding.
	const block = 512
	header := data[block+(len(raw)+block-1)/block*block:][:block]
	if !bytes.HasPrefix(header, []byte("pax\x00")) {
		t.Fatalf("second header not found: %q", header[:8])
	}
	header[156] = tar.TypeXHeader
	copy(header[148:156], "        ")
	sum := 0
	for _, b := range header {
		sum += int(b)
	}
	copy(header[148:156], fmt.Sprintf("%06o\x00 ", sum))

	if _, err := Open(bytes.NewReader(data), testKeys); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "GNU.sparse") {
		t.Fatalf("got %v", err)
	}
}

func TestWriteIsRead(t *testing.T) {
	m := testManifest()
	raw := encode(t, m)
	var buf bytes.Buffer
	if err := Write(&buf, raw, sign(raw, testPublic, testPrivate), bytes.NewReader(testDisk), int64(len(testDisk))); err != nil {
		t.Fatal(err)
	}
	if f := readAll(t, buf.Bytes()); !f.Verified {
		t.Fatal("not verified")
	}
	buf.Reset()
	if err := Write(&buf, raw, nil, bytes.NewReader(testDisk), int64(len(testDisk))); err != nil {
		t.Fatal(err)
	}
	if f := readAll(t, buf.Bytes()); f.Verified {
		t.Fatal("verified")
	}
}

func TestSign(t *testing.T) {
	raw := encode(t, testManifest())
	if !bytes.Equal(Sign(raw, testPrivate), sign(raw, testPublic, testPrivate)) {
		t.Fatal("not the same signature")
	}
}

// An islet of an older format is refused; a layer over another islet is
// accepted in its format.
func TestLayersFormat(t *testing.T) {
	old := testManifest()
	old.Format = 2
	if err := old.validate(); err == nil {
		t.Fatal("older format accepted")
	}
	layer := testManifest()
	layer.From = &Parent{Name: "Debian", Version: "2026.11", SHA256: strings.Repeat("a", 64), Capacity: layer.Disk.Capacity}
	if err := layer.validate(); err != nil {
		t.Fatalf("layer: %v", err)
	}
	raw, _ := json.Marshal(layer)
	if err := checkKeys(raw); err != nil {
		t.Fatalf("keys of a layer: %v", err)
	}
	if !strings.Contains(string(raw), `"from":`) {
		t.Fatalf("from spelled %s", raw)
	}
}

func TestVerifyManifest(t *testing.T) {
	raw := encode(t, testManifest())
	m, verified, err := VerifyManifest(raw, sign(raw, testPublic, testPrivate), testKeys)
	if err != nil || !verified || m.Publisher == nil || m.Publisher.ID != "osixia" || m.Publisher.Islet != "debian" {
		t.Fatalf("signed: %+v, %v, %v", m.Publisher, verified, err)
	}
	for name, sig := range map[string][]byte{"unsigned": nil, "unknown key": func() []byte { p, k := testKey(2); return sign(raw, p, k) }()} {
		if m, verified, err := VerifyManifest(raw, sig, testKeys); err != nil || verified || m.Publisher != nil {
			t.Errorf("%s: %+v, %v, %v", name, m.Publisher, verified, err)
		}
	}
	other := testManifest()
	other.Publisher.ID = "someone"
	otherRaw := encode(t, other)
	bad := sign(raw, testPublic, testPrivate)
	bad[len(bad)-1] ^= 1
	for name, c := range map[string]struct{ raw, sig []byte }{
		"bad signature":     {raw, bad},
		"short signature":   {raw, bad[:10]},
		"another publisher": {otherRaw, sign(otherRaw, testPublic, testPrivate)},
		"invalid manifest":  {[]byte(`{"format":1}`), nil},
	} {
		if _, _, err := VerifyManifest(c.raw, c.sig, testKeys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLinuxARMManifest(t *testing.T) {
	m := testManifest()
	m.Architecture = "arm64"
	if _, err := ParseManifest(encode(t, m)); err != nil {
		t.Fatal(err)
	}
	m.System = "windows"
	if _, err := ParseManifest(encode(t, m)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Windows ARM: %v", err)
	}
}
