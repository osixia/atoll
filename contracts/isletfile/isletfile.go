// Package isletfile reads the file an islet travels in (ARCHITECTURE.md 12.7),
// which comes from outside and is never trusted: a tar archive of exactly
// manifest.json, an optional manifest.sig, and disk.qcow2, in that order.
//
// Open reads the file as a stream and stops before the disk. The caller then
// copies the disk from Disk, checks the SHA-256 of its copy against the
// manifest, and calls Finish. The contents of the disk are not looked at here.
package isletfile

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/isletarch"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Extension names an islet file.
	Extension = ".atoll"
	// Format is the version of the manifest this package writes and reads.
	Format = 3
	// MaxChain bounds the islets under an islet, its parent, the parent of
	// its parent and so on (ARCHITECTURE.md 12.9): only against a trapped
	// file.
	MaxChain = 32

	// MaxManifest, MaxDisk and MaxCapacity bound the manifest, the disk file
	// and the size of the virtual disk, in bytes.
	MaxManifest = 64 << 10
	MaxDisk     = 128 << 30
	MaxCapacity = 512 << 30

	maxPadding = 1 << 20

	entryManifest  = "manifest.json"
	entrySignature = "manifest.sig"
	entryDisk      = "disk.qcow2"

	keyIDSize     = 8
	signatureSize = keyIDSize + ed25519.SignatureSize

	// signatureDomain keeps a signature of a manifest from being valid for
	// anything else the same key signs.
	signatureDomain = "osixia-atoll-islet-manifest-v1\x00"
)

var (
	// ErrInvalid marks a file that does not follow the format.
	ErrInvalid = errors.New("invalid islet file")
	// ErrBadSignature marks a file whose signature, by a key we know, does
	// not hold, or whose key may not speak for the publisher it names.
	ErrBadSignature = errors.New("bad islet file signature")
)

// Key is a public key we trust and the only publisher it may speak for.
type Key struct {
	Publisher string
	Public    ed25519.PublicKey
}

// Manifest describes an islet. Wishes are only wishes: Atoll bounds them, and
// nothing here can ask for a device, a network access or a folder of the host.
type Manifest struct {
	Format       int        `json:"format"`
	Name         string     `json:"name"`
	Description  string     `json:"description,omitempty"`
	Version      string     `json:"version"`
	System       string     `json:"system"`
	Architecture string     `json:"architecture"`
	Created      time.Time  `json:"created"`
	Publisher    *Publisher `json:"publisher,omitempty"`
	// From names the islet this one is a layer over, by the print of its
	// disk (ARCHITECTURE.md 12.9); nil for an islet whole.
	From   *Parent `json:"from,omitempty"`
	Disk   Disk    `json:"disk"`
	Wishes Wishes  `json:"wishes"`
}

// Parent is the islet an islet is a layer over: its name and version, to
// tell the person, and the print and capacity of its disk, which alone
// identify it.
type Parent struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	SHA256   string `json:"sha256"`
	Capacity int64  `json:"capacity"`
}

// LayerParent is the name of its parent a layer over the islet whose disk
// has print carries, relative to its own directory: the images of the
// computer are kept side by side (images/<print>/, ARCHITECTURE.md 2.1), so
// that a layer is kept as it was signed, never rewritten. The disk of a
// layer names no other.
func LayerParent(print string) string { return "../../images/" + print + "/reference.qcow2" }

// Publisher tells who made an islet. It identifies an update of an islet.
type Publisher struct {
	ID    string `json:"id"`
	Islet string `json:"islet"`
}

// Disk describes disk.qcow2: the size of the file, the size of the virtual
// disk, and the SHA-256 of the file in lowercase hexadecimal.
type Disk struct {
	Size     int64  `json:"size"`
	Capacity int64  `json:"capacity"`
	SHA256   string `json:"sha256"`
}

// Wishes are the resources and the abilities an islet would like.
type Wishes struct {
	MemoryMiB  int  `json:"memoryMiB"`
	CPUs       int  `json:"cpus"`
	Screens    int  `json:"screens"`
	Graphics3D bool `json:"graphics3d"`
	Backups    bool `json:"backups"`
	Ephemeral  bool `json:"ephemeral"`
	Limits
}

// Limits are what the file of an islet keeps its person from doing with it,
// kept at its installation: two rights apart (ARCHITECTURE.md 11.2). None
// without; a limit absent never lifts what a policy forbids, which may lift one
// for its islet (policy.ResetForbiddenByFile).
type Limits struct {
	NoReset   bool `json:"noReset,omitempty"`
	NoRemoval bool `json:"noRemoval,omitempty"`
}

// Told are the limits to tell the person before she adds the islet: its reset
// only when it has one, which takes backups (ARCHITECTURE.md 11.2.5).
func (w Wishes) Told() Limits {
	return Limits{NoReset: w.NoReset && w.Backups && !w.Ephemeral, NoRemoval: w.NoRemoval}
}

// manifestKeys are the names of the manifest, spelled exactly: encoding/json
// would also take them in any case.
var manifestKeys = map[string]bool{
	"format": true, "name": true, "description": true, "version": true,
	"system": true, "architecture": true, "created": true, "publisher": true,
	"disk": true, "wishes": true, "from": true,
	"id": true, "islet": true,
	"size": true, "capacity": true, "sha256": true,
	"memoryMiB": true, "cpus": true, "screens": true, "graphics3d": true, "backups": true, "ephemeral": true,
	"noReset": true, "noRemoval": true,
}

var (
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~-]{0,31}$`)
	slugPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidVersion tells whether v is a version a manifest may give.
func ValidVersion(v string) bool { return versionPattern.MatchString(v) }

// File is an islet file opened up to its disk.
type File struct {
	// Manifest is the description of the islet. Without Verified, its
	// Publisher is nil: an unverified file names nobody.
	Manifest Manifest
	// Verified tells that a key we trust signed the manifest.
	Verified bool
	// Raw and Signature are the exact bytes of manifest.json and of
	// manifest.sig, nil without: a file written again from them and the same
	// disk is the same file.
	Raw, Signature []byte

	r    io.Reader
	tr   *tar.Reader
	disk *countingReader
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Open reads an islet file up to its disk. A file signed by a key we do not
// know is treated as unsigned: removing its signature would give the same.
func Open(r io.Reader, keys []Key) (*File, error) {
	tr := tar.NewReader(r)
	raw, err := readEntry(tr, entryManifest, MaxManifest)
	if err != nil {
		return nil, err
	}
	h, err := next(tr)
	if err != nil {
		return nil, err
	}
	var key *Key
	var signature []byte
	if h.Name == entrySignature {
		if h.Size != signatureSize {
			return nil, invalid("%s: size %d", entrySignature, h.Size)
		}
		sig := make([]byte, signatureSize)
		if _, err := io.ReadFull(tr, sig); err != nil {
			return nil, invalid("%s: %v", entrySignature, err)
		}
		signature = sig
		if key, err = verify(raw, sig, keys); err != nil {
			return nil, err
		}
		if h, err = next(tr); err != nil {
			return nil, err
		}
	}
	if h.Name != entryDisk {
		return nil, invalid("unexpected entry %q", h.Name)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, err
	}
	if h.Size != m.Disk.Size {
		return nil, invalid("%s: size %d, the manifest says %d", entryDisk, h.Size, m.Disk.Size)
	}
	if key != nil && (m.Publisher == nil || m.Publisher.ID != key.Publisher) {
		return nil, fmt.Errorf("%w: the key does not speak for this publisher", ErrBadSignature)
	}
	if key == nil {
		m.Publisher = nil
	}
	return &File{Manifest: m, Verified: key != nil, Raw: raw, Signature: signature, r: r, tr: tr, disk: &countingReader{r: tr}}, nil
}

// Disk returns the bytes of disk.qcow2, truncated files reading as an error.
func (f *File) Disk() io.Reader { return f.disk }

// Finish checks that the disk was read in full and that nothing but the end
// of the archive follows it.
func (f *File) Finish() error {
	if f.disk.n != f.Manifest.Disk.Size {
		return invalid("%s: read %d bytes of %d", entryDisk, f.disk.n, f.Manifest.Disk.Size)
	}
	if h, err := f.tr.Next(); err != io.EOF {
		if err != nil {
			return invalid("after %s: %v", entryDisk, err)
		}
		return invalid("unexpected entry %q", h.Name)
	}
	// The padding of the last tar record, zeros only.
	buf := make([]byte, 32<<10)
	total := 0
	for {
		n, err := f.r.Read(buf)
		total += n
		for _, b := range buf[:n] {
			if b != 0 {
				return invalid("data after the end of the archive")
			}
		}
		if total > maxPadding {
			return invalid("data after the end of the archive")
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalid("after the archive: %v", err)
		}
	}
}

// ParseManifest decodes and checks a manifest strictly: valid UTF-8, the known
// names spelled exactly and given once, a single JSON value, and values in
// their bounds.
func ParseManifest(raw []byte) (Manifest, error) {
	var m Manifest
	if len(raw) > MaxManifest || !utf8.Valid(raw) {
		return m, invalid("manifest: size or encoding")
	}
	if err := checkKeys(raw); err != nil {
		return m, invalid("manifest: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, invalid("manifest: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Manifest{}, invalid("manifest: data after the value")
	}
	if err := m.validate(); err != nil {
		return Manifest{}, invalid("manifest: %v", err)
	}
	return m, nil
}

func (m Manifest) validate() error {
	switch {
	case m.Format != Format:
		return fmt.Errorf("format %d", m.Format)
	case m.From != nil && (!validText(m.From.Name, 64) || m.From.Name == "" || !versionPattern.MatchString(m.From.Version) || !sha256Pattern.MatchString(m.From.SHA256) || m.From.Capacity != m.Disk.Capacity || m.From.SHA256 == m.Disk.SHA256):
		return errors.New("from")
	case !validText(m.Name, 64) || m.Name == "":
		return errors.New("name")
	case !validText(m.Description, 280):
		return errors.New("description")
	case !versionPattern.MatchString(m.Version):
		return errors.New("version")
	case m.System != "linux" && m.System != "windows":
		return errors.New("system")
	case !isletarch.Valid(m.System, m.Architecture):
		return errors.New("architecture")
	case m.Created.IsZero():
		return errors.New("created")
	case m.Publisher != nil && (!slugPattern.MatchString(m.Publisher.ID) || !slugPattern.MatchString(m.Publisher.Islet)):
		return errors.New("publisher")
	case m.Disk.Size <= 0 || m.Disk.Size > MaxDisk:
		return errors.New("disk size")
	case m.Disk.Capacity <= 0 || m.Disk.Capacity > MaxCapacity:
		return errors.New("disk capacity")
	case !sha256Pattern.MatchString(m.Disk.SHA256):
		return errors.New("disk sha256")
	case m.Wishes.MemoryMiB < 256 || m.Wishes.MemoryMiB > 1<<20:
		return errors.New("memory")
	case m.Wishes.CPUs < 1 || m.Wishes.CPUs > 256:
		return errors.New("cpus")
	case m.Wishes.Screens < 1 || m.Wishes.Screens > 16:
		return errors.New("screens")
	case m.Wishes.Ephemeral && m.Wishes.Backups:
		return errors.New("an ephemeral islet has no backups")
	}
	return nil
}

// validText accepts a line of at most max characters, without control
// characters or spaces around it.
func validText(s string, max int) bool {
	if utf8.RuneCountInString(s) > max || strings.TrimSpace(s) != s {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

// checkKeys walks the JSON tokens: every name must be known, spelled exactly,
// and given once in its object. encoding/json would keep the last one given.
func checkKeys(raw []byte) error {
	type frame struct {
		object, key bool
		seen        map[string]bool
	}
	var stack []*frame
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &frame{object: true, key: true, seen: map[string]bool{}})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			default:
				stack = stack[:len(stack)-1]
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].key {
				top := stack[n-1]
				if !manifestKeys[t] {
					return fmt.Errorf("unknown name %q", t)
				}
				if top.seen[t] {
					return fmt.Errorf("name %q given twice", t)
				}
				top.seen[t] = true
				top.key = false
				continue
			}
		}
		// A value ended: the next token of an object is a name.
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].key = true
		}
	}
}

// KeyID returns the identifier of a public key in a signature.
func KeyID(public ed25519.PublicKey) [keyIDSize]byte {
	sum := sha256.Sum256(public)
	return [keyIDSize]byte(sum[:keyIDSize])
}

// verify checks a signature, the identifier of its key followed by the
// Ed25519 signature of the exact bytes of the manifest. It returns the key
// that signed, or nil when we do not know the key.
func verify(manifest, sig []byte, keys []Key) (*Key, error) {
	id, signature := sig[:keyIDSize], sig[keyIDSize:]
	for i := range keys {
		want := KeyID(keys[i].Public)
		if !bytes.Equal(id, want[:]) {
			continue
		}
		if len(keys[i].Public) != ed25519.PublicKeySize || !ed25519.Verify(keys[i].Public, signedBytes(manifest), signature) {
			return nil, ErrBadSignature
		}
		return &keys[i], nil
	}
	return nil, nil
}

func signedBytes(manifest []byte) []byte {
	return append([]byte(signatureDomain), manifest...)
}

// next reads the header of the next entry, which must be a plain file of the
// ustar or PAX format. PAX may only carry the size of a file too large for
// ustar: not a name, a link, or the sparse records of GNU.
func next(tr *tar.Reader) (*tar.Header, error) {
	h, err := tr.Next()
	if err != nil {
		return nil, invalid("archive: %v", err)
	}
	if h.Typeflag != tar.TypeReg {
		return nil, invalid("entry %q: type %q", h.Name, h.Typeflag)
	}
	if h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX {
		return nil, invalid("entry %q: tar format", h.Name)
	}
	for record := range h.PAXRecords {
		if record != "size" {
			return nil, invalid("entry %q: record %q", h.Name, record)
		}
	}
	if h.Size < 0 || h.Size > MaxDisk {
		return nil, invalid("entry %q: size %d", h.Name, h.Size)
	}
	return h, nil
}

func readEntry(tr *tar.Reader, name string, max int64) ([]byte, error) {
	h, err := next(tr)
	if err != nil {
		return nil, err
	}
	if h.Name != name {
		return nil, invalid("unexpected entry %q", h.Name)
	}
	if h.Size > max {
		return nil, invalid("%s: size %d", name, h.Size)
	}
	data := make([]byte, h.Size)
	if _, err := io.ReadFull(tr, data); err != nil {
		return nil, invalid("%s: %v", name, err)
	}
	return data, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Write writes an islet file: the manifest, its signature when there is one,
// and the disk of the size the manifest says. Open is what decides whether the
// result is good.
func Write(w io.Writer, manifest, signature []byte, disk io.Reader, size int64) error {
	tw := tar.NewWriter(w)
	add := func(name string, r io.Reader, n int64) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: n, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := io.Copy(tw, r)
		return err
	}
	if err := add(entryManifest, bytes.NewReader(manifest), int64(len(manifest))); err != nil {
		return err
	}
	if len(signature) > 0 {
		if err := add(entrySignature, bytes.NewReader(signature), int64(len(signature))); err != nil {
			return err
		}
	}
	if err := add(entryDisk, disk, size); err != nil {
		return err
	}
	return tw.Close()
}

// Sign signs a manifest with the private key of its publisher, as Open checks
// it: the identifier of the key, then the signature of its exact bytes.
func Sign(manifest []byte, key ed25519.PrivateKey) []byte {
	id := KeyID(key.Public().(ed25519.PublicKey))
	return append(id[:], ed25519.Sign(key, signedBytes(manifest))...)
}

// VerifyManifest reads a manifest and its signature apart from their file,
// as osixia-atoll-agent does when an islet is added (ARCHITECTURE.md 12.10): the
// manifest strictly, the signature of exactly its size or none. A manifest
// signed by a key we know whose signature does not hold, or whose key may
// not speak for its publisher, is refused; signed by a key we do not know,
// or not signed, it is unverified and names nobody, as Open gives it.
func VerifyManifest(raw, signature []byte, keys []Key) (Manifest, bool, error) {
	m, key, err := VerifyManifestKey(raw, signature, keys)
	return m, key != nil, err
}

// VerifyManifestKey is VerifyManifest with the actual signing key, nil
// for an unverified manifest. Only the public key in the trusted list
// identifies the signer, not the short identifier in the signature.
func VerifyManifestKey(raw, signature []byte, keys []Key) (Manifest, *Key, error) {
	m, err := ParseManifest(raw)
	if err != nil {
		return Manifest{}, nil, err
	}
	var key *Key
	if signature != nil {
		if len(signature) != signatureSize {
			return Manifest{}, nil, invalid("%s: size %d", entrySignature, len(signature))
		}
		if key, err = verify(raw, signature, keys); err != nil {
			return Manifest{}, nil, err
		}
	}
	if key != nil && (m.Publisher == nil || m.Publisher.ID != key.Publisher) {
		return Manifest{}, nil, fmt.Errorf("%w: the key does not speak for this publisher", ErrBadSignature)
	}
	if key == nil {
		m.Publisher = nil
	}
	return m, key, nil
}
