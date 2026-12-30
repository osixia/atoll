package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"golang.org/x/sys/unix"
)

func TestSystemSlot(t *testing.T) {
	for _, slot := range []string{"a", "b"} {
		line := "rw ostree androidboot.slot_suffix=_" + slot + " quiet"
		if got, err := systemSlot(line); err != nil || got != slot {
			t.Fatal(got, err)
		}
		for _, bad := range []string{"", "androidboot.slot_suffix=a", line + "x androidboot.slot_suffix=_a", "osixia-atoll.install " + line, "androidboot.slot_suffix=_c"} {
			if _, err := systemSlot(bad); err == nil {
				t.Fatalf("invalid slot accepted: %q", bad)
			}
		}
	}
}

func TestSystemInbox(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	src := inboxSource(int(f.Fd()))
	name := filepath.Join(dir, "part")
	if err := os.WriteFile(name, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	in, err := src(t.Context(), "part", 4)
	if err != nil {
		t.Fatal(err)
	}
	in.Close()
	if _, err := src(t.Context(), "part", 3); err == nil {
		t.Fatal("oversized file accepted")
	}
	if err := os.Symlink("part", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(dir, "subdir")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"link", "subdir/part", name, "../part", "pipe", "."} {
		if _, err := src(t.Context(), bad, 4); err == nil {
			t.Fatalf("bad inbox file %q accepted", bad)
		}
	}
	if err := os.Link(name, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := src(t.Context(), "alias", 4); err == nil {
		t.Fatal("hard link accepted")
	}
}

// The ref of an earlier installation must not keep its tree after undeploy.
func TestSystemRefsDropped(t *testing.T) {
	if _, err := exec.LookPath("ostree"); err != nil {
		t.Skip("requires OSTree")
	}
	dir := t.TempDir()
	repo, tree := filepath.Join(dir, "repo"), filepath.Join(dir, "tree")
	if err := os.MkdirAll(tree, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "file"), []byte("content"), 0644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ostree", append(args, "--repo="+repo)...).Output()
		if err != nil {
			t.Fatal(args, err)
		}
		return string(out)
	}
	run("init", "--mode=bare-user")
	commit := strings.TrimSpace(run("commit", "--branch=osixia-atoll/forky/x86_64", "--tree=dir="+tree))
	run("refs", "--create=atoll-preparing", commit)
	run("refs", "--create=atoll", commit)
	if err := dropOtherRefs(t.Context(), repo); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(run("refs")); got != "atoll-preparing" {
		t.Fatalf("refs left: %q", got)
	}
}

// A tiny PE32+ test image with the four UKI sections the verifier needs.
// Sign with the same tool used for building the ISO if available.
func TestSystemUKI(t *testing.T) {
	const tool = "/usr/lib/systemd/systemd-sbsign"
	if _, err := os.Stat(tool); err != nil {
		t.Skip("requires systemd-sbsign")
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := write("db.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	private := write("db.key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	image := make([]byte, 512*5)
	le := binary.LittleEndian
	copy(image, "MZ")
	le.PutUint32(image[60:], 64)
	copy(image[64:], "PE")
	le.PutUint16(image[68:], 0x8664)
	le.PutUint16(image[70:], 4)
	le.PutUint16(image[84:], 240)
	le.PutUint16(image[86:], 0x22)
	opt := image[88:]
	le.PutUint16(opt, 0x20b)
	for offset, value := range map[int]uint32{32: 4096, 36: 512, 56: 20480, 60: 512, 68: 10, 108: 16} {
		le.PutUint32(opt[offset:], value)
	}
	for i, section := range []struct{ name, data string }{
		{".osrel", "IMAGE_ID=osixia-atoll\nIMAGE_VERSION=2\n"},
		{".cmdline", "ostree androidboot.slot_suffix=_b"},
		{".linux", "kernel"},
		{".initrd", "initramfs"},
	} {
		header := image[328+40*i:]
		copy(header, section.name)
		le.PutUint32(header[8:], uint32(len(section.data)))
		le.PutUint32(header[12:], uint32(4096*(i+1)))
		le.PutUint32(header[16:], 512)
		le.PutUint32(header[20:], uint32(512*(i+1)))
		le.PutUint32(header[36:], 0x40000040)
		copy(image[512*(i+1):], section.data)
	}
	manifest := installmedia.Manifest{Version: "2", OS: "osixia-atoll"}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certs := []*x509.Certificate{parsed}
	raw := write("raw.efi", image)
	signed := filepath.Join(dir, "signed.efi")
	if out, err := exec.CommandContext(t.Context(), tool, "sign", "--certificate="+cert, "--private-key="+private, "--output="+signed, raw).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if err := verifySystemUKI(signed, certs, manifest, "b"); err != nil {
		t.Fatal(err)
	}
	if err := verifySystemUKI(signed, certs, manifest, "a"); err == nil {
		t.Fatal("wrong slot accepted")
	}
	if err := verifySystemUKI(raw, certs, manifest, "b"); err == nil {
		t.Fatal("unsigned UKI accepted")
	}
	if err := verifySystemUKI(signed, nil, manifest, "b"); err == nil {
		t.Fatal("accepted without a key")
	}
	data, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{88 + 144, 512 * 3, len(data) - 16} {
		data[offset] ^= 1
		if err := verifySystemUKI(write("altered.efi", data), certs, manifest, "b"); err == nil {
			t.Fatalf("tampering at %d not detected", offset)
		}
		data[offset] ^= 1
	}
}
