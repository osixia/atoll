package system

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

// testUKI is the smallest PE with a .cmdline section.
func testUKI(cmdline string) []byte {
	b := make([]byte, 256)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 64)
	copy(b[64:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[68:], 0x8664) // machine
	binary.LittleEndian.PutUint16(b[70:], 1)      // sections
	s := b[88:]
	copy(s, ".cmdline")
	data := []byte(cmdline + "\x00")
	binary.LittleEndian.PutUint32(s[8:], uint32(len(data)))  // virtual size
	binary.LittleEndian.PutUint32(s[12:], 0x1000)            // virtual address
	binary.LittleEndian.PutUint32(s[16:], uint32(len(data))) // raw size
	binary.LittleEndian.PutUint32(s[20:], 256)               // raw offset
	return append(b, data...)
}

func TestSealCommandLine(t *testing.T) {
	root := strings.Repeat("ab", 32)
	org := strings.Repeat("cd", 32)
	line := InstallCommandLine(root, "console=ttyS0")
	uki := testUKI(line)
	size := len(uki)
	if err := sealCommandLine(uki, org); err != nil {
		t.Fatal(err)
	}
	got, err := ukiCommandLine(uki)
	if err != nil || got != strings.Replace(line, installmedia.NoOrganization, org, 1) || len(uki) != size {
		t.Fatalf("%q %v", got, err)
	}
	// Sealed once, never twice: an organization starts from Osixia's ISO.
	if err := sealCommandLine(uki, org); err == nil {
		t.Fatal("sealed twice")
	}
	for _, line := range []string{
		"roothash=" + root + " quiet",
		"roothash=" + root + " " + installmedia.OrganizationArg + installmedia.NoOrganization + "0",
		"x" + installmedia.OrganizationArg + installmedia.NoOrganization,
	} {
		if err := sealCommandLine(testUKI(line), org); err == nil {
			t.Fatalf("%q sealed", line)
		}
	}
	if err := sealCommandLine(testUKI(line), "../"+org[3:]); err == nil {
		t.Fatal("bad hash written")
	}
	if _, err := ukiCommandLine(bytes.Repeat([]byte{0}, 64)); err == nil {
		t.Fatal("not a PE")
	}
}
