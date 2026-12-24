package enrollment

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"google.golang.org/protobuf/proto"
)

// The texts of the firmware are trimmed, and empty when they cannot be
// read or are not texts a request carries: never cut, never cleaned into
// something else.
func TestDMI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("sys_vendor", "Fabricant Exemple   \n")
	write("product_name", "Portable 14\n")
	write("product_serial", "SN-0001\n")
	if m, p, s := DMI(dir); m != "Fabricant Exemple" || p != "Portable 14" || s != "SN-0001" {
		t.Fatalf("DMI: %q %q %q", m, p, s)
	}

	for name, value := range map[string]string{
		"too long for a request": strings.Repeat("S", contract.MaxDeviceText+1),
		"too long to read":       strings.Repeat("S", maxDMIFile+10),
		"terminal sequence":      "SN\x1b[2J0001\n",
		"line inside":            "SN-0001\nApprouvé\n",
		"direction reversed":     "SN\u202e1000\n",
		"nul":                    "SN\x00\n",
		"not utf-8":              "SN\xff\n",
	} {
		write("product_serial", value)
		if _, _, s := DMI(dir); s != "" {
			t.Fatalf("%s: %q", name, s)
		}
	}
	write("product_serial", strings.Repeat("S", contract.MaxDeviceText)+"\n")
	if _, _, s := DMI(dir); len(s) != contract.MaxDeviceText {
		t.Fatalf("at its bound: %q", s)
	}

	// A link is not followed, nor a folder read; an absent file is unknown.
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, []byte("SN-LINK\n"), 0o400)
	os.Remove(filepath.Join(dir, "product_serial"))
	if err := os.Symlink(target, filepath.Join(dir, "product_serial")); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "product_name"))
	if err := os.Mkdir(filepath.Join(dir, "product_name"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "sys_vendor"))
	if m, p, s := DMI(dir); m != "" || p != "" || s != "" {
		t.Fatalf("unreadable: %q %q %q", m, p, s)
	}
}

// The request carries the facts the store is given, read when it is
// signed; without, nothing known.
func TestRequestCarriesFacts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	facts := &enrollmentv1.DeviceFacts{
		AtollVersion: "1.2.3", Installation: enrollmentv1.Installation_INSTALLATION_SESSION,
		StrengthenedChain: enrollmentv1.DeviceFact_DEVICE_FACT_NO, Tpm: enrollmentv1.DeviceFact_DEVICE_FACT_YES,
		Manufacturer: "Fabricant Exemple", Model: "Portable 14", SerialNumber: "SN-0001",
	}
	store := openTestStore(t, storeDir(t), nil)
	read := 0
	store.SetFacts(func() *enrollmentv1.DeviceFacts { read++; return facts })
	request, err := store.Start(org.file, now)
	if err != nil {
		t.Fatal(err)
	}
	req, err := contract.VerifyRequest(request, sha256.Sum256(org.file), now)
	if err != nil || !proto.Equal(req.Facts, facts) {
		t.Fatalf("facts: %v %v", req.GetFacts(), err)
	}
	// A request still valid keeps its facts, read no more.
	if again, err := store.Start(org.file, now.Add(time.Minute)); err != nil || string(again) != string(request) || read != 1 {
		t.Fatalf("kept request: %v, facts read %d times", err, read)
	}

	other := openTestStore(t, storeDir(t), nil)
	other.SetFacts(nil)
	request, err = other.Start(org.file, now)
	if err != nil {
		t.Fatal(err)
	}
	if req, err := contract.VerifyRequest(request, sha256.Sum256(org.file), now); err != nil ||
		req.Facts.GetInstallation() != enrollmentv1.Installation_INSTALLATION_UNSPECIFIED || req.Facts.GetSerialNumber() != "" {
		t.Fatalf("without facts: %v %v", req.GetFacts(), err)
	}
}
