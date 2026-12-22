package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/firmware"
	"github.com/osixia/atoll/contracts/buildinfo"
	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
)

// factsFirmware: a TPM whose major version is given, none when empty.
func factsFirmware(t *testing.T, tpmVersion string) firmware.Paths {
	dir := t.TempDir()
	p := firmware.Paths{EFI: filepath.Join(dir, "efi"), EFIVars: filepath.Join(dir, "efivars"), CPUInfo: filepath.Join(dir, "cpuinfo"),
		OSRelease: filepath.Join(dir, "osrelease"), IOMMUGroups: filepath.Join(dir, "iommu"), Thunderbolt: filepath.Join(dir, "tb"),
		TPM: filepath.Join(dir, "tpm")}
	if tpmVersion != "" {
		os.MkdirAll(filepath.Join(p.TPM, "tpm0"), 0o755)
		os.WriteFile(filepath.Join(p.TPM, "tpm0/tpm_version_major"), []byte(tpmVersion+"\n"), 0o644)
	}
	return p
}

func factsDMI(t *testing.T) string {
	dir := t.TempDir()
	for name, value := range map[string]string{"sys_vendor": "Fabricant Exemple\n", "product_name": "Portable 14 \n", "product_serial": "SN\x1b[2J\n"} {
		os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600)
	}
	return dir
}

const (
	factYes     = enrollmentv1.DeviceFact_DEVICE_FACT_YES
	factNo      = enrollmentv1.DeviceFact_DEVICE_FACT_NO
	factUnknown = enrollmentv1.DeviceFact_DEVICE_FACT_UNSPECIFIED
)

// What a request says of the computer comes from what the agent knows,
// unknown otherwise.
func TestDeviceFacts(t *testing.T) {
	encrypted := withData(t, 1)
	offKeys := withData(t, 0)
	rootOnly, _ := sealFixture(t, 1, "db-list")
	inClear := diskSeal{mapper: filepath.Join(t.TempDir(), "mapper"), sysBlock: t.TempDir(), efivars: t.TempDir(), enroll: t.TempDir()}
	// root over two devices: what is under it cannot be told.
	odd := withData(t, 1)
	os.MkdirAll(filepath.Join(odd.sysBlock, "dm-0/slaves/vdc1"), 0o755)

	for _, c := range []struct {
		name               string
		iso                bool
		seal               diskSeal
		tpm                string
		chain, disk, tpmIs enrollmentv1.DeviceFact
	}{
		{"added session", false, encrypted, "2", factNo, factUnknown, factYes},
		{"strengthened", true, encrypted, "2", factYes, factYes, factYes},
		{"Secure Boot off", true, offKeys, "2", factNo, factYes, factYes},
		{"data in clear", true, rootOnly, "2", factNo, factNo, factYes},
		{"in clear, no TPM", true, inClear, "", factNo, factNo, factNo},
		{"older TPM", true, inClear, "1", factNo, factNo, factNo},
		{"TPM unreadable", true, inClear, "x", factNo, factNo, factUnknown},
		{"root unclear", true, odd, "2", factUnknown, factUnknown, factYes},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := deviceFacts(c.iso, c.seal, factsFirmware(t, c.tpm), factsDMI(t))
			installation := enrollmentv1.Installation_INSTALLATION_SESSION
			if c.iso {
				installation = enrollmentv1.Installation_INSTALLATION_ISO
			}
			if f.Installation != installation || f.StrengthenedChain != c.chain || f.DiskEncrypted != c.disk || f.Tpm != c.tpmIs {
				t.Fatalf("facts: %v", f)
			}
			// The serial number with a terminal sequence is not given.
			if f.Manufacturer != "Fabricant Exemple" || f.Model != "Portable 14" || f.SerialNumber != "" {
				t.Fatalf("DMI: %q %q %q", f.Manufacturer, f.Model, f.SerialNumber)
			}
			if v := buildinfo.Version(); contract.ValidDeviceText(v, contract.MaxVersion) && f.AtollVersion != v {
				t.Fatalf("version %q, not %q", f.AtollVersion, v)
			}
		})
	}
}

// withData: the seal of sealFixture, and data opened over its own
// encrypted partition, vdb1.
func withData(t *testing.T, secureBoot byte) diskSeal {
	s, _ := sealFixture(t, secureBoot, "db-list")
	if err := os.MkdirAll(filepath.Join(s.sysBlock, "dm-1/slaves/vdb1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s.sysBlock, "dm-1"), filepath.Join(s.mapper, dataVolume)); err != nil {
		t.Fatal(err)
	}
	return s
}
