package firmware

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// computer is a computer started by UEFI, with Secure Boot, MOR set, an
// Intel processor with TME on a recent kernel, an IOMMU, a protected
// Thunderbolt domain and a TPM 2.0.
func computer(t *testing.T) Paths {
	t.Helper()
	root := t.TempDir()
	p := Paths{
		EFI: filepath.Join(root, "efi"), EFIVars: filepath.Join(root, "efi/efivars"),
		CPUInfo: filepath.Join(root, "cpuinfo"), OSRelease: filepath.Join(root, "osrelease"),
		IOMMUGroups: filepath.Join(root, "iommu_groups"), Thunderbolt: filepath.Join(root, "thunderbolt"),
		TPM: filepath.Join(root, "tpm"),
	}
	put(t, filepath.Join(p.EFIVars, "SecureBoot-"+efiGlobal), []byte{6, 0, 0, 0, 1})
	put(t, filepath.Join(p.EFIVars, "MemoryOverwriteRequestControl-"+efiMOR), []byte{7, 0, 0, 0, 1})
	cpu(t, p, "GenuineIntel", "fpu vmx tme")
	put(t, p.OSRelease, []byte("6.12.48+deb14-amd64\n"))
	put(t, filepath.Join(p.IOMMUGroups, "0", "type"), []byte("DMA-FQ\n"))
	put(t, filepath.Join(p.IOMMUGroups, "1", "type"), []byte("identity\n"))
	put(t, filepath.Join(p.Thunderbolt, "domain0", "iommu_dma_protection"), []byte("1\n"))
	put(t, filepath.Join(p.Thunderbolt, "0-0", "authorized"), []byte("1\n"))
	put(t, filepath.Join(p.TPM, "tpm0", "tpm_version_major"), []byte("2\n"))
	return p
}

func cpu(t *testing.T, p Paths, vendor, flags string) {
	t.Helper()
	put(t, p.CPUInfo, []byte("processor\t: 0\nvendor_id\t: "+vendor+"\nflags\t\t: "+flags+"\n\nprocessor\t: 1\nvendor_id\t: Other\nflags\t\t: tme sme\n"))
}

func TestRead(t *testing.T) {
	p := computer(t)
	want := Protections{SecureBoot: On, MemoryErased: On, MemoryEncrypted: On, DMA: On, TPM: On}
	if got := Read(p); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestEFI(t *testing.T) {
	for _, c := range []struct {
		name           string
		change         func(t *testing.T, p Paths)
		secure, erased State
	}{
		{"off", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.EFIVars, "SecureBoot-"+efiGlobal), []byte{6, 0, 0, 0, 0})
			put(t, filepath.Join(p.EFIVars, "MemoryOverwriteRequestControl-"+efiMOR), []byte{7, 0, 0, 0, 0x10})
		}, Off, Off},
		{"firmware without them", func(t *testing.T, p Paths) {
			os.Remove(filepath.Join(p.EFIVars, "SecureBoot-"+efiGlobal))
			os.Remove(filepath.Join(p.EFIVars, "MemoryOverwriteRequestControl-"+efiMOR))
			put(t, filepath.Join(p.EFIVars, "Boot0000-"+efiGlobal), []byte{7, 0, 0, 0})
		}, Absent, Absent},
		{"started without UEFI", func(t *testing.T, p Paths) { os.RemoveAll(p.EFI) }, Absent, Absent},
		{"efivars not mounted", func(t *testing.T, p Paths) {
			os.RemoveAll(p.EFIVars)
			os.MkdirAll(p.EFIVars, 0700)
		}, Unknown, Unknown},
		{"strange values", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.EFIVars, "SecureBoot-"+efiGlobal), []byte{6, 0, 0, 0, 2})
			put(t, filepath.Join(p.EFIVars, "MemoryOverwriteRequestControl-"+efiMOR), []byte{7, 0, 0, 0, 0x81})
		}, Unknown, Unknown},
		{"wrong sizes", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.EFIVars, "SecureBoot-"+efiGlobal), []byte{6, 0, 0, 0, 1, 1})
			put(t, filepath.Join(p.EFIVars, "MemoryOverwriteRequestControl-"+efiMOR), []byte{7, 0, 0, 0})
		}, Unknown, Unknown},
		{"too long", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.EFIVars, "SecureBoot-"+efiGlobal), make([]byte, 1<<20))
		}, Unknown, On},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := computer(t)
			c.change(t, p)
			got := Read(p)
			if got.SecureBoot != c.secure || got.MemoryErased != c.erased {
				t.Fatalf("secure boot %v, memory erased %v; want %v, %v", got.SecureBoot, got.MemoryErased, c.secure, c.erased)
			}
		})
	}
}

func TestMemoryEncrypted(t *testing.T) {
	for _, c := range []struct {
		name, vendor, flags, release string
		want                         State
	}{
		{"Intel, TME on", "GenuineIntel", "fpu tme", "6.12.48+deb14-amd64", On},
		{"Intel, TME off", "GenuineIntel", "fpu vmx", "7.0.0-48-generic", Off},
		{"Intel, kernel that keeps the flag", "GenuineIntel", "fpu tme", "6.9.0", Unknown},
		{"AMD, SME active", "AuthenticAMD", "fpu sme", "6.1.0-30-amd64", On},
		{"AMD, TSME cannot be read", "AuthenticAMD", "fpu svm", "6.12.0", Unknown},
		{"AMD, kernel that keeps the flag", "AuthenticAMD", "fpu sme", "5.17.0", Unknown},
		{"in a VM", "GenuineIntel", "fpu tme hypervisor", "6.12.0", Unknown},
		{"other processor", "Other", "tme sme", "6.12.0", Unknown},
		{"strange release", "GenuineIntel", "tme", "six", Unknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := computer(t)
			cpu(t, p, c.vendor, c.flags)
			put(t, p.OSRelease, []byte(c.release+"\n"))
			if got := Read(p).MemoryEncrypted; got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		p := computer(t)
		put(t, p.CPUInfo, []byte("vendor_id: GenuineIntel\nflags: "+strings.Repeat("x", 128<<10)+"\n"))
		if got := Read(p).MemoryEncrypted; got != Unknown {
			t.Fatalf("got %v", got)
		}
		os.Remove(p.CPUInfo)
		if got := Read(p).MemoryEncrypted; got != Unknown {
			t.Fatalf("got %v", got)
		}
	})
}

func TestDMA(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T, p Paths)
		want   State
	}{
		{"no Thunderbolt", func(t *testing.T, p Paths) { os.RemoveAll(p.Thunderbolt) }, On},
		{"external port not protected", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.Thunderbolt, "domain1", "iommu_dma_protection"), []byte("0\n"))
		}, Off},
		{"protection of the port unreadable", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.Thunderbolt, "domain1", "iommu_dma_protection"), []byte("yes\n"))
		}, Unknown},
		{"no IOMMU group", func(t *testing.T, p Paths) {
			os.RemoveAll(p.IOMMUGroups)
			os.MkdirAll(p.IOMMUGroups, 0700)
		}, Off},
		{"kernel without IOMMU", func(t *testing.T, p Paths) { os.RemoveAll(p.IOMMUGroups) }, Off},
		{"passthrough", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.IOMMUGroups, "0", "type"), []byte("identity\n"))
		}, Off},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := computer(t)
			c.change(t, p)
			if got := Read(p).DMA; got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestTPM(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T, p Paths)
		want   State
	}{
		{"TPM 1.2", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.TPM, "tpm0", "tpm_version_major"), []byte("1\n"))
		}, Off},
		{"none", func(t *testing.T, p Paths) { os.RemoveAll(p.TPM) }, Absent},
		{"version unreadable", func(t *testing.T, p Paths) {
			os.Remove(filepath.Join(p.TPM, "tpm0", "tpm_version_major"))
		}, Unknown},
		{"strange version", func(t *testing.T, p Paths) {
			put(t, filepath.Join(p.TPM, "tpm0", "tpm_version_major"), []byte("22222222222222222222\n"))
		}, Unknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := computer(t)
			c.change(t, p)
			if got := Read(p).TPM; got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}
