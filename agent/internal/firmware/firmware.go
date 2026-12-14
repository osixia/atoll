// Package firmware reads the protections the firmware and the processor of
// the computer give against who has it in hand (ARCHITECTURE.md 11.1.3):
// Secure Boot, the memory erased at restart, the memory encrypted by the
// processor, the protection of the memory from the devices, and the TPM.
// They do not change while the computer runs: read once. What is read comes
// from the firmware and the kernel, untrusted: each read is bounded and
// parsed strictly, and what cannot be read is Unknown, never an error. It
// is information for the administrator: no decision follows from it.
package firmware

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// State is what was read of one protection.
type State int

const (
	// Unknown: it could not be read.
	Unknown State = iota
	// On: active.
	On
	// Off: the computer has it, not active.
	Off
	// Absent: the computer does not have it.
	Absent
)

func (s State) String() string {
	return [...]string{"unknown", "on", "off", "absent"}[s]
}

// Protections are the protections read.
type Protections struct {
	SecureBoot State
	// MemoryErased: the ClearMemory bit of MOR, which the firmware honours
	// at the next start (TCG Platform Reset Attack Mitigation).
	MemoryErased State
	// MemoryEncrypted: Intel TME or AMD SME active.
	MemoryEncrypted State
	// DMA: the IOMMU translates the memory accesses of the devices, and the
	// external ports are protected from the start.
	DMA State
	// TPM: a TPM 2.0.
	TPM State
}

// Paths are where the kernel shows them, moved by the tests.
type Paths struct {
	EFI         string // /sys/firmware/efi
	EFIVars     string // /sys/firmware/efi/efivars
	CPUInfo     string // /proc/cpuinfo
	OSRelease   string // /proc/sys/kernel/osrelease
	IOMMUGroups string // /sys/kernel/iommu_groups
	Thunderbolt string // /sys/bus/thunderbolt/devices
	TPM         string // /sys/class/tpm
}

// System are the paths of this computer.
var System = Paths{
	EFI: "/sys/firmware/efi", EFIVars: "/sys/firmware/efi/efivars",
	CPUInfo: "/proc/cpuinfo", OSRelease: "/proc/sys/kernel/osrelease",
	IOMMUGroups: "/sys/kernel/iommu_groups", Thunderbolt: "/sys/bus/thunderbolt/devices",
	TPM: "/sys/class/tpm",
}

const (
	efiGlobal = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	// efiMOR is the GUID of MemoryOverwriteRequestControl. Its lock
	// (MemoryOverwriteRequestControlLock) only keeps the system from
	// clearing the bit: it says nothing more of the erasure.
	efiMOR = "e20939be-32d4-41be-a150-897f85d49829"
	// maxGroups bounds the IOMMU groups read.
	maxGroups = 4096
)

// Read reads the protections of the computer.
func Read(p Paths) Protections {
	efi := efiPresent(p)
	return Protections{
		SecureBoot:      secureBoot(p, efi),
		MemoryErased:    memoryErased(p, efi),
		MemoryEncrypted: memoryEncrypted(p),
		DMA:             dma(p),
		TPM:             tpm(p),
	}
}

// readBounded reads a file of at most limit bytes; a longer one is refused.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("too long")
	}
	return b, nil
}

// efiPresent: Absent when the computer did not start by UEFI, which has
// neither Secure Boot nor MOR; On when its variables can be read; Unknown
// otherwise (efivarfs not mounted).
func efiPresent(p Paths) State {
	if _, err := os.Stat(p.EFI); errors.Is(err, fs.ErrNotExist) {
		return Absent
	} else if err != nil {
		return Unknown
	}
	entries, err := os.ReadDir(p.EFIVars)
	if err != nil || len(entries) == 0 {
		return Unknown
	}
	return On
}

// efiByte is the one byte of a variable, after its 4 bytes of attributes:
// Absent when the firmware does not have it.
func efiByte(p Paths, efi State, name, guid string) (byte, State) {
	if efi != On {
		return 0, efi
	}
	b, err := readBounded(filepath.Join(p.EFIVars, name+"-"+guid), 64)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, Absent
	}
	if err != nil || len(b) != 5 {
		return 0, Unknown
	}
	return b[4], On
}

func secureBoot(p Paths, efi State) State {
	v, s := efiByte(p, efi, "SecureBoot", efiGlobal)
	if s != On {
		return s
	}
	switch v {
	case 1:
		return On
	case 0:
		return Off
	}
	return Unknown
}

// memoryErased: the ClearMemory bit (bit 0) of MemoryOverwriteRequestControl.
// Linux sets it at each start where the firmware has the variable
// (CONFIG_RESET_ATTACK_MITIGATION) and nothing clears it at a clean
// shutdown: the memory is then erased at every restart.
func memoryErased(p Paths, efi State) State {
	v, s := efiByte(p, efi, "MemoryOverwriteRequestControl", efiMOR)
	if s != On {
		return s
	}
	if v&^0x11 != 0 {
		return Unknown
	}
	if v&1 == 1 {
		return On
	}
	return Off
}

var release = regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})[-.+~_A-Za-z0-9]*\n?$`)

// kernelAtLeast tells whether the running kernel is major.minor or later.
func kernelAtLeast(p Paths, major, minor int) (bool, bool) {
	b, err := readBounded(p.OSRelease, 256)
	if err != nil {
		return false, false
	}
	m := release.FindSubmatch(b)
	if m == nil {
		return false, false
	}
	ma, _ := strconv.Atoi(string(m[1]))
	mi, _ := strconv.Atoi(string(m[2]))
	return ma > major || ma == major && mi >= minor, true
}

// firstCPU is the vendor and the flags of the first processor of cpuinfo.
func firstCPU(p Paths) (string, []string, bool) {
	f, err := os.Open(p.CPUInfo)
	if err != nil {
		return "", nil, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, 1<<20))
	scanner.Buffer(make([]byte, 0, 4096), 64<<10)
	vendor, flags, seen := "", []string(nil), false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "vendor_id":
			vendor = strings.TrimSpace(value)
		case "flags":
			flags, seen = strings.Fields(value), true
		}
	}
	if scanner.Err() != nil || vendor == "" || !seen {
		return "", nil, false
	}
	return vendor, flags, true
}

// memoryEncrypted reads what the kernel keeps of the processor's flags:
// since Linux 6.10 it clears tme unless the firmware enabled and locked
// TME, and since Linux 5.18 it clears sme unless SME is active. AMD's TSME,
// enabled in the firmware, is transparent to the system: without sme, an
// AMD processor stays Unknown, as any computer in a VM or another
// processor.
func memoryEncrypted(p Paths) State {
	vendor, flags, ok := firstCPU(p)
	if !ok || slices.Contains(flags, "hypervisor") {
		return Unknown
	}
	switch vendor {
	case "GenuineIntel":
		if recent, ok := kernelAtLeast(p, 6, 10); !ok || !recent {
			return Unknown
		}
		if slices.Contains(flags, "tme") {
			return On
		}
		return Off
	case "AuthenticAMD":
		if recent, ok := kernelAtLeast(p, 5, 18); ok && recent && slices.Contains(flags, "sme") {
			return On
		}
	}
	return Unknown
}

// dma: On with an IOMMU that translates (not every group in passthrough)
// and every Thunderbolt domain protected by it from the start
// (iommu_dma_protection, which the kernel sets from the opt-in of the
// firmware); Off without IOMMU, in passthrough, or with an external port
// not protected.
func dma(p Paths) State {
	groups, err := os.ReadDir(p.IOMMUGroups)
	if errors.Is(err, fs.ErrNotExist) {
		return Off
	}
	if err != nil {
		return Unknown
	}
	if len(groups) == 0 {
		return Off
	}
	identity, typed := 0, 0
	for i, g := range groups {
		if i >= maxGroups {
			break
		}
		b, err := readBounded(filepath.Join(p.IOMMUGroups, g.Name(), "type"), 64)
		if err != nil {
			continue
		}
		typed++
		if strings.TrimSpace(string(b)) == "identity" {
			identity++
		}
	}
	if typed > 0 && identity == typed {
		return Off
	}
	domains, err := os.ReadDir(p.Thunderbolt)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Unknown
	}
	state := On
	for _, d := range domains {
		if !strings.HasPrefix(d.Name(), "domain") {
			continue
		}
		b, err := readBounded(filepath.Join(p.Thunderbolt, d.Name(), "iommu_dma_protection"), 16)
		switch {
		case err != nil:
			state = Unknown
		case strings.TrimSpace(string(b)) == "1":
		case strings.TrimSpace(string(b)) == "0":
			return Off
		default:
			state = Unknown
		}
	}
	return state
}

// tpm: On with a TPM 2.0, Off with an older one, which Osixia Atoll does
// not use.
func tpm(p Paths) State {
	if _, err := os.Stat(filepath.Join(p.TPM, "tpm0")); errors.Is(err, fs.ErrNotExist) {
		return Absent
	} else if err != nil {
		return Unknown
	}
	b, err := readBounded(filepath.Join(p.TPM, "tpm0", "tpm_version_major"), 16)
	if err != nil {
		return Unknown
	}
	switch strings.TrimSpace(string(b)) {
	case "2":
		return On
	case "1":
		return Off
	}
	return Unknown
}
