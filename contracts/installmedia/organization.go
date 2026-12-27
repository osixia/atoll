package installmedia

import (
	"errors"
	"strings"
)

// An organization's ISO seals its organization file in a partition of its
// own (ARCHITECTURE.md 6.0, « Installation depuis notre ISO »): an erofs
// image and its dm-verity tree, appended by osixia-atoll-org, whose root
// hash takes, at the same length, the place that Osixia's installation UKI
// keeps for it on its fixed command line, filled with zeros.

// OrganizationArg is the place on the installation UKI's command line.
const OrganizationArg = "osixia-atoll.organization="

// NoOrganization fills the place on Osixia's ISO: nothing sealed.
var NoOrganization = strings.Repeat("0", 64)

// What the organization's partition holds, at its root: its organization
// file (orgfile.Name), and, if it has them, catalogues in the format of a
// catalogue key and an export folder.
const (
	OrganizationCatalogsDir = "catalogs"
	OrganizationExportDir   = "export"
)

// OrganizationDataDir is where the installation leaves, in data (mounted on
// /var/lib/osixia-atoll), the organization file and export if any, plus
// the catalogues staged from the ISO and USB keys for the first start.
const OrganizationDataDir = "agent/organization"

// UpdateSourceFile is where the installation leaves, in data, the source of
// the updates of the system its plan names (policy.UpdateSource): without a
// plan that names one, there is none.
const UpdateSourceFile = "agent/update-source.json"

// The catalogues kept with the organization file are those of the computer,
// as a catalogue key always plugged in (ARCHITECTURE.md 6.0): the interface
// reads their files through osixia-atoll-agent as it reads a key's
// (ACTION_USB_READ), under the bus KeptCatalogsBus, which no USB key takes,
// at "N/NAME": N the catalogue in their order, from 0, NAME a file of its
// folder. They are the catalogues folder itself when it holds one, then its
// subfolders that do, by name, MaxKeptCatalogs at most.
const (
	KeptCatalogsBus = "computer"
	MaxKeptCatalogs = 16
	// KeptAvailability is a virtual file of a visible catalogue, never
	// read from USB. SHA-256 of catalog.json, then one byte per item:
	// 0 absent, 1 local (including a damaged copy, refused at import).
	KeptAvailability = "catalog.local"
)

// OrganizationType is the GPT type of the organization's partitions:
// generic Linux data, which systemd mounts nowhere by itself.
const OrganizationType = "0fc63daf-8483-4772-8e79-3d69d8477de4"

// OrganizationHash reads the organization's root hash from a command line:
// "" when the place holds zeros or the line has none.
func OrganizationHash(cmdline string) (string, error) {
	hash := ""
	found := false
	for _, arg := range strings.Fields(cmdline) {
		value, ok := strings.CutPrefix(arg, OrganizationArg)
		if !ok {
			continue
		}
		if found {
			return "", errors.New("organization root hash given twice")
		}
		found = true
		if !hex64.MatchString(value) {
			return "", errors.New("organization root hash malformed")
		}
		if value != NoOrganization {
			hash = value
		}
	}
	return hash, nil
}

// PartitionUUIDs are the UUIDs of a dm-verity image's partition and of its
// verity tree's for a root hash, its first and last 128 bits, as systemd
// expects of the root: the installation's system, and the organization's
// partition the same way.
func PartitionUUIDs(rootHash string) (data, verity string) {
	uuid := func(h string) string {
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	}
	return uuid(rootHash[:32]), uuid(rootHash[32:])
}
