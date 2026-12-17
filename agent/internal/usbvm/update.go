package usbvm

import (
	"crypto/ed25519"
	"regexp"
	"strings"

	"github.com/osixia/atoll/contracts/installmedia"
)

var updateObject = regexp.MustCompile(`^objects/[a-f0-9]{2}/[a-f0-9]{62}\.(commit|commitmeta|dirtree|dirmeta|filez)$`)

// ValidUpdateMember admits only update paths computed by the agent. The
// installation system and organization settings are never update inputs.
func ValidUpdateMember(member string) bool {
	dir, name, ok := strings.Cut(member, "/")
	if !ok {
		return false
	}
	switch dir {
	case installmedia.RepoDir:
		return updateObject.MatchString(name)
	case installmedia.UKIDir:
		if name == installmedia.TrustName || name == installmedia.ManifestName || name == installmedia.SignatureName {
			return true
		}
		for _, slot := range []string{"a", "b"} {
			version := strings.TrimSuffix(strings.TrimPrefix(name, "osixia-atoll-"), "-"+slot+".efi")
			if installmedia.ValidVersion(version) && name == installmedia.UKIName(version, slot) {
				return true
			}
		}
	}
	return false
}

// UpdateFolder is a fresh, agent-selected folder for a single release.
func UpdateFolder(dir string) bool {
	_, ok := updateVersion(dir)
	return ok
}

var updateSuffix = regexp.MustCompile("^[0-9a-f]{16}$")

func updateVersion(dir string) (string, bool) {
	const prefix = "osixia-atoll-"
	i := len(dir) - 17
	if i <= len(prefix) || !strings.HasPrefix(dir, prefix) || dir[i] != '-' || !updateSuffix.MatchString(dir[i+1:]) {
		return "", false
	}
	v := dir[len(prefix):i]
	return v, installmedia.ValidVersion(v)
}

const UpdateManifest = installmedia.UKIDir + "/" + installmedia.ManifestName

// UpdateLimit binds an update member to its folder. Zero refuses it.
func UpdateLimit(dir, name string) uint64 {
	version, ok := updateVersion(dir)
	if !ok || !ValidUpdateMember(name) {
		return 0
	}
	switch name {
	case installmedia.UKIDir + "/" + installmedia.TrustName:
		return installmedia.MaxTrustSize
	case UpdateManifest:
		return installmedia.MaxManifestSize
	case installmedia.UKIDir + "/" + installmedia.SignatureName:
		return ed25519.SignatureSize
	case installmedia.UKIDir + "/" + installmedia.UKIName(version, "a"), installmedia.UKIDir + "/" + installmedia.UKIName(version, "b"):
		return 256 << 20
	}
	if strings.HasPrefix(name, installmedia.RepoDir+"/") {
		return 4 << 30
	}
	return 0
}
