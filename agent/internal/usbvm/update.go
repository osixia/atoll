package usbvm

import (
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
		if name == installmedia.ManifestName || name == installmedia.SignatureName {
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
