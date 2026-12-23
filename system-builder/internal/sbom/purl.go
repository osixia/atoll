package sbom

import (
	"fmt"
	"net/url"
	"strings"
)

// ECMA-427 encodes each segment separately. A colon stays literal (Debian
// epochs), a plus is %2B and a space is %20, never the form encoding '+'.
func segment(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(s), "+", "%20"), "%3A", ":")
}

func debPURL(vendor, name, version, arch, distro string) string {
	return "pkg:deb/" + vendor + "/" + segment(name) + "@" + segment(version) + "?arch=" + segment(arch) + "&distro=" + segment(distro)
}

// Library uses the version list of a VM (package:architecture) or the
// module name from the Go or npm build. The portal uses a Debian cloud
// image (scripts/vm.sh), the other VMs the tree of scripts/sysvm-image.sh.
func Library(pkg, group, name, version string) (Component, error) {
	c := Component{Type: "library", Group: group, Name: name, Version: version}
	invalid := fmt.Errorf("invalid %s component %q at %q", group, name, version)
	if name == "" || version == "" || version == "(devel)" {
		return Component{}, invalid
	}
	switch group {
	case "go", "npm":
		kind := group
		if group == "go" {
			kind = "golang"
			name = strings.ToLower(name)
			if name == "stdlib" {
				name = "golang.org/stdlib"
			}
			if !strings.Contains(name, "/") {
				return Component{}, invalid
			}
		}
		parts := strings.Split(name, "/")
		if group == "npm" && (strings.HasPrefix(name, "@") && (len(parts) != 2 || len(parts[0]) < 2) || !strings.HasPrefix(name, "@") && len(parts) != 1) {
			return Component{}, invalid
		}
		for i, s := range parts {
			if s == "" || s == "." || s == ".." {
				return Component{}, invalid
			}
			parts[i] = segment(s)
		}
		c.PURL = "pkg:" + kind + "/" + strings.Join(parts, "/") + "@" + segment(version)
	case "vm":
		if name == "osixia-atoll" {
			// The init is our static executable, not an installed .deb.
			c.PURL = "pkg:generic/osixia/osixia-atoll@" + segment(version)
			break
		}
		n, arch, _ := strings.Cut(name, ":")
		if !packageName.MatchString(n) || !architecture.MatchString(arch) || !debVersion.MatchString(version) {
			return Component{}, invalid
		}
		distro := "forky"
		if pkg == "osixia-atoll-vm-portal" {
			distro = "trixie"
		}
		c.Name = n
		c.Properties = []Property{{"deb:architecture", arch}}
		c.PURL = debPURL("debian", n, version, arch, distro)
	default:
		return Component{}, invalid
	}
	return c, nil
}
