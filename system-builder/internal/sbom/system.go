package sbom

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/strictjson"
)

// Query the target's database, not that of the builder or the .deb staging
// directory. Source versions matter for Debian security advisories.
const QueryFormat = "${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n"

var (
	packageName  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	architecture = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	debVersion   = regexp.MustCompile(`^[0-9][a-zA-Z0-9.+:~-]*$`)
)

func packageComponents(root *os.Root, name, version string) ([]Component, error) {
	file := path.Join("usr/share/doc", name, "sbom.cdx.json")
	info, err := root.Lstat(file)
	if err != nil {
		return nil, err
	}
	const limit = 16 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid package inventory file")
	}
	f, err := root.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("oversized package inventory")
	}
	var b Document
	if err := strictjson.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	m := b.Metadata.Component
	if b.Format != "CycloneDX" || b.Spec != "1.6" || b.Version != 1 || m.Type != "application" || m.Name != name || m.Version != version || b.Components == nil {
		return nil, errors.New("wrong inventory format, package or version")
	}
	for i, c := range b.Components {
		switch c.Type {
		case "library":
			id := c.Name
			if c.Group == "vm" && len(c.Properties) == 1 {
				id += ":" + c.Properties[0].Value
			}
			want, err := Library(name, c.Group, id, c.Version)
			if err != nil || c.Name != want.Name || c.PURL != want.PURL || !slices.Equal(c.Properties, want.Properties) || len(c.Hashes) != 0 {
				return nil, errors.New("invalid package library or PURL")
			}
		case "file":
			if !fs.ValidPath(c.Name) || c.Name == "." || c.Group != "" || len(c.Hashes) != 1 || c.Hashes[0].Algorithm != "SHA-256" || len(c.Hashes[0].Content) != 64 {
				return nil, errors.New("invalid package file")
			}
			if _, err := hex.DecodeString(c.Hashes[0].Content); err != nil {
				return nil, err
			}
			b.Components[i].Group = name
		default:
			return nil, errors.New("unexpected package component")
		}
	}
	return b.Components, nil
}

// System reads the inventories before slimSteps removes package documentation.
// Only development packages may lack one, explicitly marked in the result.
func System(tree, version, listing string, development bool) ([]byte, error) {
	root, err := os.OpenRoot(tree)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	b := New("operating-system", "osixia-atoll", version)
	seen := map[[2]string]bool{}
	libs := map[[2]string]bool{}
	// Make ties in name and version deterministic for multiarch packages.
	if len(listing) > 16<<20 {
		return nil, errors.New("oversized dpkg inventory")
	}
	lines := strings.Split(strings.TrimSuffix(listing, "\n"), "\n")
	slices.Sort(lines)
	for _, line := range lines {
		fields := strings.SplitN(line, "\t", 7)
		if len(fields) != 6 {
			return nil, errors.New("invalid dpkg inventory line")
		}
		switch fields[0] {
		case "not-installed", "config-files":
			continue
		case "installed":
		default:
			return nil, fmt.Errorf("unfinished package %q", fields[1])
		}
		name, v, arch, source, sv := fields[1], fields[2], fields[3], fields[4], fields[5]
		key := [2]string{name, arch}
		if !packageName.MatchString(name) || !debVersion.MatchString(v) || !architecture.MatchString(arch) || !packageName.MatchString(source) || !debVersion.MatchString(sv) || seen[key] {
			return nil, fmt.Errorf("invalid or duplicate package %q", name)
		}
		seen[key] = true
		vendor := "debian"
		// All binaries of the rebuilt source, including libostree and
		// ostree-boot, carry our revision (system.changelogEntry).
		if strings.HasPrefix(name, "osixia-atoll-") || source == "ostree" && strings.Contains(sv, "+osixia") {
			vendor = "osixia"
		}
		pkg := Component{Type: "library", Group: "deb", Name: name, Version: v, PURL: debPURL(vendor, name, v, arch, "forky"), Properties: []Property{
			{"deb:architecture", arch}, {"deb:source", source}, {"deb:sourceVersion", sv},
		}}
		if strings.HasPrefix(name, "osixia-atoll-") {
			items, err := packageComponents(root, name, v)
			if development && errors.Is(err, fs.ErrNotExist) {
				pkg.Properties = append(pkg.Properties, Property{"osixia:inventory", "missing"})
			} else if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, item := range items {
				if item.Type == "library" {
					k := [2]string{item.Group, item.PURL}
					if libs[k] {
						continue
					}
					libs[k] = true
				}
				b.Components = append(b.Components, item)
			}
		}
		b.Components = append(b.Components, pkg)
	}
	if len(seen) == 0 {
		return nil, errors.New("empty system inventory")
	}
	return b.Marshal()
}
