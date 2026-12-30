package sysvm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/osixia/atoll/contracts/sysimage"
)

// ImageVersion identifies the installed kernel/initramfs pair from its local
// manifest. This is not a running-image attestation; VerifyImage still alone
// controls admission at boot. No string supplied by a guest is used.
func ImageVersion(kernel, initramfs string) string {
	sums, err := sysimage.ReadManifest(filepath.Join(filepath.Dir(kernel), Manifest))
	if err != nil {
		return ""
	}
	k, i := sums[filepath.Base(kernel)], sums[filepath.Base(initramfs)]
	if k == "" || i == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(k + "\n" + i))
	return hex.EncodeToString(sum[:])
}

// Versions is the file, beside the image, of what it is made of
// (scripts/sysvm-image.sh): a line "osixia-atoll version", then one line
// "package:architecture version" per package it holds.
const Versions = "VERSIONS"

// Tool is a package an image holds, with its version.
type Tool struct {
	Name, Version string
}

// Bounds of the versions file.
const (
	maxVersionsSize = 32 << 10
	maxTools        = 512
)

// The names and versions of Debian packages, and of the product.
var (
	toolName    = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,63}$`)
	toolVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:-]{0,63}$`)
)

// ReadVersions reads the version of the image beside kernel, and the
// packages it holds, from its versions file, which the manifest must list
// with these bytes: the installed image, not the running one, as for
// ImageVersion.
func ReadVersions(kernel string) (string, []Tool, error) {
	dir := filepath.Dir(kernel)
	sums, err := sysimage.ReadManifest(filepath.Join(dir, Manifest))
	if err != nil {
		return "", nil, err
	}
	want, ok := sums[Versions]
	if !ok {
		return "", nil, errors.New("versions not in the manifest")
	}
	f, err := os.Open(filepath.Join(dir, Versions))
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxVersionsSize+1))
	if err != nil {
		return "", nil, err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
		return "", nil, errors.New("altered versions")
	}
	return parseVersions(b)
}

func parseVersions(b []byte) (string, []Tool, error) {
	if len(b) > maxVersionsSize {
		return "", nil, errors.New("versions too long")
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) > maxTools+1 {
		return "", nil, errors.New("too many versions")
	}
	var version string
	var tools []Tool
	seen := map[string]bool{}
	for i, line := range lines {
		name, v, ok := strings.Cut(line, " ")
		if i > 0 {
			var arch string
			name, arch, _ = strings.Cut(name, ":")
			if arch != "amd64" && arch != "all" {
				return "", nil, fmt.Errorf("versions: invalid architecture on line %d", i+1)
			}
		}
		if !ok || !toolName.MatchString(name) || !toolVersion.MatchString(v) || seen[name] {
			return "", nil, fmt.Errorf("versions: invalid line %d", i+1)
		}
		seen[name] = true
		if i == 0 {
			if name != "osixia-atoll" {
				return "", nil, errors.New("versions: no version of the image")
			}
			version = v
			continue
		}
		tools = append(tools, Tool{name, v})
	}
	return version, tools, nil
}
