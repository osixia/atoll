package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// goLicenses uses only the versions recorded in the binaries. Querying the
// workspace's build list would also include tools and test dependencies.
func goLicenses(modules map[string]string, dest string) error {
	cmd := exec.Command("go", "env", "-json", "GOROOT", "GOVERSION", "GOMODCACHE")
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	data, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go env: %w", err)
	}
	var env struct{ GOROOT, GOVERSION, GOMODCACHE string }
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	if !filepath.IsAbs(env.GOROOT) || !filepath.IsAbs(env.GOMODCACHE) || env.GOVERSION == "" {
		return fmt.Errorf("incomplete Go environment")
	}
	var out bytes.Buffer
	if err := appendGoLicenses(&out, "Go standard library "+env.GOVERSION, env.GOROOT, true); err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(modules)) {
		version := modules[path]
		if !fs.ValidPath(path) || path == "." || !goModulePath.MatchString(path) || !goModuleVersion.MatchString(version) {
			return fmt.Errorf("invalid Go dependency %q at %q", path, version)
		}
		name := path + "@" + version
		// In the module cache A-Z become !a-!z, including in versions.
		dir := uppercaseASCII.ReplaceAllStringFunc(name, func(s string) string { return "!" + strings.ToLower(s) })
		if err := appendGoLicenses(&out, name, filepath.Join(env.GOMODCACHE, dir), false); err != nil {
			return err
		}
	}
	return os.WriteFile(dest, out.Bytes(), 0644)
}

var (
	goModulePath    = regexp.MustCompile(`^[a-zA-Z0-9._~/-]+$`)
	goModuleVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?(\+incompatible)?$`)
	uppercaseASCII  = regexp.MustCompile(`[A-Z]`)
	goLicenseFile   = regexp.MustCompile(`(?i)^(license|licence|copying|unlicense|notice|copyright|patents)(\.(txt|md|rst))?$`)
)

func appendGoLicenses(out *bytes.Buffer, name, dir string, stdlib bool) error {
	tree := os.DirFS(dir)
	found := false
	err := fs.WalkDir(tree, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			// Include the standard library's vendored notices, skip the
			// compiler, other tools and their own dependencies.
			if entry.Name() == "testdata" || stdlib && path != "." && path != "src" && path != "src/vendor" && !strings.HasPrefix(path, "src/vendor/") {
				return fs.SkipDir
			}
			return nil
		}
		match := goLicenseFile.FindStringSubmatch(entry.Name())
		if match == nil {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("invalid license file %s", path)
		}
		f, err := tree.Open(path)
		if err != nil {
			return err
		}
		const maxText = 1 << 20
		data, err := io.ReadAll(io.LimitReader(f, maxText+1))
		f.Close()
		if err != nil {
			return err
		}
		if len(data) > maxText || out.Len()+len(data) > 32<<20 || bytes.IndexByte(data, 0) >= 0 {
			return fmt.Errorf("oversized or binary license text %s", path)
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("empty license file %s", path)
		}
		switch strings.ToUpper(match[1]) {
		case "LICENSE", "LICENCE", "COPYING", "UNLICENSE":
			if path == entry.Name() {
				found = true
			}
		}
		fmt.Fprintf(out, "=== %s — %s ===\n%s\n\n", name, path, data)
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if !found {
		return fmt.Errorf("%s: no top-level license", name)
	}
	return nil
}
