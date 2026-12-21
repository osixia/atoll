// Command osixia-atoll-sbom inventories the staged files of a Debian release
// after dh_install, before debhelper compresses the documentation.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

type digest struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}
type component struct {
	Type    string   `json:"type"`
	Group   string   `json:"group,omitempty"`
	Name    string   `json:"name"`
	Version string   `json:"version,omitempty"`
	Hashes  []digest `json:"hashes,omitempty"`
}
type metadata struct {
	Component component `json:"component"`
}
type bom struct {
	Format     string      `json:"bomFormat"`
	Spec       string      `json:"specVersion"`
	Version    int         `json:"version"`
	Metadata   metadata    `json:"metadata"`
	Components []component `json:"components"`
}

type inventory struct {
	libraries map[[3]string]bool
	modules   map[string]string
}

func (i *inventory) add(group, name, version string) error {
	key := [3]string{group, name, version}
	if name == "" || version == "" || version == "(devel)" {
		return fmt.Errorf("missing name or version in %s: %q %q", group, name, version)
	}
	if prev, ok := i.modules[name]; ok && prev != version && group == "go" {
		return fmt.Errorf("different Go module versions for %s: %s and %s", name, prev, version)
	}
	i.libraries[key] = true
	return nil
}

func (i *inventory) versions(group string, data []byte) error {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("empty %s inventory", group)
	}
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) != 2 {
			return fmt.Errorf("invalid %s inventory entry", group)
		}
		if err := i.add(group, parts[0], parts[1]); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (i *inventory) program(path, version string) error {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return err
	}
	return i.record(info, version)
}

// sysvm_finish writes one static Go executable under two hard-linked
// names. Read just its bytes, without unpacking any path on the host.
func (i *inventory) initramfs(path string) error {
	cmd := exec.Command("bash", "-o", "pipefail", "-c",
		`zstd -qdc -- "$1" | cpio --quiet -i --to-stdout init worker/init`, "sbom", path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	const limit = 64 << 20
	data, err := io.ReadAll(io.LimitReader(out, limit+1))
	out.Close()
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	if len(data) > limit {
		return fmt.Errorf("oversized init in %s", path)
	}
	if waitErr != nil {
		return fmt.Errorf("reading init from %s: %w", path, waitErr)
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return err
	}
	versions, err := os.ReadFile(filepath.Join(filepath.Dir(path), "VERSIONS"))
	if err != nil {
		return err
	}
	first, _, _ := strings.Cut(string(versions), "\n")
	version, ok := strings.CutPrefix(first, "osixia-atoll ")
	if !ok || version == "" {
		return fmt.Errorf("missing Atoll version in %s", path)
	}
	return i.record(info, version)
}

func (i *inventory) record(info *buildinfo.BuildInfo, version string) error {
	if info.GoVersion != runtime.Version() {
		return fmt.Errorf("Go toolchain mismatch: %s vs %s", info.GoVersion, runtime.Version())
	}
	if err := i.add("go", "stdlib", info.GoVersion); err != nil {
		return err
	}
	for _, m := range append(info.Deps, &info.Main) {
		if m.Replace != nil {
			m = m.Replace
		}
		v := m.Version
		if strings.HasPrefix(m.Path, "github.com/osixia/atoll/") && v == "(devel)" {
			v = version
		}
		if err := i.add("go", m.Path, v); err != nil {
			return err
		}
		if v == m.Version {
			i.modules[m.Path] = v
		}
	}
	return nil
}

func (i *inventory) frontend(path, dir, doc string) error {
	binary, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, name := range []string{"npm.txt", "npm-licenses.txt"} {
		data, err := os.ReadFile(filepath.Join(dir, "dist/licenses", name))
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(data)) == 0 || !bytes.Contains(binary, data) {
			return fmt.Errorf("%s does not embed %s from this build", path, name)
		}
		if name == "npm.txt" {
			if err := i.versions("npm", data); err != nil {
				return err
			}
		} else if err := os.WriteFile(filepath.Join(doc, name), data, 0644); err != nil {
			return err
		}
	}
	return nil
}

func fileComponent(path, name string) (component, error) {
	f, err := os.Open(path)
	if err != nil {
		return component{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return component{}, err
	}
	return component{Type: "file", Name: name, Hashes: []digest{{"SHA-256", fmt.Sprintf("%x", h.Sum(nil))}}}, nil
}

func generate(root, pkg, version string) error {
	doc := filepath.Join(root, "usr/share/doc", pkg)
	if err := os.MkdirAll(doc, 0755); err != nil {
		return err
	}
	b := bom{Format: "CycloneDX", Spec: "1.6", Version: 1, Metadata: metadata{component{Type: "application", Name: pkg, Version: version}}, Components: []component{}}
	i := inventory{libraries: make(map[[3]string]bool), modules: make(map[string]string)}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == doc {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		item, err := fileComponent(path, name)
		if err != nil {
			return err
		}
		b.Components = append(b.Components, item)
		if d.Name() == "initramfs.cpio" {
			return i.initramfs(path)
		}
		if d.Name() == "VERSIONS" {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return i.versions("vm", data)
		}
		if !strings.HasPrefix(d.Name(), "osixia-atoll") {
			return nil
		}
		// The session launcher is a shell script. Only binaries carry Go modules.
		if !strings.HasPrefix(name, "usr/bin/") && !strings.HasPrefix(name, "usr/libexec/") && !strings.HasPrefix(name, "usr/lib/osixia-atoll/") {
			return nil
		}
		if d.Name() == "osixia-atoll-session" {
			return nil
		}
		if err := i.program(path, version); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		switch d.Name() {
		case "osixia-atoll-ui":
			return i.frontend(path, "ui/frontend", doc)
		case "osixia-atoll-islet":
			return i.frontend(path, "ui/frontend/builder", doc)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if i.libraries[[3]string{"go", "stdlib", runtime.Version()}] {
		if err := goLicenses(i.modules, filepath.Join(doc, "go-licenses.txt")); err != nil {
			return err
		}
	}
	for key := range i.libraries {
		b.Components = append(b.Components, component{Type: "library", Group: key[0], Name: key[1], Version: key[2]})
	}
	slices.SortFunc(b.Components, func(a, b component) int {
		if a.Group != b.Group {
			return strings.Compare(a.Group, b.Group)
		}
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.Version, b.Version)
	})
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(doc, "sbom.cdx.json"), append(data, '\n'), 0644)
}

func main() {
	if len(os.Args) < 3 || os.Args[1] == "" {
		log.Fatal("expected version and Debian package names")
	}
	for _, pkg := range os.Args[2:] {
		if !strings.HasPrefix(pkg, "osixia-atoll-") || filepath.Base(pkg) != pkg {
			log.Fatal("invalid package name")
		}
		if err := generate(filepath.Join("debian", pkg), pkg, os.Args[1]); err != nil {
			log.Fatalf("%s: %v", pkg, err)
		}
	}
}
