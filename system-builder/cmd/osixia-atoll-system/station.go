package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Only local build products from scripts/packages.sh. Follow the direct
// Atoll dependencies in their control fields, leaving Debian dependencies
// and version checks to apt in the build tree.
var packageFile = regexp.MustCompile(`^(osixia-atoll-[a-z0-9-]+)_[a-zA-Z0-9.+~:-]+_(amd64|all)\.deb$`)
var localDependency = regexp.MustCompile(`^(osixia-atoll-[a-z0-9-]+)( \(>= [a-zA-Z0-9.+~:-]+\))?$`)

func stationPackages(ctx context.Context, dir string) ([]string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	paths := make(map[string]string)
	for _, e := range entries {
		m := packageFile.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		if _, ok := paths[m[1]]; ok {
			return nil, fmt.Errorf("multiple packages for %s in %s", m[1], dir)
		}
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s: expected a regular file", e.Name())
		}
		paths[m[1]] = filepath.Join(dir, e.Name())
	}
	return stationClosure(paths, func(path string) (string, error) {
		b, err := exec.CommandContext(ctx, "dpkg-deb", "--show", "--showformat=${Package}\n${Depends}", path).Output()
		return string(b), err
	})
}

func stationClosure(paths map[string]string, fields func(string) (string, error)) ([]string, error) {
	queue := []string{"osixia-atoll-station"}
	seen := make(map[string]bool)
	var files []string
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		path, ok := paths[name]
		if !ok {
			return nil, fmt.Errorf("missing package %s for osixia-atoll-station", name)
		}
		control, err := fields(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		got, deps, ok := strings.Cut(control, "\n")
		if !ok || got != name {
			return nil, fmt.Errorf("%s: expected package %s", path, name)
		}
		seen[name] = true
		files = append(files, path)
		for _, dep := range strings.Split(deps, ",") {
			if !strings.Contains(dep, "osixia-atoll-") {
				continue
			}
			m := localDependency.FindStringSubmatch(strings.TrimSpace(dep))
			if m == nil {
				return nil, fmt.Errorf("%s: unsupported Atoll dependency %q", name, dep)
			}
			queue = append(queue, m[1])
		}
	}
	return files, nil
}
