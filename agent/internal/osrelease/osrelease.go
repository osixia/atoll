// Package osrelease tells, in a session added to an existing Linux, whether
// its distribution is one this version of Atoll declares (ARCHITECTURE.md
// 13.3, « Compatibilité avec l’OS »): the versions of distribution its
// packages are built for, fixed at the build. /etc/os-release is untrusted:
// read once, bounded, and only ID, VERSION_CODENAME and VERSION_ID are
// decoded, strictly. Nothing is decided from it but a notice.
package osrelease

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// declared is the list of the versions of distribution the packages of
// this build are built for, given at build by
// -ldflags "-X github.com/osixia/atoll/agent/internal/osrelease.declared=…"
// (Makefile, DISTRIBUTIONS): id:release entries separated by commas, the
// release being a VERSION_CODENAME or a VERSION_ID, such as
// debian:trixie,ubuntu:26.04. Empty out of a build of packages (make dev,
// tests): nothing is checked.
var declared string

// Path is the file the distribution describes itself in.
const Path = "/etc/os-release"

// maxSize bounds the file read: a real one is under 1 KiB.
const maxSize = 16 << 10

// value is what ID, VERSION_CODENAME and VERSION_ID may hold, as the
// specification of os-release gives them: lowercase letters, digits, ".",
// "_" and "-".
var value = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// Release is the distribution, as its os-release names it.
type Release struct {
	ID       string
	Codename string
	Version  string
}

// Entry is one declared version of distribution.
type Entry struct {
	ID      string
	Release string
}

var errFormat = errors.New("os-release: malformed")

// Parse decodes ID, VERSION_CODENAME and VERSION_ID of an os-release, at
// most maxSize bytes. ID is required; one of the other two too. Each may be
// given once, bare or between matching quotes, and must match value; the
// other lines are ignored, comments and blank lines included.
func Parse(r io.Reader) (Release, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return Release{}, err
	}
	if len(data) > maxSize {
		return Release{}, fmt.Errorf("os-release: over %d bytes", maxSize)
	}
	var rel Release
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 4096), maxSize)
	for scanner.Scan() {
		key, raw, ok := strings.Cut(scanner.Text(), "=")
		var field *string
		switch key {
		case "ID":
			field = &rel.ID
		case "VERSION_CODENAME":
			field = &rel.Codename
		case "VERSION_ID":
			field = &rel.Version
		default:
			continue
		}
		if !ok || seen[key] {
			return Release{}, fmt.Errorf("%w: %s", errFormat, key)
		}
		seen[key] = true
		if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] {
			raw = raw[1 : len(raw)-1]
		}
		if !value.MatchString(raw) {
			return Release{}, fmt.Errorf("%w: %s", errFormat, key)
		}
		*field = raw
	}
	if err := scanner.Err(); err != nil {
		return Release{}, err
	}
	if rel.ID == "" || rel.Codename == "" && rel.Version == "" {
		return Release{}, fmt.Errorf("%w: no ID, VERSION_CODENAME or VERSION_ID", errFormat)
	}
	return rel, nil
}

// ParseDeclared decodes a declaration as declared holds it. Empty, none.
func ParseDeclared(s string) ([]Entry, error) {
	if s == "" {
		return nil, nil
	}
	var entries []Entry
	for item := range strings.SplitSeq(s, ",") {
		id, release, ok := strings.Cut(item, ":")
		if !ok || !value.MatchString(id) || !value.MatchString(release) {
			return nil, fmt.Errorf("osrelease: declared distribution %q: id:release", item)
		}
		entries = append(entries, Entry{ID: id, Release: release})
	}
	return entries, nil
}

// Declares tells whether one of entries is rel: the same ID, and its
// release its VERSION_CODENAME or its VERSION_ID.
func Declares(entries []Entry, rel Release) bool {
	for _, e := range entries {
		if e.ID == rel.ID && (e.Release == rel.Codename || e.Release == rel.Version) {
			return true
		}
	}
	return false
}

// Check tells whether the distribution at path is undeclared by the
// declaration of this build. Without declaration, never. An os-release
// that cannot be read or decoded is undeclared: nothing says Atoll
// supports it. The error says why, for the journal.
func Check(path string) (undeclared bool, rel Release, err error) {
	return check(declared, path)
}

func check(declaration, path string) (bool, Release, error) {
	entries, err := ParseDeclared(declaration)
	if err != nil {
		return true, Release{}, err
	}
	if entries == nil {
		return false, Release{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return true, Release{}, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return true, Release{}, err
	} else if !info.Mode().IsRegular() {
		return true, Release{}, fmt.Errorf("%s: not a regular file", path)
	}
	rel, err := Parse(f)
	if err != nil {
		return true, Release{}, err
	}
	return !Declares(entries, rel), rel, nil
}
