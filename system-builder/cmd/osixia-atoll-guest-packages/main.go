// osixia-atoll-guest-packages signs native guest builds with a key made beforehand by
// osixia-atoll-islet keygen: in development that of scripts/dev-keys.sh, in
// a release of Atoll the one of its secrets (make release, ARCHITECTURE.md
// 13.3). It never makes a key. A development build signs only with
// -development; a release build only without, with the sequence that follows
// its version, given explicitly.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/buildinfo"
	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
)

func main() {
	dev := flag.Bool("development", false, "development build: release sequence from the clock")
	dir := flag.String("directory", "bin/guest-updates", "output directory")
	keyPath := flag.String("key", "", "private Ed25519 key, from osixia-atoll-islet keygen")
	sequence := flag.Uint64("sequence", 0, "release sequence, required outside development")
	linux := flag.String("linux", "bin/osixia-atoll-guest-agent", "Linux executable")
	arm := flag.String("linux-arm64", "", "Linux ARM64 executable")
	windows := flag.String("windows", "bin/osixia-atoll-guest-agent.exe", "Windows executable")
	flag.Parse()
	if err := run(*dev, *dir, *keyPath, *sequence, *linux, *windows, *arm); err != nil {
		fmt.Fprintln(os.Stderr, "guest updates:", err)
		os.Exit(1)
	}
}

func run(dev bool, dir, keyPath string, sequence uint64, linux, windows string, arm ...string) error {
	if err := checkRelease(dev, buildinfo.Version(), sequence); err != nil {
		return err
	}
	if keyPath == "" {
		return fmt.Errorf("signing key is required")
	}
	private, err := readKey(keyPath)
	if err != nil {
		return err
	}
	public := private.Public().(ed25519.PublicKey)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := atomic(filepath.Join(dir, "update-key.pub"), public, 0644); err != nil {
		return err
	}
	targets := map[string]string{"linux-amd64": linux, "windows-amd64": windows}
	if len(arm) > 0 {
		targets["linux-arm64"] = arm[0]
	}
	for variant, path := range targets {
		system, architecture, _ := strings.Cut(variant, "-")
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(data)
		target := filepath.Join(dir, variant+".atupd")
		old, err := os.Open(target)
		var oldSequence uint64
		if err == nil {
			_, manifest, e := guestpackage.ReadHeader(old, public)
			if e == nil {
				oldSequence = manifest.Sequence
			}
			if e == nil && bytes.Equal(manifest.Sha256, digest[:]) && guestpackage.CopyBody(io.Discard, old, manifest) == nil {
				old.Close()
				continue
			}
			old.Close()
		}
		seq := sequence
		if dev && seq == 0 {
			seq = uint64(time.Now().UnixNano())
			if seq <= oldSequence {
				seq = oldSequence + 1
			}
		}
		if seq <= oldSequence {
			return fmt.Errorf("release sequence must increase")
		}
		h, err := guestpackage.Sign(&updatev1.Manifest{Product: guestpackage.Product, System: system, Architecture: architecture, Sequence: seq, Version: buildinfo.Version(), Size: uint64(len(data)), Sha256: digest[:], UpdaterProtocol: guestpackage.Protocol}, private)
		if err != nil {
			return err
		}
		var out bytes.Buffer
		if err := frame.Write(&out, h, guestpackage.MaxHeader); err != nil {
			return err
		}
		out.Write(data)
		if err := atomic(target, out.Bytes(), 0644); err != nil {
			return err
		}
	}
	return nil
}

var releaseVersion = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// checkRelease refuses to sign a release build in development, where the
// key is that of the computer and the sequence the clock, and outside
// development anything but a release build with the sequence of its version.
func checkRelease(dev bool, version string, sequence uint64) error {
	release := releaseVersion.MatchString(version)
	if dev {
		if release {
			return fmt.Errorf("version %s is a release: signed by make release, not in development", version)
		}
		return nil
	}
	if !release {
		return fmt.Errorf("version %q is not a release: sign it in development (-development) or build it with RELEASE=1", version)
	}
	want, err := releaseSequence(version)
	if err != nil {
		return err
	}
	if sequence != want {
		return fmt.Errorf("release sequence %d does not follow version %s: %d expected", sequence, version, want)
	}
	return nil
}

// releaseSequence is the sequence of the guest updates of the release
// x.y.z: x×1 000 000 + y×1 000 + z, growing with the version as long as y
// and z stay below 1 000 (Makefile, RELEASE_SEQUENCE).
func releaseSequence(version string) (uint64, error) {
	m := releaseVersion.FindStringSubmatch(version)
	if m == nil {
		return 0, fmt.Errorf("version %q is not x.y.z", version)
	}
	var parts [3]uint64
	for i := range parts {
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil || n > 999 || (len(m[i+1]) > 1 && m[i+1][0] == '0') {
			return 0, fmt.Errorf("version %s: each number from 0 to 999, without leading zero", version)
		}
		parts[i] = n
	}
	sequence := parts[0]*1_000_000 + parts[1]*1_000 + parts[2]
	if sequence == 0 {
		return 0, fmt.Errorf("version 0.0.0 has no release sequence")
	}
	return sequence, nil
}

// readKey reads the seed that osixia-atoll-islet keygen writes, in hex, from
// a regular file kept to its owner.
func readKey(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&077 != 0 {
		return nil, fmt.Errorf("private signing key must be a regular file kept to its owner (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("unreadable signing key: make it with osixia-atoll-islet keygen")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func atomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".update-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
