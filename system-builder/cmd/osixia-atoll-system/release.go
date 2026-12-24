package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/strictjson"
	"github.com/osixia/atoll/system-builder/internal/sbom"
	"github.com/osixia/atoll/system-builder/internal/signingkey"
	"github.com/osixia/atoll/system-builder/internal/system"
)

// test runs the test of the second deployment in the build virtual machine.
func test(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	work := fs.String("work", "", "work directory")
	program := fs.String("program", "", "compiled tests of osixia-atoll-agent (go test -c)")
	mirror := fs.String("mirror", system.DefaultMirror, "Debian mirror")
	fs.Parse(args)
	if *work == "" || *program == "" || fs.NArg() != 0 {
		usage()
	}
	return system.TestInVM(ctx, os.Stderr, *work, *program, *mirror, system.VMOptions{})
}

func releaseCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("release", flag.ExitOnError)
	work := fs.String("work", "", "work directory of build -vm -iso")
	version := fs.String("version", "", "version built")
	station := fs.String("station", "", "directory of the Debian packages the system was built from")
	keyFile := fs.String("key", "", "publication key of Osixia (osixia-atoll-islet keygen), that of contracts/distribution")
	out := fs.String("out", "", "new directory, on the same file system as the work directory")
	fs.Parse(args)
	if *work == "" || *station == "" || *keyFile == "" || *out == "" || fs.NArg() != 0 || !installmedia.ValidVersion(*version) {
		usage()
	}
	key, err := signingkey.Read(*keyFile)
	if err != nil {
		return err
	}
	if err := checkPublicationKey(key, distribution.Catalogs, distribution.RevokedKeys); err != nil {
		return err
	}
	files, err := stationPackages(ctx, *station)
	if err != nil {
		return err
	}
	var packages []stationPackage
	for _, f := range files {
		b, err := exec.CommandContext(ctx, "dpkg-deb", "--show", "--showformat=${Package}\n${Version}", f).Output()
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		name, v, _ := strings.Cut(string(b), "\n")
		packages = append(packages, stationPackage{file: f, name: name, version: v})
	}
	return release(filepath.Join(*work, "out"), *version, packages, key, *out)
}

// checkPublicationKey accepts only the key of a publisher this build trusts
// from the start (contracts/distribution), not revoked: neither the key of
// a development computer nor one made for a test signs an ISO.
func checkPublicationKey(key ed25519.PrivateKey, catalogs []distribution.Catalog, revoked []string) error {
	public := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	if slices.ContainsFunc(revoked, func(k string) bool { return strings.EqualFold(k, public) }) {
		return errors.New("this publication key is revoked (contracts/distribution)")
	}
	if !slices.ContainsFunc(catalogs, func(c distribution.Catalog) bool { return strings.EqualFold(c.Key, public) }) {
		return errors.New("this key is not the publication key of contracts/distribution")
	}
	return nil
}

type stationPackage struct{ file, name, version string }

// release gathers in out what a version publishes, from what build -vm -iso
// left in built, everything checked before anything moves:
//
//	osixia-atoll-V.iso, its SHA-256 (.sha256, as sha256sum writes it) and
//	the raw Ed25519 signature of that file (.sha256.sig)
//	osixia-atoll-V.cdx.json   the inventory of the system
//	inventories/              those of the Atoll packages it is made of
//	updates/uki, updates/repo the source of the updates, side by side
func release(built, version string, packages []stationPackage, key ed25519.PrivateKey, out string) error {
	uki := filepath.Join(built, "uki")
	f, err := os.Open(filepath.Join(uki, installmedia.ManifestName))
	if err != nil {
		return err
	}
	manifest, err := installmedia.Decode(f)
	f.Close()
	if err != nil {
		return err
	}
	if manifest.Version != version {
		return fmt.Errorf("the system built is version %s, not %s", manifest.Version, version)
	}
	// Only this version: the directory keeps the UKIs of those before.
	updates := []string{installmedia.ManifestName, installmedia.SignatureName, installmedia.TrustName}
	for _, u := range manifest.UKIs {
		sum, err := fileSHA256(filepath.Join(uki, u.Name))
		if err != nil {
			return err
		}
		if sum != u.SHA256 {
			return fmt.Errorf("%s is not the UKI of the manifest", u.Name)
		}
		updates = append(updates, u.Name)
	}
	inventory := "osixia-atoll-" + version + ".cdx.json"
	if err := checkInventories(filepath.Join(uki, inventory), version, packages); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(built, "repo", "config")); err != nil {
		return err
	}
	iso := system.ISOName(version)
	sum, err := fileSHA256(filepath.Join(built, "iso", iso))
	if err != nil {
		return err
	}

	if err := os.Mkdir(out, 0o755); err != nil {
		return err
	}
	for _, d := range []string{"inventories", "updates", "updates/uki"} {
		if err := os.Mkdir(filepath.Join(out, d), 0o755); err != nil {
			return err
		}
	}
	for _, name := range updates {
		if err := copyRegular(filepath.Join(uki, name), filepath.Join(out, "updates/uki", name)); err != nil {
			return err
		}
	}
	if err := copyRegular(filepath.Join(uki, inventory), filepath.Join(out, inventory)); err != nil {
		return err
	}
	for _, p := range packages {
		name := filepath.Base(p.file) + ".cdx.json"
		if err := copyRegular(p.file+".cdx.json", filepath.Join(out, "inventories", name)); err != nil {
			return err
		}
	}
	// Moved, not copied: several GiB each.
	if err := os.Rename(filepath.Join(built, "repo"), filepath.Join(out, "updates/repo")); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(built, "iso", iso), filepath.Join(out, iso)); err != nil {
		return err
	}
	digest := []byte(sum + "  " + iso + "\n")
	if err := os.WriteFile(filepath.Join(out, iso+".sha256"), digest, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, iso+".sha256.sig"), ed25519.Sign(key, digest), 0o644)
}

// checkInventories checks that the inventory of the system is that of this
// version, and holds each of the packages at the version of its own
// inventory.
func checkInventories(path, version string, packages []stationPackage) error {
	whole, err := readInventory(path)
	if err != nil {
		return err
	}
	if m := whole.Metadata.Component; m.Name != "osixia-atoll" || m.Version != version {
		return fmt.Errorf("%s: inventory of %s %s, not of version %s", path, m.Name, m.Version, version)
	}
	for _, p := range packages {
		own, err := readInventory(p.file + ".cdx.json")
		if err != nil {
			return err
		}
		if m := own.Metadata.Component; m.Name != p.name || m.Version != p.version {
			return fmt.Errorf("%s.cdx.json: inventory of %s %s", p.file, m.Name, m.Version)
		}
		if !slices.ContainsFunc(whole.Components, func(c sbom.Component) bool {
			return c.Group == "deb" && c.Name == p.name && c.Version == p.version
		}) {
			return fmt.Errorf("%s %s is not in the inventory of the system", p.name, p.version)
		}
	}
	return nil
}

func readInventory(path string) (sbom.Document, error) {
	var d sbom.Document
	f, err := os.Open(path)
	if err != nil {
		return d, err
	}
	defer f.Close()
	const limit = 64 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return d, err
	}
	if len(b) > limit {
		return d, fmt.Errorf("%s: oversized inventory", path)
	}
	if err := strictjson.Unmarshal(b, &d); err != nil {
		return d, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyRegular(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%s: expected a regular file", src)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}
