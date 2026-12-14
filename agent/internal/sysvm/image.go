package sysvm

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Manifest is the file, beside the image, of the SHA-256 of its kernel and
// initramfs (scripts/sysvm-image.sh), as sha256sum writes them.
const Manifest = "SHA256SUMS"

// VerifyImage checks kernel and initramfs against the manifest beside them:
// the VM starts only from the bytes built. The manifest lies beside the
// image, root's alone: this stops a change of the image, not of both; the
// signature of the product will (ARCHITECTURE.md 11.6.1).
func VerifyImage(kernel, initramfs string) error {
	want, err := readManifest(filepath.Join(filepath.Dir(kernel), Manifest))
	if err != nil {
		return err
	}
	for _, path := range []string{kernel, initramfs} {
		sum, ok := want[filepath.Base(path)]
		if !ok {
			return fmt.Errorf("%s: not in the manifest", path)
		}
		got, err := sha256File(path)
		if err != nil {
			return err
		}
		if got != sum {
			return fmt.Errorf("%s: altered image", path)
		}
	}
	return nil
}

func readManifest(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sums := map[string]string{}
	scanner := bufio.NewScanner(io.LimitReader(f, 4096))
	for scanner.Scan() {
		sum, name, ok := strings.Cut(scanner.Text(), "  ")
		if b, err := hex.DecodeString(sum); !ok || err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("%s: invalid line", path)
		}
		sums[name] = sum
	}
	return sums, scanner.Err()
}

func sha256File(path string) (string, error) {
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
