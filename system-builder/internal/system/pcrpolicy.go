package system

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"debug/pe"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The key of the PCR 11 policy (ARCHITECTURE.md 6.0.1, « Liaison au TPM »,
// and 6.3): for each UKI, ukify signs with it the values PCR 11 takes in
// the initramfs of that UKI (systemd-stub measures the UKI, then
// systemd-pcrextend the phase enter-initrd), and puts the signature
// (.pcrsig) and the public key (.pcrpkey) in the UKI. osixia-atoll-agent
// binds root to PCR 7 and to this policy: the TPM gives root's key to a
// UKI the key signed, in its initramfs alone. Kept like db: keygen makes a
// development one beside the Secure Boot keys; Osixia's and an
// organization's are kept in hardware modules, the build only reads the
// files it is given.
const (
	// PCRKeyName is the private key in the directory of the Secure Boot
	// keys, PCRPublicName its public part.
	PCRKeyName    = "tpm2-pcr.key"
	PCRPublicName = "tpm2-pcr-public-key.pem"
	// PCRPhases are the phases the signature covers: the initramfs alone.
	PCRPhases = "enter-initrd"
	// PCRPublicInTree is the public key in the tree, which
	// osixia-atoll-agent gives systemd-cryptenroll.
	PCRPublicInTree = EnrollDir + "/" + PCRPublicName
)

// Inside the build tree, while the build signs, removed after.
const (
	inPCRKey    = InKeys + "/" + PCRKeyName
	inPCRPublic = InKeys + "/" + PCRPublicName
)

// NewPCRPolicyKey writes the key of the PCR 11 policy in dir (PEM, 0600)
// and its public part (PEM), when dir does not hold it yet: RSA 2048, which
// every TPM 2.0 takes, RSA 3072 not: to be replaced before 2031 (6.3).
func NewPCRPolicyKey(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, PCRKeyName)); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, PCRKeyName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, PCRPublicName), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0o644)
}

// LoadPCRPolicyKey reads the key of the PCR 11 policy and its public part
// from dir, checked to be a pair; it gives the public part, as written.
func LoadPCRPolicyKey(dir string) (private, public []byte, err error) {
	private, err = os.ReadFile(filepath.Join(dir, PCRKeyName))
	if err != nil {
		return nil, nil, fmt.Errorf("%w (osixia-atoll-system keygen -pcr -out DIR makes it beside the Secure Boot keys)", err)
	}
	public, err = os.ReadFile(filepath.Join(dir, PCRPublicName))
	if err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode(private)
	pb, _ := pem.Decode(public)
	if kb == nil || pb == nil {
		return nil, nil, errors.New("key of the PCR 11 policy: not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", PCRKeyName, err)
	}
	pub, err := x509.ParsePKIXPublicKey(pb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", PCRPublicName, err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(pub) {
		return nil, nil, errors.New("key of the PCR 11 policy: the private key is not the public key's RSA key")
	}
	return private, public, nil
}

// pcrPolicyArgs are ukify's arguments that sign the PCR 11 policy of a
// UKI for the initramfs alone and put its public key in the UKI.
func pcrPolicyArgs() []string {
	return []string{"--pcr-private-key=" + inPCRKey, "--pcr-public-key=" + inPCRPublic, "--pcrpkey=" + inPCRPublic,
		"--phases=" + PCRPhases, "--pcr-banks=sha256"}
}

// checkUKIPolicy tells whether the UKI at path carries a PCR 11 signature
// and, as its public key, public, the one the tree gives
// osixia-atoll-agent: a UKI whose signature the enrolled key would not
// check would never open root, the provisional lock being gone.
func checkUKIPolicy(path string, public []byte) error {
	f, err := pe.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	pkey, err := uniqueSection(f, ".pcrpkey")
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	got, _ := pem.Decode(bytes.TrimRight(pkey, "\x00"))
	want, _ := pem.Decode(public)
	if got == nil || want == nil || !bytes.Equal(got.Bytes, want.Bytes) {
		return fmt.Errorf("%s: .pcrpkey is not the public key of the PCR 11 policy", filepath.Base(path))
	}
	sig, err := uniqueSection(f, ".pcrsig")
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if !strings.Contains(string(sig), `"sha256"`) {
		return fmt.Errorf("%s: .pcrsig without a SHA-256 signature", filepath.Base(path))
	}
	return nil
}

// uniqueSection is the content of the one section named name, bounded.
func uniqueSection(f *pe.File, name string) ([]byte, error) {
	var found *pe.Section
	for _, s := range f.Sections {
		if s.Name == name {
			if found != nil {
				return nil, fmt.Errorf("two %s sections", name)
			}
			found = s
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no %s section", name)
	}
	// The section's own size, without the padding of the file.
	n := found.VirtualSize
	if n == 0 || n > found.Size {
		n = found.Size
	}
	if n > 1<<20 {
		return nil, fmt.Errorf("%s too large", name)
	}
	return io.ReadAll(io.LimitReader(found.Open(), int64(n)))
}

// dracut treats the files of the PCR module as optional. Check the
// resulting archive before signing the UKIs, including the activation link.
func checkPCRPhaseFiles(list string) error {
	const unit = "usr/lib/systemd/system/systemd-pcrphase-initrd.service"
	for _, path := range []string{
		"usr/lib/systemd/systemd-pcrextend",
		unit,
		"usr/lib/systemd/system/initrd.target.wants/systemd-pcrphase-initrd.service",
	} {
		found := false
		for line := range strings.SplitSeq(list, "\n") {
			if strings.TrimPrefix(line, "./") == path {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("system initramfs missing %s", path)
		}
	}
	return nil
}
