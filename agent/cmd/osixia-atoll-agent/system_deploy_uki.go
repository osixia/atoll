package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/osixia/atoll/contracts/installmedia"
)

// Only the PE32+ layout built by Atoll's ukify and systemd-sbsign. Check
// it after the signed manifest's full-file hash. The Secure Boot signer
// must match the certificate in the running, immutable deployment.
var errSystemUKI = errors.New("invalid or untrusted system UKI")

func verifySystemUKI(path, db string, manifest installmedia.Manifest, slot string) error {
	certPEM, err := os.ReadFile(db)
	if err != nil {
		return err
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errSystemUKI
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSystemUKI {
		return errSystemUKI
	}
	// The EFI image has an MS-DOS header followed by the PE header.
	var dos [64]byte
	if _, err := f.ReadAt(dos[:], 0); err != nil || string(dos[:2]) != "MZ" {
		return errSystemUKI
	}
	le := binary.LittleEndian
	pe := int64(le.Uint32(dos[60:]))
	const optionalSize = 240
	var header [24 + optionalSize]byte
	if _, err := f.ReadAt(header[:], pe); err != nil || pe < 64 || string(header[:4]) != "PE\x00\x00" ||
		le.Uint16(header[4:]) != 0x8664 || le.Uint16(header[20:]) != optionalSize {
		return errSystemUKI
	}
	n := int(le.Uint16(header[6:]))
	opt := header[24:]
	if n < 4 || n > 96 || le.Uint16(opt) != 0x20b || le.Uint16(opt[68:]) != 10 || le.Uint32(opt[108:]) != 16 {
		return errSystemUKI
	}
	sigAt, sigSize := int64(le.Uint32(opt[144:])), int64(le.Uint32(opt[148:]))
	if sigAt%8 != 0 || sigSize%8 != 0 || sigSize < 16 || sigSize > 64<<10 || sigAt+sigSize != info.Size() {
		return errSystemUKI
	}
	next := int64(le.Uint32(opt[60:]))
	table := pe + int64(len(header))
	if next < table+40*int64(n) {
		return errSystemUKI
	}
	sections := make(map[string]bool)
	for i := range n {
		var section [40]byte
		if _, err := f.ReadAt(section[:], table+int64(40*i)); err != nil {
			return errSystemUKI
		}
		name := strings.TrimRight(string(section[:8]), "\x00")
		size, at := int64(le.Uint32(section[16:])), int64(le.Uint32(section[20:]))
		if sections[name] || size == 0 || at != next || at+size > sigAt {
			return errSystemUKI
		}
		next += size
		sections[name] = true
		if name == ".cmdline" || name == ".osrel" {
			if size > 64<<10 {
				return errSystemUKI
			}
			data := make([]byte, size)
			if _, err := f.ReadAt(data, at); err != nil {
				return errSystemUKI
			}
			value := strings.TrimRight(string(data), "\x00")
			if strings.ContainsRune(value, 0) {
				return errSystemUKI
			}
			if name == ".cmdline" {
				if s, err := systemSlot(value); err != nil || s != slot {
					return errSystemUKI
				}
			} else {
				if !ukiField(value, "IMAGE_ID", manifest.OS) || !ukiField(value, "IMAGE_VERSION", manifest.Version) {
					return errSystemUKI
				}
			}
		}
	}
	if next != sigAt || !sections[".cmdline"] || !sections[".osrel"] || !sections[".linux"] || !sections[".initrd"] {
		return errSystemUKI
	}
	// With contiguous sections, Authenticode hashes all bytes other
	// than CheckSum, the certificate directory entry and its final table.
	h := sha256.New()
	optAt := pe + 24
	for _, span := range [][2]int64{{0, optAt + 64}, {optAt + 68, optAt + 144}, {optAt + 152, sigAt}} {
		if _, err := io.CopyN(h, io.NewSectionReader(f, span[0], span[1]-span[0]), span[1]-span[0]); err != nil {
			return err
		}
	}
	sig := make([]byte, sigSize)
	if _, err := f.ReadAt(sig, sigAt); err != nil {
		return err
	}
	length := int64(le.Uint32(sig))
	if length <= 8 || length > sigSize || sigSize-length > 7 || len(bytes.Trim(sig[length:], "\x00")) != 0 ||
		le.Uint16(sig[4:]) != 0x200 || le.Uint16(sig[6:]) != 2 {
		return errSystemUKI
	}
	return verifyUKISigner(sig[8:length], h.Sum(nil), cert)
}

func ukiField(release, key, want string) bool {
	found := false
	for line := range strings.SplitSeq(release, "\n") {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			if found || value != want {
				return false
			}
			found = true
		}
	}
	return found
}

// Single signer and embedded db certificate. No chain building, fallback
// to system roots, other algorithms or unsigned attributes.
type ukiSigner struct {
	Version int
	ID      struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	Digest             pkix.AlgorithmIdentifier
	Attrs              asn1.RawValue `asn1:"tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

type ukiSignedData struct {
	Type asn1.ObjectIdentifier
	Data struct {
		Version    int
		Algorithms []pkix.AlgorithmIdentifier `asn1:"set"`
		Content    struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue `asn1:"explicit,tag:0"`
		}
		Certificates asn1.RawValue `asn1:"tag:0"`
		Signers      []ukiSigner   `asn1:"set"`
	} `asn1:"explicit,tag:0"`
}

func verifyUKISigner(der, imageHash []byte, cert *x509.Certificate) error {
	const sha256OID = "2.16.840.1.101.3.4.2.1"
	const indirectOID = "1.3.6.1.4.1.311.2.1.4"
	var signed ukiSignedData
	rest, err := asn1.Unmarshal(der, &signed)
	if err != nil || len(rest) != 0 {
		return errSystemUKI
	}
	// encoding/asn1 permits trailing sequence fields. Refuse them, in
	// particular additional unauthenticated signer attributes.
	canonical, err := asn1.Marshal(signed)
	if err != nil || !bytes.Equal(der, canonical) {
		return errSystemUKI
	}
	d := signed.Data
	if signed.Type.String() != "1.2.840.113549.1.7.2" || d.Version != 1 || len(d.Algorithms) != 1 || d.Algorithms[0].Algorithm.String() != sha256OID ||
		d.Content.Type.String() != indirectOID || !bytes.Equal(d.Certificates.Bytes, cert.Raw) || len(d.Signers) != 1 {
		return errSystemUKI
	}
	s := d.Signers[0]
	if s.Version != 1 || !bytes.Equal(s.ID.Issuer.FullBytes, cert.RawIssuer) || s.ID.Serial.Cmp(cert.SerialNumber) != 0 ||
		s.Digest.Algorithm.String() != sha256OID || s.SignatureAlgorithm.Algorithm.String() != "1.2.840.113549.1.1.1" {
		return errSystemUKI
	}
	var content struct {
		Data struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		Digest struct {
			Algorithm pkix.AlgorithmIdentifier
			Value     []byte
		}
	}
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(d.Content.Value.Bytes, &seq); err != nil || len(rest) != 0 {
		return errSystemUKI
	}
	if rest, err := asn1.Unmarshal(seq.FullBytes, &content); err != nil || len(rest) != 0 || content.Data.Type.String() != "1.3.6.1.4.1.311.2.1.15" ||
		content.Digest.Algorithm.Algorithm.String() != sha256OID || !bytes.Equal(content.Digest.Value, imageHash) {
		return errSystemUKI
	}
	canonical, err = asn1.Marshal(content)
	if err != nil || !bytes.Equal(seq.FullBytes, canonical) {
		return errSystemUKI
	}
	// PKCS#7 signs the SET encoding of authenticated attributes. The
	// content digest covers the DER sequence's contents, excluding its tag
	// and length, for the Authenticode indirect-data content type.
	attrs := bytes.Clone(s.Attrs.FullBytes)
	if len(attrs) == 0 || attrs[0] != 0xa0 {
		return errSystemUKI
	}
	attrs[0] = 0x31
	if err := cert.CheckSignature(x509.SHA256WithRSA, attrs, s.Signature); err != nil {
		return errSystemUKI
	}
	var list []struct {
		Type   asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	if rest, err := asn1.UnmarshalWithParams(attrs, &list, "set"); err != nil || len(rest) != 0 {
		return errSystemUKI
	}
	sum := sha256.Sum256(seq.Bytes)
	gotType, gotDigest := false, false
	for _, a := range list {
		if len(a.Values) != 1 {
			return errSystemUKI
		}
		switch a.Type.String() {
		case "1.2.840.113549.1.9.3":
			var typ asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(a.Values[0].FullBytes, &typ); err != nil || len(rest) != 0 || gotType || typ.String() != indirectOID {
				return errSystemUKI
			}
			gotType = true
		case "1.2.840.113549.1.9.4":
			var digest []byte
			if rest, err := asn1.Unmarshal(a.Values[0].FullBytes, &digest); err != nil || len(rest) != 0 || gotDigest || !bytes.Equal(digest, sum[:]) {
				return errSystemUKI
			}
			gotDigest = true
		}
	}
	if !gotType || !gotDigest {
		return errSystemUKI
	}
	return nil
}
