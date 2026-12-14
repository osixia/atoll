package isletfile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

// A key revoked by a policy, or by Osixia, is dropped from the trusted
// keys, and an islet signed by it is recognised by its signature.
func TestRevoked(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	keys := []Key{{Publisher: "osixia", Public: public}, {Publisher: "autre", Public: other}}
	policy := []string{strings.ToUpper(hex.EncodeToString(public))}
	if !ValidRevoked(policy) || ValidRevoked([]string{"zz"}) || ValidRevoked([]string{hex.EncodeToString(public[:8])}) {
		t.Fatal("validation")
	}
	if got := Trusted(keys, nil); len(got) != 2 {
		t.Fatalf("nothing revoked: %v", got)
	}
	got := Trusted(keys, policy)
	if len(got) != 1 || got[0].Publisher != "autre" || len(keys) != 2 {
		t.Fatalf("revoked kept: %v", got)
	}
	id := KeyID(public)
	signature := append(id[:], ed25519.Sign(private, signedBytes([]byte("{}")))...)
	signer := SignerID(signature)
	if !RevokedID(signer, policy) || RevokedID(signer, nil) || SignerID(signature[:4]) != "" {
		t.Fatalf("signer %q", signer)
	}
	// Revoked by Osixia, without any policy.
	revoked = []string{hex.EncodeToString(other)}
	defer func() { revoked = nil }()
	if !Revoked(other, nil) || len(Trusted(keys, nil)) != 1 {
		t.Fatal("revoked by Osixia kept")
	}
}

// A file signed by a revoked key opens as an unverified file, without
// publisher; its signer is still known, for an islet installed before.
func TestRevokedKeyIsUnknown(t *testing.T) {
	data := signedFile(t, testManifest())
	f, err := Open(bytes.NewReader(data), Trusted(testKeys, []string{hex.EncodeToString(testPublic)}))
	if err != nil {
		t.Fatal(err)
	}
	if f.Verified || f.Manifest.Publisher != nil {
		t.Fatalf("verified %v, publisher %+v", f.Verified, f.Manifest.Publisher)
	}
	if !RevokedID(SignerID(f.Signature), []string{hex.EncodeToString(testPublic)}) {
		t.Fatal("signer of the file not recognised")
	}
}
