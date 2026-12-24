package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

func testEncryption(t *testing.T) hpke.PrivateKey {
	t.Helper()
	key, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestComputerFolder(t *testing.T) {
	org, other := orgcatest.New(), orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	device := testEncryption(t)
	background := bytes.Repeat([]byte("image"), 1000)
	sum := sha256.Sum256(background)
	print := hex.EncodeToString(sum[:])
	documents := append(testDocuments(t, org, "poste-01")[1:],
		testDocument(t, org, "poste-01", policy.MDMOrganization, "", policy.Organization{Background: policy.FileRef(print)}))
	files := map[string][]byte{print: background}
	made, err := NewFolder(anchor, device.PublicKey().Bytes(), documents, files, org.Signer, nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := ReadFolder(made.Manifest, anchor, nil, device, testNow)
	if err != nil || len(folder.Checked) != 3 || !bytes.Equal(folder.Documents[2], documents[2]) || len(folder.Files) != 1 || folder.Files[0] != print {
		t.Fatalf("not read: %v", err)
	}
	sealed := made.Files[print+FolderFileExt]
	if data, err := folder.OpenFile(print, sealed); err != nil || !bytes.Equal(data, background) {
		t.Fatalf("file: %v", err)
	}
	if bytes.Contains(made.Manifest, []byte("Accueil")) || bytes.Contains(sealed, []byte("image")) {
		t.Fatal("content in clear")
	}
	for name, bad := range map[string][]byte{"cut": sealed[:len(sealed)-1], "empty": nil, "clear": background} {
		if _, err := folder.OpenFile(print, bad); err == nil {
			t.Errorf("file %s: opened", name)
		}
	}

	var file folderFile
	if err := json.Unmarshal(made.Manifest, &file); err != nil {
		t.Fatal(err)
	}
	changed := func(change func(*enrollmentv1.SignedEnrollment)) []byte {
		e := new(enrollmentv1.SignedEnrollment)
		canonical(file.Signed, e)
		change(e)
		raw, err := encoding.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(folderFile{FolderFormat, FolderProtection, raw})
		return out
	}
	// The same payload, signed under another context or by another key.
	signed := func(domain string, by *orgcatest.Org) []byte {
		return changed(func(e *enrollmentv1.SignedEnrollment) {
			e.Signature, e.Certificate = ed25519.Sign(by.Signer.Key, message(domain, e.Payload)), by.Signer.Certificate
		})
	}
	serial, err := orgca.SerialNumber(org.Signer.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	list, err := org.Authority.Revoke(big.NewInt(1), []*big.Int{serial}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		raw  []byte
		want error
	}{
		"empty":               {nil, ErrInvalid},
		"cut":                 {made.Manifest[:len(made.Manifest)/2], ErrInvalid},
		"huge":                {bytes.Repeat([]byte(" "), orgfile.MaxExportManifest+1), ErrInvalid},
		"followed":            {append(bytes.Clone(made.Manifest), "{}"...), ErrInvalid},
		"unknown field":       {bytes.Replace(made.Manifest, []byte(`"format"`), []byte(`"more":1,"format"`), 1), ErrInvalid},
		"other format":        {bytes.Replace(made.Manifest, []byte(`"format":3`), []byte(`"format":4`), 1), ErrInvalid},
		"signature":           {changed(func(e *enrollmentv1.SignedEnrollment) { e.Signature[0] ^= 1 }), ErrInvalid},
		"payload":             {changed(func(e *enrollmentv1.SignedEnrollment) { e.Payload[len(e.Payload)-1] ^= 1 }), ErrInvalid},
		"context":             {signed(responseDomain, org), ErrInvalid},
		"unknown signature":   {signed(folderDomain, other), orgca.ErrUnknownAuthority},
		"without certificate": {changed(func(e *enrollmentv1.SignedEnrollment) { e.Certificate = nil }), ErrInvalid},
		"malformed list":      {changed(func(e *enrollmentv1.SignedEnrollment) { e.RevocationLists = [][]byte{{1}} }), ErrInvalid},
		"revoked":             {changed(func(e *enrollmentv1.SignedEnrollment) { e.RevocationLists = [][]byte{list} }), orgca.ErrRevoked},
	} {
		if _, err := ReadFolder(c.raw, anchor, nil, device, testNow); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Revoked by a list the computer keeps, the folder bringing none.
	kept, _, err := (*orgca.Lists)(nil).Merge(org.Authorities(), [][]byte{list})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFolder(made.Manifest, anchor, kept, device, testNow); !errors.Is(err, orgca.ErrRevoked) {
		t.Errorf("revoked by a list kept: %v", err)
	}
	if _, err := ReadFolder(made.Manifest, anchor, nil, device, testNow.AddDate(200, 0, 0)); !errors.Is(err, orgca.ErrExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := ReadFolder(made.Manifest, policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-02"}, nil, device, testNow); !errors.Is(err, ErrOtherComputer) {
		t.Errorf("another computer: %v", err)
	}
	if _, err := ReadFolder(made.Manifest, anchor, nil, testEncryption(t), testNow); !errors.Is(err, ErrOtherComputer) {
		t.Errorf("another key: %v", err)
	}

	// What the computer would refuse is not made.
	refused := func(anchor policy.MDMAnchor, documents [][]byte, files map[string][]byte, signer orgca.Signer, lists [][]byte, now time.Time) error {
		_, err := NewFolder(anchor, device.PublicKey().Bytes(), documents, files, signer, lists, now)
		return err
	}
	for name, err := range map[string]error{
		"no document":          refused(anchor, nil, nil, org.Signer, nil, testNow),
		"document twice":       refused(anchor, [][]byte{documents[0], documents[0]}, nil, org.Signer, nil, testNow),
		"too many":             refused(anchor, slices.Repeat(documents[:1], MaxDocuments+1), nil, org.Signer, nil, testNow),
		"of another computer":  refused(policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-02"}, documents, files, org.Signer, nil, testNow),
		"file missing":         refused(anchor, documents, nil, org.Signer, nil, testNow),
		"another file":         refused(anchor, documents, map[string][]byte{print: []byte("autre")}, org.Signer, nil, testNow),
		"file more":            refused(anchor, documents[:2], files, org.Signer, nil, testNow),
		"signer of others":     refused(anchor, documents, files, other.Signer, nil, testNow),
		"signer revoked":       refused(anchor, documents, files, org.Signer, [][]byte{list}, testNow),
		"certificate expired":  refused(anchor, documents, files, org.Signer, nil, testNow.AddDate(200, 0, 0)),
		"documents of another": refused(anchor, testDocuments(t, other, "poste-01"), nil, org.Signer, nil, testNow),
	} {
		if !errors.Is(err, ErrInvalid) && !errors.Is(err, orgca.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewFolder(anchor, []byte("clé"), documents, files, org.Signer, nil, testNow); err == nil {
		t.Error("made for no key")
	}
}

// The largest content fits in the file the agent reads.
func TestComputerFolderFits(t *testing.T) {
	raw, err := json.Marshal(folderFile{FolderFormat, FolderProtection, bytes.Repeat([]byte{1}, maxFolder)})
	if err != nil || len(raw) > orgfile.MaxExportManifest {
		t.Fatal(len(raw), err)
	}
}
