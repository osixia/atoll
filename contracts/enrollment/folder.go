package enrollment

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strictjson"
)

// The folder an MDM prepares on a key for one enrolled computer that does
// not reach it (ARCHITECTURE.md 8.6, « Avec le MDM, hors ligne »): an export
// folder of protection FolderProtection, whose file, orgfile.ExportManifest,
// carries the signed documents of the MDM (policy.SignMDM) as an exchange
// does, beside the files they refer to, each named by its print and
// FolderFileExt. It is signed as a response is (SignedEnrollment), under its
// own context, and sealed for the encryption key of the request of the
// computer. The other protections are the agent's (policybundle).

const (
	// FolderFormat is the version of the file of an export folder.
	FolderFormat = 3
	// FolderProtection is the protection of a folder of the MDM.
	FolderProtection = "mdm"
	FolderFileExt    = ".file"

	// maxFolder bounds what the file signs and carries; in base64, it is
	// under orgfile.MaxExportManifest.
	maxFolder    = MaxResponse
	folderDomain = "osixia-atoll computer folder v1\x00"
	folderKey    = 32
)

// ErrOtherComputer refuses a folder of the MDM of this computer, made for
// another one, or before this one was enrolled again.
var ErrOtherComputer = errors.New("dossier préparé pour un autre ordinateur")

var errFolderFile = errors.New("Un fichier de cette politique n’est pas celui qu’elle désigne.")

// folderFile is the file of the folder, in the envelope of any export.
type folderFile struct {
	Format     int    `json:"format"`
	Protection string `json:"protection"`
	Signed     []byte `json:"signed"`
}

// FolderFiles are the files to write in a folder: Files first, by name,
// then Manifest, as orgfile.ExportManifest.
type FolderFiles struct {
	Manifest []byte
	Files    map[string][]byte
}

// NewFolder makes the folder that brings documents, signed for the computer
// of anchor, and files, those they refer to by their print, no other.
// device is the encryption key of the request the MDM approved
// (EnrollmentRequest.device_encryption_key), signer the key of the MDM,
// lists the revocation lists of the CAs of the organization. What the
// computer would refuse is not made, but for what it alone knows (its
// revisions, the lists it keeps).
func NewFolder(anchor policy.MDMAnchor, device []byte, documents [][]byte, files map[string][]byte, signer orgca.Signer, lists [][]byte, now time.Time) (*FolderFiles, error) {
	if err := anchor.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	public, err := kem.NewPublicKey(device)
	if err != nil || signer.Check() != nil {
		return nil, errArtifact
	}
	at, _, err := received(anchor.Authorities, lists, now)
	if err != nil {
		return nil, err
	}
	if _, err := orgca.Verify(signer.Certificate, anchor.Authorities, at); err != nil {
		return nil, fmt.Errorf("%w: %w", errArtifact, err)
	}
	_, prints, err := folderDocuments(documents, anchor, at)
	if err != nil {
		return nil, err
	}
	if len(files) != len(prints) {
		return nil, fmt.Errorf("%w: not the files of its documents", errArtifact)
	}
	key := make([]byte, folderKey)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	content, err := folderAEAD(key)
	if err != nil {
		return nil, err
	}
	out := &FolderFiles{Files: map[string][]byte{}}
	for _, print := range prints {
		data, ok := files[print]
		if !ok || !isPrintOf(print, data) {
			return nil, fmt.Errorf("%w: file %s", errArtifact, print)
		}
		if out.Files[print+FolderFileExt], err = SealFolderFile(content, print, data); err != nil {
			return nil, err
		}
	}
	plain, err := encoding.Marshal(&enrollmentv1.ComputerFolderContent{Documents: documents})
	if err != nil {
		return nil, err
	}
	if len(plain) > MaxConfiguration {
		return nil, fmt.Errorf("%w: too large", errArtifact)
	}
	folder := &enrollmentv1.ComputerFolder{Computer: anchor.Computer}
	if folder.ContentKey, err = hpke.Seal(public, kdf, aead, message(folderDomain, []byte(anchor.Computer)), key); err != nil {
		return nil, err
	}
	if folder.Sealed, err = sealFolder(content, plain, FolderAAD(FolderProtection)); err != nil {
		return nil, err
	}
	payload, err := encoding.Marshal(folder)
	if err != nil {
		return nil, err
	}
	signed, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{
		Payload: payload, Signature: ed25519.Sign(signer.Key, message(folderDomain, payload)),
		Certificate: signer.Certificate, RevocationLists: lists,
	})
	if err != nil {
		return nil, err
	}
	if len(signed) > maxFolder {
		return nil, fmt.Errorf("%w: too large", errArtifact)
	}
	out.Manifest, err = json.Marshal(folderFile{Format: FolderFormat, Protection: FolderProtection, Signed: signed})
	return out, err
}

// Folder is a folder read by ReadFolder.
type Folder struct {
	// Documents, as signed, and Lists, those that came with them, are for
	// policystore.Store.ReceiveMDM; Checked, what each document says.
	Documents, Lists [][]byte
	Checked          []policy.CheckedMDM
	// Files are the prints of the files they refer to, in the folder as
	// print+FolderFileExt.
	Files   []string
	content cipher.AEAD
}

// ReadFolder reads raw, the file of a folder on a key, untrusted until then:
// bounded, signed by a key that a CA of anchor certifies, valid at now and
// revoked neither by the lists the computer keeps nor by those that came,
// for the computer of anchor and its encryption key, device; then its
// documents, each checked the same way. Their revisions are the agent's to
// compare. ErrOtherComputer, and the errors of orgca, are told apart.
func ReadFolder(raw []byte, anchor policy.MDMAnchor, kept *orgca.Lists, device hpke.PrivateKey, now time.Time) (*Folder, error) {
	if err := anchor.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", errArtifact, err)
	}
	var file folderFile
	envelope := new(enrollmentv1.SignedEnrollment)
	if device == nil || device.KEM() != kem || len(raw) > orgfile.MaxExportManifest || strictjson.Unmarshal(raw, &file) != nil ||
		file.Format != FolderFormat || file.Protection != FolderProtection ||
		len(file.Signed) > maxFolder || !canonical(file.Signed, envelope) || len(envelope.RevocationLists) > orgca.MaxAuthorities {
		return nil, errArtifact
	}
	lists, _, err := kept.Merge(anchor.Authorities, envelope.RevocationLists)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errArtifact, err)
	}
	at := orgca.At{Now: now, Lists: lists}
	key, err := orgca.Verify(envelope.Certificate, anchor.Authorities, at)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errArtifact, err)
	}
	folder := new(enrollmentv1.ComputerFolder)
	if !ed25519.Verify(key, message(folderDomain, envelope.Payload), envelope.Signature) || !canonical(envelope.Payload, folder) {
		return nil, errArtifact
	}
	if folder.Computer != anchor.Computer {
		return nil, ErrOtherComputer
	}
	secret, err := hpke.Open(device, kdf, aead, message(folderDomain, []byte(anchor.Computer)), folder.ContentKey)
	if err != nil {
		return nil, ErrOtherComputer
	}
	defer clear(secret)
	if len(secret) != folderKey {
		return nil, errArtifact
	}
	out := &Folder{Lists: envelope.RevocationLists}
	if out.content, err = folderAEAD(secret); err != nil {
		return nil, err
	}
	plain, err := openFolder(out.content, folder.Sealed, FolderAAD(FolderProtection))
	content := new(enrollmentv1.ComputerFolderContent)
	if err != nil || len(plain) > MaxConfiguration || !canonical(plain, content) {
		return nil, errArtifact
	}
	out.Documents = content.Documents
	if out.Checked, out.Files, err = folderDocuments(out.Documents, anchor, at); err != nil {
		return nil, err
	}
	return out, nil
}

// OpenFile gives the file of print from what the folder holds.
func (f *Folder) OpenFile(print string, data []byte) ([]byte, error) {
	return OpenFolderFile(f.content, print, data)
}

func folderDocuments(documents [][]byte, anchor policy.MDMAnchor, at orgca.At) ([]policy.CheckedMDM, []string, error) {
	if len(documents) == 0 || len(documents) > MaxDocuments {
		return nil, nil, errArtifact
	}
	checked, err := readDocuments(documents, anchor, at)
	if err != nil {
		return nil, nil, err
	}
	var prints []string
	for _, d := range checked {
		prints = append(prints, d.Organization.Files()...)
		prints = append(prints, d.Policy.Files()...)
	}
	slices.Sort(prints)
	return checked, slices.Compact(prints), nil
}

func folderAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// FolderAAD is what the content of the file of an export folder is bound to.
func FolderAAD(protection string) []byte {
	return []byte("osixia-atoll policy " + fmt.Sprint(FolderFormat) + " " + protection)
}

func folderFileAAD(print string) []byte { return []byte("osixia-atoll file " + print) }

func sealFolder(aead cipher.AEAD, data, aad []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, data, aad), nil
}

func openFolder(aead cipher.AEAD, data, aad []byte) ([]byte, error) {
	n := aead.NonceSize()
	if len(data) < n {
		return nil, errFolderFile
	}
	return aead.Open(nil, data[:n], data[n:], aad)
}

// SealFolderFile gives the file of print as it goes in an export folder:
// sealed by aead, its nonce first, or as it is with nil.
func SealFolderFile(aead cipher.AEAD, print string, data []byte) ([]byte, error) {
	if aead == nil {
		return data, nil
	}
	return sealFolder(aead, data, folderFileAAD(print))
}

// OpenFolderFile is the reverse, checked against print.
func OpenFolderFile(aead cipher.AEAD, print string, data []byte) ([]byte, error) {
	if aead != nil {
		var err error
		if data, err = openFolder(aead, data, folderFileAAD(print)); err != nil {
			return nil, errFolderFile
		}
	}
	if !isPrintOf(print, data) {
		return nil, errFolderFile
	}
	return data, nil
}

func isPrintOf(print string, data []byte) bool {
	sum := sha256.Sum256(data)
	return len(data) <= policy.MaxFile && hex.EncodeToString(sum[:]) == print
}
