package policybundle

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/agent/internal/transferstate"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
)

// Archive contains independent documents. Local keys only join records inside
// this archive; they never choose an existing person on the destination.
type Archive struct {
	Purpose      string               `json:"purpose"`
	BaseState    bool                 `json:"baseState"`
	Organization *policy.Organization `json:"organization,omitempty"`
	Computer     *policy.Computer     `json:"computer,omitempty"`
	Images       []Image              `json:"images,omitempty"`
	People       []Person             `json:"people,omitempty"`
}
type Image struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature,omitempty"`
}
type Person struct {
	RequestedSecrets []string `json:"-"`
	// RequestedCatalogs asks the catalogs of the person, read from their
	// space; Catalogs are those exported, apart from the settings
	// (ARCHITECTURE.md 8.6).
	RequestedCatalogs bool                 `json:"-"`
	Catalogs          *catalogtrust.File   `json:"catalogs,omitempty"`
	Agent             transferstate.State  `json:"agent,omitempty"`
	Files             []transferfiles.File `json:"files,omitempty"`
	Settings          bool                 `json:"settings,omitempty"`
	SourceIslets      map[string]string    `json:"sourceIslets,omitempty"`
	SourceLayers      map[string][]string  `json:"sourceLayers,omitempty"`
	Key               string               `json:"key"`
	Name              string               `json:"name"`
	Policy            policy.Policy        `json:"policy"`
	Islets            []string             `json:"islets,omitempty"`
	Secrets           []string             `json:"secrets,omitempty"`
	// Activation, in an export made with an activation code
	// (ARCHITECTURE.md 8.6), stands for what is hers but her policy:
	// sealed under her code, none of it in the manifest.
	Activation *Activation `json:"activation,omitempty"`
	// MDM is the document of the MDM that held her policy, as signed,
	// untrusted: the computer that imports her copies it only if it
	// checks there (policystore.ImportPersonFrom).
	MDM []byte `json:"mdm,omitempty"`
}

// Activation is the part of a person sealed under her activation code, drawn
// at the export and given once to the administrator: the folder holds only
// its print, and, sealed under it, the code of her part. Her part is a
// manifest of its own, in the folder as Header+PersonExt, and her streams,
// as SealedName+SealedExt, sealed under that code.
type Activation struct {
	// Code is the SHA-256 of the activation code, as an admission keeps it:
	// 120 bits drawn at random, no slow print needed.
	Code []byte `json:"code"`
	// Wrapped is the code of her part, sealed under the activation code
	// for her key in this export.
	Nonce   []byte `json:"nonce"`
	Wrapped []byte `json:"wrapped"`
	Header  string `json:"header"`
	// Streams are the names of her streams, which tell nothing of them
	// (SealedName), and their size in the folder.
	Streams []SealedStream `json:"streams,omitempty"`
}

type SealedStream struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// Names of the sealed part of a person in the folder.
const (
	PersonExt = ".person"
	SealedExt = ".sealed"
)

// SealedName is the name of the stream of print in the sealed part of a
// person whose code is content: drawn from it, for the folder not to tell
// the prints of her files.
func SealedName(content, print string) string {
	mac := hmac.New(sha256.New, []byte("osixia-atoll sealed stream\x00"+content))
	mac.Write([]byte(print))
	return hex.EncodeToString(mac.Sum(nil))
}

// maxSealedStream bounds a sealed stream in the folder: the largest stream,
// with a nonce, a tag and a head by part.
const maxSealedStream = MaxStreamSize + (MaxStreamSize/ChunkSize+1)*33

func (v *Activation) validate() bool {
	if len(v.Code) != sha256.Size || len(v.Nonce) != 12 || len(v.Wrapped) != secretcode.Length+16 || !policy.ValidFilePrint(v.Header) || len(v.Streams) >= transferfiles.MaxFiles {
		return false
	}
	seen := map[string]bool{}
	for _, s := range v.Streams {
		if !policy.ValidFilePrint(s.Name) || seen[s.Name] || s.Size <= 0 || s.Size > maxSealedStream {
			return false
		}
		seen[s.Name] = true
	}
	return true
}

func (a Archive) Validate() error { return a.validate(true) }

// ValidateSelection checks the requested contents before opening any vault.
// The images are collected one person at a time. Manifest always validates
// the complete archive including all references before publication.
func (a Archive) ValidateSelection() error { return a.validate(false) }

func (a Archive) validate(requireImages bool) error {
	invalid := errors.New("Le contenu de cet export n’est pas valide.")
	if a.Purpose != "restore" && a.Purpose != "model" || len(a.People) > 32 || a.Purpose == "model" && len(a.People) != 1 {
		return invalid
	}
	if a.Organization == nil && a.Computer == nil && len(a.People) == 0 {
		return invalid
	}
	if a.Organization != nil {
		if err := a.Organization.Validate(); err != nil {
			return err
		}
	}
	if a.Computer != nil {
		if err := a.Computer.Validate(); err != nil {
			return err
		}
	}
	if len(a.Images) > 128 {
		return invalid
	}
	imageSeen := map[string]bool{}
	for _, im := range a.Images {
		m, _, err := isletfile.VerifyManifest(im.Manifest, im.Signature, nil)
		if err != nil || imageSeen[m.Disk.SHA256] || m.Disk.Size > MaxStreamSize {
			return invalid
		}
		imageSeen[m.Disk.SHA256] = true
	}
	seen := map[string]bool{}
	for _, p := range a.People {
		if len(p.Key) == 0 || len(p.Key) > 32 || strings.ContainsFunc(p.Key, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) || seen[p.Key] || len(p.Name) > 256 || !utf8.ValidString(p.Name) || strings.ContainsFunc(p.Name, unicode.IsControl) {
			return invalid
		}
		seen[p.Key] = true
		expected := map[string]bool{}
		credentials, err := p.Agent.Secrets()
		if err != nil {
			return err
		}
		for key := range credentials {
			expected[key] = true
		}
		for key := range PolicySecrets(p.Policy) {
			expected[key] = true
		}
		if len(p.Secrets) != len(expected) {
			return invalid
		}
		for _, secret := range p.Secrets {
			if !expected[secret] {
				return invalid
			}
			delete(expected, secret)
		}
		if len(p.Islets) > 64 || len(p.MDM) > policy.MaxMDMDocument {
			return invalid
		}
		// Sealed, nothing of hers but her policy in the manifest.
		if p.Activation != nil && (a.Purpose != "restore" || !p.Activation.validate() || len(p.Agent) != 0 || len(p.Files) != 0 || p.Catalogs != nil || p.Settings || len(p.SourceLayers) != 0) {
			return invalid
		}
		used := map[string]bool{}
		for _, key := range p.Islets {
			r, ok := p.Policy.Islets[key]
			if !ok || used[key] || requireImages && !imageSeen[r.InitialImage] {
				return invalid
			}
			used[key] = true
		}

		if len(p.Files) >= transferfiles.MaxFiles {
			return invalid
		}
		for _, file := range p.Files {
			if file.Path == "catalogs/tokens.json" || len(file.Path) > 1000 {
				return invalid
			}
		}
		metadata := portable.Package{Format: portable.PackageFormat, PackageID: strings.Repeat("0", 64), Files: p.Files, SourceIslets: p.SourceIslets, SourceLayers: p.SourceLayers}
		if err := metadata.Validate(); err != nil {
			return err
		}
		for key := range p.SourceIslets {
			if !used[key] {
				return invalid
			}
		}
		if a.BaseState {
			if len(p.SourceLayers) > 0 {
				return invalid
			}
			for _, file := range p.Files {
				if strings.HasPrefix(file.Path, "islets/") {
					return invalid
				}
			}
		}
		if err := p.Policy.Validate(); err != nil {
			return err
		}
		if p.Catalogs != nil {
			raw, err := p.Catalogs.Encode()
			if err != nil {
				return invalid
			}
			if _, err := catalogtrust.Decode(raw); err != nil {
				return invalid
			}
		}
	}
	return nil
}
func (a Archive) Files() []string {
	var files []string
	if a.Organization != nil {
		files = append(files, a.Organization.Files()...)
	}
	for _, p := range a.People {
		files = append(files, p.Policy.Files()...)
	}
	slices.Sort(files)
	return slices.Compact(files)
}

func parseArchive(raw []byte) (Archive, error) {
	var fields struct {
		Images       []Image         `json:"images,omitempty"`
		Purpose      string          `json:"purpose"`
		BaseState    bool            `json:"baseState"`
		Organization json.RawMessage `json:"organization,omitempty"`
		Computer     json.RawMessage `json:"computer,omitempty"`
		People       []struct {
			Agent        transferstate.State  `json:"agent,omitempty"`
			Catalogs     json.RawMessage      `json:"catalogs,omitempty"`
			Files        []transferfiles.File `json:"files,omitempty"`
			Settings     bool                 `json:"settings,omitempty"`
			SourceIslets map[string]string    `json:"sourceIslets,omitempty"`
			SourceLayers map[string][]string  `json:"sourceLayers,omitempty"`
			Key          string               `json:"key"`
			Name         string               `json:"name"`
			Policy       json.RawMessage      `json:"policy"`
			Islets       []string             `json:"islets,omitempty"`
			Secrets      []string             `json:"secrets,omitempty"`
			Activation   *Activation          `json:"activation,omitempty"`
			MDM          []byte               `json:"mdm,omitempty"`
		} `json:"people,omitempty"`
	}
	if err := decode(raw, &fields); err != nil {
		return Archive{}, err
	}
	a := Archive{Purpose: fields.Purpose, BaseState: fields.BaseState, Images: fields.Images}
	if len(fields.Organization) > 0 {
		o, err := policy.ParseOrganization(fields.Organization)
		if err != nil {
			return a, err
		}
		a.Organization = &o
	}
	if len(fields.Computer) > 0 {
		c, err := policy.ParseComputer(fields.Computer)
		if err != nil {
			return a, err
		}
		if c.FixedAddresses != nil {
			return a, policy.ErrAddressesOnlyByMDM
		}
		a.Computer = &c
	}
	for _, p := range fields.People {
		v, err := policy.Parse(p.Policy)
		if err != nil {
			return a, err
		}
		person := Person{Key: p.Key, Name: p.Name, Policy: v, Islets: p.Islets, Secrets: p.Secrets, Agent: p.Agent, Files: p.Files, Settings: p.Settings, SourceIslets: p.SourceIslets, SourceLayers: p.SourceLayers, Activation: p.Activation, MDM: p.MDM}
		if len(p.Catalogs) > 0 {
			c, err := catalogtrust.Decode(p.Catalogs)
			if err != nil {
				return a, errors.New("Le contenu de cet export n’est pas valide.")
			}
			person.Catalogs = &c
		}
		a.People = append(a.People, person)
	}
	return a, a.Validate()
}
