package policybundle

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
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
}

func (a Archive) Validate() error {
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
		if len(p.Islets) > 64 {
			return invalid
		}
		used := map[string]bool{}
		for _, key := range p.Islets {
			r, ok := p.Policy.Islets[key]
			if !ok || used[key] || !imageSeen[r.InitialImage] {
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
		a.Computer = &c
	}
	for _, p := range fields.People {
		v, err := policy.Parse(p.Policy)
		if err != nil {
			return a, err
		}
		person := Person{Key: p.Key, Name: p.Name, Policy: v, Islets: p.Islets, Secrets: p.Secrets, Agent: p.Agent, Files: p.Files, Settings: p.Settings, SourceIslets: p.SourceIslets, SourceLayers: p.SourceLayers}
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
