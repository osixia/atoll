// Package sbom shares the CycloneDX format of Atoll packages and systems.
package sbom

import (
	"encoding/json"
	"slices"
	"strings"
)

type Digest struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Component struct {
	Type       string     `json:"type"`
	Group      string     `json:"group,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Hashes     []Digest   `json:"hashes,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}
type Metadata struct {
	Component Component `json:"component"`
}
type Document struct {
	Format     string      `json:"bomFormat"`
	Spec       string      `json:"specVersion"`
	Version    int         `json:"version"`
	Metadata   Metadata    `json:"metadata"`
	Components []Component `json:"components"`
}

func New(kind, name, version string) Document {
	return Document{
		Format: "CycloneDX", Spec: "1.6", Version: 1,
		Metadata:   Metadata{Component: Component{Type: kind, Name: name, Version: version}},
		Components: []Component{},
	}
}

func (b Document) Marshal() ([]byte, error) {
	slices.SortStableFunc(b.Components, func(a, b Component) int {
		if a.Group != b.Group {
			return strings.Compare(a.Group, b.Group)
		}
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		if a.Version != b.Version {
			return strings.Compare(a.Version, b.Version)
		}
		return strings.Compare(a.PURL, b.PURL)
	})
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
