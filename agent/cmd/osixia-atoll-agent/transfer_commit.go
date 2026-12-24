package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/policy"
)

// transferCommit ties changes to the two configuration documents to the
// atomic publication of the person registry. It contains no activation codes.
type transferCommit struct {
	People          []string             `json:"people"`
	Computer        *policy.Computer     `json:"computer,omitempty"`
	Organization    *policy.Organization `json:"organization,omitempty"`
	OldComputer     policy.Computer      `json:"oldComputer"`
	OldOrganization policy.Organization  `json:"oldOrganization"`
}

func (c transferCommit) write(path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("Un import attend une vérification. Redémarrez cet ordinateur avant de réessayer.")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := writeAtomic(path, raw); err != nil {
		return err
	}
	return syncTransferDirectory(filepath.Dir(path))
}

var errTransferCommit = errors.New("invalid import commit journal")

func readTransferCommit(raw []byte) (transferCommit, error) {
	var c transferCommit
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(c.People) == 0 || len(c.People) > maxPersons ||
		c.Computer == nil && c.Organization == nil ||
		c.OldComputer.Validate() != nil || c.OldOrganization.Validate() != nil ||
		c.Computer != nil && c.Computer.Validate() != nil ||
		c.Organization != nil && c.Organization.Validate() != nil {
		return c, errTransferCommit
	}
	return c, nil
}

func recoverTransferCommit(path string, store *policystore.Store, known func(string) bool) error {
	raw, err := readSmall(path, 4*policy.MaxSize+4096)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	c, err := readTransferCommit(raw)
	if err != nil {
		return err
	}
	published := 0
	seen := map[string]bool{}
	for _, id := range c.People {
		if !validPersonID(id) || seen[id] {
			return errTransferCommit
		}
		seen[id] = true
		if known(id) {
			published++
		}
	}
	if published == len(c.People) {
		return clearTransferCommit(path)
	}
	if published != 0 {
		// The registry is published atomically. A mixture needs repair.
		return errTransferCommit
	}

	release := store.PinFiles(c.OldOrganization.Files())
	defer release()
	// Retain any setting that was independently changed after the import.
	if c.Computer != nil && sameTransferDocument(store.Computer(), *c.Computer) {
		if _, err := store.ImportComputer(c.OldComputer); err != nil {
			return err
		}
	}
	if c.Organization != nil && sameTransferDocument(store.Organization(), *c.Organization) {
		if _, err := store.ImportOrganization(c.OldOrganization); err != nil {
			return err
		}
	}
	return clearTransferCommit(path)
}

func sameTransferDocument[T policy.Computer | policy.Organization](left, right T) bool {
	a, aErr := json.Marshal(left)
	b, bErr := json.Marshal(right)
	return aErr == nil && bErr == nil && bytes.Equal(a, b)
}

func clearTransferCommit(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncTransferDirectory(filepath.Dir(path))
}

func syncTransferDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
