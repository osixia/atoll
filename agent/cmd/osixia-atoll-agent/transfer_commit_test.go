package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/policy"
)

func TestRecoverTransferCommit(t *testing.T) {
	for _, phase := range []string{"organization-only", "before-registry", "after-registry", "administrator-changed-computer"} {
		t.Run(phase, func(t *testing.T) {
			tr, store := computer(t, fakeKey{})
			person, err := newPersonID()
			if err != nil {
				t.Fatal(err)
			}
			nextComputer := policy.Computer{PublicName: &policy.Setting[string]{Value: "Atelier"}}
			nextOrganization := policy.Organization{Name: "Atelier"}
			record := transferCommit{People: []string{person}, Computer: &nextComputer, Organization: &nextOrganization}
			if err := record.write(tr.journal); err != nil {
				t.Fatal(err)
			}
			if _, err := store.SetOrganization(nextOrganization); err != nil {
				t.Fatal(err)
			}
			if phase != "organization-only" {
				if _, err := store.SetComputer(nextComputer); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "administrator-changed-computer" {
				if _, err := store.SetComputer(policy.Computer{Import: &policy.Setting[bool]{Value: false, Imposed: true}}); err != nil {
					t.Fatal(err)
				}
			}
			store, err = policystore.Open(filepath.Join(filepath.Dir(tr.journal), "policy"))
			if err != nil {
				t.Fatal(err)
			}
			committed := phase == "after-registry"
			if err := recoverTransferCommit(tr.journal, store, func(id string) bool { return committed && id == person }); err != nil {
				t.Fatal(err)
			}
			if (store.Organization().Name == "Atelier") != committed || (store.Computer().PublicName != nil) != committed {
				t.Fatal("configuration inconsistent with the published registry")
			}
			if store.Computer().ImportAllowed() == (phase == "administrator-changed-computer") {
				t.Fatal("independent administrator change was not preserved")
			}
			if _, err := os.Stat(tr.journal); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("journal remained after recovery: %v", err)
			}
		})
	}
}
