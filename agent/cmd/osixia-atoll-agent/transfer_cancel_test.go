package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/contracts/policy"
)

func TestTransferCanOnlyBeCancelledBeforePublication(t *testing.T) {
	tr := &policyTransfer{}
	copying, finish, err := tr.beginTransfer(t.Context(), "copying")
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.cancelTransfer("another-transfer"); err == nil || copying.Err() != nil {
		t.Fatal("unrelated cancellation affected the transfer")
	}
	if err := tr.cancelTransfer("copying"); err != nil {
		t.Fatal(err)
	}
	if err := tr.publishTransfer(copying); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled copy still able to publish: %v", err)
	}
	finish()

	publishing, finish, err := tr.beginTransfer(t.Context(), "publishing")
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if err := tr.publishTransfer(publishing); err != nil {
		t.Fatal(err)
	}
	if err := tr.cancelTransfer("publishing"); err == nil || publishing.Err() != nil {
		t.Fatal("cancellation interrupted publication")
	}
}

func TestCancelImportWhilePreparingLeavesPublishedStateAlone(t *testing.T) {
	tr, store := computer(t, fakeKey{})
	ctx, finish, err := tr.beginTransfer(t.Context(), "transfer")
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	a := policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: "Atelier"},
		People: []policybundle.Person{{Key: "source", Name: "Alice"}}}
	s := summary(a)
	s.Apply = true
	err = tr.applyArchive(ctx, a, s, &referenceOmissions{}, func(context.Context, string, policybundle.Person) error {
		return tr.cancelTransfer("transfer")
	})
	if !errors.Is(err, context.Canceled) || store.Organization().Name != "" || len(tr.people.List()) != 1 {
		t.Fatalf("cancelled import changed the published state: %v", err)
	}
}

func TestTransferTellsNoTechnicalError(t *testing.T) {
	for err, want := range map[error]string{
		errors.New("Il manque de la place."):                     "Il manque de la place.",
		errors.New("open /var/lib/example: permission denied"):   errTransfer,
		fmt.Errorf("read of the key: %w", context.Canceled):      "Transfert annulé.",
		errors.Join(context.Canceled, errors.New("Redémarrez.")): "Transfert annulé.\nRedémarrez.",
	} {
		if got := transferError(err); got != want {
			t.Errorf("%v told as %q", err, got)
		}
	}
}
