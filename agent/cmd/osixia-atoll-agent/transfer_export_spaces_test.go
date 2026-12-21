package main

import (
	"context"
	"crypto/hpke"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

func TestExportClearSpaceOfAnotherPerson(t *testing.T) {
	people := &persons{f: personsFile{People: []*personEntry{
		{ID: "current", UID: 30001},
		{ID: "other", UID: 30002},
		{ID: "unbound"},
	}}}
	tr := &policyTransfer{iso: true, people: people, person: func() string { return "current" },
		vaults: &vaults{uid: 30001, call: func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
			if r.Operation != vaultv1.Operation_OPERATION_STATE || r.Person != "other" || r.Uid != 30002 {
				t.Fatalf("unexpected vault request: %v", r)
			}
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
		}},
	}
	source, closeSource, err := tr.sourceSpace(t.Context(), "other", nil)
	if err != nil {
		t.Fatal(err)
	}
	if source.path != filepath.Join(agentipc.People, "30002", "other") || source.uid != 30002 || tr.vaults.account() != 30001 {
		t.Fatalf("wrong source or session account: %+v", source)
	}
	if err := closeSource(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"unknown", "unbound"} {
		if _, _, err := tr.sourceSpace(t.Context(), id, nil); !errors.Is(err, errPersonUnknown) {
			t.Fatalf("export without an account: %v", err)
		}
	}
	tr.iso = false
	if _, _, err := tr.sourceSpace(t.Context(), "other", nil); !errors.Is(err, errPersonUnknown) {
		t.Fatalf("another Linux account in an added session: %v", err)
	}
}

func TestExportOneRecoveryMountAtATime(t *testing.T) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	token, err := recoverykey.Seal(key.PublicKey().Bytes(), []byte("example"))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"success", "cancel", "open failure", "close failure", "capture failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var events []string
			people := &persons{f: personsFile{People: []*personEntry{
				{ID: "current", UID: personUIDFirst},
				{ID: "first", UID: personUIDFirst + 1},
				{ID: "second", UID: personUIDFirst + 2},
			}}}
			v := &vaults{call: func(callCtx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
				if int(r.Uid) != people.Account(r.Person) {
					t.Fatalf("%s: wrong account for %s", r.Operation, r.Person)
				}
				reply := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
				switch r.Operation {
				case vaultv1.Operation_OPERATION_STATE:
					reply.Exists = true
					reply.Open = r.Person == "current"
				case vaultv1.Operation_OPERATION_TOKEN:
					reply.Token = token
				case vaultv1.Operation_OPERATION_OPEN_EXPORT:
					events = append(events, "open "+r.Person)
					if mode == "cancel" {
						cancel()
					}
					if mode == "open failure" {
						return nil, errors.New("lost acknowledgement")
					}
				case vaultv1.Operation_OPERATION_CLOSE_EXPORT:
					if callCtx.Err() != nil {
						t.Fatal("cleanup cancelled")
					}
					events = append(events, "close "+r.Person)
					if mode == "close failure" {
						return nil, errors.New("busy")
					}
				default:
					t.Fatalf("unexpected operation %v", r.Operation)
				}
				return reply, nil
			}}
			tr := &policyTransfer{iso: true, people: people, person: func() string { return "current" }, vaults: v}
			a := policybundle.Archive{Purpose: "restore", People: []policybundle.Person{
				{Key: "current", RequestedCatalogs: true},
				{Key: "first", RequestedCatalogs: true},
				{Key: "policyonly"},
				{Key: "second", RequestedCatalogs: true},
			}}
			if mode == "capture failure" {
				a.People[1].Islets = []string{"missing"}
			}
			openSource := func(id string) (exportSpace, func() error, error) {
				if id == "policyonly" {
					t.Fatal("opened a space to read the policy")
				}
				return tr.sourceSpace(ctx, id, recoverykey.Keys{key})
			}
			_, err := tr.exportPeople(ctx, &a, openSource, nil, nil, nil, "", false)
			want := []string{"open first", "close first"}
			if mode == "success" {
				want = append(want, "open second", "close second")
			}
			if !slices.Equal(events, want) || (err == nil) != (mode == "success") || mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatalf("events %v, error %v", events, err)
			}
		})
	}
}

type exactExportWriter struct{ exportWriter }

func (exactExportWriter) Write(_ context.Context, _ string, src io.Reader, n int64) error {
	_, err := io.CopyN(io.Discard, src, n)
	return err
}

func TestExportStreamWaitsForFinalDigest(t *testing.T) {
	b, err := policybundle.NewSealer("", false)
	if err != nil {
		t.Fatal(err)
	}
	input := io.NopCloser(strings.NewReader("changed"))
	if err := writeExportStream(t.Context(), b, exactExportWriter{}, strings.Repeat("0", 64), 7, input, input); err == nil {
		t.Fatal("accepted a changed file after the writer consumed its declared size")
	}
}
