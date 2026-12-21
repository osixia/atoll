package main

import (
	"bytes"
	"context"
	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"testing"
)

func TestCatalogTokenRefusedWhileLocked(t *testing.T) {
	own, _, _, organization := testCatalogs(t, nil)
	tokens := newGivenTokens()
	tokens.Reload(memFiles{})
	space := &personalSpace{dir: &personaldir.Dir{}}
	store := givenStore(t, bytes.Repeat([]byte{5}, 32))
	served := servedCatalogs{person: func() string { return "p1" }, policy: store.Effective, store: store, open: space.Open, tokens: tokens}
	if err := served.setToken(&agentv1.TrustedCatalog{Url: givenURL}, "invented-test-token"); err != nil {
		t.Fatal(err)
	}
	lock := newStationLock(nil, nil, nil)
	lock.after = (&fakeTimers{}).after
	catalogCall := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, own, func() bool { return true }, organization, served)
	call := withStationLock(catalogCall, lock, &vaults{known: true})
	call = withVaultLock(call, func() bool { return true }, func() bool { return false })
	lock.Lock()
	space.SetPaused(true)
	response := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_CATALOG_TOKEN, Catalog: &agentv1.TrustedCatalog{Url: givenURL}})
	if response.Error == "" || response.CatalogToken != "" {
		t.Fatal("catalog token returned while locked")
	}
	if response.StationLock.GetPhase() != agentv1.StationLock_PHASE_LOCKED {
		t.Fatal("not locked")
	}

}
