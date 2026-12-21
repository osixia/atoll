package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Keep the vault open so that only the station lock can prevent delivery
// of a cached token. Pause actual settings files and reload them on return.
func TestPrivateCatalogAcrossStationLock(t *testing.T) {
	ctx := t.Context()
	v := changeVault(t)
	space := newPersonalSpace(os.Getuid(), v.person, v.State)
	space.vaults = t.TempDir()
	if err := os.Mkdir(filepath.Join(space.vaults, v.person()), 0700); err != nil {
		t.Fatal(err)
	}
	tokens := newGivenTokens()
	space.reload = []func(personaldir.Files){tokens.Reload}
	space.follow(ctx)
	if !space.Open() {
		t.Fatal("personal space not open")
	}
	defer space.dir.Close()
	own, _, _, org := testCatalogs(t, nil)
	store := givenStore(t, bytes.Repeat([]byte{5}, 32))
	served := servedCatalogs{person: v.person, policy: store.Effective, store: store, open: space.Open, tokens: tokens}
	lock := newStationLock(nil, nil, nil)
	lock.after = (&fakeTimers{}).after
	catalogs := withCatalogs(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, own, func() bool { return true }, org, served)
	call := withVaultLock(withStationLock(catalogs, lock, v), v.Locked, func() bool { return false })
	const token = "test-catalog-access"
	catalog := &agentv1.TrustedCatalog{Url: givenURL}
	if err := served.setToken(catalog, token); err != nil {
		t.Fatal(err)
	}
	check := func(locked bool) {
		t.Helper()
		r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CATALOG_TOKEN, Catalog: catalog})
		if v.Locked() {
			t.Fatal("unexpected vault closure")
		}
		if locked {
			if r.Error != errStationLocked.Error() || strings.Contains(r.String(), token) {
				t.Fatal("cached access not blocked by the station lock")
			}
		} else if r.Error != "" || r.CatalogToken != token {
			t.Fatal("catalog not accessible in the open session")
		}
	}
	check(false)
	lock.Lock()
	check(true)
	space.SetPaused(true)
	if _, err := space.Files().Read(archipelagosFile, 64); !errors.Is(err, personaldir.ErrPaused) {
		t.Fatalf("settings not paused: %v", err)
	}
	check(true)
	if err := lock.Unlock(ctx, v, "wrong"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("failed unlock: %v", err)
	}
	check(true)
	if err := lock.Unlock(ctx, v, "right secret"); err != nil {
		t.Fatal(err)
	}
	space.SetPaused(false)
	check(false)
}
