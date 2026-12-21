package main

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestVaultMode(t *testing.T) {
	for _, tc := range []struct {
		state *agentv1.VaultState
		want  string
	}{
		{nil, vaultMissing},
		{&agentv1.VaultState{Exists: true, Open: true}, vaultMissing},
		{&agentv1.VaultState{Available: true, Open: true}, vaultMissing},
		{&agentv1.VaultState{Available: true}, vaultCreate},
		{&agentv1.VaultState{Available: true, Exists: true}, vaultOpen},
		{&agentv1.VaultState{Available: true, Exists: true, Open: true}, ""},
	} {
		if got := vaultMode(tc.state); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.state, got, tc.want)
		}
	}
}

func TestFirstStartCannotSkipUnlockCode(t *testing.T) {
	v := VaultAPI{view: VaultView{Mode: startWelcome, First: true, Secret: true}}
	if v.Finish("", false).Error == "" {
		t.Fatal("empty code accepted")
	}
}
