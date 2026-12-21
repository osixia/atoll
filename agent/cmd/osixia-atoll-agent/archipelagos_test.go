package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// Two islets send to each other in the same archipelago or in two open
// ones; the archipelagos come back after a restart; a send between two
// kept apart is refused by osixia-atoll-agent, and those under way stop at a
// change.
func TestArchipelagosDecideSends(t *testing.T) {
	dir := t.TempDir()
	s, err := openArchipelagos(testFiles(t, filepath.Join(dir, "archipelagos.pb"))), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.cohabit("travail", "perso") {
		t.Fatal("islets without archipelago kept apart")
	}
	changes := 0
	s.changed = func() { changes++ }
	call := withArchipelagos(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	set := func(a *agentv1.Archipelagos) *agentv1.Response {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ARCHIPELAGOS, Archipelagos: a})
	}
	if r := set(&agentv1.Archipelagos{Islets: map[string]string{"travail": "2", "jeux": "300"}, Open: []string{"1", "300"}}); r.Error != "" || changes != 1 || r.Archipelagos.Islets["travail"] != "2" {
		t.Fatalf("set: %v %d", r, changes)
	}
	if s.cohabit("travail", "perso") || !s.cohabit("perso", "jeux") || !s.cohabit("travail", "travail") {
		t.Fatal("cohabitation")
	}
	if r := set(&agentv1.Archipelagos{Islets: map[string]string{"travail": "0"}}); r.Error == "" {
		t.Fatal("archipelago 0 kept")
	}
	again, err := openArchipelagos(testFiles(t, filepath.Join(dir, "archipelagos.pb"))), error(nil)
	if err != nil || again.cohabit("travail", "perso") {
		t.Fatalf("after a restart: %v", err)
	}
	files, err := openFileSends(testFiles(t, filepath.Join(dir, "file-sending.pb")), []string{"travail", "perso"}, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	files.applied = func() policy.Policy {
		return policy.Policy{FileSending: &policy.Setting[policy.Sending]{Value: policy.Sending{Enabled: true}, Imposed: true}}
	}
	files.cohabit = s.cohabit
	files.mu.Lock()
	reason, refused := files.refusal("travail", "perso")
	files.mu.Unlock()
	if refused != errSeparated || reason != reasonNotCohabiting {
		t.Fatalf("send between two archipelagos kept apart: %v", refused)
	}
}

// The policy bounds them: an islet stays in the archipelago of the policy
// that holds it, none other goes in one, and those cohabit as it says.
func TestArchipelagosBoundedByThePolicy(t *testing.T) {
	s, err := openArchipelagos(testFiles(t, filepath.Join(t.TempDir(), "archipelagos.pb"))), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Policy{Archipelagos: map[string]policy.Archipelago{
		"bureau": {Name: "Bureau", Cohabitation: policy.CohabitationStandby, Islets: []policy.IsletRef{{Key: "travail"}}},
		"jeux":   {Name: "Jeux", Cohabitation: policy.CohabitationStop, Islets: []policy.IsletRef{{Key: "jeux"}}},
	}}
	s.applied = func() policy.Policy { return p }
	s.names = func() func(string) policy.Named {
		return func(id string) policy.Named { return policy.Named{Key: id} }
	}
	// The person puts travail with perso, perso in the fixed archipelago,
	// and opens jeux and 4.
	if err := s.set(&agentv1.Archipelagos{Islets: map[string]string{"travail": "1", "perso": "bureau", "jeux": "jeux", "web": "4"}, Open: []string{"1", "jeux", "4"}}); err != nil {
		t.Fatal(err)
	}
	if s.cohabit("travail", "perso") {
		t.Fatal("travail out of its fixed archipelago")
	}
	if s.cohabit("jeux", "web") {
		t.Fatal("an archipelago opened against the policy")
	}
	if !s.cohabit("perso", "web") {
		t.Fatal("perso, kept out of the fixed archipelago, in the first, open")
	}
}
