package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// fakeVPNs is one private network, in the policy under key or this
// computer's, its name changed by a save.
type fakeVPNs struct {
	key, name string
}

func (f *fakeVPNs) Adopt(_ string, write func(policy.OrgVPN) (string, error)) error {
	key, err := write(policy.OrgVPN{Name: f.name, Type: policy.VPNWireGuard, Auth: policy.AuthComputer, Endpoint: "vpn.atelier.example:51820",
		ServerKey: "EQNsbBSUzaJ9VWLX74cjzW66F1ql6K/mzlrkdk/iI/E=", AllowedIPs: []string{"10.0.0.0/8"}})
	if err == nil {
		f.key = key
	}
	return err
}

func (f *fakeVPNs) Release(_ string, write func(string) error) error {
	key := f.key
	f.key = ""
	return write(key)
}

func (f *fakeVPNs) GivenKey(string) string { return f.key }

// Saved in the administrator mode, a private network of the policy changes
// there under the same key, even renamed; the mode closed, the save goes to
// the network itself, which refuses it.
func TestEditGivenVPN(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	vpns := &fakeVPNs{name: "Bureau"}
	open := true
	saved := 0
	call := withPolicy(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_SAVE_PLACE {
			saved++
			if vpns.key != "" {
				return &agentv1.Response{Error: "de l’organisation"}
			}
			vpns.name = r.Place.Name
		}
		return &agentv1.Response{}
	}, store, func() string { return "1000" }, nil, vpns, func() bool { return open }, nil)
	ctx := context.Background()
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADOPT_NETWORK, Place: &agentv1.Place{Id: "aaaaaaaaaaaa"}}); r.Error != "" || vpns.key != "bureau" {
		t.Fatalf("adopted: %s, key %q", r.Error, vpns.key)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: &agentv1.Place{Id: "aaaaaaaaaaaa", Name: "Siège"}}); r.Error != "" {
		t.Fatal(r.Error)
	}
	p, _ := store.Get("1000")
	if vpns.key != "bureau" || len(p.VPNs) != 1 || p.VPNs["bureau"].Name != "Siège" {
		t.Fatalf("key %q, policy %+v", vpns.key, p.VPNs)
	}
	open = false
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: &agentv1.Place{Id: "aaaaaaaaaaaa", Name: "Ailleurs"}}); r.Error == "" || vpns.key != "bureau" {
		t.Fatalf("saved with the mode closed: %q, key %q", r.Error, vpns.key)
	}
	if saved != 2 {
		t.Fatalf("%d saves, want 2", saved)
	}
}
