package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// TestIsletLocks: a lock forbids a use to one islet, in the policy of the
// computer, beside the others it already forbids; open again, the entry
// leaves the policy once it gives nothing more.
func TestIsletLocks(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	for _, rule := range []string{"microphone", "speakers", "localNetwork", "wifi", "camera", "receiveFiles", "openUrls", "multiScreen", "copies", "resets", "removals"} {
		if err := api.SetIsletRule("debian", rule, false); err != nil {
			t.Fatalf("%s: %v", rule, err)
		}
	}
	got := a.isletPolicies()["debian"]
	if want := []string{"microphone", "speakers", "localNetwork", "wifi", "camera", "receiveFiles", "openUrls", "multiScreen", "copies", "resets", "removals"}; !got.Nameable || !slices.Equal(slices.Sorted(slices.Values(got.Forbidden)), slices.Sorted(slices.Values(want))) {
		t.Fatalf("forbidden: %+v, policy %s", got, agent.policy)
	}
	// Only debian: the others keep their rules.
	if other := a.isletPolicies()["internet"]; len(other.Forbidden) != 0 {
		t.Fatalf("internet: %+v", other)
	}
	i := a.policy().Islets["debian"]
	if i.USB != nil || i.Network.Value.Off || i.FileSending.Value.Send != true {
		t.Fatalf("the rest stays allowed: %s", agent.policy)
	}
	// Unknown here, the processors are not imposed as 0.
	if api.FixIsletSetting("debian", "cpus", true) == nil {
		t.Fatalf("cpus imposed unknown: %s", agent.policy)
	}
	if err := api.FixIsletSetting("debian", "color", true); err != nil {
		t.Fatal(err)
	}
	// A rule of its devices, beside the others.
	storage := settings.Rule{Bus: settings.BusUSB, Kind: settings.KindStorage}
	if err := api.SetPolicyDeviceRule("debian", storage, true); err != nil {
		t.Fatal(err)
	}
	if got := a.isletPolicies()["debian"]; !slices.Equal(got.Imposed, []string{"color"}) || len(got.Devices) != 1 {
		t.Fatalf("imposed: %+v %s", got, agent.policy)
	}
	if err := api.SetPolicyDeviceRule("debian", storage, false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.isletPolicies()["debian"].Imposed, []string{"color"}) {
		t.Fatalf("imposed: %s", agent.policy)
	}
	for _, rule := range []string{"microphone", "speakers", "localNetwork", "wifi", "camera", "receiveFiles", "openUrls", "multiScreen", "copies", "resets", "removals"} {
		if err := api.SetIsletRule("debian", rule, true); err != nil {
			t.Fatalf("%s: %v", rule, err)
		}
	}
	if err := api.FixIsletSetting("debian", "color", false); err != nil {
		t.Fatal(err)
	}
	if len(a.policy().Islets) != 0 {
		t.Fatalf("left: %s", agent.policy)
	}
	if api.SetIsletRule("debian", "nothing", false) == nil {
		t.Fatal("unknown rule accepted")
	}
}

// TestIsletCloseTime: the time to close, written imposed in the entry of
// the islet within its bounds; the default given back, the entry leaves.
func TestIsletCloseTime(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	if got := a.isletPolicies()["debian"].Close; got != (IsletClose{Default: 30}) {
		t.Fatalf("without policy: %+v", got)
	}
	for _, bad := range []int{-1, 9, 901} {
		if api.SetIsletCloseTime("debian", bad) == nil {
			t.Fatalf("%d accepted: %s", bad, agent.policy)
		}
	}
	if err := api.SetIsletCloseTime("debian", 120); err != nil {
		t.Fatal(err)
	}
	if s := a.policy().Islets["debian"].CloseSeconds; s == nil || s.Value != 120 || !s.Imposed {
		t.Fatalf("policy: %s", agent.policy)
	}
	if got := a.isletPolicies()["debian"].Close; got != (IsletClose{Seconds: 120, Default: 30}) {
		t.Fatalf("set: %+v", got)
	}
	if err := api.SetIsletCloseTime("debian", 0); err != nil {
		t.Fatal(err)
	}
	if _, given := a.policy().Islets["debian"]; given {
		t.Fatalf("entry kept: %s", agent.policy)
	}
}

// Forbidding an islet to receive files as they are imposes that all it
// receives be made safe (ARCHITECTURE.md 11.7, « Rendre sûr »); allowed
// again, the share leaves the policy.
func TestIsletReceiveAsIs(t *testing.T) {
	var i policy.Islet
	if err := withIsletRule(&i, isletfile.Limits{}, "receiveAsIs", false); err != nil {
		t.Fatal(err)
	}
	if s := i.FileSending; s == nil || !s.Imposed || !s.Value.MakeSafe || !s.Value.Send || !s.Value.Receive {
		t.Fatalf("share %+v", s)
	}
	if !slices.Contains(isletForbidden(i), "receiveAsIs") {
		t.Fatalf("forbidden %v", isletForbidden(i))
	}
	if err := withIsletRule(&i, isletfile.Limits{}, "receiveAsIs", true); err != nil || i.FileSending != nil {
		t.Fatalf("allowed again: %v %+v", err, i.FileSending)
	}
}
