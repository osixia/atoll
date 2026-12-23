package desktop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
)

// Use the records written on import. The test engine already knows the
// fixture identifiers, and the machine check must not contact libvirt.
func trialIslets(t *testing.T, records ...islets.Record) (*App, *API) {
	t.Helper()
	a, api := trialDesktop(t)
	store := &islets.Store{Dir: t.TempDir(), Machines: existingUpdateMachines{}}
	for _, r := range records {
		store.Slots = append(store.Slots, r.ID)
		dir := filepath.Join(store.Dir, r.ID)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "islet.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(store.List()) != len(records) {
		t.Fatal("missing imported islet")
	}
	a.Islets = store
	return a, api
}

func TestDesktopTrialWindowsCloseTimeFromImage(t *testing.T) {
	// Swap the fixture systems so an identifier-based default cannot pass.
	a, api := trialIslets(t,
		islets.Record{ID: "debian", Instance: "bureau", System: "windows"},
		islets.Record{ID: "windows", Instance: "travail", System: "linux"})
	if err := api.SetIsletCloseTime("debian", 90); err != nil {
		t.Fatal(err)
	}
	if got := a.isletPolicies()["debian"].Close; got != (IsletClose{Seconds: 90, Default: 300}) {
		t.Fatalf("Windows: %+v", got)
	}
	if err := api.SetIsletCloseTime("debian", 0); err != nil {
		t.Fatal(err)
	}
	got := a.isletPolicies()
	if got["windows"].Close != (IsletClose{Default: 30}) || got["debian"].Close != (IsletClose{Default: 300}) || len(a.policy().Islets) != 0 {
		t.Fatalf("restored defaults: %+v", got)
	}
}

func TestDesktopTrialWindowsVirtualizationChoiceAndLock(t *testing.T) {
	a, api := trialIslets(t, islets.Record{ID: "windows", Instance: "bureau", System: "windows"})
	if a.virtualization("windows") {
		t.Fatal("enabled before the first choice")
	}
	if err := api.SetEnvironmentVirtualization("windows", true); err != nil {
		t.Fatal(err)
	}
	if err := api.FixIsletSetting("windows", "virtualization", true); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentVirtualization("windows", false); err != errImposed {
		t.Fatalf("changed despite the lock: %v", err)
	}
	if !a.virtualization("windows") || !slices.Contains(a.isletPolicies()["windows"].Imposed, "virtualization") {
		t.Fatal("missing effective setting or lock")
	}
	if err := api.FixIsletSetting("windows", "virtualization", false); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentVirtualization("windows", false); err != nil {
		t.Fatal(err)
	}
	next := trialReopen(t, a)
	next.Islets = a.Islets
	if on, chosen := next.Preferences.EnvironmentVirtualization("windows"); on || !chosen || next.virtualization("windows") {
		t.Fatal("lost the explicit refusal after reopening")
	}
}

// Secure Boot of a Linux islet: the choice of the person, locked by the
// administrator, imposed for every islet by the rule; refused for Windows;
// in the ARM64 fallback mode as the others.
func TestDesktopTrialLinuxSecureBootChoiceAndLock(t *testing.T) {
	a, api := trialIslets(t, islets.Record{ID: "debian", Instance: "bureau", System: "linux"}, islets.Record{ID: "windows", Instance: "travail", System: "windows"}, islets.Record{ID: "ubuntu", Instance: "essai", System: "linux", Architecture: "arm64"})
	if err := api.SetEnvironmentSecureBoot("ubuntu", true); err != nil || !a.isletPolicies()["ubuntu"].Emulated || !a.secureBoot("ubuntu") {
		t.Fatalf("fallback mode: %v", err)
	}
	if a.secureBoot("debian") || a.isletSecureBootRequired() {
		t.Fatal("on before the first choice")
	}
	if err := api.SetEnvironmentSecureBoot("windows", false); err == nil {
		t.Fatal("Windows accepted")
	}
	if !a.isletPolicies()["windows"].Windows || a.isletPolicies()["debian"].Windows {
		t.Fatal("system of the islets")
	}
	if err := api.SetEnvironmentSecureBoot("debian", true); err != nil {
		t.Fatal(err)
	}
	if err := api.FixIsletSetting("debian", "secureBoot", true); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentSecureBoot("debian", false); err != errImposed {
		t.Fatalf("changed despite the lock: %v", err)
	}
	if !a.secureBoot("debian") || !slices.Contains(a.isletPolicies()["debian"].Imposed, "secureBoot") {
		t.Fatal("missing effective setting or lock")
	}
	if err := api.FixIsletSetting("debian", "secureBoot", false); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentSecureBoot("debian", false); err != nil {
		t.Fatal(err)
	}
	next, err := withRule(a.policy(), "isletSecureBoot", false)
	if err != nil || !next.IsletSecureBoot.Imposed || !next.IsletSecureBoot.Value {
		t.Fatalf("rule: %+v %v", next.IsletSecureBoot, err)
	}
	if next, _ = withRule(next, "isletSecureBoot", true); next.IsletSecureBoot != nil {
		t.Fatal("rule not lifted")
	}
}

func TestDesktopTrialLocalWindowsInFixedArchipelago(t *testing.T) {
	a, api := trialIslets(t, islets.Record{ID: "windows", Instance: "local-windows", System: "windows"})
	group, err := api.CreateGroup("Travail", []string{"windows", "debian"})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.FixArchipelago(group, true, false); err != nil {
		t.Fatal(err)
	}
	given := a.policy()
	if a.environmentGroup("windows") != "travail" || len(given.Archipelagos["travail"].Islets) != 2 {
		t.Fatalf("archipelago: %+v", given.Archipelagos)
	}
	if given.Islets["local-windows"].Installed != nil || len(a.requiredIslets()) != 0 {
		t.Fatal("the locally imported Windows image became a required installation")
	}
	if err := api.SetEnvironmentGroup("windows", "1"); err == nil {
		t.Fatal("moved a fixed member")
	}
}

func TestDesktopTrialLocksStayWithNamedInstance(t *testing.T) {
	first := islets.Record{ID: "debian", Instance: "atelier", Verified: true, Publisher: "osixia", PublisherIslet: "debian", System: "linux", MemoryMiB: 1024, CPUs: 1}
	second := first
	second.ID, second.Instance = "ubuntu", "copie"
	a, api := trialIslets(t, first, second)
	for _, key := range []string{"memory", "cpus", "color"} {
		if err := api.FixIsletSetting(first.ID, key, true); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	if err := api.SetIsletRule(first.ID, "microphone", false); err != nil {
		t.Fatal(err)
	}
	next := trialReopen(t, a)
	next.Islets = a.Islets
	page := next.isletPolicies()
	if !slices.Equal(page[first.ID].Imposed, []string{"memory", "cpus", "color"}) || !slices.Equal(page[first.ID].Forbidden, []string{"microphone"}) {
		t.Fatalf("locks lost: %+v", page[first.ID])
	}
	if len(page[second.ID].Imposed)+len(page[second.ID].Forbidden) != 0 || next.policy().Islets[first.Instance].Image != "osixia/debian" {
		t.Fatal("locks attached to the whole image or to the wrong instance")
	}
}

func showTrialIslet(t *testing.T, a *App, id string) {
	t.Helper()
	if err := a.Environments.Prepare(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := a.Environments.Show(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func checkTrialIslet(t *testing.T, a *App, id string, want environments.State) {
	t.Helper()
	got, err := a.Environments.Engine.State(t.Context(), id)
	if err != nil || got != want {
		t.Fatalf("%s: %v, %v, want %v", id, got, err, want)
	}
}

func TestDesktopTrialWithdrawBackgroundWhileHidden(t *testing.T) {
	a, api := trialDesktop(t)
	if err := a.Environments.SetLayout(t.Context(), environments.Layout{"debian": {"left"}, "ubuntu": {"left"}}); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentBackground("debian", true); err != nil {
		t.Fatal(err)
	}
	showTrialIslet(t, a, "debian")
	showTrialIslet(t, a, "ubuntu")
	checkTrialIslet(t, a, "debian", environments.StateRunning)
	if err := api.SetEnvironmentBackground("debian", false); err != nil {
		t.Fatal(err)
	}
	checkTrialIslet(t, a, "debian", environments.StatePaused)
	if e, shown := a.Environments.ShownOn("left"); !shown || e.ID != "ubuntu" {
		t.Fatal("withdrawing background disturbed the visible islet")
	}
}

func TestDesktopTrialUnpluggedBackgroundAtLock(t *testing.T) {
	a, api := trialDesktop(t)
	if err := a.Environments.SetLayout(t.Context(), environments.Layout{"debian": {"left"}, "windows": {"right"}}); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentBackground("windows", true); err != nil {
		t.Fatal(err)
	}
	showTrialIslet(t, a, "debian")
	showTrialIslet(t, a, "windows")
	if err := a.Environments.SetLayoutAside(t.Context(), environments.Layout{"debian": {"left"}, "windows": nil}, []string{"windows"}); err != nil {
		t.Fatal(err)
	}
	checkTrialIslet(t, a, "windows", environments.StateRunning)
	if err := a.Environments.Lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkTrialIslet(t, a, "windows", environments.StatePaused)
	a.Environments.Unlock(t.Context())
	checkTrialIslet(t, a, "windows", environments.StateRunning)
	if e, shown := a.Environments.ShownOn("left"); !shown || e.ID != "debian" {
		t.Fatal("after unlock the hidden islet took the remaining screen")
	}
}

func TestDesktopTrialGraphics3D(t *testing.T) {
	a, api := trialIslets(t, islets.Record{ID: "debian", Instance: "bureau", System: "linux", Architecture: "amd64"}, islets.Record{ID: "windows", Instance: "travail", System: "windows"}, islets.Record{ID: "ubuntu", Instance: "essai", System: "linux", Architecture: "arm64"})
	state := a.isletPolicies()
	if g := state["debian"].Graphics3D; g == nil || !*g || a.isletGraphics3D() != "" {
		t.Fatal("expected 3D enabled by default")
	}
	for _, id := range []string{"windows", "ubuntu"} {
		if state[id].Graphics3D != nil || api.SetEnvironmentGraphics3D(id, true) == nil || api.FixIsletSetting(id, "graphics3d", true) == nil {
			t.Fatalf("unsupported islet %s accepted 3D", id)
		}
	}
	if err := api.SetEnvironmentGraphics3D("debian", false); err != nil {
		t.Fatal(err)
	}
	if err := api.FixIsletSetting("debian", "graphics3d", true); err != nil {
		t.Fatal(err)
	}
	if err := api.SetIsletGraphics3D("on"); err != nil {
		t.Fatal(err)
	}
	locked := a.isletPolicies()["debian"]
	if *locked.Graphics3D || !slices.Contains(locked.Imposed, "graphics3d") || a.isletGraphics3D() != "on" {
		t.Fatalf("expected individual prohibition: %+v", locked)
	}
	if err := api.FixIsletSetting("debian", "graphics3d", false); err != nil {
		t.Fatal(err)
	}
	if !*a.isletPolicies()["debian"].Graphics3D {
		t.Fatal("global requirement not restored")
	}
	if err := api.SetIsletGraphics3D("off"); err != nil {
		t.Fatal(err)
	}
	if err := api.SetEnvironmentGraphics3D("debian", true); err != errImposed || a.isletGraphics3D() != "off" || *a.isletPolicies()["debian"].Graphics3D {
		t.Fatalf("global prohibition: %v", err)
	}
	if err := api.SetIsletGraphics3D("choice"); err != nil {
		t.Fatal(err)
	}
	if *a.isletPolicies()["debian"].Graphics3D || a.isletGraphics3D() != "" {
		t.Fatal("personal choice lost")
	}
	if err := api.SetIsletGraphics3D("invalid"); err == nil {
		t.Fatal("accepted invalid global rule")
	}
}
