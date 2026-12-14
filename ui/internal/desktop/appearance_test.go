package desktop

import (
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/pointer"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// Imposed, the appearance is the policy's and is not changed; proposed, it
// applies until the person chooses; the colour and the icon of an islet
// too.
func TestAppearanceOfThePolicy(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	api := NewAPI(a)
	a.setPolicy(policy.Policy{
		WavesStill: &policy.Setting[bool]{Value: true},
		HomeCards:  &policy.Setting[string]{Value: policy.CardsSober},
		Islets: map[string]policy.Islet{"debian": {Color: &policy.Setting[string]{Value: "#123456", Imposed: true}, Icon: &policy.Setting[string]{Value: "leaf"}},
			"internet": {Icon: &policy.Setting[string]{Value: "unknown-icon"}}},
	})
	a.applyIsletAppearance()
	if !a.Waves().Still || a.homeCards() != preferences.CardsSober || a.batteryPercentage() {
		t.Fatalf("given: %+v %s", a.Waves(), a.homeCards())
	}
	if api.SetEnvironmentColor("debian", "#abcdef") == nil {
		t.Fatal("changed against the policy")
	}
	_ = a.Preferences.MarkChosen(preferences.ChosenWavesStill)
	if err := a.Preferences.SetWaves(preferences.Waves{}); err != nil || a.Waves().Still {
		t.Fatalf("a proposed setting kept over the person's choice: %v", err)
	}
	e, _ := environments.Find("debian")
	if e.Color != "#123456" || e.Icon != "leaf" {
		t.Fatalf("debian shown %s %s", e.Color, e.Icon)
	}
	if err := a.Preferences.SetEnvironmentIcon("debian", "star"); err != nil {
		t.Fatal(err)
	}
	a.applyIsletAppearance()
	if e, _ = environments.Find("debian"); e.Icon != "star" {
		t.Fatalf("a proposed icon kept over the person's: %s", e.Icon)
	}
	if e, _ = environments.Find("internet"); e.Icon == "unknown-icon" {
		t.Fatal("an icon this interface does not know shown")
	}
	if r := a.appearanceImposed(); r.WavesStill || len(r.Colors) != 1 || r.Colors[0] != "debian" || len(r.Icons) != 0 {
		t.Fatalf("for the interface: %+v", r)
	}
	a.setPolicy(policy.Policy{})
	a.applyIsletAppearance()
	if e, _ = environments.Find("debian"); e.Icon != "star" || e.Color == "#123456" {
		t.Fatalf("after the policy: %s %s", e.Color, e.Icon)
	}
}

// The automatic backups of an islet the policy imposes for it are locked
// for it alone, part by part: the number kept imposed, whether it saves
// stays the person's.
func TestBackupsOfAnInstance(t *testing.T) {
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences = preferences.Load("")
	a.setPolicy(policy.Policy{Islets: map[string]policy.Islet{"debian": {AutomaticBackupsKept: &policy.Setting[int]{Value: 3, Imposed: true}}}})
	if b, imposed := a.automaticBackups("debian"); imposed != (policy.BackupsImposed{Keep: true}) || !b.Enabled || b.Keep != 3 {
		t.Fatalf("debian: %+v %v", b, imposed)
	}
	if _, imposed := a.automaticBackups("internet"); imposed != (policy.BackupsImposed{}) {
		t.Fatal("imposed on another islet")
	}
	api := NewAPI(a)
	if api.SetEnvironmentBackups("debian", true, 5) == nil {
		t.Fatal("changed against the policy")
	}
	if err := api.SetEnvironmentBackups("debian", false, 3); err != nil {
		t.Fatalf("its own part: %v", err)
	}
}

// The picture of the policy, once kept here under its print, is served in
// place of the person's: imposed, or proposed until she chooses hers;
// imposed empty, none.
func TestBackgroundOfThePolicy(t *testing.T) {
	t.Cleanup(personal.Redirect(t.TempDir()))
	a := &App{Preferences: preferences.Load("")}
	print := strings.Repeat("ab", 32)
	if err := os.MkdirAll(filepath.Dir(policyBackgroundPath(print)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyBackgroundPath(print), []byte("jpeg"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.setOrganization(policy.Organization{Background: policy.FileRef(print)})
	if v := a.refreshBackground(); v == 0 || BackgroundFile() != policyBackgroundPath(print) {
		t.Fatalf("proposed: %d %s", v, BackgroundFile())
	}
	if err := a.Preferences.SetBackground(0); err != nil {
		t.Fatal(err)
	}
	if v := a.refreshBackground(); v != 0 || BackgroundFile() != backgroundPath() {
		t.Fatalf("the person's choice: %d %s", v, BackgroundFile())
	}
	a.setOrganization(policy.Organization{BackgroundFixed: true})
	if v := a.refreshBackground(); v != 0 || BackgroundFile() != "" || !a.backgroundImposed() {
		t.Fatalf("imposed none: %d %q", v, BackgroundFile())
	}
	if NewAPI(a).RemoveBackground() == nil {
		t.Fatal("changed against the policy")
	}
}

// A setting of the computer the policy imposes is refused; one it proposes
// becomes the person's once she sets it.
func TestSettingsOfThePolicy(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	api := NewAPI(a)
	a.setPolicy(policy.Policy{PointerLeftHanded: &policy.Setting[bool]{Value: true, Imposed: true},
		VoiceEnhancement: &policy.Setting[bool]{Value: true}, ReducedUSBAudio: &policy.Setting[bool]{Value: true, Imposed: true}})
	if !a.policyImposed().Input["pointerLeftHanded"] || a.policyImposed().Input["pointerSpeed"] || a.policyImposed().VoiceEnhancement || !a.policyImposed().ReducedUSBAudio {
		t.Fatalf("imposed %+v", a.policyImposed())
	}
	left := pointer.Settings{LeftHanded: true}
	if err := chooseOptions(api, pointerOptions, left, pointer.Settings{}); err != errImposed {
		t.Fatalf("mouse changed against the policy: %v", err)
	}
	// Another option of the mouse stays the person's.
	if err := chooseOptions(api, pointerOptions, left, pointer.Settings{LeftHanded: true, Speed: 0.5}); err != nil || !a.Preferences.Chosen("pointerSpeed") || a.Preferences.Chosen("pointerLeftHanded") {
		t.Fatalf("speed: %v", err)
	}
	if err := api.SetUSBPriorityReduced(false); err != errImposed {
		t.Fatalf("USB audio priority changed against the policy: %v", err)
	}
	if _, ok := due(a, a.policy().VoiceEnhancement, preferences.ChosenVoiceEnhancement); !ok {
		t.Fatal("a proposal not applied before any choice")
	}
	_ = api.SetVoiceEnhancement(false)
	if _, ok := due(a, a.policy().VoiceEnhancement, preferences.ChosenVoiceEnhancement); ok {
		t.Fatal("a proposal applied over the person's choice")
	}
}
