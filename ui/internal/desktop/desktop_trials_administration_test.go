package desktop

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// A policy write starts an asynchronous read of the update plan. Serialize
// the simulated IPC too, including reads from a second desktop.
type trialDocuments struct {
	mu        sync.Mutex
	documents policyAgent
	input     *agentv1.InputSettings
}

func (d *trialDocuments) Call(ctx context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out, err := d.documents.Call(ctx, r)
	out.Input = d.input
	out.Instance, out.Revision = 1, 1
	return out, err
}

func trialDesktop(t *testing.T) (*App, *API) {
	t.Helper()
	t.Cleanup(personal.Redirect(t.TempDir()))
	reserve := environments.ReserveMiB
	t.Cleanup(func() { environments.ReserveMiB = reserve })
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Settings = newRadios()
	a.Agent = &agentclient.Client{IPC: &trialDocuments{documents: policyAgent{policy: []byte("{}")}}}
	return a, NewAPI(a)
}

// Start with no cache of the documents the agent has accepted.
func trialReopen(t *testing.T, a *App) *App {
	t.Helper()
	next := &App{Agent: &agentclient.Client{IPC: a.Agent.IPC}, Preferences: preferences.Load(preferences.DefaultPath())}
	d, err := next.Agent.ReadDocuments(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	next.setDocuments(d)
	return next
}

func TestDesktopTrialInventoryAcrossSessions(t *testing.T) {
	a, api := trialDesktop(t)
	if err := api.SetInventoryNumber("INV-007"); err != nil {
		t.Fatal(err)
	}
	if err := api.SetInventoryNumber(strings.Repeat("é", 65)); err == nil {
		t.Fatal("oversized number accepted")
	}
	if got := trialReopen(t, a).transferSettings().InventoryNumber; got != "INV-007" {
		t.Fatalf("number after rejected edit: %q", got)
	}
	if err := api.SetInventoryNumber(""); err != nil {
		t.Fatal(err)
	}
	if c := trialReopen(t, a).computer(); c.InventoryNumber != nil {
		t.Fatal("empty inventory entry retained")
	}
}

func TestDesktopTrialSupportOnAbout(t *testing.T) {
	a, api := trialDesktop(t)
	if err := api.SetOrganization("Osixia", ""); err != nil {
		t.Fatal(err)
	}
	if err := api.SetOrganizationSupport(" Assistance ", "9 h – 17 h", "", " aide@example.org "); err != nil {
		t.Fatal(err)
	}
	o := a.snapshot().Organization
	if o == nil || o.Support == nil || o.Support.Email != "aide@example.org" || o.Support.Name != "Assistance" || o.Support.Hours != "9 h – 17 h" {
		t.Fatalf("assistance in the desktop: %+v", o)
	}
	if err := api.SetOrganizationSupport("", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if got := trialReopen(t, a).organizationNow(); got.Support != nil || got.Name != "Osixia" {
		t.Fatalf("after removing assistance: %+v", got)
	}
}

func TestDesktopTrialReserveChangesIsletCeiling(t *testing.T) {
	a, api := trialDesktop(t)
	if err := api.SetComputerMemoryReserve(2); err != nil {
		t.Fatal(err)
	}
	before, err := api.EnvironmentAllotment("debian")
	if err != nil {
		t.Fatal(err)
	}
	if err := api.SetComputerMemoryReserve(4); err != nil {
		t.Fatal(err)
	}
	after, err := api.EnvironmentAllotment("debian")
	if err != nil {
		t.Fatal(err)
	}
	if after.MaxMemoryMiB != max(before.MaxMemoryMiB-2048, environments.MinMemoryMiB) || a.memoryReserve().GiB != 4 {
		t.Fatalf("reserve: ceiling %d then %d", before.MaxMemoryMiB, after.MaxMemoryMiB)
	}
	if err := api.SetEnvironmentAllotment("debian", after.MaxMemoryMiB+1, 0); err == nil {
		t.Fatal("accepted more than the remaining memory")
	}
}

func TestDesktopTrialComputerLimitsSurviveSuccessiveEdits(t *testing.T) {
	a, api := trialDesktop(t)
	for name, value := range map[string]int{"adminMinutes": 8, "updateDownloadMiB": 0, "updateNoticeMinutes": 15} {
		if err := api.SetComputerLimit(name, value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, value := range map[string]int{"portalMinutes": 6, "backupHours": 3} {
		if err := api.SetPolicyLimit(name, value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// A setting of the person is no longer one of the computer.
		if err := api.SetComputerLimit(name, value); err == nil {
			t.Fatalf("%s accepted for the computer", name)
		}
	}
	if err := api.SetPolicyLimit("portalMinutes", 11); err == nil {
		t.Fatal("invalid duration accepted")
	}
	if err := api.SetPolicyLimit("adminMinutes", 5); err == nil {
		t.Fatal("a setting of the computer accepted in the policy of the person")
	}
	if err := api.SetPolicyRule("prepareUpdateKey", false); err != nil {
		t.Fatal(err)
	}
	next := trialReopen(t, a)
	c, p := next.computer(), next.policy()
	if c.AdminDurationMinutes() != 8 || c.DownloadNoticeMinutes() != 15 || next.isletDownloadRate(automaticDownload) != 0 {
		t.Fatalf("reopened settings of the computer: %+v", c.Limits())
	}
	if p.PortalDurationMinutes() != 6 || p.BackupIntervalHours() != 3 || p.SystemKeyAllowed() {
		t.Fatalf("reopened settings of the person: %+v", p.Limits())
	}
	if err := api.SetPolicyRule("prepareUpdateKey", true); err != nil {
		t.Fatal(err)
	}
	if p := trialReopen(t, a).policy(); !p.SystemKeyAllowed() || p.PrepareUpdateKey != nil {
		t.Fatalf("key allowed again: %+v", p.PrepareUpdateKey)
	}
}

func TestDesktopTrialStartAccessibilityPerPerson(t *testing.T) {
	start := &agentv1.StartAccessibility{ScreenReader: true, VoiceSpeed: 150, HighContrast: true}
	ipc := &searchWatch{response: &agentv1.Response{Instance: 1, Revision: 1, Input: &agentv1.InputSettings{Accessibility: start}}}
	open := func(file string) *App {
		a := &App{Agent: &agentclient.Client{IPC: ipc}, Preferences: preferences.Load(file)}
		if err := a.Agent.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
		return a
	}
	path := filepath.Join(t.TempDir(), "preferences.json")
	a := open(path)
	if !a.screenReader() || !a.highContrast() || a.voiceSettings().Speed != 150 {
		t.Fatal("start settings not inherited")
	}
	if err := a.Preferences.SetVoiceSpeed(100); err != nil {
		t.Fatal(err)
	}
	if err := a.Preferences.SetHighContrast(false); err != nil {
		t.Fatal(err)
	}
	mine, other := open(path), open("")
	if !mine.screenReader() || mine.highContrast() || mine.readerSpeed() != 100 || !other.highContrast() || other.readerSpeed() != 150 {
		t.Fatal("personal choices did not survive or escaped to the next person")
	}
}

func TestDesktopTrialStartLocksAndSignature(t *testing.T) {
	a, api := trialDesktop(t)
	a.Agent.IPC.(*trialDocuments).input = &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{ScreenReader: true, VoiceSpeed: 150, HighContrast: true, Imposed: []string{"screenReader", "highContrast"}}}
	if err := a.Agent.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := a.startAccessibilityNow(); s == nil || s.Imposed != (StartAccessibilityLock{ScreenReader: true, HighContrast: true}) {
		t.Fatalf("start locks: %+v", s)
	}
	if err := api.FixStartAccessibility("voiceSpeed", true); err != nil {
		t.Fatal(err)
	}
	if err := api.SetStartSound(false); err != nil {
		t.Fatal(err)
	}
	c := trialReopen(t, a).computer()
	if c.StartVoiceSpeed == nil || !c.StartVoiceSpeed.Imposed || c.StartVoiceSpeed.Value != 150 || c.StartSound == nil || c.StartSound.Value || !c.StartSound.Imposed {
		t.Fatalf("computer: %+v", c)
	}
	if err := api.FixStartAccessibility("voiceSpeed", false); err != nil {
		t.Fatal(err)
	}
	if err := api.SetStartSound(true); err != nil {
		t.Fatal(err)
	}
	if c = trialReopen(t, a).computer(); c.StartVoiceSpeed != nil || c.StartSound != nil {
		t.Fatal("start overrides not removed")
	}
}
