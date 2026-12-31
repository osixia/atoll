package preferences

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	dir := t.TempDir()
	if Load(filepath.Join(dir, "missing.json")).HighContrast() {
		t.Fatal("missing file: high contrast")
	}
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte(`{"highContrast":"pink"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if Load(invalid).HighContrast() {
		t.Fatal("invalid file: high contrast")
	}
}

func TestSetPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll", "preferences.json")
	s := Load(path)
	if err := s.SetHighContrast(true); err != nil {
		t.Fatal(err)
	}
	if !Load(path).HighContrast() {
		t.Fatal("reloaded without high contrast")
	}
}

func TestMemoryOnly(t *testing.T) {
	s := Load("")
	if err := s.SetHighContrast(true); err != nil {
		t.Fatal(err)
	}
	if !s.HighContrast() {
		t.Fatal("high contrast lost in memory")
	}
}

func TestEnvironmentIconPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if err := s.SetEnvironmentIcon("internet", "briefcase"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnvironmentIcon("internet", "unknown"); err == nil {
		t.Fatal("unknown icon accepted")
	}
	if got := Load(path).EnvironmentIcons()["internet"]; got != "briefcase" {
		t.Fatalf("reloaded icon %q, want briefcase", got)
	}
	icons := s.EnvironmentIcons()
	icons["internet"] = "globe"
	if s.EnvironmentIcons()["internet"] != "briefcase" {
		t.Fatal("returned map changed the preferences")
	}
	if err := s.SetEnvironmentIcon("internet", ""); err != nil {
		t.Fatal(err)
	}
	if len(Load(path).EnvironmentIcons()) != 0 {
		t.Fatal("reset was not saved")
	}
}

func TestLoadIgnoresUnknownIcons(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	if err := os.WriteFile(path, []byte(`{"environmentIcons":{"debian":"unknown","internet":"briefcase","":"globe"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	icons := Load(path).EnvironmentIcons()
	if len(icons) != 1 || icons["internet"] != "briefcase" {
		t.Fatalf("unexpected saved icons: %v", icons)
	}
}

func TestEnvironmentScreensPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if err := s.SetEnvironmentScreens("ubuntu", []string{"HDMI-A-1", "eDP-1"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{nil, {""}, {"eDP-1", "eDP-1"}} {
		if err := s.SetEnvironmentScreens("debian", bad); err == nil {
			t.Errorf("screens %q accepted", bad)
		}
	}
	got := Load(path).EnvironmentScreens()
	if len(got) != 1 || len(got["ubuntu"]) != 2 || got["ubuntu"][0] != "HDMI-A-1" {
		t.Fatalf("reloaded screens %v", got)
	}
}

func TestPrimaryScreenPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.PrimaryScreen() != "" {
		t.Fatalf("primary screen by default %q", s.PrimaryScreen())
	}
	if err := s.SetPrimaryScreen("Dell U2720Q ABC123"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPrimaryScreen(strings.Repeat("x", 257)); err == nil {
		t.Error("overlong key accepted")
	}
	if got := Load(path).PrimaryScreen(); got != "Dell U2720Q ABC123" {
		t.Fatalf("reloaded primary screen %q", got)
	}
}

func TestEnvironmentAudioPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if got := s.EnvironmentAudio("debian"); !got.Output || !got.Input {
		t.Fatalf("default audio %+v, want all of it", got)
	}
	if err := s.SetEnvironmentAudio("debian", Audio{Output: true}); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).EnvironmentAudio("debian"); !got.Output || got.Input {
		t.Fatalf("reloaded audio %+v", got)
	}
}

func TestNetworkPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if !s.EnvironmentNetwork("debian") {
		t.Fatal("default: network on")
	}
	if err := s.SetEnvironmentNetwork("debian", false); err != nil {
		t.Fatal(err)
	}
	reloaded := Load(path)
	if reloaded.EnvironmentNetwork("debian") || !reloaded.EnvironmentNetwork("ubuntu") {
		t.Fatalf("reloaded: debian %t, ubuntu %t", reloaded.EnvironmentNetwork("debian"), reloaded.EnvironmentNetwork("ubuntu"))
	}
}

func TestGroupPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.EnvironmentGroup("debian") != "1" {
		t.Fatal("default: group 1")
	}
	if err := s.SetEnvironmentGroup("debian", "0"); err == nil {
		t.Fatal("unknown group accepted")
	}
	if err := s.SetEnvironmentGroup("debian", "2"); err != nil {
		t.Fatal(err)
	}
	if g := Load(path).EnvironmentGroup("debian"); g != "2" {
		t.Fatalf("reloaded group %s, want 2", g)
	}
}

func TestGroupReleasePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.GroupRelease("2") != "standby" {
		t.Fatal("default: standby")
	}
	if err := s.SetGroupRelease("2", "pause"); err == nil {
		t.Error("a pause, which keeps the groups in memory together, accepted")
	}
	if err := s.SetGroupRelease("2", "hibernate"); err == nil {
		t.Fatal("unknown behaviour accepted")
	}
	if err := s.SetGroupRelease("2", "stop"); err != nil {
		t.Fatal(err)
	}
	if r := Load(path).GroupRelease("2"); r != "stop" {
		t.Fatalf("reloaded %q, want stop", r)
	}
}

func TestGroupNamePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.GroupName("2") != "Archipel 2" {
		t.Fatalf("default %q", s.GroupName("2"))
	}
	if err := s.SetGroupName("2", strings.Repeat("x", 33)); err == nil {
		t.Fatal("long name accepted")
	}
	if err := s.SetGroupName("2", "  Travail  "); err != nil {
		t.Fatal(err)
	}
	if n := Load(path).GroupName("2"); n != "Travail" {
		t.Fatalf("reloaded %q", n)
	}
	if err := s.SetGroupName("2", ""); err != nil || s.GroupName("2") != "Archipel 2" {
		t.Fatalf("reset: %v, %q", err, s.GroupName("2"))
	}
}

// A pause, no longer a choice, is refused in the file: the standby by
// default applies.
func TestPausedGroupRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	if err := os.WriteFile(path, []byte(`{"archipelagoReleases":{"2":"pause","3":"stop"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := Load(path)
	if got := s.GroupRelease("2"); got != "standby" {
		t.Errorf("group paused in the file: %q, want the standby by default", got)
	}
	if got := s.GroupRelease("3"); got != "stop" {
		t.Errorf("group stopped: %q, want stop", got)
	}
}

// A setting of the appearance the person changed is hers, kept as such.
func TestAppearanceChosen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.Chosen(ChosenWavesStill) {
		t.Fatal("chosen before any choice")
	}
	_ = s.SetWaves(Waves{Still: true, LightsHidden: true})
	if again := Load(path); !again.Chosen(ChosenWavesStill) || !again.Chosen(ChosenLightsHidden) || !again.Waves().LightsHidden || again.Chosen(ChosenWavesHidden) || again.Chosen(ChosenHomeCards) {
		t.Fatal("choices not kept")
	}
}

func TestHighContrastPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll", "preferences.json")
	s := Load(path)
	if s.HighContrast() {
		t.Fatal("high contrast on by default")
	}
	if err := s.SetHighContrast(true); err != nil {
		t.Fatal(err)
	}
	if !Load(path).HighContrast() {
		t.Fatal("high contrast lost on reload")
	}
	if err := s.SetHighContrast(false); err != nil {
		t.Fatal(err)
	}
	if Load(path).HighContrast() {
		t.Fatal("high contrast still on after it was turned off")
	}
}

func TestScreenReaderPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll", "preferences.json")
	s := Load(path)
	if s.ScreenReader() {
		t.Fatal("screen reader on by default")
	}
	if err := s.SetScreenReader(true); err != nil {
		t.Fatal(err)
	}
	if !Load(path).ScreenReader() {
		t.Fatal("screen reader lost on reload")
	}
}

func TestVoiceSpeedPersistsAndIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll", "preferences.json")
	s := Load(path)
	if s.VoiceSpeed() != DefaultVoiceSpeed {
		t.Fatalf("speed %d by default", s.VoiceSpeed())
	}
	for _, bad := range []int{0, 70, 210, 125} {
		if s.SetVoiceSpeed(bad) == nil {
			t.Fatalf("speed %d accepted", bad)
		}
	}
	if err := s.SetVoiceSpeed(150); err != nil {
		t.Fatal(err)
	}
	if Load(path).VoiceSpeed() != 150 {
		t.Fatal("speed lost on reload")
	}
	// A speed out of bounds in the file is the default.
	if err := os.WriteFile(path, []byte(`{"voiceSpeed":5000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if Load(path).VoiceSpeed() != DefaultVoiceSpeed {
		t.Fatal("a speed out of bounds was read")
	}
}

func TestStartupSoundOnByDefaultAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if !s.StartupSound() {
		t.Fatal("silent by default")
	}
	if err := s.SetStartupSound(false); err != nil {
		t.Fatal(err)
	}
	if Load(path).StartupSound() {
		t.Fatal("its silence was not kept")
	}
}

func TestGraphics3DChoice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefs.json")
	s := Load(path)
	if _, chosen := s.EnvironmentGraphics3D("a"); chosen {
		t.Fatal("unexpected choice")
	}
	if err := s.SetEnvironmentGraphics3D("a", false); err != nil {
		t.Fatal(err)
	}
	if on, chosen := Load(path).EnvironmentGraphics3D("a"); on || !chosen {
		t.Fatal("lost explicit refusal")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	portable, omitted, err := Portable(raw, map[string]string{"a": "b"})
	if err != nil || omitted || !strings.Contains(string(portable), `"environmentGraphics3d":{"b":false}`) {
		t.Fatalf("portable: %s (%v, %v)", portable, omitted, err)
	}
	if err := s.Forget("a"); err != nil {
		t.Fatal(err)
	}
	if _, chosen := Load(path).EnvironmentGraphics3D("a"); chosen {
		t.Fatal("choice retained after removal")
	}
}
