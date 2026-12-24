package desktop

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/pointer"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// policyAgent keeps the policy and the configuration of the computer it is
// given, as osixia-atoll-agent.
type policyAgent struct {
	policy, computer, organization []byte
	// rules are its rules for the devices, nil for none.
	rules *agentv1.DeviceRules
}

func (p *policyAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	switch r.Action {
	case agentv1.Action_ACTION_SET_POLICY:
		p.policy = r.Policy
	case agentv1.Action_ACTION_SET_COMPUTER:
		p.computer = r.Computer
	case agentv1.Action_ACTION_SET_ORGANIZATION:
		p.organization = r.Organization
	}
	organization := p.organization
	if len(organization) == 0 {
		organization = []byte(`{}`)
	}
	computer := p.computer
	if len(computer) == 0 {
		computer = []byte(`{}`)
	}
	return &agentv1.Response{Policy: p.policy, Computer: computer, Organization: organization, DeviceRules: p.rules}, nil
}

// A rule forbidden goes into the policy, imposed off;
// allowed again, it leaves it; the other rules stay.
func TestPolicyRules(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{"batteryPercentage":{"value":true,"imposed":true}}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	read := func() policy.Policy {
		p, err := policy.Parse(agent.policy)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, rule := range []string{"wifi", "openWifi", "vpnConnect", "microphone", "speakers", "usb", "camera", "fileSending", "clipboardSending", "portalPages"} {
		if err := api.SetPolicyRule(rule, false); err != nil {
			t.Fatal(rule, err)
		}
	}
	p := read()
	if p.RadiosNow().WiFi || p.NetworkKindsNow().OpenWiFi || !p.NetworkKindsNow().WeakWiFi || p.VPNRightsNow().Connect || !p.VPNRightsNow().Manage || p.BatteryPercentage == nil ||
		p.Microphone == nil || bool(p.Microphone.Value) || !p.Microphone.Imposed || p.Speakers == nil || bool(p.Speakers.Value) || p.USB == nil || bool(p.USB.Value) || p.Camera == nil || bool(p.Camera.Value) ||
		!a.policyImposed().FileSendingOff || !a.policyImposed().ClipboardSendingOff {
		t.Fatalf("forbidden: %s", agent.policy)
	}
	if !a.policyImposed().WiFiOff || !a.policyImposed().OpenWiFiOff || !a.policyImposed().VPNConnectOff || !a.policyImposed().PortalPagesOff || p.PortalPagesAllowed() {
		t.Fatalf("shown: %+v", a.policyImposed())
	}
	for _, rule := range []string{"wifi", "openWifi", "vpnConnect", "microphone", "speakers", "usb", "camera", "fileSending", "clipboardSending", "portalPages"} {
		if err := api.SetPolicyRule(rule, true); err != nil {
			t.Fatal(rule, err)
		}
	}
	if p := read(); p.WiFi != nil || p.NetworkKinds != nil || p.VPN != nil || p.Microphone != nil || p.Speakers != nil || p.USB != nil || p.Camera != nil || p.FileSending != nil || p.ClipboardSending != nil || p.PortalPages != nil || p.BatteryPercentage == nil {
		t.Fatalf("allowed again: %s", agent.policy)
	}
	if api.SetPolicyRule("autre", false) != errUnknownRule {
		t.Fatal("unknown rule accepted")
	}
	var raw map[string]any
	if json.Unmarshal(agent.policy, &raw) != nil || len(raw) != 1 {
		t.Fatalf("left: %s", agent.policy)
	}
}

// Without code, the administrator mode opens and quits by the interface
// alone; under a code, it is osixia-atoll-agent's.
func TestAdminShownWithoutCode(t *testing.T) {
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences = preferences.Load("")
	api := &API{app: a}
	if err := api.ShowAdmin(true); err != nil || !a.adminShownNow() {
		t.Fatalf("not open: %v", err)
	}
	if err := api.ShowAdmin(false); err != nil || a.adminShownNow() {
		t.Fatalf("not quitted: %v", err)
	}
}

// In the administrator mode, the switch of an ordinary setting writes its
// value, proposed; the lock imposes it, then proposes it again, the value
// kept as the default.
func TestFixedSettings(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	now := false
	fixedSettings["test"] = fixedSetting{field: fixedSettings["voiceEnhancement"].field,
		current: func(*API) (bool, error) { return now, nil }, apply: func(_ *API, v bool) error { now = v; return nil }}
	t.Cleanup(func() { delete(fixedSettings, "test") })
	read := func() *policy.Setting[bool] {
		p, err := policy.Parse(agent.policy)
		if err != nil {
			t.Fatal(err)
		}
		return p.VoiceEnhancement
	}
	if err := api.SetPolicySetting("test", true); err != nil || !now {
		t.Fatal(err)
	}
	if s := read(); s == nil || !s.Value || s.Imposed {
		t.Fatalf("set: %+v", s)
	}
	if err := api.FixPolicySetting("test", true); err != nil || !a.policyImposed().VoiceEnhancement {
		t.Fatal(err)
	}
	// Changed while imposed: it stays so.
	if err := api.SetPolicySetting("test", false); err != nil {
		t.Fatal(err)
	}
	if s := read(); s.Value || !s.Imposed {
		t.Fatalf("changed while imposed: %+v", s)
	}
	if err := api.FixPolicySetting("test", false); err != nil {
		t.Fatal(err)
	}
	if s := read(); s.Value || s.Imposed || a.policyImposed().VoiceEnhancement {
		t.Fatalf("proposed again: %+v", s)
	}
	if api.FixPolicySetting("autre", true) != errUnknownSetting {
		t.Fatal("unknown setting accepted")
	}
}

// Each part of the rules of the devices, locked, is imposed as it is now;
// open again, it leaves the policy. The person's rules stay within it.
func TestDevicePolicy(t *testing.T) {
	key := settings.DeviceRef{Bus: settings.BusUSB, Identity: "usb:1050:0407:", Name: "YubiKey"}
	agent := &policyAgent{policy: []byte(`{}`), rules: &agentv1.DeviceRules{Computer: ruleSetOf(settings.Rules{Off: []string{"usb/storage", "bluetooth/phone"}, Allow: []settings.DeviceRef{key}})}}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	_, _ = a.Agent.ReadPolicy(context.Background())
	for _, part := range []string{"usbKinds", "allowed", "denied"} {
		if err := api.FixDeviceRules(part, true); err != nil {
			t.Fatal(part, err)
		}
	}
	d := a.devicePolicy()
	if d.USBKindsOff == nil || len(*d.USBKindsOff) != 1 || (*d.USBKindsOff)[0] != "usb/storage" || d.BluetoothKindsOff != nil ||
		d.Allowed == nil || len(*d.Allowed) != 1 || d.Denied == nil || len(*d.Denied) != 0 {
		t.Fatalf("imposed: %+v", d)
	}
	if r := a.withinPolicy(settings.Rules{}); !slices.Contains(r.Off, "usb/storage") || len(r.Allow) != 1 {
		t.Fatalf("within: %+v", r)
	}
	if err := api.FixDeviceRules("usbKinds", false); err != nil || a.devicePolicy().USBKindsOff != nil {
		t.Fatal("given back", err)
	}
	if api.FixDeviceRules("autre", true) != errUnknownPart {
		t.Fatal("unknown part")
	}
}

// The options of the keyboard and the mouse of this computer, written in its
// policy, are accepted by it; only those changed are written; a proposed
// one applies until the person chooses hers.
func TestInputOptions(t *testing.T) {
	var c policy.Policy
	for _, o := range keyboardOptions {
		o.write(&c, keyboard.Defaults, true)
	}
	for _, o := range pointerOptions {
		o.write(&c, pointer.Defaults, false)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Parse(data); err != nil {
		t.Fatalf("refused: %v (%s)", err, data)
	}
	var changed policy.Policy
	faster := pointer.Defaults
	faster.Speed = 0.5
	writeChanged(&changed, pointerOptions, pointer.Defaults, faster)
	if changed.PointerSpeed == nil || changed.PointerSpeed.Value != 0.5 || changed.PointerLeftHanded != nil || changed.PointerAcceleration != nil ||
		changed.TouchpadTapToClick != nil || changed.TouchpadDisableWhileTyping != nil || changed.TouchpadDisableWithMouse != nil {
		t.Fatalf("written: %+v", changed)
	}
	if len(preferences.InputKeys) != len(keyboardOptions)+len(pointerOptions) {
		t.Fatal("keys of the preferences")
	}
	for _, o := range append(keyboardOptionsKeys(), pointerOptionsKeys()...) {
		if !slices.Contains(preferences.InputKeys, o) {
			t.Fatalf("%s not a key of the preferences", o)
		}
	}
	a := &App{Preferences: preferences.Load("")}
	a.setPolicy(policy.Policy{PointerSpeed: &policy.Setting[float64]{Value: -0.5}})
	if want, ok := dueOptions(a, pointerOptions, pointer.Defaults); !ok || want.Speed != -0.5 || !want.Acceleration {
		t.Fatalf("due: %+v", want)
	}
	_ = a.Preferences.MarkChosen("pointerSpeed")
	if _, ok := dueOptions(a, pointerOptions, pointer.Defaults); ok {
		t.Fatal("a proposal applied over the person's choice")
	}
}

func TestTouchpadPolicy(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	p := policy.Policy{
		TouchpadTapToClick:         &policy.Setting[bool]{Value: true},
		TouchpadDisableWhileTyping: &policy.Setting[bool]{Value: true, Imposed: true},
		TouchpadDisableWithMouse:   &policy.Setting[bool]{Value: false, Imposed: true},
	}
	a.setPolicy(p)
	current := pointer.Settings{Speed: 0.5, DisableWithMouse: true}
	want, changed := dueOptions(a, pointerOptions, current)
	if !changed || want != (pointer.Settings{Speed: 0.5, TapToClick: true, DisableWhileTyping: true}) {
		t.Fatalf("due: %+v", want)
	}
	api := NewAPI(a)
	next := want
	next.DisableWithMouse = true
	if err := chooseOptions(api, pointerOptions, want, next); err != errImposed {
		t.Fatalf("changed an imposed option: %v", err)
	}
	next = want
	next.TapToClick = false
	if err := chooseOptions(api, pointerOptions, want, next); err != nil {
		t.Fatal(err)
	}
	if _, changed := dueOptions(a, pointerOptions, next); changed {
		t.Fatal("proposal applied over personal choice")
	}
	p.Imposed = true
	if !inputImposed(p.Normalized())["touchpadTapToClick"] {
		t.Fatal("lost global lock")
	}
}

func keyboardOptionsKeys() (keys []string) {
	for _, o := range keyboardOptions {
		keys = append(keys, o.key)
	}
	return keys
}

func pointerOptionsKeys() (keys []string) {
	for _, o := range pointerOptions {
		keys = append(keys, o.key)
	}
	return keys
}

// The isolation of a group, imposed apart or on the computer, then lifted,
// one at a time.
func TestIsolation(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	if err := api.SetIsolation("devices", true, false); err != nil {
		t.Fatal(err)
	}
	if err := api.SetIsolation("network", true, true); err != nil {
		t.Fatal(err)
	}
	if got := a.computer().IsolationNow(); len(got) != 2 || got["devices"] || !got["network"] {
		t.Fatalf("imposed: %v", got)
	}
	_ = api.SetIsolation("devices", false, false)
	_ = api.SetIsolation("network", false, false)
	if a.computer().Isolation != nil {
		t.Fatalf("left: %s", agent.computer)
	}
	if api.SetIsolation("usb", true, true) == nil {
		t.Fatal("a function alone")
	}
}

// The appearance locked: the waves and the cards imposed, then the default.
func TestAppearanceLocks(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	// A proposal shown, changed by the person: hers, that option only.
	a.setPolicy(policy.Policy{WavesStill: &policy.Setting[bool]{Value: true}, WavesHidden: &policy.Setting[bool]{Value: false}})
	if err := api.SetWaves(false, false); err != nil || a.Waves().Still || !a.Preferences.Chosen(preferences.ChosenWavesStill) || a.Preferences.Chosen(preferences.ChosenWavesHidden) {
		t.Fatalf("waves chosen: %v %+v", err, a.Waves())
	}
	a.setPolicy(policy.Policy{})
	for _, name := range []string{"wavesHidden", "wavesStill", "homeCards"} {
		if err := api.FixPolicySetting(name, true); err != nil {
			t.Fatal(name, err)
		}
	}
	p := a.policy()
	if !p.WavesHidden.Imposed || !p.WavesStill.Imposed || !p.HomeCards.Imposed {
		t.Fatalf("imposed: %s", agent.policy)
	}
	for _, name := range []string{"wavesStill"} {
		if err := api.FixPolicySetting(name, false); err != nil {
			t.Fatal(name, err)
		}
	}
	p = a.policy()
	if p.WavesStill == nil || p.WavesStill.Imposed || !p.WavesHidden.Imposed {
		t.Fatalf("given back: %s", agent.policy)
	}
}

// The name of the computer is that of its configuration, the same for
// every person; empty, the neutral one; an invalid one is refused.
func TestPublicName(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	if err := api.SetPublicName(" Accueil "); err != nil {
		t.Fatal(err)
	}
	if p := a.computer(); p.PublicName == nil || p.PublicName.Value != "Accueil" || a.publicName() != "Accueil" {
		t.Fatalf("named: %s", agent.computer)
	}
	if err := api.SetPublicName("a\u202eb"); err == nil {
		t.Fatal("invalid name kept")
	}
	if err := api.SetPublicName(""); err != nil || a.computer().PublicName != nil || a.publicName() != "" {
		t.Fatalf("neutral: %v %s", err, agent.computer)
	}
}

// The home page locked: adding islets forbidden; the order and the start
// imposed as they are, accepted by the policy.
func TestHomeLocks(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{"homeEnvironmentOrder":{"value":["debian"],"imposed":true}}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	if err := api.SetPolicyRule("isletChanges", false); err != nil || !a.policy().IsletChangesRefused() {
		t.Fatalf("islet changes: %v", err)
	}
	if err := api.SetPolicyRule("isletResets", false); err != nil || !a.policy().IsletResetsRefused() || a.policy().IsletRemovalsRefused() {
		t.Fatalf("islet resets: %v", err)
	}
	if err := api.SetPolicyRule("isletRemovals", false); err != nil || !a.policy().IsletRemovalsRefused() {
		t.Fatalf("islet removals: %v", err)
	}
	if err := api.SetPolicyRule("isletResets", true); err != nil || a.policy().IsletResetsRefused() || !a.policy().IsletRemovalsRefused() {
		t.Fatalf("islet resets allowed again: %v", err)
	}
	for _, name := range []string{"homeOrder"} {
		if err := api.FixPolicySetting(name, true); err != nil {
			t.Fatal(name, err)
		}
	}
	if !a.homeOrderImposed().Groups || a.homeOrderImposed().Environments {
		t.Fatalf("imposed: %s", agent.policy)
	}
	if _, err := policy.Parse(agent.policy); err != nil {
		t.Fatal(err)
	}
}

// The islet by default: the person's; given by the administrator in the
// policy by its name, the default of the person, then imposed; none again.
func TestDefaultIslet(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	if err := api.SetDefaultIslet("internet"); err != nil || a.defaultIslet() != "internet" {
		t.Fatalf("the person's: %v", err)
	}
	if err := api.SetPolicyDefaultIslet("debian"); err != nil || a.defaultIslet() != "debian" || a.policy().DefaultIslet.Value.Key != "debian" || a.policy().DefaultIslet.Imposed {
		t.Fatalf("given: %v %s", err, agent.policy)
	}
	if err := api.FixPolicySetting("defaultIslet", true); err != nil || !a.policy().DefaultIslet.Imposed || api.SetDefaultIslet("internet") != errImposed {
		t.Fatalf("imposed: %v %s", err, agent.policy)
	}
	// Changed while imposed, it stays so.
	if err := api.SetPolicyDefaultIslet("internet"); err != nil || !a.policy().DefaultIslet.Imposed || a.defaultIslet() != "internet" {
		t.Fatalf("changed: %v %s", err, agent.policy)
	}
	if err := api.SetPolicyDefaultIslet(""); err != nil || a.policy().DefaultIslet != nil || a.defaultIslet() != "" {
		t.Fatalf("none: %v %s", err, agent.policy)
	}
	if api.SetDefaultIslet("inconnu") == nil {
		t.Fatal("an unknown islet")
	}
}

func TestCannotDisableVault(t *testing.T) {
	if _, err := withRule(policy.Policy{}, "vault", true); err == nil {
		t.Fatal("accepted obsolete vault setting")
	}
}

func TestDelayPolicyLocks(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	for _, d := range policy.LockDelays {
		for _, public := range []bool{false, true} {
			key := d.Key(public)
			check := func(want int, imposed bool) {
				t.Helper()
				p, err := policy.Parse(agent.policy)
				if err != nil {
					t.Fatal(err)
				}
				s := *p.LockDelaySetting(d, public)
				if s == nil || s.Value != want || s.Imposed != imposed {
					t.Fatalf("%s: got %+v, want %d imposed=%t", key, s, want, imposed)
				}
			}
			if err := api.FixPolicySetting(key, true); err != nil {
				t.Fatal(err)
			}
			check(d.Default(public), true)
			minutes := d.Choices()[1]
			if err := api.SetPolicyLockDelay(string(d), public, minutes); err != nil {
				t.Fatal(err)
			}
			check(minutes, true)
			for _, imposed := range []bool{false, true} {
				if err := api.FixPolicySetting(key, imposed); err != nil {
					t.Fatal(err)
				}
				check(minutes, imposed)
			}
		}
	}
}
