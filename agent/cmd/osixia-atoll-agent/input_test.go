package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/input"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func TestInputOnTheISOOnly(t *testing.T) {
	snapshot := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	var given []string
	system := func(layout string) error { given = append(given, layout); return nil }
	set := &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Keyboard: &agentv1.KeyboardSettings{Layout: "fr+bepo", Delay: 600, Rate: 25}}}

	session := withInput(snapshot, input.Open(filepath.Join(t.TempDir(), "input.json")), false, system, noComputer)
	if r := session(context.Background(), set); r.Error == "" || r.Input.GetKeyboard() != nil || r.Installation != agentv1.Installation_INSTALLATION_SESSION || len(given) != 0 {
		t.Fatalf("added session: %v, given %v", r, given)
	}

	iso := withInput(snapshot, input.Open(filepath.Join(t.TempDir(), "input.json")), true, system, noComputer)
	if r := iso(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.Installation != agentv1.Installation_INSTALLATION_ISO || r.Input == nil || r.Input.Keyboard != nil {
		t.Fatal(r)
	}
	if r := iso(context.Background(), set); r.Error != "" || r.Input.GetKeyboard().GetLayout() != "fr+bepo" || len(given) != 1 || given[0] != "fr+bepo" {
		t.Fatalf("%v, given %v", r, given)
	}
	// The same layout again: the computer is not asked again.
	if r := iso(context.Background(), set); r.Error != "" || len(given) != 1 {
		t.Fatal(r, given)
	}
}

// The accessibility of the start is the computer's in every mode: kept and
// given back in an added session too, which keeps no keyboard here.
func TestStartAccessibilityEverywhere(t *testing.T) {
	snapshot := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	system := func(string) error { t.Fatal("the layout asked"); return nil }
	session := withInput(snapshot, input.Open(filepath.Join(t.TempDir(), "input.json")), false, system, noComputer)
	if r := session(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.Input.GetKeyboard() != nil || r.Input.GetAccessibility().GetVoiceSpeed() != 100 || r.Input.GetAccessibility().GetScreenReader() {
		t.Fatal(r)
	}
	set := &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{ScreenReader: true, VoiceSpeed: 120}}}
	if r := session(context.Background(), set); r.Error != "" || !r.Input.GetAccessibility().GetScreenReader() || r.Input.Keyboard != nil {
		t.Fatal(r)
	}
	bad := &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{VoiceSpeed: 15}}}
	if r := session(context.Background(), bad); r.Error == "" || r.Input.GetAccessibility().GetVoiceSpeed() != 120 {
		t.Fatal(r)
	}
}

func noComputer() policy.Computer { return policy.Computer{} }

// The configuration of the computer imposes or proposes the accessibility
// of the start: imposed, refused on the window; proposed, it applies until
// the window chose.
func TestStartAccessibilityByTheComputer(t *testing.T) {
	snapshot := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	c := policy.Computer{StartScreenReader: &policy.Setting[bool]{Value: true}, StartHighContrast: &policy.Setting[bool]{Value: true, Imposed: true}, StartSound: &policy.Setting[bool]{Value: false}}
	call := withInput(snapshot, input.Open(filepath.Join(t.TempDir(), "input.json")), false, func(string) error { return nil }, func() policy.Computer { return c })
	a := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).Input.GetAccessibility()
	if !a.ScreenReader || !a.HighContrast || !a.StartSoundOff || len(a.Imposed) != 1 || a.Imposed[0] != input.HighContrast {
		t.Fatal(a)
	}
	ask := func(reader, contrast bool) *agentv1.Response {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{ScreenReader: reader, HighContrast: contrast, VoiceSpeed: 100}}})
	}
	if r := ask(true, false); r.Error == "" || !r.Input.GetAccessibility().HighContrast {
		t.Fatal("imposed changed", r)
	}
	if r := ask(false, true); r.Error != "" || r.Input.GetAccessibility().ScreenReader {
		t.Fatal("proposed kept over the choice", r)
	}
}

// Exported with the configuration of the computer, what the window of the
// start applies goes as values proposed; what the configuration imposes
// stays as it is.
func TestStartAccessibilityExported(t *testing.T) {
	c := policy.Computer{StartHighContrast: &policy.Setting[bool]{Value: false, Imposed: true}}
	startAccessibilityProposed(&c, &agentv1.StartAccessibility{ScreenReader: true, VoiceSpeed: 130, HighContrast: true})
	if r := c.StartScreenReader; r == nil || !r.Value || r.Imposed {
		t.Fatal(r)
	}
	if v := c.StartVoiceSpeed; v == nil || v.Value != 130 || v.Imposed {
		t.Fatal(v)
	}
	if h := c.StartHighContrast; h.Value || !h.Imposed {
		t.Fatal(h)
	}
	if c.Validate() != nil {
		t.Fatal(c.Validate())
	}
}
