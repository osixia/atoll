package input

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func keyboard(layout string) *agentv1.InputSettings {
	return &agentv1.InputSettings{Keyboard: &agentv1.KeyboardSettings{Layout: layout, Repeat: true, Delay: 600, Rate: 25}}
}

func TestValidate(t *testing.T) {
	for _, bad := range []*agentv1.InputSettings{
		nil, {},
		keyboard(""), keyboard("fr\nXKBOPTIONS=x"), keyboard("fr+"), keyboard("FR"),
		{Keyboard: &agentv1.KeyboardSettings{Layout: "fr", Delay: 10, Rate: 25}},
		{Pointer: &agentv1.PointerSettings{Speed: 2}},
		{Pointer: &agentv1.PointerSettings{Speed: math.NaN()}},
	} {
		if Validate(bad) == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	for _, good := range []*agentv1.InputSettings{keyboard("fr"), keyboard("fr+bepo"), {Pointer: &agentv1.PointerSettings{Speed: -1}}} {
		if err := Validate(good); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
}

func TestStoreKeepsEachPart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent", "input.json")
	s := Open(path)
	if before, after, err := s.Set(keyboard("fr")); err != nil || before != "" || after != "fr" {
		t.Fatal(before, after, err)
	}
	pointer := &agentv1.PointerSettings{LeftHanded: true, Speed: 0.5, TapToClick: true, DisableWhileTyping: true, DisableWithMouse: true}
	if before, after, err := s.Set(&agentv1.InputSettings{Pointer: pointer}); err != nil || before != "fr" || after != "fr" {
		t.Fatal(before, after, err)
	}
	if _, _, err := s.Set(keyboard("us+intl+x")); err == nil {
		t.Fatal("bad layout kept")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	got := Open(path).Get()
	want := &agentv1.InputSettings{Keyboard: keyboard("fr").Keyboard, Pointer: pointer}
	if !proto.Equal(got, want) {
		t.Fatal(got)
	}
	for _, bad := range []string{`{"keyboard":{"layout":"fr\nX"}}`, `{"other":1}`, `not json`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := Open(path).Get(); got.Keyboard != nil || got.Pointer != nil {
			t.Errorf("%s read as %v", bad, got)
		}
	}
}

func TestAccessibilityKeptApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	s := Open(path)
	if _, _, err := s.Set(keyboard("fr")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Set(&agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{HighContrast: true, VoiceSpeed: 100}}); err != nil {
		t.Fatal(err)
	}
	got := Open(path).Get()
	if got.GetKeyboard().GetLayout() != "fr" || !got.GetAccessibility().GetHighContrast() {
		t.Fatal(got)
	}
	for _, speed := range []uint32{0, 75, 210} {
		if Validate(&agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{VoiceSpeed: speed}}) == nil {
			t.Errorf("speed %d accepted", speed)
		}
	}
}

func TestStartLockSources(t *testing.T) {
	c := policy.Computer{
		StartScreenReader: &policy.Setting[bool]{Value: true, Imposed: true},
		StartVoiceSpeed:   &policy.Setting[int]{Value: 120, Imposed: true},
		StartHighContrast: &policy.Setting[bool]{Value: true, Imposed: true},
		Locked:            map[string]policy.Lock{"startScreenReader": policy.LockPerson, "startHighContrast": policy.LockAll},
	}
	now := Applied(nil, c)
	if !slices.Equal(now.OrganizationImposed, []string{ScreenReader, HighContrast}) || len(now.Imposed) != 3 {
		t.Fatal(now)
	}
	asked := &agentv1.StartAccessibility{ScreenReader: true, VoiceSpeed: 120, HighContrast: true, OrganizationImposed: []string{VoiceSpeed}}
	if Validate(&agentv1.InputSettings{Accessibility: asked}) == nil {
		t.Fatal("stored a response-only mark")
	}
	if next, err := Merge(nil, asked, c); err != nil || len(next.OrganizationImposed) != 0 {
		t.Fatalf("kept a client mark: %v %v", next, err)
	}
	asked.VoiceSpeed = 100
	if _, err := Merge(nil, asked, c); err != ErrImposed {
		t.Fatalf("administrator: %v", err)
	}
	asked.VoiceSpeed = 120
	asked.ScreenReader = false
	if _, err := Merge(nil, asked, c); err != ErrImposedByOrganization {
		t.Fatalf("organization: %v", err)
	}
	c.Locked = map[string]policy.Lock{"startVoiceSpeed": policy.LockAll}
	if got := Applied(nil, c).OrganizationImposed; !slices.Equal(got, []string{VoiceSpeed}) {
		t.Fatal(got)
	}
}
