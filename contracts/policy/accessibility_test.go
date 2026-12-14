package policy

import "testing"

// The accessibility, imposed or proposed: read, checked, not loosened by a
// person, combined as the other settings.
func TestAccessibility(t *testing.T) {
	p, err := Parse([]byte(`{"screenReader":{"value":true,"imposed":true},"screenReaderSpeed":{"value":150},
		"highContrast":{"value":true},"startupSound":{"value":true,"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !Imposed(p.ScreenReader, p.Imposed) || p.ScreenReaderSpeed.Value != 150 || Imposed(p.HighContrast, p.Imposed) || !p.StartupSound.Value {
		t.Fatalf("read %+v", p)
	}
	for _, bad := range []string{`{"screenReaderVoice":{"value":"pierre"}}`, `{"screenReaderSpeed":{"value":155}}`, `{"screenReaderSpeed":{"value":300}}`, `{"screenReader":{"value":"yes"}}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
