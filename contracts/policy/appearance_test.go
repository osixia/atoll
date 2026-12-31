package policy

import (
	"strings"
	"testing"
)

// The appearance, imposed or proposed: read, checked, not loosened by a
// person.
func TestAppearance(t *testing.T) {
	p, err := Parse([]byte(`{"batteryPercentage":{"value":true},"wavesStill":{"value":true,"imposed":true},"wavesHidden":{"value":false},"lightsHidden":{"value":true,"imposed":true},"homeCards":{"value":"sober"},
		"islets":{"travail":{"image":"osixia/debian","color":{"value":"#1D4ED8","imposed":true},"icon":{"value":"briefcase"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if Imposed(p.BatteryPercentage, p.Imposed) || !p.WavesStill.Value || Imposed(p.WavesHidden, p.Imposed) || !p.LightsHidden.Value || !Imposed(p.LightsHidden, p.Imposed) || p.HomeCards.Value != CardsSober {
		t.Fatalf("read %+v", p)
	}
	if i := p.IsletOf(work); !i.Color.Imposed || i.Icon.Imposed || i.Icon.Value != "briefcase" {
		t.Fatalf("islet %+v", i)
	}
	for _, bad := range []string{`{"theme":{"value":"light"}}`, `{"homeCards":{"value":"fancy"}}`,
		`{"islets":{"travail":{"image":"osixia/debian","color":{"value":"blue"}}}}`, `{"islets":{"travail":{"image":"osixia/debian","icon":{"value":"<svg>"}}}}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// The background of the organisation is a picture by its print, or none,
// among its files; never in the policy of a person.
func TestBackground(t *testing.T) {
	print := strings.Repeat("ab", 32)
	o, err := ParseOrganization([]byte(`{"background":"sha256:` + print + `","backgroundFixed":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if files := o.Files(); len(files) != 1 || files[0] != print || !ValidFilePrint(print) || FileRef(print) != o.Background || !o.BackgroundFixed {
		t.Fatalf("files %v", files)
	}
	if o, err := ParseOrganization([]byte(`{"backgroundFixed":true}`)); err != nil || len(o.Files()) != 0 {
		t.Fatalf("none: %v", err)
	}
	for _, bad := range []string{"sha256:abc", "md5:" + print, print, "sha256:" + strings.ToUpper(print), "file:///etc/passwd"} {
		if _, err := ParseOrganization([]byte(`{"background":"` + bad + `"}`)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := Parse([]byte(`{"background":{"value":"sha256:` + print + `"}}`)); err == nil {
		t.Fatal("a background in the policy of a person")
	}
}
