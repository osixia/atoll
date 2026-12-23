package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	if _, err := Load(""); err != nil {
		t.Fatalf("standalone: %v", err)
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	_ = os.WriteFile(path, []byte(`{"startLayouts": {"imposed": true, "value": {"2": [{"environment": "debian", "screens": [1, 2]}]}}}`), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("what opens at the start, in a policy, accepted")
	}
}

func TestOrganization(t *testing.T) {
	for _, c := range []struct {
		name string
		org  Organization
		ok   bool
	}{
		{"none", Organization{}, true},
		{"a name alone", Organization{Name: "Atelier Boréal"}, true},
		{"a logo without a name", Organization{Logo: "data:image/png;base64,iVBORw0KGgo="}, false},
		{"a PNG logo", Organization{Name: "Atelier Boréal", Logo: "data:image/png;base64,iVBORw0KGgo="}, true},
		{"an SVG logo", Organization{Name: "Atelier Boréal", Logo: "data:image/svg+xml;base64,PHN2Zy8+"}, true},
		{"no name", Organization{Name: "  "}, false},
		{"a logo from the network", Organization{Name: "Atelier Boréal", Logo: "https://example.org/logo.png"}, false},
		{"a logo of another type", Organization{Name: "Atelier Boréal", Logo: "data:text/html;base64,PGI+"}, false},
	} {
		if err := c.org.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
}

// The help desk of the organisation is plain, bounded text.
func TestSupportValidate(t *testing.T) {
	for _, c := range []struct {
		name string
		s    Support
		ok   bool
	}{
		{"complete", Support{Name: "Service informatique", Hours: "Du lundi au vendredi", Phone: "+33 (0)1 23-45.67", Email: "aide@exemple.fr"}, true},
		{"phone alone", Support{Phone: "3949"}, true},
		{"empty", Support{}, false},
		{"letters in phone", Support{Phone: "appelez-nous"}, false},
		{"control character", Support{Name: "Aide\nici"}, false},
		{"padded", Support{Name: " Aide"}, false},
		{"too long", Support{Hours: strings.Repeat("a", 121)}, false},
		{"two @", Support{Email: "a@b@c"}, false},
		{"markup in e-mail", Support{Email: "<a@b>"}, false},
	} {
		if err := c.s.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestLockDelays: proposed, the policy until the person chooses; imposed,
// the longest they may choose; a delay not offered is no choice; 0 a
// choice where offered (ARCHITECTURE.md 11.1.3).
func TestLockDelays(t *testing.T) {
	for _, c := range []struct {
		d       LockDelay
		public  bool
		given   *Setting[int]
		chosen  int
		chose   bool
		minutes int
		limited bool
	}{
		{DelayOff, false, nil, 0, false, 180, false},
		{DelayOff, true, nil, 0, false, 15, false},
		{DelayOff, false, nil, 30, true, 30, false},
		{DelayOff, false, nil, 7, true, 180, false},
		{DelayOff, false, &Setting[int]{Value: 60}, 0, false, 60, false},
		{DelayOff, false, &Setting[int]{Value: 60}, 480, true, 480, false},
		{DelayOff, false, &Setting[int]{Value: 60, Imposed: true}, 0, false, 60, true},
		{DelayOff, false, &Setting[int]{Value: 60, Imposed: true}, 30, true, 30, true},
		{DelayOff, false, &Setting[int]{Value: 60, Imposed: true}, 480, true, 60, true},
		{DelayLid, false, nil, 0, true, 0, false},
		{DelayLid, true, nil, 0, false, 0, false},
		{DelayIdle, true, nil, 0, false, 2, false},
		{DelayAwake, false, nil, 0, false, 120, false},
		{DelayAwake, false, &Setting[int]{Value: 0, Imposed: true}, 120, true, 0, true},
	} {
		if v := ResolveLockDelay(c.d, c.public, c.given, c.chosen, c.chose); v.Minutes != c.minutes || v.Limited != c.limited {
			t.Errorf("%s public %t %+v, chosen %d %t: %+v", c.d, c.public, c.given, c.chosen, c.chose, v)
		}
	}
	for _, p := range []Policy{{LockOff: &Setting[int]{Value: 45}}, {IdleLockPublic: &Setting[int]{Value: 0}}, {StayAwake: &Setting[int]{Value: 90}}, {PublicPlace: &Setting[string]{Value: "sometimes"}}} {
		if err := p.Validate(); err == nil {
			t.Errorf("%+v accepted", p)
		}
	}
	if err := (Policy{LidLockPublic: &Setting[int]{Value: 0, Imposed: true}, PublicPlace: &Setting[string]{Value: PublicOffsite}}).Validate(); err != nil {
		t.Error(err)
	}
	if d, public, ok := LockDelayOf("stayAwakePublic"); !ok || d != DelayAwake || !public {
		t.Error("key")
	}
}

// The renewal of an islet: imposed, its backup and its days, bounded.
func TestRenewOf(t *testing.T) {
	n := Named{Key: "bureau", Image: "osixia/bureau"}
	p := Policy{Islets: map[string]Islet{"bureau": {Image: "osixia/bureau", Renew: &Setting[bool]{Value: true, Imposed: true},
		RenewBackup: &Setting[bool]{Value: false, Imposed: true}, PreviousDays: &Setting[int]{Value: 30}}}}
	if imposed, backup, backupImposed, days := p.RenewOf(n); !imposed || backup || !backupImposed || days != 30 {
		t.Fatalf("%v %v %v %d", imposed, backup, backupImposed, days)
	}
	if imposed, backup, backupImposed, days := (Policy{}).RenewOf(n); imposed || !backup || backupImposed || days != 0 {
		t.Fatalf("without policy: %v %v %v %d", imposed, backup, backupImposed, days)
	}
	for _, days := range []int{0, MaxPreviousDays + 1} {
		bad := Policy{Islets: map[string]Islet{"bureau": {Image: "osixia/bureau", PreviousDays: &Setting[int]{Value: days}}}}
		if bad.Validate() == nil {
			t.Fatalf("%d days accepted", days)
		}
	}
}

// The time an islet is given to stop: its entry, else by its system, and
// bounded by the validation.
func TestCloseTime(t *testing.T) {
	n := Named{Key: "bureau", Image: "osixia/bureau"}
	if d := (Policy{}).CloseTime(n, false); d != 30*time.Second {
		t.Fatalf("Linux without policy: %v", d)
	}
	if d := (Policy{}).CloseTime(n, true); d != 5*time.Minute {
		t.Fatalf("Windows without policy: %v", d)
	}
	p := Policy{Islets: map[string]Islet{"bureau": {Image: "osixia/bureau", CloseSeconds: &Setting[int]{Value: 120}}}}
	if d := p.CloseTime(n, true); d != 2*time.Minute {
		t.Fatalf("from the policy: %v", d)
	}
	if d := p.CloseTime(Named{Key: "bureau", Image: "osixia/autre"}, false); d != 30*time.Second {
		t.Fatalf("another image: %v", d)
	}
	for _, seconds := range []int{MinCloseSeconds - 1, MaxCloseSeconds + 1} {
		bad := Policy{Islets: map[string]Islet{"bureau": {Image: "osixia/bureau", CloseSeconds: &Setting[int]{Value: seconds}}}}
		if bad.Validate() == nil {
			t.Fatalf("%d seconds accepted", seconds)
		}
	}
}

// TestBackgroundOf: imposed, the policy decides; else the choice of the
// person, else what it proposes, else the pause.
func TestBackgroundOf(t *testing.T) {
	n := Named{Key: "calcul", Image: "osixia/debian"}
	with := func(s *Setting[bool]) Policy {
		return Policy{Islets: map[string]Islet{"calcul": {Image: "osixia/debian", Background: s}}}
	}
	for _, tc := range []struct {
		name                     string
		p                        Policy
		on, chosen, run, imposed bool
	}{
		{"nothing", Policy{}, false, false, false, false},
		{"chosen", Policy{}, true, true, true, false},
		{"proposed", with(&Setting[bool]{Value: true}), false, false, true, false},
		{"chosen over proposed", with(&Setting[bool]{Value: true}), false, true, false, false},
		{"imposed off", with(&Setting[bool]{Value: false, Imposed: true}), true, true, false, true},
		{"imposed on", with(&Setting[bool]{Value: true, Imposed: true}), false, true, true, true},
		{"all imposed", Policy{Imposed: true, Islets: map[string]Islet{"calcul": {Image: "osixia/debian", Background: &Setting[bool]{Value: true}}}}, false, true, true, true},
	} {
		if run, imposed := tc.p.BackgroundOf(n, tc.on, tc.chosen); run != tc.run || imposed != tc.imposed {
			t.Errorf("%s: %t %t, want %t %t", tc.name, run, imposed, tc.run, tc.imposed)
		}
	}
	if _, err := Parse([]byte(`{"islets":{"calcul":{"image":"osixia/debian","background":{"value":true,"imposed":true}}}}`)); err != nil {
		t.Fatal(err)
	}
}

// TestVirtualizationOf: off without a choice nor a rule, the choice of the
// person else, the policy deciding once it imposes; read from its JSON key.
func TestVirtualizationOf(t *testing.T) {
	n := Named{Key: "dev"}
	read := func(raw string) Policy {
		p, err := Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		p                        Policy
		on, chosen, run, imposed bool
	}{
		{Policy{}, false, false, false, false},
		{Policy{}, true, true, true, false},
		{read(`{"islets":{"dev":{"nestedVirtualization":{"value":true}}}}`), false, false, true, false},
		{read(`{"islets":{"dev":{"nestedVirtualization":{"value":true}}}}`), false, true, false, false},
		{read(`{"islets":{"dev":{"nestedVirtualization":{"value":false,"imposed":true}}}}`), true, true, false, true},
	} {
		if run, imposed := tc.p.VirtualizationOf(n, tc.on, tc.chosen); run != tc.run || imposed != tc.imposed {
			t.Errorf("%+v: %v %v", tc, run, imposed)
		}
	}
}

// TestSecureBootOf: off without a choice nor a rule, never lowered below
// what the policy imposes for every islet; read from its JSON keys.
func TestSecureBootOf(t *testing.T) {
	n := Named{Key: "dev"}
	read := func(raw string) Policy {
		p, err := Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		p                       Policy
		on, chosen, sb, imposed bool
	}{
		{Policy{}, false, false, false, false},
		{Policy{}, true, true, true, false},
		{read(`{"islets":{"dev":{"secureBoot":{"value":true}}}}`), false, false, true, false},
		{read(`{"islets":{"dev":{"secureBoot":{"value":true}}}}`), false, true, false, false},
		{read(`{"islets":{"dev":{"secureBoot":{"value":true,"imposed":true}}}}`), false, true, true, true},
		{read(`{"isletSecureBoot":{"value":true}}`), false, false, true, false},
		{read(`{"isletSecureBoot":{"value":true}}`), false, true, false, false},
		{read(`{"isletSecureBoot":{"value":true,"imposed":true}}`), false, true, true, true},
		{read(`{"isletSecureBoot":{"value":true,"imposed":true},"islets":{"dev":{"secureBoot":{"value":false,"imposed":true}}}}`), false, true, true, true},
		{read(`{"isletSecureBoot":{"value":false,"imposed":true},"islets":{"dev":{"secureBoot":{"value":true}}}}`), true, true, false, true},
		{read(`{"imposed":true,"isletSecureBoot":{"value":true}}`), false, true, true, true},
	} {
		if sb, imposed := tc.p.SecureBootOf(n, tc.on, tc.chosen); sb != tc.sb || imposed != tc.imposed {
			t.Errorf("%+v: %v %v", tc, sb, imposed)
		}
	}
}

func TestConfigurationsRejectMalformedJSON(t *testing.T) {
	parsers := []func([]byte) error{func(b []byte) error { _, err := Parse(b); return err }, func(b []byte) error { _, err := ParseComputer(b); return err }, func(b []byte) error { _, err := ParseOrganization(b); return err }}
	for _, parse := range parsers {
		for _, raw := range []string{"{}]", "{}}", "{} {}"} {
			if err := parse([]byte(raw)); err == nil {
				t.Fatalf("accepted %q", raw)
			}
		}
	}
	if _, err := Parse([]byte(`{"lockOff":{"value":15},"lockOff":{"value":480}}`)); err == nil {
		t.Fatal("repeated policy key accepted")
	}
}

func TestGraphics3DOf(t *testing.T) {
	for _, tc := range []struct {
		raw                       string
		on, chosen, want, imposed bool
	}{
		{`{}`, false, false, true, false},
		{`{}`, false, true, false, false},
		{`{"isletGraphics3d":{"value":false}}`, false, false, false, false},
		{`{"isletGraphics3d":{"value":false}}`, true, true, true, false},
		{`{"isletGraphics3d":{"value":false},"islets":{"dev":{"graphics3d":{"value":true}}}}`, false, false, true, false},
		{`{"isletGraphics3d":{"value":false,"imposed":true},"islets":{"dev":{"graphics3d":{"value":true,"imposed":true}}}}`, true, true, false, true},
		{`{"isletGraphics3d":{"value":true,"imposed":true},"islets":{"dev":{"graphics3d":{"value":false,"imposed":true}}}}`, true, true, false, true},
		{`{"imposed":true,"isletGraphics3d":{"value":false}}`, true, true, false, true},
		{`{"isletGraphics3d":{"value":true,"imposed":true}}`, false, true, true, true},
	} {
		p, err := Parse([]byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}
		if got, locked := p.Graphics3DOf(Named{Key: "dev"}, tc.on, tc.chosen); got != tc.want || locked != tc.imposed {
			t.Errorf("%+v: %v %v", tc, got, locked)
		}
	}
}
