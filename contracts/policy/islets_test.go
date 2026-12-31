package policy

import (
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

func TestIsletResources(t *testing.T) {
	p := Policy{Islets: map[string]Islet{
		"debian": {MemoryMiB: &Setting[int]{Value: 4096, Imposed: true}, CPUs: &Setting[int]{Value: 2}},
	}}
	if err := p.validateIslets(); err != nil {
		t.Fatal(err)
	}
	if !p.MemoryImposed(Named{Key: "debian"}) || p.CPUsImposed(Named{Key: "debian"}) || p.MemoryImposed(Named{Key: "ubuntu"}) || p.MemoryImposed(Named{}) {
		t.Fatal("imposed values")
	}
	p.Imposed = true
	if !p.CPUsImposed(Named{Key: "debian"}) {
		t.Fatal("a policy that imposes all imposes the processors it gives")
	}
	for _, bad := range []Islet{{MemoryMiB: &Setting[int]{Value: 1}}, {CPUs: &Setting[int]{Value: 0}}, {CPUs: &Setting[int]{Value: 4096}}} {
		if err := (Policy{Islets: map[string]Islet{"debian": bad}}).validateIslets(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

var work = Named{Key: "travail", Image: "osixia/debian"}

func withImage(i Islet) Islet { i.Image = "osixia/debian"; return i }

// An instance is named by its name, with the image it starts from, an
// environment of base by its identifier; nothing else.
func TestIsletKeys(t *testing.T) {
	for key, ok := range map[string]bool{"travail": true, "internet": true, "osixia/internet": false, "Travail": false, "-a": false, "": false} {
		if err := (Policy{Islets: map[string]Islet{key: {}}}).validateIslets(); (err == nil) != ok {
			t.Errorf("%q: %v", key, err)
		}
	}
	for image, ok := range map[string]bool{"osixia/debian": true, "osixia/": false, "debian": false, "a/b/c": false} {
		if err := (Policy{Islets: map[string]Islet{"travail": {Image: image}}}).validateIslets(); (err == nil) != ok {
			t.Errorf("image %q: %v", image, err)
		}
	}
	for name, ok := range map[string]bool{"Debian travail": true, " ": false, "a\nb": false, strings.Repeat("é", 65): false} {
		if err := (Policy{Islets: map[string]Islet{"travail": {Image: "osixia/debian", Name: &Setting[string]{Value: name}}}}).validateIslets(); (err == nil) != ok {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if (Policy{Islets: map[string]Islet{"internet": {Name: &Setting[string]{Value: "Web"}}}}).validateIslets() == nil {
		t.Fatal("a name for an environment of base")
	}
	if NamedIslet("islet-3", "travail", "osixia", "debian", true) != work || NamedIslet("islet-3", "", "osixia", "debian", true) != (Named{}) ||
		NamedIslet("islet-3", "travail", "", "", true) != (Named{Key: "travail"}) || NamedIslet("internet", "", "", "", false) != (Named{Key: "internet"}) {
		t.Fatal("named")
	}
	document := `{"imposed":true,"islets":{"travail":{"image":"osixia/debian","microphone":{"value":false},"bluetooth":{"value":false},"deviceRules":{"value":[{"bus":"usb","kind":"storage","allowed":false}]},"fileSending":{"value":{"send":true,"receive":false}},"clipboardSending":{"value":{"send":true,"receive":true,"openUrls":true}},"network":{"value":{"local":false,"tunnelsOnly":true}}}}}`
	p, err := Parse([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	if i := p.IsletOf(work); !i.Microphone.Imposed || bool(i.Microphone.Value) || i.USB != nil || i.DevicesNow() == nil || !i.DevicesNow().USB || i.DevicesNow().Bluetooth || len(i.DevicesNow().Rules) != 1 || i.FileSending.Value.Receive || !i.Network.Value.TunnelsOnly {
		t.Fatalf("read %+v", i)
	}
	if p.IsletOf(Named{}).Microphone != nil || p.IsletOf(Named{Key: "travail", Image: "osixia/ubuntu"}).Microphone != nil || p.IsletOf(Named{Key: "travail"}).Microphone != nil {
		t.Fatal("an islet named by another image, or by none")
	}
	if _, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","fileSending":{"value":{"send":true,"openUrls":true}}}}}`)); err == nil {
		t.Fatal("links in the sends of files accepted")
	}
}

// A network cut, read.
func TestIsletNetworkOff(t *testing.T) {
	if p, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","network":{"value":{"off":true,"local":false},"imposed":true}}}}`)); err != nil || !p.IsletOf(work).Network.Value.Off {
		t.Fatalf("read %v", err)
	}
}

// Installed, imposed, has the system make an instance or keeps it from
// being made; only an instance, an environment of base always there.
func TestIsletInstalled(t *testing.T) {
	p, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","installed":{"value":true,"imposed":true}},"jeux":{"image":"osixia/jeux","installed":{"value":false,"imposed":true}},"bureau":{"image":"osixia/bureau","installed":{"value":true}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	jeux, bureau := Named{Key: "jeux", Image: "osixia/jeux"}, Named{Key: "bureau", Image: "osixia/bureau"}
	if !p.Required(work) || p.Required(bureau) || !p.Refused(jeux) || p.Refused(bureau) || p.Required(Named{}) || p.Required(Named{Key: "travail", Image: "osixia/ubuntu"}) {
		t.Fatal("installed")
	}
	if got := p.RequiredIslets(); len(got) != 1 || got[0] != work {
		t.Fatalf("required %v", got)
	}
	if _, err := Parse([]byte(`{"islets":{"debian":{"installed":{"value":true,"imposed":true}}}}`)); err == nil {
		t.Fatal("an environment of base installed")
	}
}

// A file without a trusted publisher is accepted unless the policy refuses
// such files; never where the organisation supplies public catalogs.
func TestSourcesOfIslets(t *testing.T) {
	key := strings.Repeat("ab", 32)
	catalog := Organization{Name: "Atelier", PublicCatalogs: []OrganizationCatalog{{URL: "https://islets.atelier.example/v1/catalog.json", Publisher: "atelier", Key: key}}}
	// Enrollment alone leaves unverified imports and the creator available.
	managed := ResolveOrganization(Organization{}, &Organization{Name: "Atelier"}, true)
	if !(Policy{}).UnverifiedAccepted(managed) || (Policy{IsletFilesDisabled: true}).UnverifiedAccepted(managed) ||
		(Policy{}).UnverifiedAccepted(ResolveOrganization(Organization{}, &catalog, true)) {
		t.Fatal("MDM enrollment must respect the effective catalog and policy")
	}
	if !(Policy{}).UnverifiedAccepted(Organization{}) || !(Policy{}).UnverifiedAccepted(Organization{Name: "Famille"}) || (Policy{IsletFilesDisabled: true}).UnverifiedAccepted(Organization{}) || (Policy{}).UnverifiedAccepted(catalog) {
		t.Fatal("unverified")
	}
	for document, ok := range map[string]bool{
		`{"name":"Atelier","publicCatalogs":[{"url":"https://islets.atelier.example/v1/catalog.json","publisher":"atelier","key":"` + key + `"}]}`: true,
		`{"name":"Atelier","publicCatalogs":[{"url":"http://islets.atelier.example/catalog.json","publisher":"atelier","key":"` + key + `"}]}`:     false,
		`{"name":"Atelier","publicCatalogs":[{"url":"https://islets.atelier.example/catalog.json","publisher":"osixia","key":"` + key + `"}]}`:     false,
		`{"name":"Atelier","publicCatalogs":[{"url":"https://islets.atelier.example/catalog.json","publisher":"atelier","key":"abcd"}]}`:           false,
	} {
		if _, err := ParseOrganization([]byte(document)); (err == nil) != ok {
			t.Errorf("%s: %v", document, err)
		}
	}
	if _, err := Parse([]byte(`{"organization":{"name":"Atelier"}}`)); err == nil {
		t.Fatal("the organisation in the policy of a person")
	}
}

// Copies refused for all islets or for one instance, imposed; proposed, the
// person decides; a person may refuse them, not allow them back.
func TestIsletCopies(t *testing.T) {
	off := &Setting[Permission]{Value: false, Imposed: true}
	if (Policy{}).CopyRefused(work) || (Policy{IsletCopies: &Setting[Permission]{}}).CopyRefused(work) {
		t.Fatal("refused without the policy imposing it")
	}
	if !(Policy{IsletCopies: off}).CopyRefused(Named{}) || !(Policy{Imposed: true, IsletCopies: &Setting[Permission]{}}).CopyRefused(work) {
		t.Fatal("copies of all islets allowed")
	}
	one := Policy{Islets: map[string]Islet{"travail": {Image: "osixia/debian", Copies: off}}}
	if !one.CopyRefused(work) || one.CopyRefused(Named{Key: "perso", Image: "osixia/debian"}) {
		t.Fatal("copies of one instance")
	}
}

// Resetting and removing are two rights, each refused for all islets or for
// one instance, imposed; allowed for all does not lift the refusal of one.
func TestIsletResetsAndRemovals(t *testing.T) {
	off, on := &Setting[Permission]{Value: false, Imposed: true}, &Setting[Permission]{Value: true, Imposed: true}
	one := func(i Islet) map[string]Islet { i.Image = "osixia/debian"; return map[string]Islet{"travail": i} }
	for name, c := range map[string]struct {
		p              Policy
		reset, removal bool
	}{
		"empty":            {},
		"proposed":         {p: Policy{IsletResets: &Setting[Permission]{}, IsletRemovals: &Setting[Permission]{}}},
		"all, resets":      {p: Policy{IsletResets: off}, reset: true},
		"all, removals":    {p: Policy{IsletRemovals: off}, removal: true},
		"policy imposed":   {p: Policy{Imposed: true, IsletResets: &Setting[Permission]{}, IsletRemovals: &Setting[Permission]{}}, reset: true, removal: true},
		"one, resets":      {p: Policy{IsletResets: on, Islets: one(Islet{Resets: off})}, reset: true},
		"one, removals":    {p: Policy{IsletRemovals: on, Islets: one(Islet{Removals: off})}, removal: true},
		"all over the one": {p: Policy{IsletResets: off, Islets: one(Islet{Resets: on})}, reset: true},
	} {
		if c.p.ResetRefused(work) != c.reset || c.p.RemovalRefused(work) != c.removal {
			t.Errorf("%s: reset refused %v, removal refused %v", name, c.p.ResetRefused(work), c.p.RemovalRefused(work))
		}
	}
	if (Policy{Islets: one(Islet{Resets: off, Removals: off})}).ResetRefused(Named{Key: "perso", Image: "osixia/debian"}) {
		t.Error("another instance refused")
	}
	p, err := Parse([]byte(`{"isletResets":{"value":false,"imposed":true},"islets":{"travail":{"image":"osixia/debian","removals":{"value":false,"imposed":true}}}}`))
	if err != nil || !p.ResetRefused(work) || !p.RemovalRefused(work) || p.IsletRemovalsRefused() {
		t.Fatalf("read: %+v, %v", p, err)
	}
}

// Only a yes imposed for the islet itself lifts what its file forbids, each
// right apart; an import takes none.
func TestIsletLimitsLifted(t *testing.T) {
	both := isletfile.Limits{NoReset: true, NoRemoval: true}
	yes := func(imposed bool) *Setting[Permission] { return &Setting[Permission]{Value: true, Imposed: imposed} }
	one := func(i Islet) map[string]Islet { i.Image = "osixia/debian"; return map[string]Islet{"travail": i} }
	for name, c := range map[string]struct {
		p              Policy
		reset, removal bool
	}{
		"nothing":        {reset: true, removal: true},
		"every islet":    {p: Policy{IsletResets: yes(true), IsletRemovals: yes(true)}, reset: true, removal: true},
		"proposed":       {p: Policy{Islets: one(Islet{Resets: yes(false), Removals: yes(false)})}, reset: true, removal: true},
		"reset":          {p: Policy{Islets: one(Islet{Resets: yes(true)})}, removal: true},
		"removal":        {p: Policy{Islets: one(Islet{Removals: yes(true)})}, reset: true},
		"policy imposed": {p: Policy{Imposed: true, Islets: one(Islet{Resets: yes(false), Removals: yes(false)})}},
	} {
		if c.p.ResetForbiddenByFile(work, both) != c.reset || c.p.RemovalForbiddenByFile(work, both) != c.removal {
			t.Errorf("%s: reset %v, removal %v", name, !c.reset, !c.removal)
		}
		if n := c.p.WithoutLifts(); !n.ResetForbiddenByFile(work, both) || !n.RemovalForbiddenByFile(work, both) {
			t.Errorf("%s: imported with a lift", name)
		}
		if c.p.ResetForbiddenByFile(work, isletfile.Limits{}) || c.p.RemovalForbiddenByFile(work, isletfile.Limits{}) {
			t.Errorf("%s: forbidden by a file which does not", name)
		}
	}
	no := &Setting[Permission]{Imposed: true}
	p := Policy{Islets: one(Islet{Resets: yes(true), Removals: no, Copies: yes(true)})}
	n := p.WithoutLifts()
	if i := n.Islets["travail"]; i.Removals != no || i.Copies == nil || i.Resets != nil || p.Islets["travail"].Resets == nil {
		t.Fatalf("imported: %+v, from %+v", i, p.Islets["travail"])
	}
}

// The automatic backups of an instance come over those of the computer,
// imposed or proposed; the person's choice over what is only proposed.
func TestIsletAutomaticBackups(t *testing.T) {
	ten := AutomaticBackups{Enabled: true, Keep: 10}
	mine := AutomaticBackups{Enabled: false, Keep: 5}
	// The instance imposes how many it keeps only: whether it saves stays
	// the person's.
	p := Policy{AutomaticBackups: &Setting[bool]{Value: true}, AutomaticBackupsKept: &Setting[int]{Value: 10}, Islets: map[string]Islet{"travail": {Image: "osixia/debian", AutomaticBackupsKept: &Setting[int]{Value: 2, Imposed: true}}}}
	if b, imposed := p.AutomaticBackupsOf(p.IsletOf(work), mine, true); b != (AutomaticBackups{Enabled: false, Keep: 2}) || imposed != (BackupsImposed{Keep: true}) {
		t.Fatalf("instance imposed: %+v %v", b, imposed)
	}
	if b, imposed := p.AutomaticBackupsOf(p.IsletOf(Named{}), mine, false); b != ten || imposed != (BackupsImposed{}) {
		t.Fatalf("computer proposed: %+v %v", b, imposed)
	}
	if b, _ := p.AutomaticBackupsOf(p.IsletOf(Named{}), mine, true); b != mine {
		t.Fatalf("the person's choice: %+v", b)
	}
	if b, _ := (Policy{}).AutomaticBackupsOf(Islet{}, mine, false); b != DefaultAutomaticBackups {
		t.Fatalf("default: %+v", b)
	}
	if _, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","automaticBackupsKept":{"value":0}}}}`)); err == nil {
		t.Fatal("no backup kept accepted")
	}
}

// Islets and catalogs added or removed: refused only when imposed off, never
// given back by a person.
func TestIsletChanges(t *testing.T) {
	off := &Setting[Permission]{Value: false, Imposed: true}
	if (Policy{}).IsletChangesRefused() || (Policy{IsletChanges: &Setting[Permission]{}}).IsletChangesRefused() || !(Policy{IsletChanges: off}).IsletChangesRefused() {
		t.Fatal("refused")
	}
}

// An islet follows the tag of its image the policy names, the latest
// without; that of the computer, which the person cannot change.
func TestIsletTag(t *testing.T) {
	for tag, ok := range map[string]bool{"stable": true, "2026.11": true, "Stable": false, "a b": false} {
		if err := (Policy{Islets: map[string]Islet{"travail": {Image: "osixia/debian", Tag: tag}}}).validateIslets(); (err == nil) != ok {
			t.Errorf("tag %q: %v", tag, err)
		}
	}
	if (Policy{Islets: map[string]Islet{"internet": {Tag: "stable"}}}).validateIslets() == nil {
		t.Fatal("a tag without an image")
	}
	// The tag the person chose, carried by an export with the image of
	// the islet: a tag of a catalog, never latest.
	print := strings.Repeat("a", 64)
	for tag, ok := range map[string]bool{"13": true, "latest": false, "../13": false, "Stable": false} {
		if err := (Policy{Islets: map[string]Islet{"travail": {Image: "osixia/debian", InitialImage: print, InitialTag: tag}}}).validateIslets(); (err == nil) != ok {
			t.Errorf("initial tag %q: %v", tag, err)
		}
	}
	if (Policy{Islets: map[string]Islet{"travail": {Image: "osixia/debian", InitialTag: "13"}}}).validateIslets() == nil ||
		(Policy{Islets: map[string]Islet{"travail": {InitialImage: print, InitialTag: "13"}}}).validateIslets() == nil {
		t.Fatal("an initial tag without its image")
	}
	p, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","tag":"stable"}}}`))
	if err != nil || p.TagOf(work) != "stable" || (Policy{}).TagOf(work) != "latest" {
		t.Fatalf("read: %v %q", err, p.TagOf(work))
	}
}

// An islet may receive only files made safe (ARCHITECTURE.md 11.7, « Rendre
// sûr »): in the share of its entry, for files only, which hardening keeps.
func TestIsletMakeSafe(t *testing.T) {
	p, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","fileSending":{"value":{"send":true,"receive":true,"makeSafe":true},"imposed":true}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := p.IsletOf(Named{Key: "travail", Image: "osixia/debian"}).FileSending; s == nil || !s.Value.MakeSafe {
		t.Fatalf("read %+v", s)
	}
	if _, err := Parse([]byte(`{"islets":{"travail":{"image":"osixia/debian","clipboardSending":{"value":{"send":true,"receive":true,"makeSafe":true}}}}}`)); err == nil {
		t.Fatal("copied text made safe accepted")
	}
	// Chosen at each send, it is imposed, by its setting or by the whole
	// policy, or not given: only proposed, it would do nothing.
	const share = `"islets":{"travail":{"image":"osixia/debian","fileSending":{"value":{"send":true,"receive":true,"makeSafe":true}}}}`
	if _, err := Parse([]byte(`{` + share + `}`)); err == nil || !strings.Contains(err.Error(), "makeSafe") {
		t.Fatalf("conversion only proposed: %v", err)
	}
	if p, err := Parse([]byte(`{"imposed":true,` + share + `}`)); err != nil || !p.Normalized().Islets["travail"].FileSending.Imposed {
		t.Fatalf("imposed with the whole policy: %v", err)
	}
	if !(IsletSending{MakeSafe: true}).Harden(IsletSending{}).MakeSafe || (IsletSending{}).Within(IsletSending{MakeSafe: true}) {
		t.Fatal("hardening drops the conversion")
	}
	if h := (Sending{MakeSafe: []string{"a"}}).Harden(Sending{MakeSafe: []string{"b"}}); len(h.MakeSafe) != 2 {
		t.Fatalf("harden %v", h)
	}
	if (Sending{MakeSafe: []string{"a"}}).validateGiven(false) == nil || (Sending{MakeSafe: []string{"a"}}).validate(true) == nil {
		t.Fatal("conversion named for the whole computer, or for text")
	}
}
