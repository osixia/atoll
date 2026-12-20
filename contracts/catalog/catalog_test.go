package catalog

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/isletfile"
)

func testCatalog() Catalog {
	sum := strings.Repeat("a", 64)
	return Catalog{Format: Format, Publisher: "osixia", Name: "Osixia", Generated: time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC),
		Items: []Item{
			{ID: "debian", Name: "Debian", Tags: []string{"13"}, Version: "2026.11", System: "linux", Architecture: "amd64", Size: 2 << 30, SHA256: sum, Disk: strings.Repeat("b", 64),
				Parts: []Part{{Size: 1 << 30, SHA256: sum, URLs: []string{"https://gitlab.osixia.net/api/v4/projects/1/packages/generic/islets/2026.11/debian-13.atoll.0", "https://atoll.opensource.osixia.net/islets/debian-13.atoll.0"}},
					{Size: 1 << 30, SHA256: sum, URLs: []string{"islets/debian-13.atoll.1"}}}},
			{ID: "perso", Name: "Perso", Version: "1", System: "linux", Architecture: "amd64", Size: 1 << 20, SHA256: sum,
				From:  &isletfile.Parent{Name: "Debian", Version: "2026.11", SHA256: strings.Repeat("b", 64), Capacity: 40 << 30},
				Parts: []Part{{Size: 1 << 20, SHA256: sum, URLs: []string{"perso.atoll"}}}},
		}}
}

func signed(t *testing.T, c Catalog) ([]byte, []byte, []isletfile.Key) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(nil)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw, Sign(raw, private), []isletfile.Key{{Publisher: "osixia", Public: public}}
}

// A catalog signed by the key of its publisher is read.
func TestParse(t *testing.T) {
	raw, sig, keys := signed(t, testCatalog())
	c, err := Parse(raw, sig, keys)
	if err != nil || len(c.Items) != 2 || c.Items[0].Parts[1].URLs[0] != "islets/debian-13.atoll.1" {
		t.Fatalf("%+v %v", c, err)
	}
}

// Unsigned, signed by another key, changed after signing, or signed for
// another publisher: refused.
func TestParseRefusesWhatIsNotSigned(t *testing.T) {
	raw, sig, keys := signed(t, testCatalog())
	if _, err := Parse(raw, nil, keys); !errors.Is(err, ErrUnsigned) {
		t.Errorf("unsigned: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := Parse(raw, sig, []isletfile.Key{{Publisher: "osixia", Public: other}}); !errors.Is(err, ErrUnsigned) {
		t.Errorf("unknown key: %v", err)
	}
	changed := append([]byte{}, raw...)
	changed[len(changed)-3] ^= 1
	if _, err := Parse(changed, sig, keys); !errors.Is(err, ErrBadSignature) {
		t.Errorf("changed: %v", err)
	}
	keys[0].Publisher = "quelqu-un"
	if _, err := Parse(raw, sig, keys); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another publisher: %v", err)
	}
}

// Each value is bounded: another scheme or a parent folder, parts that do
// not make the file, a base without the print of its disk, an unknown field.
func TestValidate(t *testing.T) {
	for name, change := range map[string]func(*Catalog){
		"http":             func(c *Catalog) { c.Items[1].Parts[0].URLs[0] = "http://example.org/perso.atoll" },
		"file scheme":      func(c *Catalog) { c.Items[1].Parts[0].URLs[0] = "file:///etc/shadow" },
		"parent folder":    func(c *Catalog) { c.Items[1].Parts[0].URLs[0] = "../perso.atoll" },
		"absolute path":    func(c *Catalog) { c.Items[1].Parts[0].URLs[0] = "/perso.atoll" },
		"credentials":      func(c *Catalog) { c.Items[1].Parts[0].URLs[0] = "https://u:p@example.org/x" },
		"parts":            func(c *Catalog) { c.Items[1].Size++ },
		"part too large":   func(c *Catalog) { c.Items[0].Parts[0].Size = MaxPart + 1 },
		"disk":             func(c *Catalog) { c.Items[0].Disk = "b" },
		"from":             func(c *Catalog) { c.Items[1].From.Capacity = 0 },
		"too many mirrors": func(c *Catalog) { c.Items[1].Parts[0].URLs = []string{"a", "b", "c", "d", "e"} },
		"twice":            func(c *Catalog) { c.Items[1].ID, c.Items[1].Version = c.Items[0].ID, c.Items[0].Version },
		"format":           func(c *Catalog) { c.Format = 2 },
	} {
		c := testCatalog()
		change(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	raw, _ := json.Marshal(testCatalog())
	raw = append(raw[:len(raw)-1], []byte(`,"extra":1}`)...)
	public, private, _ := ed25519.GenerateKey(nil)
	if _, err := Parse(raw, Sign(raw, private), []isletfile.Key{{Publisher: "osixia", Public: public}}); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestParseRefusesPublisherStorage(t *testing.T) {
	raw, _ := json.Marshal(testCatalog())
	public, private, _ := ed25519.GenerateKey(nil)
	for _, scope := range []string{"common", "personal"} {
		data := []byte(strings.Replace(string(raw), `"id":"debian"`, `"id":"debian","storage":"`+scope+`"`, 1))
		if _, err := Parse(data, Sign(data, private), []isletfile.Key{{Publisher: "osixia", Public: public}}); err == nil {
			t.Errorf("accepted publisher storage %q", scope)
		}
	}
}

// A candidate is read with the key the person gave, its publisher its own.
func TestParseCandidate(t *testing.T) {
	raw, sig, keys := signed(t, testCatalog())
	if c, err := ParseCandidate(raw, sig, keys[0].Public); err != nil || c.Publisher != "osixia" {
		t.Fatalf("%v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := ParseCandidate(raw, sig, other); err == nil {
		t.Fatal("another key accepted")
	}
}

// A tag names one version of an item; latest, the last, is never written.
func TestTags(t *testing.T) {
	c := testCatalog()
	second := c.Items[1]
	second.Version, second.Tags = "2", nil
	c.Items[1].Tags = []string{"stable"}
	c.Items = append(c.Items, second)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	perso := func(it Item) bool { return it.ID == "perso" }
	if i := c.Tagged("amd64", perso, "stable"); i != 1 {
		t.Fatalf("stable: %d", i)
	}
	if i := c.Tagged("amd64", perso, Latest); i != 2 {
		t.Fatalf("latest: %d", i)
	}
	if i := c.Tagged("amd64", perso, "test"); i != -1 {
		t.Fatalf("test: %d", i)
	}
	for _, tags := range [][]string{{"latest"}, {"Stable"}, {"a", "a"}, {""}} {
		bad := testCatalog()
		bad.Items[1].Tags = tags
		if err := bad.Validate(); err == nil {
			t.Fatalf("%q accepted", tags)
		}
	}
	c.Items[2].Tags = []string{"stable"}
	if err := c.Validate(); err == nil {
		t.Fatal("a tag on two versions")
	}
	c.Items[2].Tags, c.Items[2].Recipe = nil, "x"
	if err := c.Validate(); err == nil {
		t.Fatal("a recipe that is no print")
	}
}

// A publisher can reuse a version and tag across architectures; neither
// latest nor an explicit tag may select the other architecture.
func TestArchitectureVariants(t *testing.T) {
	c := testCatalog()
	arm := c.Items[0]
	arm.Architecture = "arm64"
	c.Items = append(c.Items, arm)
	raw, sig, keys := signed(t, c)
	if _, err := Parse(raw, sig, keys); err != nil {
		t.Fatal(err)
	}
	match := func(it Item) bool { return it.ID == "debian" }
	for _, tag := range []string{"13", Latest} {
		if got := c.Tagged("amd64", match, tag); got != 0 {
			t.Fatalf("amd64 %s: %d", tag, got)
		}
		if got := c.Tagged("arm64", match, tag); got != 2 {
			t.Fatalf("arm64 %s: %d", tag, got)
		}
	}
	for _, arch := range []string{"", "AMD64", "riscv64"} {
		bad := testCatalog()
		bad.Items[0].Architecture = arch
		raw, sig, keys := signed(t, bad)
		if _, err := Parse(raw, sig, keys); err == nil {
			t.Fatalf("architecture %q accepted", arch)
		}
	}
	c.Items = append(c.Items, arm)
	if err := c.Validate(); err == nil {
		t.Fatal("duplicate within one architecture accepted")
	}
}
