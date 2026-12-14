package distribution

import (
	"encoding/hex"
	"net/url"
	"regexp"
	"testing"
)

var publisher = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Whoever builds Atoll again sees here a list that would not hold: keys of
// Ed25519 or none yet, HTTPS addresses or none, publishers and addresses
// once each, the publisher of development apart.
func TestDistribution(t *testing.T) {
	key := func(k string) bool { b, err := hex.DecodeString(k); return err == nil && len(b) == 32 }
	publishers, addresses := map[string]bool{Development.Publisher: true}, map[string]bool{}
	for _, c := range Catalogs {
		u, err := url.Parse(c.URL)
		if c.Name == "" || !publisher.MatchString(c.Publisher) || err != nil || c.URL != "" && (u.Scheme != "https" || u.Port() != "") || c.Key != "" && !key(c.Key) {
			t.Errorf("catalog %+v", c)
		}
		if publishers[c.Publisher] || c.URL != "" && addresses[c.URL] {
			t.Errorf("twice: %+v", c)
		}
		publishers[c.Publisher], addresses[c.URL] = true, true
	}
	if Development.URL != "" || Development.Key != "" || !publisher.MatchString(Development.Publisher) {
		t.Errorf("development %+v", Development)
	}
	for _, k := range RevokedKeys {
		if !key(k) {
			t.Errorf("revoked key %q", k)
		}
	}
}

// Without a key, a publisher is left out; that of development comes only
// with the key of the build.
func TestTrusted(t *testing.T) {
	saved, savedKey := Catalogs, developmentKey
	defer func() { Catalogs, developmentKey = saved, savedKey }()
	k := hex.EncodeToString(make([]byte, 32))
	Catalogs = []Catalog{{Name: "A", Publisher: "a", Key: k}, {Name: "B", Publisher: "b"}}
	developmentKey = ""
	if got := Trusted(); len(got) != 1 || got[0].Publisher != "a" {
		t.Fatalf("without development: %+v", got)
	}
	developmentKey = k
	if got := Trusted(); len(got) != 2 || got[1].Publisher != Development.Publisher || got[1].Key != k || got[1].URL != "" {
		t.Fatalf("with development: %+v", got)
	}
}
