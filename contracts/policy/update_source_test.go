package policy

import (
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

func TestUpdateSource(t *testing.T) {
	now := time.Now()
	root := AuthorityPEM(authoritytest.Root(t, now, func(c *x509.Certificate) { c.NotAfter = now.AddDate(25, 0, 0) }))
	good := UpdateSource{URL: "https://miroir.example.org/atoll", Authority: root}
	for _, address := range []string{good.URL, "https://miroir.example.org", "https://miroir.example.org/atoll/"} {
		if err := (UpdateSource{URL: address, Authority: root}).Validate(); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{"", "miroir.example.org", "http://miroir.example.org", "https://miroir", "https://192.0.2.1/atoll", "https://[2001:db8::1]/", "https://1.0x7f", "https://Miroir.example.org", "https://miroir.example.org:443/", "https://miroir.example.org:8443/",
		"https://lucie@miroir.example.org", "https://miroir.example.org/?a", "https://miroir.example.org/#a", "https://miroir.example.org/a/../b", "https://miroir.example.org/%2e", "https://miroir.example.org/\n"} {
		if (UpdateSource{URL: address, Authority: root}).Validate() == nil {
			t.Errorf("%q accepted", address)
		}
	}
	leaf := AuthorityPEM(authoritytest.Root(t, now, func(c *x509.Certificate) { c.IsCA = false; c.KeyUsage = x509.KeyUsageDigitalSignature }))
	for name, authority := range map[string]string{"none": "", "text": "certificat", "two": root + root, "not a root": leaf} {
		if (UpdateSource{URL: good.URL, Authority: authority}).Validate() == nil {
			t.Errorf("authority accepted: %s", name)
		}
	}
	for _, doc := range []string{`{"updateSource":{}}`, `{"updateSource":{"value":{"url":"https://miroir.example.org"}}}`, `{"updateSource":{"value":{"url":"https://miroir.example.org","key":"x"}}}`} {
		if _, err := ParseComputer([]byte(doc)); err == nil {
			t.Errorf("%s accepted", doc)
		}
	}
	if good.Host() != "miroir.example.org" || (UpdateSource{}).Host() != "" {
		t.Fatal(good.Host())
	}
}

// Only the MDM gives the source, locked for everyone: refused from the
// administrator, left out of an import, and counting for nothing in a local
// document.
func TestUpdateSourceByMDMAlone(t *testing.T) {
	source := UpdateSource{URL: "https://miroir.example.org", Authority: AuthorityPEM(authoritytest.Root(t, time.Now(), nil))}
	data, err := json.Marshal(Computer{UpdateSource: &Setting[UpdateSource]{Value: source, Imposed: true}})
	if err != nil {
		t.Fatal(err)
	}
	local, err := ParseComputer(data)
	if err != nil {
		t.Fatal(err)
	}
	forged := local
	forged.Locked = map[string]Lock{"updateSource": LockAll}
	none := UpdateSource{}
	if ResolveComputer(local, nil).SystemSource() != none || ResolveComputer(forged, nil).SystemSource() != none || ResolveComputer(forged, &MDMLayer[Computer]{}).SystemSource() != none {
		t.Fatal("given by a local document")
	}
	for _, m := range []*MDMLayer[Computer]{nil, {}} {
		if _, err := LocalizeComputer(Computer{}, local, m, Administer); err != ErrSourceOnlyByMDM {
			t.Fatalf("written by the administrator: %v", err)
		}
		if next, err := LocalizeComputer(Computer{}, local, m, Import); err != nil || next.UpdateSource != nil {
			t.Fatalf("imported: %v %v", next.UpdateSource, err)
		}
	}
	m := &MDMLayer[Computer]{Document: Computer{UpdateSource: &Setting[UpdateSource]{Value: source}}, Locks: map[string]Lock{"updateSource": LockAll}}
	now := ResolveComputer(Computer{}, m)
	if now.SystemSource() != source {
		t.Fatal("not given by the MDM")
	}
	if next, err := LocalizeComputer(Computer{}, now, m, Administer); err != nil || next.UpdateSource != nil {
		t.Fatalf("written back unchanged: %v %v", next.UpdateSource, err)
	}
	removed := now
	removed.UpdateSource = nil
	if _, err := LocalizeComputer(Computer{}, removed, m, Administer); err == nil {
		t.Fatal("removed by the administrator")
	}
}
