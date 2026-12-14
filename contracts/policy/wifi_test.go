package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

const orgWiFis = `{"wifiNetworks":{
	"bureau":{"value":{"ssid":"Bureau","security":"personal","password":"un mot de passe"},"imposed":true},
	"invites":{"value":{"ssid":"Invités","security":"open"}},
	"entreprise":{"value":{"ssid":"Entreprise","hidden":true,"security":"enterprise","enterprise":{"method":"peap","domain":"radius.exemple.fr"}}}},
	"cableAccount":{"value":{"method":"ttls","domain":"radius.exemple.fr"},"imposed":true}}`

// The Wi-Fi networks and the cable of the organisation: checked strictly,
// always imposed, even without imposed in the file,
// in the person's policy.
func TestOrgWiFis(t *testing.T) {
	p, err := Parse([]byte(orgWiFis))
	if err != nil {
		t.Fatal(err)
	}
	now := p.OrgWiFisNow()
	if len(now) != 3 || !now["bureau"].Imposed || !now["invites"].Imposed || now["entreprise"].Value.Enterprise.Domain != "radius.exemple.fr" {
		t.Fatalf("networks: %+v", now)
	}
	if c := p.CableAccountNow(); c == nil || !c.Imposed || c.Value.Method != MethodTTLS {
		t.Fatalf("cable: %+v", c)
	}
	for _, bad := range []string{
		`{"wifiNetworks":{"Bureau":{"value":{"ssid":"Bureau","security":"open"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"","security":"open"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"` + strings.Repeat("x", 33) + `","security":"open"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"a\nb","security":"open"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"open","password":"12345678"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"personal","password":"court"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"personal","password":"` + strings.Repeat("é", 32) + `"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"personal"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"wep","password":"12345678"}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"enterprise","enterprise":{"method":"tls","domain":"r.exemple.fr"}}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"enterprise","enterprise":{"method":"peap","domain":"radius"}}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"enterprise","password":"12345678","enterprise":{"method":"peap","domain":"r.exemple.fr"}}}}}`,
		`{"wifiNetworks":{"a":{"value":{"ssid":"A","security":"open"}},"b":{"value":{"ssid":"A","security":"open"}}}}`,
		`{"cableAccount":{"value":{"method":"peap","domain":"-r.exemple.fr"}}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if !ValidWiFiPassword(strings.Repeat("aB", 32)) || ValidWiFiPassword(strings.Repeat("g", 64)) {
		t.Fatal("64 hexadecimal digits")
	}
	// A box may take accents: written in UTF-8, as the network VM accepts.
	if !ValidWiFiPassword("accentué1") || ValidWiFiPassword("mot de pass\xe9") || ValidWiFiPassword("passe\tmot") {
		t.Fatal("accents in UTF-8 only, without control character")
	}
}

// The password never reaches the interface, and what it sends back without
// it keeps the one osixia-atoll-agent has, for the same network only.
func TestOrgWiFiSecrets(t *testing.T) {
	p, err := Parse([]byte(orgWiFis))
	if err != nil {
		t.Fatal(err)
	}
	shown := p.WithoutSecrets()
	if shown.WiFiNetworks["bureau"].Value.Password != "" || p.WiFiNetworks["bureau"].Value.Password == "" {
		t.Fatal("the password shown, or lost from the policy kept")
	}
	if _, err := Parse([]byte(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"personal"},"imposed":true}}}`)); err == nil {
		t.Fatal("a personal network without password")
	}
	back, err := ParseKeeping([]byte(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"personal"},"imposed":true}}}`), p)
	if err != nil || back.WiFiNetworks["bureau"].Value.Password != "un mot de passe" {
		t.Fatalf("kept: %v", err)
	}
	if _, err := ParseKeeping([]byte(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Autre","security":"personal"}}}}`), p); err == nil {
		t.Fatal("the password of one network given to another name")
	}
	if _, err := ParseKeeping([]byte(`{"wifiNetworks":{"autre":{"value":{"ssid":"Bureau","security":"personal"}}}}`), p); err == nil {
		t.Fatal("the password given to another key")
	}
	changed, err := ParseKeeping([]byte(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"personal","password":"nouveau mot"}}}}`), p)
	if err != nil || changed.WiFiNetworks["bureau"].Value.Password != "nouveau mot" {
		t.Fatalf("a new password: %v", err)
	}
}

// Only the Wi-Fi of the organisation: off without policy, hardened by the
// person, never given back.
func TestOnlyOrgWiFi(t *testing.T) {
	if (Policy{}).NetworkKindsNow().OnlyOrgWiFi {
		t.Fatal("without policy")
	}
	c, err := Parse([]byte(`{"networkKinds":{"value":{"openWifi":true,"weakWifi":true,"relayedCards":true,"onlyOrgWifi":true},"imposed":true}}`))
	if err != nil || !c.NetworkKindsNow().OnlyOrgWiFi {
		t.Fatalf("imposed: %v", err)
	}
}

// The policy osixia-atoll-agent shows reads back, checked, without the password.
func TestParseShown(t *testing.T) {
	p, err := Parse([]byte(orgWiFis))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(p.WithoutSecrets())
	if err != nil {
		t.Fatal(err)
	}
	shown, err := ParseShown(data)
	if err != nil || shown.WiFiNetworks["bureau"].Value.Password != "" || shown.WiFiNetworks["bureau"].Value.SSID != "Bureau" {
		t.Fatalf("shown: %v %+v", err, shown.WiFiNetworks)
	}
	if _, err := ParseShown([]byte(`{"wifiNetworks":{"a":{"value":{"ssid":"","security":"personal"}}}}`)); err == nil {
		t.Fatal("an invalid network shown")
	}
}
