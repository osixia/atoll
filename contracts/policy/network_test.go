package policy

import "testing"

// The kinds of networks: all without policy, only what is imposed counts,
// hardened by the person, never given back.
func TestNetworkKinds(t *testing.T) {
	all := NetworkKinds{OpenWiFi: true, WeakWiFi: true, RelayedCards: true}
	if (Policy{}).NetworkKindsNow() != all {
		t.Fatal("without policy, every kind")
	}
	proposed, err := Parse([]byte(`{"networkKinds":{"value":{"openWifi":false,"weakWifi":true,"relayedCards":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if proposed.NetworkKindsNow() != all {
		t.Fatal("a proposed kind forbids nothing")
	}
	computer, err := Parse([]byte(`{"networkKinds":{"value":{"openWifi":false,"weakWifi":true,"relayedCards":true},"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := computer.NetworkKindsNow(); got != (NetworkKinds{WeakWiFi: true, RelayedCards: true}) {
		t.Fatalf("imposed: %+v", got)
	}
}

// The captive portal test: that of Atoll without policy, a plain HTTP
// address and its answer, none when empty; in the person's policy.
func TestCaptivePortal(t *testing.T) {
	if got := (Policy{}).CaptivePortalNow(); got.URL != DefaultPortalURL || got.Answer != DefaultPortalAnswer {
		t.Fatalf("default %+v", got)
	}
	p, err := Parse([]byte(`{"captivePortal":{"url":"http://portail.atelier.example/ok","answer":"ok"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.CaptivePortalNow(); got.URL != "http://portail.atelier.example/ok" || got.Answer != "ok" {
		t.Fatalf("read %+v", got)
	}
	none, err := Parse([]byte(`{"captivePortal":{"url":""}}`))
	if err != nil || none.CaptivePortalNow() != (CaptivePortal{}) {
		t.Fatalf("no test: %+v %v", none.CaptivePortalNow(), err)
	}
	for name, bad := range map[string]string{
		"https":     `{"captivePortal":{"url":"https://a.example/","answer":"ok"}}`,
		"account":   `{"captivePortal":{"url":"http://u:p@a.example/","answer":"ok"}}`,
		"no answer": `{"captivePortal":{"url":"http://a.example/"}}`,
		"blank":     `{"captivePortal":{"url":"http://a.example/","answer":"  "}}`,
		"control":   `{"captivePortal":{"url":"http://a.example/","answer":"o\nk"}}`,
		"answer":    `{"captivePortal":{"url":"","answer":"ok"}}`,
		"no host":   `{"captivePortal":{"url":"http:///ok","answer":"ok"}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The Wi-Fi, the cables and the Bluetooth: allowed without policy or only
// proposed off, forbidden imposed off, hardened by the person; both radios
// off is the airplane mode imposed.
func TestRadios(t *testing.T) {
	if r := (Policy{}).RadiosNow(); !r.WiFi || !r.Cable || !r.Bluetooth || r.AirplaneImposed() {
		t.Fatalf("without policy: %+v", r)
	}
	proposed, err := Parse([]byte(`{"wifi":{"value":false},"cable":{"value":false}}`))
	if err != nil || !proposed.RadiosNow().WiFi || !proposed.RadiosNow().Cable {
		t.Fatalf("proposed: %+v %v", proposed.RadiosNow(), err)
	}
	computer, err := Parse([]byte(`{"wifi":{"value":false,"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := computer.RadiosNow(); r.WiFi || !r.Cable || r.AirplaneImposed() {
		t.Fatalf("Wi-Fi off: %+v", r)
	}
	if r := (Policy{Imposed: true, Cable: &Setting[Permission]{Value: false}}).RadiosNow(); r.Cable {
		t.Fatal("all imposed at once")
	}
}

// The pages of the captive portals: allowed but where imposed off; a person
// may forbid them, never give them back.
func TestPortalPages(t *testing.T) {
	if !(Policy{}).PortalPagesAllowed() || !(Policy{PortalPages: &Setting[Permission]{}}).PortalPagesAllowed() {
		t.Fatal("forbidden without being imposed")
	}
	computer, err := Parse([]byte(`{"portalPages":{"value":false,"imposed":true}}`))
	if err != nil || computer.PortalPagesAllowed() {
		t.Fatalf("imposed off: %v", err)
	}
	if (Policy{Imposed: true, PortalPages: &Setting[Permission]{}}).PortalPagesAllowed() {
		t.Fatal("all imposed at once")
	}
}
