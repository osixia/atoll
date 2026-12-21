package main

import (
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// NetworkManager gets the connections without their secrets, which it asks
// of its agent.
func TestSettingsWithoutSecrets(t *testing.T) {
	personal := settings(&netvmv1.Connection{Id: "a1b2c3d4e5f6", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL}, keyMgmtWPA3, true, "")
	if s := personal["802-11-wireless-security"]; s["psk"].Value() != nil || s["psk-flags"].Value() != agentOwned {
		t.Fatalf("personal: %v", s)
	}
	enterprise := settings(&netvmv1.Connection{Id: "a1b2c3d4e5f6", Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE,
		Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "camille", Domain: "radius.example.org"}}, "", true, "")
	if s := enterprise["802-1x"]; s["password"].Value() != nil || s["password-flags"].Value() != agentOwned || s["identity"].Value() != "camille" {
		t.Fatalf("enterprise: %v", s)
	}
	cable := wiredSettings(&netvmv1.Wired{Mac: "aa:bb:cc:dd:ee:01", Secret: make([]byte, 16),
		Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Identity: "camille", Domain: "radius.example.org"}}, "")
	if s := cable["802-1x"]; s["password"].Value() != nil || s["password-flags"].Value() != agentOwned || s["identity"].Value() != "camille" {
		t.Fatalf("cable: %v", s)
	}
}

// A request goes after the state, and waits for its answer; the port
// closed, it fails.
func TestAskForASecret(t *testing.T) {
	a := &secretAgent{m: newManager(nil)}
	if _, err := a.ask("a1b2c3d4e5f6", ""); err == nil {
		t.Fatal("asked without a port")
	}
	var sent []string
	a.attach(func(msg *netvmv1.VmMessage) error {
		r := msg.GetSecretRequest()
		sent = append(sent, "request "+r.Connection+r.Ethernet)
		go a.answer(&netvmv1.Secret{Request: r.Id, Password: "correct horse"})
		return nil
	}, func() error { sent = append(sent, "status"); return nil })
	s, err := a.ask("a1b2c3d4e5f6", "")
	if err != nil || s.Password != "correct horse" || len(sent) != 2 || sent[0] != "status" || sent[1] != "request a1b2c3d4e5f6" {
		t.Fatalf("%v %v %q", s, err, sent)
	}
	sent = nil
	if s, err := a.ask("", "aa:bb:cc:dd:ee:01"); err != nil || len(sent) != 2 || sent[1] != "request aa:bb:cc:dd:ee:01" || s == nil {
		t.Fatalf("the account of a card: %v %v %q", s, err, sent)
	}
	a.attach(func(*netvmv1.VmMessage) error { go a.detach(); return nil }, func() error { return nil })
	if _, err := a.ask("a1b2c3d4e5f6", ""); err == nil {
		t.Fatal("answered by a closed port")
	}
}
