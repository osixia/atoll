package desktop

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// secretAgent keeps the policy as osixia-atoll-agent does: shown
// without the passwords, kept when sent back without them.
type secretAgent struct {
	kept policy.Policy
	// authority is the certificate on the key.
	authority string
}

func (s *secretAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	if r.Action == agentv1.Action_ACTION_SET_POLICY {
		p, err := policy.ParseKeeping(r.Policy, s.kept)
		if err != nil {
			return &agentv1.Response{Error: err.Error()}, nil
		}
		s.kept = p
	}
	if r.Action == agentv1.Action_ACTION_USB_AUTHORITY {
		return &agentv1.Response{UsbAuthority: s.authority}, nil
	}
	data, _ := json.Marshal(s.kept.WithoutSecrets())
	return &agentv1.Response{Policy: data, Computer: []byte(`{}`), Organization: []byte(`{}`)}, nil
}

// The administrator changes the Wi-Fi of the policy, proposed then imposed; the
// page never holds its password, which stays through a change of another
// rule. Taking it out of the policy is osixia-atoll-agent's (ACTION_RELEASE_NETWORK).
func TestOrgWiFis(t *testing.T) {
	agent := &secretAgent{}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	key, err := api.SetOrgWiFi("", OrgWiFiInput{SSID: " Bureau 2e étage ", Security: policy.WiFiPersonal, Password: "le mot de passe"})
	if err != nil || key != "bureau-2e-etage" {
		t.Fatalf("added %q: %v", key, err)
	}
	if again, err := api.SetOrgWiFi("", OrgWiFiInput{SSID: "Bureau 2e étage!", Security: policy.WiFiOpen}); err != nil || again != "bureau-2e-etage-2" {
		t.Fatalf("second key %q: %v", again, err)
	}
	if err := api.SetPolicyRule("otherWifi", false); err != nil {
		t.Fatal(err)
	}
	if agent.kept.WiFiNetworks[key].Value.Password != "le mot de passe" || !agent.kept.NetworkKindsNow().OnlyOrgWiFi {
		t.Fatalf("password lost by another rule: %+v", agent.kept)
	}
	view := a.orgNetworks()
	if len(view.WiFis) != 2 || view.WiFis[0].Imposed || view.WiFis[0].SSID != "Bureau 2e étage" || !a.policyImposed().OnlyOrgWiFi {
		t.Fatalf("view: %+v", view)
	}
	if data, _ := json.Marshal(a.snapshot()); strings.Contains(string(data), "le mot de passe") {
		t.Fatal("password in the state of the page")
	}
	// Changed without a new password: the one kept stays.
	if _, err := api.SetOrgWiFi(key, OrgWiFiInput{Imposed: true, SSID: "Bureau 2e étage", Security: policy.WiFiPersonal}); err != nil {
		t.Fatal(err)
	}
	if !agent.kept.WiFiNetworks[key].Imposed || agent.kept.WiFiNetworks[key].Value.Password != "le mot de passe" {
		t.Fatalf("changed: %+v", agent.kept.WiFiNetworks[key])
	}
	if _, err := api.SetOrgWiFi("inconnu", OrgWiFiInput{SSID: "X", Security: policy.WiFiOpen}); err == nil {
		t.Fatal("unknown key changed")
	}
	if err := api.SetCableAccount(&CableAccountInput{ServerInput: ServerInput{Method: policy.MethodPEAP, Domain: "radius.exemple.fr"}}); err != nil {
		t.Fatal(err)
	}
	if c := a.orgNetworks().Cable; c == nil || c.Domain != "radius.exemple.fr" {
		t.Fatalf("cable: %+v", c)
	}
	if err := api.SetCableAccount(nil); err != nil || a.orgNetworks().Cable != nil {
		t.Fatalf("cable removed: %v", err)
	}
}

// The private authority of a server is read on a key, kept through another
// change, and taken away only when asked; never without one when asked for.
func TestOrgAuthority(t *testing.T) {
	agent := &secretAgent{authority: policy.AuthorityPEM(authoritytest.Root(t, time.Now(), nil))}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	server := ServerInput{Method: policy.MethodPEAP, Domain: "radius.example.org", OwnAuthority: true}
	set := func(s ServerInput) error {
		if err := api.SetCableAccount(&CableAccountInput{ServerInput: s}); err != nil {
			return err
		}
		key := ""
		for k := range agent.kept.WiFiNetworks {
			key = k
		}
		_, err := api.SetOrgWiFi(key, OrgWiFiInput{SSID: "Bureau", Security: policy.WiFiEnterprise, ServerInput: s})
		return err
	}
	if set(server) == nil || agent.kept.CableAccount != nil {
		t.Fatal("private authority without its certificate accepted")
	}
	chosen := server
	chosen.Certificate = &USBFile{BusID: "1-1", Path: "racine.pem"}
	kept := server
	kept.Domain = "autre.example.org"
	usual := server
	usual.OwnAuthority = false
	for _, step := range []struct {
		in   ServerInput
		want string
	}{{chosen, agent.authority}, {kept, agent.authority}, {usual, ""}} {
		if err := set(step.in); err != nil {
			t.Fatal(err)
		}
		if c, w := agent.kept.CableAccount.Value, agent.kept.WiFiNetworks["bureau"].Value.Enterprise; c.CA != step.want || w == nil || w.CA != step.want {
			t.Fatalf("%+v: %+v %+v", step.in, c, w)
		}
		if v := a.orgNetworks(); (v.Cable.Authority != nil) != (step.want != "") || (v.WiFis[0].Authority != nil) != (step.want != "") {
			t.Fatalf("view: %+v", v)
		}
	}
}
