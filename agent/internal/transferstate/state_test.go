package transferstate

import (
	"bytes"
	"encoding/json"
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

func encode(t *testing.T, m proto.Message) []byte {
	t.Helper()
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func fixture(t *testing.T) State {
	return State{
		"wifi.pb":             encode(t, &netvmv1.Config{WifiEnabled: true, Connections: []*netvmv1.Connection{{Id: "wifi1", Ssid: []byte("Bureau"), Password: "islet-old"}, {Id: "wifi2", Ssid: []byte("Autre"), Password: "another-password"}, {Id: "open", Ssid: []byte("Public")}}}),
		"network-state.pb":    encode(t, &agentv1.StoredState{Version: 2, Vpns: []*agentv1.Vpn{{Id: "vpn1", Name: "Travail", PrivateKey: "islet-old", Place: "place1", Uses: []*agentv1.Use{{Environment: "islet-old"}, {Environment: "unselected"}}}}, Places: []*agentv1.Place{{Id: "place1", Uses: []*agentv1.Use{{Environment: "islet-old"}}}}, NoNetwork: []string{"islet-old", "unselected"}}),
		"device-rules.pb":     encode(t, &agentv1.DeviceRules{Islets: map[string]*agentv1.IsletDeviceRules{"islet-old": {UsbClosed: true}, "unselected": {}}}),
		"catalog-tokens.json": []byte(`{"https://catalogue.example.test":"private-token"}`),
	}
}
func TestSecretsAreNotCopiedByDefault(t *testing.T) {
	input := fixture(t)
	out, err := input.Filter(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := out.Secrets()
	if err != nil {
		t.Fatal(err)
	}
	if len(credentials) != 0 {
		t.Fatalf("unselected credentials: %v", credentials)
	}
	for _, raw := range out {
		for _, secret := range []string{"another-password", "islet-old", "private-token"} {
			if secret == "islet-old" {
				continue
			}
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("secret retained")
			}
		}
	}
	m, _ := Decode("wifi.pb", out["wifi.pb"])
	if len(m.(*netvmv1.Config).Connections) != 1 {
		t.Fatal("secured profile retained")
	}
	out, err = input.Filter(false, nil)
	if err != nil || len(out) != 0 {
		t.Fatal("unselected settings copied", err)
	}
}
func TestRemapDoesNotRewriteSecrets(t *testing.T) {
	input := fixture(t)
	selected := []string{"personal-wifi:wifi1", "vpn:vpn1", CatalogKey("https://catalogue.example.test")}
	filtered, err := input.Filter(true, selected)
	if err != nil {
		t.Fatal(err)
	}
	out, omitted, err := filtered.Remap(map[string]string{"islet-old": "islet-new"})
	if err != nil {
		t.Fatal(err)
	}
	if !omitted {
		t.Fatal("unselected islet did not report an omission")
	}
	if _, omitted, err := filtered.Remap(map[string]string{"islet-old": "islet-new", "unselected": "also-new"}); err != nil || omitted {
		t.Fatalf("complete remapping reported an omission: %v", err)
	}
	m, _ := Decode("network-state.pb", out["network-state.pb"])
	state := m.(*agentv1.StoredState)
	if state.Vpns[0].PrivateKey != "islet-old" || len(state.Vpns[0].Uses) != 1 || state.Vpns[0].Uses[0].Environment != "islet-new" {
		t.Fatal("credentials or references corrupted")
	}
	if len(state.NoNetwork) != 1 || state.NoNetwork[0] != "islet-new" {
		t.Fatal("network cut lost")
	}
	m, _ = Decode("wifi.pb", out["wifi.pb"])
	wifi := m.(*netvmv1.Config)
	if wifi.Connections[0].Password != "islet-old" {
		t.Fatal("password rewritten")
	}
	m, _ = Decode("device-rules.pb", out["device-rules.pb"])
	rules := m.(*agentv1.DeviceRules)
	if len(rules.Islets) != 1 || !rules.Islets["islet-new"].UsbClosed {
		t.Fatal("device references lost")
	}
	var tokens map[string]string
	if err := json.Unmarshal(out["catalog-tokens.json"], &tokens); err != nil || tokens["https://catalogue.example.test"] != "private-token" {
		t.Fatal("selected catalogue token lost")
	}
	labels, err := input.Secrets()
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range labels {
		if label == "private-token" || label == "another-password" {
			t.Fatal("label exposed credential")
		}
	}
}

// The rules of sends follow their islets, choices and files made safe
// included.
func TestRemapSending(t *testing.T) {
	kept := []string{"islet-old", "unselected"}
	raw, err := proto.Marshal(&agentv1.FileSending{NoSend: kept, NoReceive: kept, MakeSafe: kept, EnabledChosen: true, ChosenIslets: kept})
	if err != nil {
		t.Fatal(err)
	}
	out, omitted, err := State{"file-sending.pb": raw}.Remap(map[string]string{"islet-old": "islet-new"})
	if err != nil || !omitted {
		t.Fatal(omitted, err)
	}
	m, err := Decode("file-sending.pb", out["file-sending.pb"])
	if err != nil {
		t.Fatal(err)
	}
	moved := []string{"islet-new"}
	if !proto.Equal(m, &agentv1.FileSending{NoSend: moved, NoReceive: moved, MakeSafe: moved, EnabledChosen: true, ChosenIslets: moved}) {
		t.Fatalf("rules %v", m)
	}
}
func TestUnknownSettingsAndOversizedStateRefused(t *testing.T) {
	for _, s := range []State{{"seal.key": []byte("secret")}, {"wifi.pb": bytes.Repeat([]byte("a"), MaxBytes+1)}, {"wifi.pb": []byte{0xf8, 0x7f, 1}}} {
		if err := s.Validate(); err == nil {
			t.Fatal("invalid state accepted")
		}
	}
}

func TestDeselectingTunnelKeepsDirectNetworkBlocked(t *testing.T) {
	state := fixture(t)
	m, _ := Decode("network-state.pb", state["network-state.pb"])
	network := m.(*agentv1.StoredState)
	network.NoNetwork = nil
	network.ChosenDefaults = map[string]*agentv1.IsletNetworkDefaults{"islet-old": {NetworkAllowed: true}}
	network.TunnelsOnly = []string{"islet-old"}
	state["network-state.pb"] = encode(t, network)
	filtered, err := state.Filter(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	m, _ = Decode("network-state.pb", filtered["network-state.pb"])
	restored := m.(*agentv1.StoredState)
	if len(restored.NoNetwork) != 1 || restored.NoNetwork[0] != "islet-old" || restored.ChosenDefaults["islet-old"].GetNetworkAllowed() {
		t.Fatal("deselecting credential opened direct network")
	}
}

func TestNetworkChoicesFollowPersonalSettings(t *testing.T) {
	input := fixture(t)
	const name = "network-state.pb"
	m, _ := Decode(name, input[name])
	m.(*agentv1.StoredState).ChosenDefaults = map[string]*agentv1.IsletNetworkDefaults{
		"islet-old":  {CaptureDenied: true, LocalDenied: true},
		"unselected": {WifiAllowed: true},
	}
	input[name] = encode(t, m)
	for _, settings := range []bool{false, true} {
		out, err := input.Filter(settings, []string{"vpn:vpn1"})
		if err != nil {
			t.Fatal(err)
		}
		out, _, err = out.Remap(map[string]string{"islet-old": "islet-new"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(name, out[name])
		if err != nil {
			t.Fatal(err)
		}
		d := got.(*agentv1.StoredState).ChosenDefaults
		if settings && (len(d) != 1 || !d["islet-new"].GetCaptureDenied() || !d["islet-new"].GetLocalDenied()) || !settings && len(d) != 0 {
			t.Fatalf("settings=%v: %v", settings, d)
		}
	}
}

func TestCopiedNetworkIdentifiersAreNewStableAndScoped(t *testing.T) {
	source := fixture(t)
	first, err := source.ReidentifyNetworks("new-person")
	if err != nil {
		t.Fatal(err)
	}
	retry, err := source.ReidentifyNetworks("new-person")
	if err != nil {
		t.Fatal(err)
	}
	other, err := source.ReidentifyNetworks("other-person")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first["network-state.pb"], retry["network-state.pb"]) || bytes.Equal(first["network-state.pb"], other["network-state.pb"]) {
		t.Fatal("profile identities are not stable and scoped")
	}
	m, _ := Decode("network-state.pb", first["network-state.pb"])
	network := m.(*agentv1.StoredState)
	if network.Vpns[0].Id == "vpn1" || len(network.Vpns[0].Id) != 12 || network.Vpns[0].Place != network.Places[0].Id {
		t.Fatal("copied identifiers or links invalid")
	}
	if network.Vpns[0].PrivateKey != "islet-old" || network.Vpns[0].Uses[0].Environment != "islet-old" {
		t.Fatal("network identity change modified credentials or islet references")
	}
}

// The token of a private catalog the policy gives goes with the space of
// the person, chosen one by one, apart from those she keeps; read strictly.
func TestGivenCatalogTokens(t *testing.T) {
	const given = "https://prive.example.test/catalog.json"
	input := fixture(t)
	input[GivenCatalogTokens] = []byte(`{"` + given + `":"deploy:given-token"}`)
	secrets, err := input.Secrets()
	if err != nil || secrets[GivenCatalogKey(given)] == "" || secrets[CatalogKey(given)] != "" {
		t.Fatalf("secrets: %v %v", secrets, err)
	}
	out, err := input.Filter(true, nil)
	if err != nil || out[GivenCatalogTokens] != nil {
		t.Fatalf("not chosen, kept: %v", err)
	}
	out, err = input.Filter(false, []string{GivenCatalogKey(given)})
	if err != nil || !bytes.Contains(out[GivenCatalogTokens], []byte("deploy:given-token")) || out["catalog-tokens.json"] != nil {
		t.Fatalf("chosen: %v %v", out, err)
	}
	if out, _, err := out.Remap(nil); err != nil || !bytes.Contains(out[GivenCatalogTokens], []byte("deploy:given-token")) {
		t.Fatalf("remapped: %v", err)
	}
	for _, bad := range []string{`{"` + given + `":"un jeton"}`, `{"` + given + `":"jetoné"}`, `{"http://prive.example.test/":"t"}`, `[]`} {
		if (State{GivenCatalogTokens: []byte(bad)}).Validate() == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestRemapSpeakerChoices(t *testing.T) {
	const file = "device-access.pb"
	in := State{file: encode(t, &agentv1.DeviceAccess{SpeakerRelay: true, IsletSpeakers: map[string]bool{"islet-00000001": false, "islet-00000002": true}})}
	out, omitted, err := in.Remap(map[string]string{"islet-00000001": "islet-00000003"})
	if err != nil || !omitted {
		t.Fatal("unselected islet", err)
	}
	got, err := Decode(file, out[file])
	if err != nil || !proto.Equal(got, &agentv1.DeviceAccess{IsletSpeakers: map[string]bool{"islet-00000003": false}}) {
		t.Fatal(got, err)
	}
}
