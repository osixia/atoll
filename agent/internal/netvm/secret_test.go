package netvm

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func secretManager(t *testing.T) (*Manager, map[string]string) {
	t.Helper()
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	ids := map[string]string{}
	for _, n := range []*netvmv1.Connection{
		{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "correct horse"},
		{Ssid: []byte("Gare"), Security: netvmv1.Security_SECURITY_OPEN},
		{Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Enterprise: &netvmv1.Enterprise{
			Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "camille", Password: "secret", Domain: "radius.example.org"}},
		{Ssid: []byte("Cachée"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "hidden horse", Hidden: true},
		{Ssid: []byte("Ailleurs"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "elsewhere"},
	} {
		id, err := m.Save(n, false)
		if err != nil {
			t.Fatal(err)
		}
		ids[string(n.Ssid)] = id
	}
	return m, ids
}

// The VM receives the connections without their secrets, each with a mark
// that changes with its secret.
func TestSentWithoutSecrets(t *testing.T) {
	m, _ := secretManager(t)
	sent := m.sent(m.config)
	if err := ValidateGiven(sent); err != nil {
		t.Fatal(err)
	}
	if ValidateConfig(sent) == nil {
		t.Fatal("a configuration without secrets taken for a whole one")
	}
	for _, n := range sent.Connections {
		if n.Password != "" || n.GetEnterprise().GetPassword() != "" {
			t.Fatalf("secret sent: %v", n)
		}
	}
	if n := byName(sent, "Bureau"); n.Enterprise.Identity != "camille" || n.Enterprise.Domain != "radius.example.org" {
		t.Fatalf("account: %v", n)
	}
	before := byName(sent, "Maison").Secret
	if !bytes.Equal(before, byName(m.sent(m.config), "Maison").Secret) {
		t.Fatal("mark not stable")
	}
	if _, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "battery staple"}, false); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, byName(m.sent(m.config), "Maison").Secret) {
		t.Fatal("mark unchanged with the secret")
	}
}

// The secret of a network goes to the VM only for a network saved, with a
// secret, that it says in range, hidden or being joined, within the budget.
func TestSecretGivenOnlyWhenJoining(t *testing.T) {
	m, ids := secretManager(t)
	now := time.Now()
	ask := func(id string) *netvmv1.Secret {
		return m.secret(&netvmv1.SecretRequest{Id: 7, Connection: id}, now)
	}
	if s := ask(ids["Maison"]); !s.Refused || s.Password != "" {
		t.Fatalf("out of range: %v", s)
	}
	m.mu.Lock()
	m.inRange = map[string]bool{"Maison": true, "Gare": true, "Bureau": true}
	m.mu.Unlock()
	given := m.sent(m.config)
	s := ask(ids["Maison"])
	if s.Refused || s.Request != 7 || s.Password != "correct horse" || !bytes.Equal(s.Mark, byName(given, "Maison").Secret) {
		t.Fatalf("in range: %v", s)
	}
	if err := ValidateSecret(s, byName(given, "Maison")); err != nil {
		t.Fatal(err)
	}
	if s := ask(ids["Bureau"]); s.Refused || s.AccountPassword != "secret" || s.Password != "" || ValidateSecret(s, byName(given, "Bureau")) != nil {
		t.Fatalf("enterprise: %v", s)
	}
	if s := ask(ids["Cachée"]); s.Refused || s.Password != "hidden horse" {
		t.Fatalf("hidden: %v", s)
	}
	if s := ask(ids["Gare"]); !s.Refused {
		t.Fatalf("open network: %v", s)
	}
	if s := ask("0123456789ab"); !s.Refused {
		t.Fatalf("unknown network: %v", s)
	}
	m.mu.Lock()
	m.joining = map[string]bool{ids["Ailleurs"]: true}
	m.mu.Unlock()
	if s := ask(ids["Ailleurs"]); s.Refused {
		t.Fatalf("being joined: %v", s)
	}
	// The budget is spent: a new secret waits, one already given does not.
	if _, err := m.Save(&netvmv1.Connection{Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "battery staple"}, false); err != nil {
		t.Fatal(err)
	}
	if s := ask(ids["Maison"]); !s.Refused {
		t.Fatalf("over budget: %v", s)
	}
	if s := ask(ids["Bureau"]); s.Refused {
		t.Fatalf("given again: %v", s)
	}
	now = now.Add(secretEvery)
	if s := ask(ids["Maison"]); s.Refused || s.Password != "battery staple" {
		t.Fatalf("after the wait: %v", s)
	}
	// A restart of the VM gives back no token.
	m.mu.Lock()
	m.secrets.started()
	m.mu.Unlock()
	if s := ask(ids["Bureau"]); !s.Refused {
		t.Fatalf("budget reset by a restart: %v", s)
	}
	// Wi-Fi forbidden, nothing.
	now = now.Add(time.Hour)
	m.ruled.Store(&Rules{ForbidWiFi: true})
	if s := ask(ids["Bureau"]); !s.Refused {
		t.Fatalf("Wi-Fi forbidden: %v", s)
	}
}

// The password of the organisation goes as the policy gives it; a network
// the rules keep from the VM gets nothing.
func TestSecretFollowsTheRules(t *testing.T) {
	m, ids := secretManager(t)
	m.mu.Lock()
	m.inRange = map[string]bool{"Maison": true}
	m.mu.Unlock()
	m.ruled.Store(&Rules{OnlyOrg: true})
	if s := m.secret(&netvmv1.SecretRequest{Id: 1, Connection: ids["Maison"]}, time.Now()); !s.Refused {
		t.Fatalf("network kept from the VM: %v", s)
	}
}

func TestValidateSecret(t *testing.T) {
	mark := bytes.Repeat([]byte{1}, MarkSize)
	personal := &netvmv1.Connection{Id: "a1b2c3d4e5f6", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_PERSONAL, Secret: mark}
	for name, s := range map[string]*netvmv1.Secret{
		"other mark":       {Mark: bytes.Repeat([]byte{2}, MarkSize), Password: "correct horse"},
		"short password":   {Mark: mark, Password: "short"},
		"account password": {Mark: mark, Password: "correct horse", AccountPassword: "x"},
		"refused with one": {Refused: true, Password: "correct horse"},
	} {
		if ValidateSecret(s, personal) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if ValidateSecret(&netvmv1.Secret{Refused: true}, personal) != nil || ValidateSecret(&netvmv1.Secret{Mark: mark, Password: "correct horse"}, personal) != nil {
		t.Fatal("valid secret refused")
	}
	if ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SecretRequest{SecretRequest: &netvmv1.SecretRequest{Id: 1, Connection: "../x"}}}) == nil {
		t.Fatal("invalid request accepted")
	}
}

// The password of the account of a cable goes to the VM as that of a Wi-Fi
// network: in the configuration, a mark only; asked, only for a card with
// an account, not turned off, that the VM says plugged, within the same
// budget, as the rules let it.
func TestWiredSecretGivenOnlyWhenPlugged(t *testing.T) {
	m, _ := secretManager(t)
	const mac = "00:00:5e:00:53:10"
	m.mu.Lock()
	m.config.Wired = []*netvmv1.Wired{{Mac: mac, Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Identity: "anne", Password: "secret", Domain: "radius.example.org"}},
		{Mac: "00:00:5e:00:53:11", Address: &netvmv1.Static{Address: "192.0.2.10/24"}}}
	m.mu.Unlock()
	given := m.sent(m.config)
	if err := ValidateGiven(given); err != nil {
		t.Fatal(err)
	}
	w := given.Wired[0]
	if w.Enterprise.Password != "" || len(w.Secret) != MarkSize || given.Wired[1].Secret != nil {
		t.Fatalf("account sent: %v", given.Wired)
	}
	m.mu.Lock()
	stored := proto.Clone(m.config.Wired[0]).(*netvmv1.Wired)
	m.mu.Unlock()
	if stored.Enterprise.Password != "secret" || stored.Secret != nil {
		t.Fatal("the stored account changed")
	}
	now := time.Now()
	ask := func(card string) *netvmv1.Secret {
		return m.secret(&netvmv1.SecretRequest{Id: 9, Ethernet: card}, now)
	}
	if s := ask(mac); !s.Refused {
		t.Fatalf("no cable: %v", s)
	}
	m.mu.Lock()
	m.plugged = map[string]bool{mac: true, "00:00:5e:00:53:11": true}
	m.mu.Unlock()
	s := ask(mac)
	if s.Refused || s.Request != 9 || s.AccountPassword != "secret" || s.Password != "" || ValidateWiredSecret(s, w) != nil {
		t.Fatalf("plugged: %v", s)
	}
	if s := ask("00:00:5e:00:53:11"); !s.Refused {
		t.Fatalf("a card without account: %v", s)
	}
	if ValidateWiredSecret(&netvmv1.Secret{Mark: w.Secret, AccountPassword: "secret", Password: "x"}, w) == nil ||
		ValidateWiredSecret(&netvmv1.Secret{Mark: make([]byte, MarkSize), AccountPassword: "secret"}, w) == nil ||
		ValidateWiredSecret(&netvmv1.Secret{Mark: w.Secret}, w) == nil {
		t.Fatal("a wrong answer for a card taken")
	}
	// Turned off by the person, kept off by the rules, or an account the
	// rules refuse: nothing.
	m.mu.Lock()
	m.config.EthernetDisabled = []string{mac}
	m.mu.Unlock()
	if s := ask(mac); !s.Refused {
		t.Fatalf("card off: %v", s)
	}
	m.mu.Lock()
	m.config.EthernetDisabled = nil
	m.mu.Unlock()
	m.ruled.Store(&Rules{ForbidCable: true})
	if s := ask(mac); !s.Refused {
		t.Fatalf("cable forbidden: %v", s)
	}
	m.ruled.Store(&Rules{Cable: &OrgCable{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Domain: "radius.example.org", Imposed: true}})
	if s := ask(mac); !s.Refused {
		t.Fatalf("an account the rules refuse: %v", s)
	}
	m.ruled.Store(&Rules{})
	// The same budget as Wi-Fi: spent, a new secret waits.
	m.mu.Lock()
	m.secrets.tokens = 0
	m.secrets.given = nil
	m.mu.Unlock()
	if s := ask(mac); !s.Refused {
		t.Fatalf("over budget: %v", s)
	}
	now = now.Add(secretEvery)
	if s := ask(mac); s.Refused {
		t.Fatalf("after the wait: %v", s)
	}
	if ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SecretRequest{SecretRequest: &netvmv1.SecretRequest{Id: 1, Ethernet: mac, Connection: "0123456789ab"}}}) == nil ||
		ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SecretRequest{SecretRequest: &netvmv1.SecretRequest{Id: 1, Ethernet: "AA:BB"}}}) == nil ||
		ValidateVM(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SecretRequest{SecretRequest: &netvmv1.SecretRequest{Id: 1, Ethernet: mac}}}) != nil {
		t.Fatal("secret request of a card")
	}
}

// A change of the rules, or a card kept off, gives the VM its configuration
// as at its start: marks, never secrets.
func TestRulesSendNoSecrets(t *testing.T) {
	m, _ := secretManager(t)
	host, vm := net.Pipe()
	defer host.Close()
	defer vm.Close()
	m.mu.Lock()
	m.config.Wired = []*netvmv1.Wired{{Mac: "00:00:5e:00:53:10", Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Identity: "anne", Password: "secret", Domain: "radius.example.org"}}}
	m.port = host
	m.status = &netvmv1.Status{Generation: m.config.Generation, Ethernet: []*netvmv1.Ethernet{{Mac: "00:00:5e:00:53:11", Carrier: true}}}
	m.mu.Unlock()
	got := make(chan *netvmv1.Config, 2)
	go func() {
		for range 2 {
			var msg netvmv1.HostMessage
			if frame.Read(vm, &msg, MaxFrame, nil) != nil {
				close(got)
				return
			}
			got <- msg.GetConfig()
		}
	}()
	if err := m.SetRules(context.Background(), Rules{ForbidOpen: true}); err != nil {
		t.Fatal(err)
	}
	m.ruled.Store(&Rules{ForbidCable: true})
	m.keepCardsOff()
	for range 2 {
		c := <-got
		if c == nil || ValidateGiven(c) != nil {
			t.Fatalf("configuration with secrets: %v", c)
		}
	}
}
