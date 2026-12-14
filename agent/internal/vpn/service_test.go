package vpn

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

func testKey(value byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string([]byte{value}), 32)))
}
func testVPN() *agentv1.Vpn {
	return &agentv1.Vpn{Name: "Travail", PrivateKey: testKey(1), PeerKey: testKey(2), Addresses: []string{"10.9.0.2/32"}, Endpoint: "vpn.example.org:51820", AllowedIps: []string{"10.9.0.0/24"}, Dns: []string{"10.9.0.1"}, DnsDomains: []string{"example.org"}, Keepalive: 25}
}

type fakeDriver struct{ applies, retries int }

func (f *fakeDriver) Apply(_ context.Context, v []*agentv1.Vpn) error {
	f.applies++
	for _, x := range v {
		if x.Enabled || Required(x, "") {
			x.Link = "on"
		} else {
			x.Link = "off"
		}
	}
	return nil
}
func (f *fakeDriver) Refresh(context.Context, []*agentv1.Vpn) error { return nil }
func (f *fakeDriver) Block(context.Context) error                   { return nil }
func (f *fakeDriver) Source(string) string                          { return "" }
func (f *fakeDriver) SetLocal([]string)                             {}
func (f *fakeDriver) SetTunnelsOnly([]string)                       {}
func (f *fakeDriver) SetCut([]string)                               {}
func (f *fakeDriver) SetMedia([]string, []string)                   {}
func (f *fakeDriver) SetEnvironment(int, string)                    {}
func (f *fakeDriver) Retry()                                        { f.retries++ }
func (f *fakeDriver) Moved()                                        {}
func testService(t *testing.T, p Permissions) *Service {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", "ubuntu"}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	s.Rights = func() Permissions { return p }
	return s
}

func TestWriteOnlySecretsPersistAndReopen(t *testing.T) {
	s := testService(t, AllRights)
	response := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	if response.Error != "" || len(response.Vpns) != 1 {
		t.Fatalf("save: %v", response)
	}
	v := response.Vpns[0]
	if v.PrivateKey != "" || v.PresharedKey != "" || v.PublicKey == "" {
		t.Fatal("private material leaked or missing public key")
	}
	info, err := os.Stat(s.path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("state permissions: %v %v", info, err)
	}
	reopened, err := Open(s.path, s.environments, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.state.Vpns[0].PrivateKey != testKey(1) || reopened.Snapshot().Vpns[0].PrivateKey != "" {
		t.Fatal("secret persistence/redaction")
	}
	// Editing a public snapshot preserves the secret, without reading it.
	v.Name = "Nouveau nom"
	response = reopened.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v})
	if response.Error != "" || reopened.state.Vpns[0].PrivateKey != testKey(1) {
		t.Fatal(response.Error)
	}
}

func TestPermissionsEnforcedByAgent(t *testing.T) {
	s := testService(t, AllRights)
	r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	id := r.Vpns[0].Id
	s.Rights = func() Permissions { return Permissions{} }
	for _, request := range []*agentv1.Request{{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}, {Action: agentv1.Action_ACTION_DELETE, Id: id}, {Action: agentv1.Action_ACTION_SET_USES, Id: id}, {Action: agentv1.Action_ACTION_SET_ENABLED, Id: id, Enabled: true}, {Action: agentv1.Action_ACTION_RETRY}} {
		if s.Call(context.Background(), request).Error == "" {
			t.Fatalf("unauthorized action accepted: %v", request.Action)
		}
	}
	if len(s.state.Vpns) != 1 {
		t.Fatal("unauthorized mutation")
	}
}

func TestRequiredVPNCannotBeDisconnected(t *testing.T) {
	s := testService(t, AllRights)
	r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	id := r.Vpns[0].Id
	r = s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ENABLED, Id: id, Environment: "debian", Enabled: false}).Error == "" {
		t.Fatal("required VPN disconnected")
	}
	if r = s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "debian", Enabled: true}); r.Error != "" {
		t.Fatal(r.Error)
	}
	s.effective[0].Link = "failed"
	if address := routeOf(s, "debian", "public.org"); address != "" {
		t.Fatal("required DNS fell back")
	}
}

func TestConflictsRollbackAssignments(t *testing.T) {
	s := testService(t, AllRights)
	v := testVPN()
	a := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}).Vpns[0].Id
	v = proto.Clone(v).(*agentv1.Vpn)
	v.Name = "Autre"
	b := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}).Vpns[1].Id
	u := []*agentv1.Use{{Environment: "debian", Required: true}}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: a, Uses: u}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: b, Uses: u}); r.Error == "" {
		t.Fatal("overlapping routes accepted")
	}
	if len(s.state.Vpns[1].Uses) != 0 {
		t.Fatal("invalid assignment persisted")
	}
}

func TestOptionalDNSNeverFallsBackForPrivateNames(t *testing.T) {
	s := testService(t, AllRights)
	v := testVPN()
	v.Uses = []*agentv1.Use{{Environment: "debian", On: true}}
	v.Link = "off"
	s.effective = []*agentv1.Vpn{v}
	if ip := routeOf(s, "debian", "www.example.org"); ip != "" {
		t.Fatal("private name leaked without VPN")
	}
	v.Link = "on"
	if ip := routeOf(s, "debian", "www.example.org"); ip != "10.9.0.1" {
		t.Fatal("private DNS did not use VPN")
	}
}

func TestEveryAssignedVPNNeedsItsOwnDNS(t *testing.T) {
	a, b := testVPN(), testVPN()
	a.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	b.Uses = []*agentv1.Use{{Environment: "debian"}}
	b.AllowedIps = []string{"10.8.0.0/24"}
	b.Dns = nil
	if ValidateUses([]*agentv1.Vpn{a, b}, []string{"debian"}, []string{"debian"}) == nil {
		t.Fatal("another VPN's DNS hid a missing resolver")
	}
	// Beside the Internet, names go to the resolvers of the host.
	if err := ValidateUses([]*agentv1.Vpn{a, b}, []string{"debian"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownRejectsLateChangesAndDNS(t *testing.T) {
	s := testService(t, AllRights)
	if err := s.Shutdown(); err != nil {
		t.Fatal(err)
	}
	response := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	if response.Error == "" || len(s.state.Vpns) != 0 {
		t.Fatal("a late request reopened a stopped service")
	}
	if address := routeOf(s, "debian", "example.org"); address != "" {
		t.Fatal("stopped service still forwards DNS")
	}
}

func TestImportLeavesCommandsOutAndRefusesMultiplePeers(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1, example.org\n[Peer]\nPublicKey = " + testKey(2) + "\nEndpoint = vpn.example.org:51820\nAllowedIPs = 10.9.0.0/24\n"
	v, warning, err := ParseImport(text)
	if err != nil || warning != "" {
		t.Fatal(err, warning)
	}
	v.Name = "Import"
	if err := Validate(v); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{text + "[Peer]\nPublicKey = " + testKey(3), strings.Replace(text, "Endpoint = vpn.example.org:51820", "Endpoint = vpn.example.org:51820\nEndpoint = evil.example:123", 1), strings.Replace(text, "[Peer]", "Unknown = 1\n[Peer]", 1)} {
		if _, _, err := ParseImport(bad); err == nil {
			t.Fatal("unsafe import accepted")
		}
	}
	// Commands, settings osixia-atoll-agent decides and IPv6: left out, said.
	hooked := strings.Replace(text, "[Peer]", "PostUp = touch /tmp/pwned\nPostUp = iptables -A x\nPreDown = rm -rf /\nMTU = 1380\nTable = off\n[Peer]", 1)
	hooked = strings.Replace(hooked, "Address = 10.9.0.2/32", "Address = 10.9.0.2/32, fd00::2/128", 1)
	hooked = strings.Replace(hooked, "AllowedIPs = 10.9.0.0/24", "AllowedIPs = 10.9.0.0/24, ::/0", 1)
	hooked = strings.Replace(hooked, "DNS = 10.9.0.1", "DNS = fd00::1, 10.9.0.1", 1)
	v, warning, err = ParseImport(hooked)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warning, "PostUp, PreDown") || !strings.Contains(warning, "MTU, Table") || !strings.Contains(warning, "IPv6") {
		t.Fatalf("warning %q", warning)
	}
	if strings.Contains(v.String(), "pwned") || !slices.Equal(v.Addresses, []string{"10.9.0.2/32"}) || !slices.Equal(v.AllowedIps, []string{"10.9.0.0/24"}) || !slices.Equal(v.Dns, []string{"10.9.0.1"}) {
		t.Fatalf("import %v", v)
	}
}

// flakyDriver fails its refreshes as a command that lasts too long would,
// and its closing of the gate if told to.
type flakyDriver struct {
	fakeDriver
	refreshes, blocks int
	blockFails        bool
}

func (f *flakyDriver) Refresh(context.Context, []*agentv1.Vpn) error {
	f.refreshes++
	return errors.New("signal: killed")
}
func (f *flakyDriver) Block(context.Context) error {
	f.blocks++
	if f.blockFails {
		return errors.New("nft unavailable")
	}
	return nil
}

func TestRunSurvivesFailedCommands(t *testing.T) {
	refreshPeriod = 20 * time.Millisecond
	t.Cleanup(func() { refreshPeriod = 5 * time.Second })
	d := &flakyDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, d)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatalf("stopped: %v", err)
	}
	// The last refresh may end with the context, at the same tick: the
	// service then stops without closing, as Shutdown closes the gate.
	if d.refreshes < 2 || d.blocks != d.refreshes && d.blocks != d.refreshes-1 {
		t.Fatalf("%d refreshes, %d closings of the gate", d.refreshes, d.blocks)
	}

	// A gate that cannot be closed stops osixia-atoll-agent, for systemd to start it
	// again.
	d = &flakyDriver{blockFails: true}
	s, _ = Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, d)
	ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := s.Run(ctx); err == nil {
		t.Fatal("runs on with a gate it cannot close")
	}
}

// closingDriver counts the lists of connections that would close every
// environment.
type closingDriver struct {
	fakeDriver
	closings int
}

func (f *closingDriver) Apply(ctx context.Context, v []*agentv1.Vpn) error {
	if v == nil {
		f.closings++
	}
	return f.fakeDriver.Apply(ctx, v)
}

func TestNoConnectionLeavesEnvironmentsOpen(t *testing.T) {
	d := &closingDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, d)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: "debian", Enabled: true}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if d.closings != 0 {
		t.Fatalf("%d applies closed every environment without any connection", d.closings)
	}
}

func TestRequiredWithoutDNSAsksNoResolver(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", "ubuntu"}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	v := testVPN()
	v.Id, v.Dns, v.DnsDomains, v.Link = "010203040506", nil, nil, "on"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	s.effective = []*agentv1.Vpn{v}
	s.state.TunnelsOnly = []string{"debian"}
	if address := routeOf(s, "debian", "example.org"); address != "" {
		t.Fatalf("debian, which requires a tunnel without DNS, asks %s", address)
	}
}

func TestLocalNetworkSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpns.pb")
	s, err := Open(path, []string{"debian", "ubuntu"}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	set := func(env string, on bool) *agentv1.Response {
		return s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: env, Enabled: on})
	}
	if r := set("ubuntu", true); r.Error != "" || !slices.Equal(r.LocalNetwork, []string{"ubuntu"}) {
		t.Fatalf("%v", r)
	}
	if r := set("windows", true); r.Error == "" {
		t.Fatal("an unknown environment reaches the local network")
	}
	reopened, err := Open(path, []string{"debian", "ubuntu"}, &fakeDriver{})
	if err != nil || !slices.Equal(reopened.Snapshot().LocalNetwork, []string{"ubuntu"}) {
		t.Fatalf("not kept: %v", err)
	}
	if r := set("ubuntu", false); r.Error != "" || len(r.LocalNetwork) != 0 {
		t.Fatalf("%v", r)
	}
	locked, _ := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, &fakeDriver{})
	locked.Rights = func() Permissions { return Permissions{Manage: true, Connect: true} }
	if r := locked.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: "debian", Enabled: true}); r.Error == "" {
		t.Fatal("the local network is set although the organisation fixed the assignments")
	}
}

// The computer uses the tunnels as an environment only behind the firewall
// VM; otherwise its uses are kept, unused, for when it goes behind again.
func TestHostEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpns.pb")
	s, err := Open(path, []string{"debian", HostEnvironment}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	id := r.Vpns[0].Id
	// A network of the person: the computer does not use it.
	host := []*agentv1.Use{{Environment: HostEnvironment, Required: true}}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: host}); r.Error == "" {
		t.Fatal("the computer on a network of the person")
	}
	// One of the policy: it does.
	s.mu.Lock()
	s.state.Vpns[0].Policy = "bureau"
	s.mu.Unlock()
	r = s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: host})
	if r.Error != "" || !r.HostNetwork || r.EnvironmentTaps[HostEnvironment] != "" {
		t.Fatalf("%v %v %v", r.Error, r.HostNetwork, r.EnvironmentTaps)
	}
	if s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: HostEnvironment, Enabled: true}).Error == "" {
		t.Error("the computer reaches the local network")
	}
	if !s.runs(HostEnvironment) {
		t.Error("the computer behind the firewall VM does not run its tunnels")
	}
	// The network back to the computer: its uses stay, unused.
	if err := s.Reconfigure(context.Background(), func(context.Context) error { s.HostBehind = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if r := s.Snapshot(); len(r.Vpns[0].Uses) != 1 || r.HostNetwork || s.runs(HostEnvironment) {
		t.Fatalf("computer out: uses %v, host network %v", r.Vpns[0].Uses, r.HostNetwork)
	}
	// Nor lost at a start without the network VM.
	s, err = Open(path, []string{"debian", HostEnvironment}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	if r := s.Snapshot(); len(r.Vpns[0].Uses) != 1 || r.HostNetwork {
		t.Fatalf("after a start: uses %v, host network %v", r.Vpns[0].Uses, r.HostNetwork)
	}
}

// A connection through a tunnel needs its private key: none is made on this
// computer. For the office only, without tunnel, none is needed.
func TestPrivateKeyRequired(t *testing.T) {
	v := testVPN()
	v.PrivateKey = ""
	if err := prepareKeys(v); err == nil || v.PrivateKey != "" {
		t.Fatalf("connection without private key accepted: %v, %q", err, v.PrivateKey)
	}
	v.Reach = agentv1.Reach_REACH_OFFICE_ONLY
	if err := prepareKeys(v); err != nil || v.PublicKey != "" {
		t.Fatalf("office connection refused: %v, %q", err, v.PublicKey)
	}
}

// The policy takes rights away, read at each request.
func TestPermissionsBoundedByThePolicy(t *testing.T) {
	s := testService(t, AllRights)
	rights := Permissions{Manage: true, Assign: true, Connect: true}
	s.Rights = func() Permissions { return rights }
	r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	if r.Error != "" || !r.CanManage {
		t.Fatalf("save: %q", r.Error)
	}
	id := r.Vpns[0].Id
	rights.Manage, rights.Connect = false, false
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DELETE, Id: id}); r.Error == "" || r.CanManage || !r.CanAssign {
		t.Fatalf("delete against the policy: %q %v", r.Error, r.CanManage)
	}
	if s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ENABLED, Id: id, Enabled: true}).Error == "" {
		t.Fatal("connection changed against the policy")
	}
}

// A connection given to an environment no longer known (the Debian of
// scripts/vm.sh, from its recipe since) keeps the others: the state opens,
// that environment without a path.
func TestEnvironmentNoLongerKnownLeavesTheConnections(t *testing.T) {
	s := testService(t, AllRights)
	ctx := context.Background()
	r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()})
	if r.Error != "" {
		t.Fatalf("save: %v", r)
	}
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: r.Vpns[0].Id, Uses: []*agentv1.Use{{Environment: "debian", Required: true}, {Environment: "ubuntu", Required: true}}}); r.Error != "" {
		t.Fatalf("uses: %v", r)
	}
	reopened, err := Open(s.path, []string{"ubuntu"}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	var uses []*agentv1.Use
	for _, p := range reopened.state.Places {
		uses = append(uses, p.Uses...)
	}
	for _, v := range reopened.state.Vpns {
		uses = append(uses, v.Uses...)
	}
	if len(uses) != 1 || uses[0].Environment != "ubuntu" {
		t.Fatalf("uses %v", uses)
	}
}
