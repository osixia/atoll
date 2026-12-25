package vpn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// closedNow tells whether the plan the engines follow now closes env, and
// checks that the firewall VM takes that plan.
func closedNow(t *testing.T, s *Service, env string) bool {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	l := &Linux{Environments: s.environments, Upstream: func() ([]string, []string) { return nil, nil }}
	l.SetTunnelsOnly(s.tunnelsOnly())
	l.SetCut(s.cut())
	plan := l.Plan(s.vpns())
	for _, e := range plan.Environments {
		// The address each tunnel asks its names from is given with it.
		for _, r := range e.Dns {
			r.Source = "10.203.255.1"
		}
	}
	if err := fwvm.Validate(plan); err != nil && !strings.Contains(err.Error(), "DNS source") {
		t.Fatalf("plan refused: %v", err)
	}
	return plan.Environments[slices.Index(s.environments, env)].Closed
}

func ask(t *testing.T, s *Service, r *agentv1.Request) *agentv1.Response {
	t.Helper()
	response := s.Call(t.Context(), r)
	if response.Error != "" {
		t.Fatal(response.Error)
	}
	return response
}

// organised is a person whose two islets are kept to private networks:
// « debian » to one of their own and to that of their organisation, « ubuntu »
// to that of the organisation alone.
func organised(t *testing.T) (*Service, *[]Given) {
	t.Helper()
	s := testService(t, AllRights)
	given := &[]Given{{Key: "bureau", Name: "Bureau", Endpoint: "vpn.example.org:51820", ServerKey: testKey(3), AllowedIPs: []string{"10.1.0.0/16"}, DNS: []string{"10.1.0.1"}}}
	s.Given = func() []Given { return *given }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "bureau", VpnAddresses: []string{"10.8.0.12/32"}})
	own := testVPN()
	own.Dns, own.DnsDomains = []string{"10.9.0.1"}, nil
	id := ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: own}).Vpns[1].Id
	(*given)[0].DNS = nil
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: s.state.Places[0].Id, Uses: []*agentv1.Use{{Environment: "debian", Required: true}, {Environment: "ubuntu", Required: true}}})
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}})
	return s, given
}

func stored(t *testing.T, f personaldir.Files) []byte {
	t.Helper()
	b, err := f.Read(personalFile, 256<<10)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A policy whose network no longer goes with one of the person on an islet
// closes that islet alone, says it, and loses nothing: neither at once, nor
// once their space is opened again; the policy corrected, everything is back.
func TestPolicyNetworkInConflictLosesNothing(t *testing.T) {
	s, given := organised(t)
	keys := []string{s.state.Vpns[0].PrivateKey, s.state.Vpns[1].PrivateKey}
	files := s.personal
	for _, change := range []func(){
		func() { (*given)[0].AllowedIPs = []string{"10.0.0.0/8"} },
		func() { (*given)[0].AllowedIPs, (*given)[0].DNS = []string{"10.1.0.0/16"}, []string{"10.1.0.1"} },
	} {
		change()
		check := func(when string) {
			t.Helper()
			if !closedNow(t, s, "debian") {
				t.Fatalf("%s: the islet in conflict goes out", when)
			}
			if len(s.state.Vpns) != 2 || s.state.Vpns[0].PrivateKey != keys[0] || s.state.Vpns[1].PrivateKey != keys[1] || len(s.state.Vpns[0].Addresses) != 1 || len(s.state.Places[0].Uses) != 2 {
				t.Fatalf("%s: networks lost: %v", when, s.state)
			}
			if e := s.find(s.state.Vpns[0].Id); e == nil || !slices.ContainsFunc(e.Uses, func(u *agentv1.Use) bool { return u.Environment == "ubuntu" }) || s.aside["ubuntu"] != nil {
				t.Fatalf("%s: the other islet lost its network", when)
			}
			if p := s.Snapshot().Places[0]; p.Link != "failed" || !strings.Contains(p.Failure, "Travail") {
				t.Fatalf("%s: nothing says it: %q %q", when, p.Link, p.Failure)
			}
		}
		if err := s.PolicyChanged(t.Context()); err != nil {
			t.Fatal(err)
		}
		check("policy changed")
		if err := s.Reload(t.Context(), personaldir.Closed{}); err != nil {
			t.Fatal(err)
		}
		if err := s.Reload(t.Context(), files); err != nil {
			t.Fatal(err)
		}
		check("space opened again")
		reopened, err := Open(s.path, s.environments, &fakeDriver{})
		if err != nil {
			t.Fatal(err)
		}
		if !closedNow(t, reopened, "debian") || len(reopened.state.Vpns) != 2 {
			t.Fatal("lost after a restart")
		}
	}
	// The person may also give one of the two up on that islet.
	own := s.state.Vpns[1].Id
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: own})
	if s.aside["debian"] != nil {
		t.Fatal("still set aside")
	}
	// Given back, the same conflict is refused, and nothing changes.
	if r := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: own, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}}); r.Error == "" || len(s.state.Vpns[1].Uses) != 0 || s.aside["debian"] != nil {
		t.Fatalf("conflict chosen by the person: %q", r.Error)
	}
	(*given)[0].DNS = nil
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: own, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}})
	if s.aside["debian"] != nil || s.Snapshot().Places[0].Link == "failed" {
		t.Fatal("a corrected policy does not bring the islet back")
	}
}

// An islet kept to the network of its organisation stays so while that
// network is set aside: it never goes directly to the Internet, and is kept
// to it again once the policy is corrected.
func TestSetAsideStaysWithinTunnels(t *testing.T) {
	s, given := organised(t)
	own := s.state.Vpns[1].Id
	(*given)[0].DNS = []string{"10.9.0.1"}
	(*given)[0].AllowedIPs = []string{"10.1.0.0/16", "10.9.0.1/32"}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: own})
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "debian", Enabled: true})
	// Without a server for its names, nothing is left to answer them.
	(*given)[0].DNS = nil
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !closedNow(t, s, "debian") || !slices.Contains(s.state.TunnelsOnly, "debian") {
			t.Fatal("no longer kept within its networks")
		}
		if err := s.Reload(t.Context(), s.personal); err != nil {
			t.Fatal(err)
		}
	}
	(*given)[0].DNS = []string{"10.9.0.1"}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.aside["debian"] != nil || !slices.Contains(s.Snapshot().TunnelsOnly, "debian") {
		t.Fatal("not back as chosen")
	}
}

// Set aside, a network is not given back to the computer: the person would
// be left with a conflict of her own.
func TestReleaseRefusedWhileSetAside(t *testing.T) {
	s, given := organised(t)
	(*given)[0].AllowedIPs = []string{"10.0.0.0/8"}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(s.state.Places[0].Id, func(string) error { t.Fatal("policy written"); return nil }); err == nil || s.state.Places[0].Policy == "" {
		t.Fatalf("released: %v", err)
	}
}

// flaky are the files of a space whose reading may fail for a while.
type flaky struct {
	dirFiles
	err    error
	writes int
}

func (f *flaky) Read(name string, max int64) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.dirFiles.Read(name, max)
}

func (f *flaky) Write(name string, data []byte) error {
	f.writes++
	return f.dirFiles.Write(name, data)
}

// The part of the person that does not read, even for a moment, or that is
// refused, is never written over: their islets have no network and say so,
// their changes are refused, and it is taken up as soon as it reads again.
func TestUnreadPartOfThePersonKept(t *testing.T) {
	s, _ := organised(t)
	files := &flaky{dirFiles: s.personal.(dirFiles)}
	good := stored(t, files)
	unread := func(when string) {
		t.Helper()
		if !closedNow(t, s, "debian") || !closedNow(t, s, "ubuntu") || len(s.Snapshot().NoNetwork) != 2 {
			t.Fatalf("%s: an islet goes out, or nothing says it does not", when)
		}
		for _, r := range []*agentv1.Request{
			{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()},
			{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: "debian", Enabled: true},
			{Action: agentv1.Action_ACTION_SET_ISLET_NETWORK, Environment: "debian", Enabled: true},
			{Action: agentv1.Action_ACTION_SET_CAPTURE, Environment: "debian"},
			{Action: agentv1.Action_ACTION_RETRY},
		} {
			if s.CaptureChoice = true; s.Call(t.Context(), r).Error != errUnread.Error() {
				t.Fatalf("%s: %v accepted", when, r.Action)
			}
		}
		if err := s.PolicyChanged(t.Context()); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if files.writes != 0 {
			t.Fatalf("%s: written over", when)
		}
	}
	back := func(when string) {
		t.Helper()
		if len(s.state.Vpns) != 2 || len(s.Snapshot().NoNetwork) != 0 || !bytes.Equal(stored(t, files), good) {
			t.Fatalf("%s: not back: %v", when, s.state)
		}
	}

	files.err = os.ErrPermission
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	unread("unreadable")
	// An islet may still be removed, or added, closed.
	if err := s.AddEnvironment(t.Context(), "fedora", 2); err != nil || !closedNow(t, s, "fedora") {
		t.Fatalf("an islet added goes out: %v", err)
	}
	if err := s.RemoveEnvironment(t.Context(), "fedora"); err != nil || files.writes != 0 {
		t.Fatal(err)
	}
	files.err = nil
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_RETRY})
	back("tried again")

	files.writes = 0
	files.err = errors.New("input/output error")
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	unread("read error")
	files.err = nil
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	back("policy changed")

	files.writes = 0
	if err := files.dirFiles.Write(personalFile, good[:len(good)-3]); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	unread("damaged")
	if err := files.dirFiles.Write(personalFile, good); err != nil {
		t.Fatal(err)
	}
	if !s.reread() {
		t.Fatal("not read again")
	}
	back("read again")
}

// The person is told once their settings have not read for a while, never
// for a moment, nor while their space is paused; read again, no more.
func TestUnreadPartOfThePersonTold(t *testing.T) {
	s, _ := organised(t)
	files := &flaky{dirFiles: s.personal.(dirFiles), err: errors.New("input/output error")}
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	told := func() bool { return s.Snapshot().NetworkSettingsUnread }
	if s.reread() || told() {
		t.Fatal("told at once")
	}
	s.unreadSince = s.unreadSince.Add(-unreadToldAfter)
	if told() {
		t.Fatal("changed without a reading: the interface would not learn it")
	}
	if s.reread() || !told() {
		t.Fatal("not told")
	}
	files.err = personaldir.ErrPaused
	if s.reread() || told() {
		t.Fatal("told while paused")
	}
	files.err = nil
	if !s.reread() || told() {
		t.Fatal("still told once read")
	}
	files.err = os.ErrPermission
	if err := s.Reload(t.Context(), files); err != nil || told() {
		t.Fatal("told at once the second time", err)
	}
	if err := s.Reload(t.Context(), personaldir.Closed{}); err != nil || told() {
		t.Fatal("told without a space open", err)
	}
}

// While no space is open, what the person chose for her islets is not
// known: none goes out, as between the closing of her space and that of the
// network.
func TestClosedSpaceOpensNoIslet(t *testing.T) {
	s, _ := organised(t)
	files := s.personal
	if err := s.Reload(t.Context(), personaldir.Closed{}); err != nil {
		t.Fatal(err)
	}
	if !closedNow(t, s, "debian") || !closedNow(t, s, "ubuntu") {
		t.Fatal("an islet goes out once the space is closed")
	}
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: s.state.Places[0].Id})
	if closedNow(t, s, "ubuntu") {
		t.Fatal("still closed once open")
	}
}

// What the policy accepts of a network, osixia-atoll-agent takes up, saves
// and reads again; what it would refuse, the policy refuses first.
func TestPolicyAndAgentCheckTheSameForm(t *testing.T) {
	const signer = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
	wireguard := policy.OrgVPN{Name: "Bureau", Type: policy.VPNWireGuard, Auth: policy.AuthComputer, Endpoint: "vpn.example.org:51820", ServerKey: testKey(3), AllowedIPs: []string{"10.1.0.0/16"}, DNS: []string{"10.1.0.1"}}
	for name, change := range map[string]func(*policy.OrgVPN){
		"plain":            func(*policy.OrgVPN) {},
		"domain":           func(v *policy.OrgVPN) { v.DNSDomains = []string{"example.org", "."} },
		"star":             func(v *policy.OrgVPN) { v.DNSDomains = []string{"*.example.org"} },
		"final dot":        func(v *policy.OrgVPN) { v.DNSDomains = []string{"example.org."} },
		"underscore":       func(v *policy.OrgVPN) { v.DNSDomains = []string{"_vlmcs.example.org"} },
		"empty domain":     func(v *policy.OrgVPN) { v.DNSDomains = []string{""} },
		"long domain":      func(v *policy.OrgVPN) { v.DNSDomains = []string{strings.Repeat("a.", 127) + "org"} },
		"host in a prefix": func(v *policy.OrgVPN) { v.AllowedIPs = []string{"10.1.2.3/16"} },
		"everything":       func(v *policy.OrgVPN) { v.AllowedIPs = []string{"0.0.0.0/0"} },
		"loopback":         func(v *policy.OrgVPN) { v.AllowedIPs = append(v.AllowedIPs, "127.0.0.0/8") },
		"multicast":        func(v *policy.OrgVPN) { v.AllowedIPs = append(v.AllowedIPs, "224.0.0.0/4") },
		"ipv6":             func(v *policy.OrgVPN) { v.AllowedIPs = append(v.AllowedIPs, "fd00::/8") },
		"DNS elsewhere":    func(v *policy.OrgVPN) { v.DNS = []string{"10.2.0.1"} },
		"DNS of all":       func(v *policy.OrgVPN) { v.AllowedIPs, v.DNS = []string{"0.0.0.0/0"}, []string{"0.0.0.0"} },
		"server local":     func(v *policy.OrgVPN) { v.Endpoint = "127.0.0.1:51820" },
		"server name":      func(v *policy.OrgVPN) { v.Endpoint = "vpn_1.example.org:51820" },
		"key bits":         func(v *policy.OrgVPN) { v.ServerKey = testKey(3)[:42] + "N=" },
		"page":             func(v *policy.OrgVPN) { v.ProbeURL, v.ProbeText = "https://10.1.0.5/", "Bonjour" },
		"page scheme":      func(v *policy.OrgVPN) { v.ProbeURL = "ftp://10.1.0.5/" },
		"text alone":       func(v *policy.OrgVPN) { v.ProbeText = "Bonjour" },
		"text on lines":    func(v *policy.OrgVPN) { v.ProbeURL, v.ProbeText = "https://10.1.0.5/", "a\nb" },
		"signed":           func(v *policy.OrgVPN) { v.ProbeURL, v.ProbeSigner = "http://10.1.0.5/", signer },
		"signed and text":  func(v *policy.OrgVPN) { v.ProbeURL, v.ProbeText, v.ProbeSigner = "http://10.1.0.5/", "a", signer },
		"signer":           func(v *policy.OrgVPN) { v.ProbeURL, v.ProbeSigner = "http://10.1.0.5/", "abc" },
		"ikev2": func(v *policy.OrgVPN) {
			v.Type, v.Auth, v.ServerKey, v.ServerID, v.CA = policy.VPNIKEv2, policy.AuthPerson, "", "vpn.example.org", testCA
		},
		"ikev2 authority": func(v *policy.OrgVPN) {
			v.Type, v.Auth, v.ServerKey, v.ServerID = policy.VPNIKEv2, policy.AuthPerson, "", "vpn.example.org"
			v.CA = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
		},
	} {
		v := wireguard
		v.AllowedIPs = slices.Clone(v.AllowedIPs)
		change(&v)
		text, err := json.Marshal(map[string]any{"vpns": map[string]policy.OrgVPN{"bureau": v}})
		if err != nil {
			t.Fatal(err)
		}
		_, refused := policy.Parse(text)
		s := testService(t, AllRights)
		s.Given = func() []Given {
			g := Given{Key: "bureau", Name: v.Name, Endpoint: v.Endpoint, ServerKey: v.ServerKey, AllowedIPs: v.AllowedIPs, DNS: v.DNS, DNSDomains: v.DNSDomains, ProbeURL: v.ProbeURL, ProbeText: v.ProbeText, ProbeSigner: v.ProbeSigner}
			if v.Type == policy.VPNIKEv2 {
				g.IKEv2 = &GivenIKEv2{ServerID: v.ServerID, CA: v.CA}
			}
			return []Given{g}
		}
		if err := s.ReconcileGiven(); err != nil {
			t.Fatal(err)
		}
		if (refused == nil) != (len(s.state.Places) == 1) {
			t.Errorf("%s: policy %v, taken up %v", name, refused, len(s.state.Places) == 1)
		}
		reopened, err := Open(s.path, s.environments, &fakeDriver{})
		if err != nil || reopened.unread || len(reopened.state.Places) != len(s.state.Places) {
			t.Errorf("%s: not read again: %v", name, err)
		}
	}
}

// The computer whose networks are set aside keeps its exceptions alone: it
// neither goes directly to the Internet nor loses them. Its own network,
// which its configuration may give without a server for its names, never
// makes the part of a person refused.
func TestComputerSetAside(t *testing.T) {
	s := testService(t, AllRights)
	s.environments, s.HostBehind = append(s.environments, HostEnvironment), true
	given := []Given{
		{Key: "bureau", Name: "Bureau", Endpoint: "vpn.example.org:51820", ServerKey: testKey(3), AllowedIPs: []string{"10.1.0.0/16"}},
		{Key: "atelier", Name: "Atelier", Endpoint: "atelier.example.org:51820", ServerKey: testKey(4), AllowedIPs: []string{"10.2.0.0/16"}},
	}
	s.Given = func() []Given { return given }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	for i, key := range []string{"bureau", "atelier"} {
		ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: key, VpnAddresses: []string{"10.8.0.12/32"}})
		ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: s.state.Places[i].Id, Uses: []*agentv1.Use{{Environment: HostEnvironment, On: true}}})
	}
	given[1].AllowedIPs = []string{"10.0.0.0/8"}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.tunnelsOnly(), HostEnvironment) || slices.Contains(s.cut(), HostEnvironment) || slices.Contains(s.state.TunnelsOnly, HostEnvironment) {
		t.Fatal("the computer goes out, or lost its exceptions")
	}
	if p := s.Snapshot().Places; p[0].Link == "failed" || p[1].Link != "failed" {
		t.Fatal("not said of the network in cause")
	}
	given[1].AllowedIPs = []string{"10.2.0.0/16"}
	if err := s.PolicyChanged(t.Context()); err != nil || slices.Contains(s.tunnelsOnly(), HostEnvironment) {
		t.Fatalf("not back: %v", err)
	}

	s.state.TunnelsOnly = []string{HostEnvironment}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s.Computer = func() *ComputerNet {
		return &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:51820", ServerKey: testKey(5), AllowedIPs: []string{"0.0.0.0/0"}, Addresses: []string{"10.9.0.3/32"}, PrivateKey: testKey(6), SetBy: "par votre organisation"}
	}
	if err := s.Reload(t.Context(), s.personal); err != nil || s.unread || len(s.state.Places) != 2 {
		t.Fatalf("part of the person refused for the network of the computer: %v", err)
	}
}

// many is a network of n destinations, the second byte of its addresses
// telling it from another.
func many(name string, second, n int) *agentv1.Vpn {
	v := testVPN()
	v.Name, v.AllowedIps, v.Dns, v.DnsDomains = name, nil, nil, nil
	for i := range n {
		v.AllowedIps = append(v.AllowedIps, fmt.Sprintf("10.%d.%d.0/24", second, i))
	}
	return v
}

// Networks valid each but too large together for the firewall VM, which
// would refuse the whole plan and leave every islet without network, are
// refused to the person on the same islet, and set aside there alone when
// they come from the policy.
func TestTooManyDestinationsForAnIslet(t *testing.T) {
	s := testService(t, AllRights)
	uses := func(env string, required bool) []*agentv1.Use {
		return []*agentv1.Use{{Environment: env, Required: required, On: true}}
	}
	add := func(v *agentv1.Vpn) string {
		r := ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v})
		return r.Vpns[len(r.Vpns)-1].Id
	}
	set := func(id string, uses []*agentv1.Use) string {
		return s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: uses}).Error
	}
	a, b := add(many("Atelier", 1, 40)), add(many("Maison", 2, 40))
	if err := set(a, uses("debian", true)); err != "" {
		t.Fatal(err)
	}
	if err := set(b, uses("debian", true)); err != errRoom.Error() || len(s.state.Vpns[1].Uses) != 0 {
		t.Fatalf("more destinations than the firewall takes: %q", err)
	}
	if err := set(b, uses("ubuntu", true)); err != "" {
		t.Fatal(err)
	}
	if closedNow(t, s, "debian") || closedNow(t, s, "ubuntu") {
		t.Fatal("closed")
	}

	// Turned off, a network that carries everything keeps each private
	// range closed: counted from its assignment, not once turned off.
	all := many("Tout", 0, 0)
	all.AllowedIps = []string{"0.0.0.0/0"}
	for i := range 60 {
		all.AllowedIps = append(all.AllowedIps, fmt.Sprintf("192.0.2.%d/32", i))
	}
	c := add(all)
	set(b, nil)
	if err := set(c, uses("ubuntu", false)); err != errRoom.Error() {
		t.Fatalf("too large once turned off: %q", err)
	}
	if err := set(c, uses("ubuntu", true)); err != "" {
		t.Fatal(err)
	}
	set(c, nil)

	if err := set(b, uses("ubuntu", true)); err != "" {
		t.Fatal(err)
	}

	// Of the policy, grown since: the islet it shares is closed alone.
	given := []Given{{Key: "bureau", Name: "Bureau", Endpoint: "vpn.example.org:51820", ServerKey: testKey(3), AllowedIPs: []string{"10.3.0.0/24"}}}
	s.Given = func() []Given { return given }
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "bureau", VpnAddresses: []string{"10.8.0.12/32"}})
	if err := set(s.state.Places[0].Id, uses("debian", true)); err != "" {
		t.Fatal(err)
	}
	given[0].AllowedIPs = many("", 3, 40).AllowedIps
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !closedNow(t, s, "debian") || closedNow(t, s, "ubuntu") {
			t.Fatal("not closed alone")
		}
		if p := s.Snapshot().Places[0]; p.Link != "failed" || p.Failure != errRoom.Error() || len(p.Uses) != 1 {
			t.Fatalf("not said, or lost: %v", p)
		}
		if err := s.Reload(t.Context(), s.personal); err != nil {
			t.Fatal(err)
		}
	}
	given[0].AllowedIPs = []string{"10.3.0.0/24"}
	if err := s.PolicyChanged(t.Context()); err != nil || closedNow(t, s, "debian") {
		t.Fatalf("not back: %v", err)
	}
}
