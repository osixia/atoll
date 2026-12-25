package vpn

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// Permissions are the rights of the person on the private networks, given
// by the policy that osixia-atoll-agent holds (Rights), never by the interface.
type Permissions struct{ Manage, Assign, Connect bool }

// AllRights is every right, without a policy that takes some away.
var AllRights = Permissions{true, true, true}
var errNeedsApply = errors.New("retry network configuration")

// refreshPeriod is how often the state of the tunnels is read and a failed
// configuration applied again.
var refreshPeriod = 5 * time.Second

type Driver interface {
	// Apply and Refresh close every environment for nil vpns, as at the
	// start of osixia-atoll-agent; no connection at all is an empty list.
	Apply(context.Context, []*agentv1.Vpn) error
	Refresh(context.Context, []*agentv1.Vpn) error
	Block(context.Context) error
	// SetLocal names the environments that reach the local network, for the
	// next Apply.
	SetLocal(environments []string)
	// SetTunnelsOnly names the environments that go nowhere outside their
	// tunnels, for the next Apply.
	SetTunnelsOnly(environments []string)
	// SetCut names the environments whose network is cut, closed whatever
	// they use, for the next Apply.
	SetCut(environments []string)
	// SetMedia names the environments kept from the network while the
	// computer is connected by cable, or by Wi-Fi, for the next Apply.
	SetMedia(noWired, noWifi []string)
	// SetEnvironment trusts the environment id at the link of index, or frees
	// the index for an empty id, for the next Apply.
	SetEnvironment(index int, id string)
	// Retry has the tunnels down try again at the next Refresh, and wait
	// again as little as at their first try.
	Retry()
	// Moved tells that the computer is on another network: no presence at
	// the office counts until proved again. It needs no lock.
	Moved()
}

type Service struct {
	mu sync.Mutex
	// path keeps the part of the computer of the state, personal that of
	// the person open, in their space (split.go); Closed before it opens.
	path     string
	personal personaldir.Files
	// A missing choice may authorize capture or local access by proposal
	// only after a successful read of the open person's settings.
	choicesReadable bool
	// unread: the part of the person in the space open did not read, or was
	// refused (kept.go).
	unread bool
	// unreadSince: since when; unreadTold: long enough to tell them.
	unreadSince  time.Time
	unreadTold   bool
	state        *agentv1.StoredState
	environments []string
	driver       Driver
	stopped      bool
	// MediaChoice: the environments may be kept from the network by the way
	// the computer is connected, which the network VM tells.
	MediaChoice bool
	// Links gives the index of the link of each environment (envlist),
	// stable; nil, an environment takes its position, as in tests.
	Links map[string]int
	// PresenceChoice: a connection may work directly at the office
	// (Linux.PresenceChoice).
	PresenceChoice bool
	// HostBehind: the computer, among the environments, goes out behind the
	// firewall VM (Linux.NetworkVM), and uses its tunnels; otherwise it goes
	// out by its own cards, its uses kept for when it goes behind again.
	HostBehind    bool
	CaptureChoice bool
	// Changed tells that what the responses give changed by itself, at a
	// refresh of the tunnels.
	Changed func()
	// Bounds gives what the policy imposes or proposes (bound.go),
	// read again by PolicyChanged; nil, nothing. bounds is what it last
	// gave.
	Bounds func(env string) Bound
	// Rights gives the permissions the policy leaves (policy.VPNRightsNow),
	// read at each request; nil, all.
	Rights func() Permissions
	// Given gives the private networks of the organisation the policy gives
	// now, WireGuard by computer (given.go), read again by PolicyChanged;
	// nil, none.
	Given func() []Given
	// Computer gives the private network of the computer its configuration
	// gives now, with its key (computer.go), read at each derivation; nil,
	// or giving nil, none.
	Computer func() *ComputerNet
	// computerCertificate is the certificate of that network, of IKEv2, when
	// the connections were last derived, nil without one in force
	// (computerTurned).
	computerCertificate *x509.Certificate
	// dropUnsaved: the uses of the computer erased from the state are still
	// in the space of the person (dropComputerUses); dropFailed, told once.
	dropUnsaved, dropFailed bool
	// mark is the mark of the computer (computer_mark.go), markUnsaved until
	// written, markFailed told once; markGiven: drawn for the network the
	// computer has now.
	mark                               string
	markUnsaved, markFailed, markGiven bool
	bounds                             map[string]Bound
	// PortalTap is where the captive portal VM plugs, behind the firewall VM,
	// given to the interface as the tap of PortalEnvironment.
	PortalTap string
	// PortalRefused tells that the policy keeps the page of a captive portal
	// from opening, read at each change of the policy (PolicyChanged): the
	// network of the captive portal VM is then closed and its tap not given;
	// nil, never.
	PortalRefused func() bool
	// warning is what the change in progress left out, for its response.
	warning string
	// wake asks Run for a refresh before the next tick; retry, that the
	// tunnels try again then (NetworkChanged).
	wake  chan struct{}
	retry atomic.Bool
	// effective is what the engines apply, derived from the state (derive),
	// whose links they keep up to date.
	effective []*agentv1.Vpn
	// aside are the environments whose networks do not go together because
	// of the policy (aside.go).
	aside map[string]*setAside
	// said is what the audit journal last said of each tunnel (audit.go).
	said map[string]string
	// running are the environments whose VM runs, once the interface told
	// (runningKnown); until then, every one is taken as running.
	running      []string
	runningKnown bool
}

func Open(path string, envs []string, driver Driver) (*Service, error) {
	s := &Service{path: path, personal: personaldir.Closed{}, state: &agentv1.StoredState{Version: stateVersion}, environments: slices.Clone(envs), driver: driver, wake: make(chan struct{}, 1), effective: []*agentv1.Vpn{}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s.openComputerMark(err != nil)
	if err == nil {
		if len(b) > 256<<10 {
			return nil, errors.New("agent state too large")
		}
		state := &agentv1.StoredState{}
		if err := strict.Unmarshal(b, state); err != nil {
			return nil, err
		}
		// The part of the computer alone: the person's comes with their
		// space (Reload).
		computer, _ := splitState(state)
		if err := s.take(mergeState(computer, nil)); err != nil {
			return nil, err
		}
	}
	if files := openPersonal(path); files != nil {
		s.personal = files
		s.takePersonal(files)
		s.dropComputerUses()
		if err := s.derive(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// openPersonal gives the space of the person at the start, none: it comes
// when it opens (Reload); the tests give one beside the state.
var openPersonal = func(string) personaldir.Files { return nil }

// personalFile is the part of the person of the state, in their space.
const personalFile = "network-state.pb"

// Reload takes the part of the person from the space now open, or none,
// over that of the computer, then applies it. A part that does not read,
// or does not fit, stays where it is, their islets without
// network (kept.go); the networks of the computer stay.
func (s *Service) Reload(ctx context.Context, files personaldir.Files) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropUnsaved, s.dropFailed, s.unread, s.unreadTold = false, false, false, false
	s.takePersonal(files)
	s.personal = files
	// Given to the computer before it had its own network: erased first,
	// nothing is derived nor saved with them.
	s.dropComputerUses()
	// The networks their policy gives, made or kept in their space.
	if changed, err := s.reconcileGiven(); err != nil {
		log.Printf("network: private networks of the policy: %v", err)
	} else if changed {
		if err := s.save(); err != nil {
			log.Printf("network: private networks of the policy not kept: %v", err)
		}
	}
	if err := s.derive(); err != nil {
		log.Printf("network: private networks not derived again: %v", err)
	}
	s.refreshBounds()
	if s.stopped {
		return nil
	}
	s.follow()
	return s.driver.Apply(ctx, s.vpns())
}

// follow gives the driver the choices in force, for the next Apply. Called
// with s.mu held.
func (s *Service) follow() {
	s.driver.SetLocal(s.localNetwork())
	s.driver.SetTunnelsOnly(s.tunnelsOnly())
	s.driver.SetCut(s.cut())
	s.driver.SetMedia(s.noWired(), s.noWifi())
}

// take checks state and makes it the one in force; with s.mu held, or
// before s is shared.
func (s *Service) take(state *agentv1.StoredState) error {
	envs := s.environments
	former := s.state
	s.state = state
	ok := false
	defer func() {
		if !ok {
			s.state = former
		}
	}()
	{
		if s.state.Version < stateVersion {
			// Before the private networks, nothing is taken up: no computer
			// had any yet (ARCHITECTURE.md 9). The other settings stay.
			if len(s.state.Vpns) > 0 {
				log.Printf("network: %d connections of before the private networks dropped", len(s.state.Vpns))
			}
			s.state.Vpns, s.state.Places, s.state.TunnelsOnly = nil, nil, nil
			s.state.Version = stateVersion
		}
		if len(s.state.Vpns) > MaxVPNs || len(s.state.Places) > MaxVPNs {
			return errors.New("too many VPNs")
		}
		ids := map[string]bool{}
		for _, p := range s.state.Places {
			if !validID(p.Id) || ids[p.Id] {
				return errors.New("invalid private network identifier")
			}
			ids[p.Id] = true
			if err := validatePlace(p); err != nil {
				return err
			}
		}
		led := map[string]bool{}
		for _, v := range s.state.Vpns {
			if !validID(v.Id) || ids[v.Id] || v.Place != "" && (placeOf(s.state, v.Place) == nil || led[v.Place]) {
				return errors.New("invalid VPN identifier")
			}
			ids[v.Id], led[v.Place] = true, v.Place != ""
			if v.Ikev2 != nil {
				if err := checkStoredIKEv2(v, placeOf(s.state, v.Place)); err != nil {
					return err
				}
			} else if err := prepareKeys(v); err != nil {
				return err
			}
		}
		// An environment no longer known leaves the connections: an
		// environment of base no longer given (the Debian, Ubuntu and
		// Internet of scripts/vm.sh) or an islet gone has no path left.
		gone := func(u *agentv1.Use) bool { return u == nil || !slices.Contains(envs, u.Environment) }
		for _, v := range s.state.Vpns {
			v.Uses = slices.DeleteFunc(v.Uses, gone)
		}
		for _, p := range s.state.Places {
			p.Uses = slices.DeleteFunc(p.Uses, gone)
		}
		// An environment no longer known no longer reaches anything.
		// If imported choices disagree, a refusal still wins.
		s.state.LocalNetwork = slices.DeleteFunc(s.state.LocalNetwork, func(e string) bool {
			return !slices.Contains(envs, e) || s.state.ChosenDefaults[e].GetLocalDenied()
		})
		s.state.TunnelsOnly = slices.DeleteFunc(s.state.TunnelsOnly, func(e string) bool { return !slices.Contains(envs, e) })
		s.state.NoWired = slices.DeleteFunc(s.state.NoWired, func(e string) bool { return !slices.Contains(envs, e) })
		s.state.NoWifi = slices.DeleteFunc(s.state.NoWifi, func(e string) bool { return !slices.Contains(envs, e) })
		s.state.CaptureAllowed = slices.DeleteFunc(s.state.CaptureAllowed, func(e string) bool {
			return e == HostEnvironment || !slices.Contains(envs, e) || s.state.ChosenDefaults[e].GetCaptureDenied()
		})
		s.state.NoNetwork = slices.DeleteFunc(s.state.NoNetwork, func(e string) bool { return e == HostEnvironment || !slices.Contains(envs, e) })
		for id := range s.state.ChosenDefaults {
			if id == HostEnvironment || !slices.Contains(envs, id) {
				delete(s.state.ChosenDefaults, id)
			}
		}
		if err := s.derive(); err != nil {
			return err
		}
		if err := ValidateUses(s.effective, envs, s.state.TunnelsOnly); err != nil {
			return err
		}
	}
	ok = true
	return nil
}

// stateVersion is that of StoredState since the private networks.
const stateVersion = 2

// derive applies the private networks and remote connections of the state
// to the effective connections, then keeps what follows from them: an
// environment without any path left is no longer kept within them, as
// when it had none; the computer stays so, without direct Internet, only
// its exceptions (ARCHITECTURE.md 11.6.3). One whose networks are set
// aside has not lost them.
func (s *Service) derive() error {
	effective, err := effective(s.state, s.effective, s.runs)
	if err != nil {
		return err
	}
	s.effective = s.withComputer(effective)
	s.setAside()
	s.state.TunnelsOnly = slices.DeleteFunc(s.state.TunnelsOnly, func(e string) bool {
		return e != HostEnvironment && s.aside[e] == nil && len(ForEnvironment(s.effective, e)) == 0
	})
	return nil
}

// validID tells an identifier of a connection or of a private network of
// the state: never that of the computer (ComputerVPNID).
func validID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 6 && hex.EncodeToString(b) == id && id != ComputerVPNID
}

// save writes the private state atomically; no user-controlled file path enters here.
func (s *Service) save() error {
	if s.unread {
		return errUnread
	}
	computer, person := splitState(s.state)
	if err := s.savePersonal(person); err != nil {
		return err
	}
	s.dropUnsaved, s.dropFailed = false, false
	b, err := proto.Marshal(computer)
	if err != nil {
		return err
	}
	return writeState(s.path, b)
}

// writeState writes b at path at once, reserved to root.
func writeState(path string, b []byte) error {
	return agentipc.Explain("vpn: state", agentipc.NotSaved, writeStateFile(path, b))
}

func writeStateFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".vpn-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// savePersonal keeps the part of the person in their space; none open, a
// part that holds anything is refused, there being nowhere to keep it.
func (s *Service) savePersonal(person *agentv1.StoredState) error {
	if _, closed := s.personal.(personaldir.Closed); closed {
		if proto.Equal(person, &agentv1.StoredState{Version: person.Version}) {
			return nil
		}
		return personaldir.ErrClosed
	}
	b, err := proto.Marshal(person)
	if err != nil {
		return err
	}
	return s.personal.Write(personalFile, b)
}

func (s *Service) Snapshot() *agentv1.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot()
}

func (s *Service) snapshot() *agentv1.Response {
	r := &agentv1.Response{CanManage: s.allowed().Manage, CanAssign: s.allowed().Assign, CanConnect: s.allowed().Connect, EnvironmentTaps: map[string]string{}}
	for i, env := range s.environments {
		if env == HostEnvironment {
			r.HostNetwork = s.HostBehind
			continue
		}
		r.EnvironmentTaps[env] = Tap(s.link(env, i))
	}
	r.PortalRefused = s.portalRefused()
	if s.PortalTap != "" && !r.PortalRefused {
		r.EnvironmentTaps[PortalEnvironment] = s.PortalTap
	}
	r.PresenceChoice = s.PresenceChoice
	r.RunningKnown = s.runningKnown
	r.LocalNetwork = s.localNetwork()
	if d, ok := s.driver.(interface{ LocalNetwork() string }); ok {
		r.LocalNetworkClosed = d.LocalNetwork() == ""
	}
	r.TunnelsOnly = s.tunnelsOnly()
	r.NoNetwork, r.NetworkSettingsUnread = s.noNetwork(), s.unreadTold
	r.MediaChoice, r.NoWired, r.NoWifi = s.MediaChoice, s.noWired(), s.noWifi()
	r.CaptureChoice, r.CaptureAllowed = s.CaptureChoice, s.captureAllowed()
	for _, v := range s.state.Vpns {
		public := proto.Clone(v).(*agentv1.Vpn)
		public.PrivateKey = ""
		public.PresharedKey = ""
		if public.Ikev2 != nil {
			public.Ikev2.Password, public.Ikev2.PrivateKey = "", ""
		}
		// Its state is that of its path; the page and the reach stay with its
		// private network.
		public.Link, public.Failure, public.Probe = "off", "", ""
		if e := s.find(v.Id); e != nil {
			public.Link, public.Failure, public.Probe, public.Enabled, public.Idle = e.Link, e.Failure, e.Probe, e.Enabled, e.Idle
		}
		if why := s.asideOf(v.Id); why != nil {
			public.Link, public.Failure = "failed", why.Error()
		}
		r.Vpns = append(r.Vpns, public)
	}
	// The connection of the computer, its public key and its state, never
	// its private key (computer.go).
	r.ComputerVpn = s.computerPublic()
	for _, p := range s.state.Places {
		public := proto.Clone(p).(*agentv1.Place)
		public.Link = ""
		if v := leading(s.state, p.Id); v != nil {
			public.Via = v.Id
		}
		if e := pathOf(s.state, s.effective, p.Id); e != nil {
			public.Link, public.Failure, public.Probe, public.Idle = e.Link, e.Failure, e.Probe, e.Idle
			if why := s.asideOf(e.Id); why != nil {
				public.Link, public.Failure = "failed", why.Error()
			}
		}
		r.Places = append(r.Places, public)
	}
	return r
}

func (s *Service) Call(ctx context.Context, r *agentv1.Request) *agentv1.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.warning = ""
	err := s.change(ctx, r)
	response := s.snapshot()
	if err != nil {
		agentipc.SetError(response, err)
	} else {
		response.Warning = s.warning
	}
	return response
}

func (s *Service) change(ctx context.Context, r *agentv1.Request) error {
	if s.stopped {
		return errors.New("Le service est en cours de fermeture. Réessayez dans un instant.")
	}
	if r.Action == agentv1.Action_ACTION_SNAPSHOT {
		return nil
	}
	if r.Action == agentv1.Action_ACTION_UNSPECIFIED {
		return errors.New("Action inconnue.")
	}
	manage := r.Action == agentv1.Action_ACTION_SAVE || r.Action == agentv1.Action_ACTION_DELETE || r.Action == agentv1.Action_ACTION_SAVE_PLACE || r.Action == agentv1.Action_ACTION_DELETE_PLACE
	assign := r.Action == agentv1.Action_ACTION_SET_USES || r.Action == agentv1.Action_ACTION_SET_LOCAL_NETWORK || r.Action == agentv1.Action_ACTION_SET_TUNNELS_ONLY || r.Action == agentv1.Action_ACTION_SET_WIRED || r.Action == agentv1.Action_ACTION_SET_WIFI
	connect := r.Action == agentv1.Action_ACTION_SET_ENABLED || r.Action == agentv1.Action_ACTION_RETRY || r.Action == agentv1.Action_ACTION_SET_ORG_VPN_LOGIN
	if manage && !s.allowed().Manage || assign && !s.allowed().Assign || connect && !s.allowed().Connect {
		return errors.New("Ce réglage est fixé sur cet ordinateur.")
	}
	// Which environments run is no setting: it is followed, never saved.
	if r.Action == agentv1.Action_ACTION_SET_RUNNING {
		return s.setRunning(ctx, r.Running)
	}
	// Nothing is chosen over what was not read; it is read again first.
	if s.unread {
		if !s.reread() {
			return errUnread
		}
		s.follow()
		if err := s.driver.Apply(ctx, s.vpns()); err != nil {
			log.Printf("network: settings read again: %v; closed until the next try", err)
		}
	}
	// What the engines learned so far is kept before the state changes.
	learned(s.state, s.effective)
	before := proto.Clone(s.state).(*agentv1.StoredState)
	if r.Action == agentv1.Action_ACTION_SET_CAPTURE {
		if !s.CaptureChoice || r.Environment == HostEnvironment || !slices.Contains(s.environments, r.Environment) {
			return errors.New("Le microphone ne peut pas être attribué à cet îlot.")
		}
		if r.Enabled && s.bound(r.Environment).NoCapture {
			return errImposed
		}
		s.state.CaptureAllowed = slices.DeleteFunc(s.state.CaptureAllowed, func(e string) bool { return e == r.Environment })
		if r.Enabled {
			s.state.CaptureAllowed = append(s.state.CaptureAllowed, r.Environment)
		}
		slices.Sort(s.state.CaptureAllowed)
		s.chosenDefaults(r.Environment).CaptureDenied = !r.Enabled
		if err := s.save(); err != nil {
			s.state = before
			return errors.New("Le choix du microphone n’a pas pu être enregistré.")
		}
		return nil
	}
	if err := s.apply(r); err != nil {
		s.state = before
		return err
	}
	previous, aside := s.effective, s.aside
	err := s.derive()
	if err == nil {
		err = ValidateUses(s.effective, s.environments, s.state.TunnelsOnly)
	}
	if err == nil {
		err = s.newlyAside(aside)
	}
	if err != nil {
		s.state, s.effective, s.aside = before, previous, aside
		return err
	}
	if err := s.save(); err != nil {
		s.state, s.effective, s.aside = before, previous, aside
		return errors.New("Les réglages n’ont pas pu être enregistrés.")
	}
	s.follow()
	// A change of the person, « Réessayer » first, starts the tries again.
	s.driver.Retry()
	// Rules are installed before routes are changed. A failed apply leaves
	// the requested state saved and affected environments blocked for retry.
	if err := s.driver.Apply(ctx, s.vpns()); err != nil {
		if errors.Is(err, fwvm.ErrIsolation) {
			return errors.New("Les réglages sont enregistrés, mais la fermeture du réseau n’a pas pu être confirmée.")
		}
		return errors.New("Les réglages sont enregistrés, mais leur application a échoué. Le réseau concerné reste bloqué ; réessayez.")
	}
	return nil
}

// newID is an identifier no connection nor private network has.
func (s *Service) newID() (string, error) {
	for {
		b := make([]byte, 6)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		id := hex.EncodeToString(b)
		if validID(id) && placeOf(s.state, id) == nil && !slices.ContainsFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Id == id }) {
			return id, nil
		}
	}
}

// usesOf is where the uses of id are kept: a private network, or a remote
// connection that leads to none.
// ofPolicy tells whether the network or the place id is one the policy
// gives.
func (s *Service) ofPolicy(id string) bool {
	if p := placeOf(s.state, id); p != nil {
		return ofPolicy(p.Policy)
	}
	i := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Id == id })
	return i >= 0 && ofPolicy(s.state.Vpns[i].Policy)
}

func (s *Service) usesOf(id string) (*[]*agentv1.Use, error) {
	if p := placeOf(s.state, id); p != nil {
		return &p.Uses, nil
	}
	i := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Id == id })
	if i < 0 {
		return nil, errors.New("Connexion inconnue.")
	}
	if s.state.Vpns[i].Place != "" {
		return nil, errors.New("Cette connexion mène à un réseau privé : attribuez plutôt le réseau privé.")
	}
	return &s.state.Vpns[i].Uses, nil
}

// savePlace saves the private network given by the interface, new without
// identifier, keeping its uses and what was learned of the same page.
func (s *Service) savePlace(given *agentv1.Place) (*agentv1.Place, error) {
	if given == nil {
		return nil, errors.New("Réseau privé manquant.")
	}
	p := proto.Clone(given).(*agentv1.Place)
	p.Via, p.Link, p.Failure, p.Probe = "", "", "", ""
	old := placeOf(s.state, p.Id)
	if p.Id != "" && old == nil {
		return nil, errors.New("Réseau privé inconnu.")
	}
	// One of the organisation is the policy's alone; none is made one.
	if old != nil && old.Policy != "" {
		return nil, errOrgVPN
	}
	p.Policy, p.PolicyPublicKey, p.PolicyPending = "", "", false
	// The key of the server of the page and its address are learned, never
	// given; they go with another page.
	p.ProbeKey, p.ProbeAddress = "", ""
	if old == nil {
		if len(s.state.Places) >= MaxVPNs {
			return nil, errors.New("Vous avez atteint la limite de 16 réseaux privés.")
		}
		id, err := s.newID()
		if err != nil {
			return nil, err
		}
		p.Id, p.Uses = id, nil
	} else {
		p.Uses = old.Uses
		if p.ProbeUrl == old.ProbeUrl {
			p.ProbeKey, p.ProbeAddress = old.ProbeKey, old.ProbeAddress
		}
	}
	if p.OnSite && !s.PresenceChoice {
		return nil, errors.New("Cet ordinateur ne sait pas encore reconnaître un réseau sur place.")
	}
	if err := validatePlace(p); err != nil {
		return nil, err
	}
	if old == nil {
		s.state.Places = append(s.state.Places, p)
	} else {
		s.state.Places[slices.Index(s.state.Places, old)] = p
	}
	return p, nil
}

// apply changes the state as r asks; the caller derives and checks it.
func (s *Service) apply(r *agentv1.Request) error {
	switch r.Action {
	case agentv1.Action_ACTION_SAVE:
		if r.Vpn == nil {
			return errors.New("Configuration manquante.")
		}
		v := proto.Clone(r.Vpn).(*agentv1.Vpn)
		v.Policy = ""
		// By this computer, IKEv2 comes from the policy, or from the
		// configuration of the computer (computer.go).
		if v.Ikev2 != nil {
			v.Ikev2.Computer, v.Ikev2.PrivateKey, v.Ikev2.Certificate = false, "", ""
			v.Ikev2.CertificateRequest, v.Ikev2.CertificateUntil = "", 0
		}
		ike := v.Ikev2 != nil
		if ike && r.ImportConfig != "" {
			return errors.New("Choisissez un fichier WireGuard ou un compte IPsec, pas les deux.")
		}
		if r.ImportConfig != "" {
			imported, warning, err := ParseImport(r.ImportConfig)
			if err != nil {
				return err
			}
			s.warning = warning
			imported.Name, imported.Id, imported.Place = v.Name, v.Id, v.Place
			v = imported
		}
		// The page and the reach are those of its private network, the
		// state that of its path: none is taken from the interface.
		v.Reach, v.ProbeUrl, v.ProbeText, v.ProbeSigner, v.ProbeFingerprint, v.ProbeKey, v.ProbeAddress = agentv1.Reach_REACH_UNSPECIFIED, "", "", "", "", "", ""
		v.Link, v.Failure, v.Probe, v.Enabled = "off", "", "", false
		idx := slices.IndexFunc(s.state.Vpns, func(old *agentv1.Vpn) bool { return old.Id == v.Id })
		if v.Id != "" && idx < 0 {
			return errors.New("Connexion inconnue.")
		}
		var old *agentv1.Vpn
		if idx < 0 {
			if len(s.state.Vpns) >= MaxVPNs {
				return errors.New("Vous avez atteint la limite de 16 connexions.")
			}
			id, err := s.newID()
			if err != nil {
				return err
			}
			v.Id, v.Uses = id, nil
		} else {
			old = s.state.Vpns[idx]
			if old.Policy != "" {
				return errOrgVPN
			}
			v.Uses = old.Uses
			if v.PrivateKey == "" && !ike {
				v.PrivateKey = old.PrivateKey
			}
			if v.PresharedKey == "" && r.ImportConfig == "" && !ike {
				v.PresharedKey = old.PresharedKey
			}
		}
		// A private network saved with its remote connection, both or
		// neither: the interface shows them as one, under one name.
		if r.Place != nil {
			if r.NewPlace != "" {
				return errors.New("Choisissez un réseau privé ou créez-en un, pas les deux.")
			}
			p, err := s.savePlace(r.Place)
			if err != nil {
				return err
			}
			v.Place, v.Name = p.Id, p.Name
		}
		// A private network made of the connection: its destinations, names
		// and uses go to it, the same effect for its islets.
		if r.NewPlace != "" {
			if v.Place != "" {
				return errors.New("Choisissez un réseau privé ou créez-en un, pas les deux.")
			}
			if len(s.state.Places) >= MaxVPNs {
				return errors.New("Vous avez atteint la limite de 16 réseaux privés.")
			}
			id, err := s.newID()
			if err != nil {
				return err
			}
			if id == v.Id {
				return errors.New("Réessayez.")
			}
			p := &agentv1.Place{Id: id, Name: r.NewPlace, AllowedIps: slices.Clone(v.AllowedIps), Dns: slices.Clone(v.Dns), DnsDomains: slices.Clone(v.DnsDomains), Uses: v.Uses}
			if err := validatePlace(p); err != nil {
				return err
			}
			s.state.Places = append(s.state.Places, p)
			v.Place, v.Uses = id, nil
		}
		if v.Place != "" {
			if placeOf(s.state, v.Place) == nil {
				return errors.New("Réseau privé inconnu.")
			}
			if other := leading(s.state, v.Place); other != nil && other.Id != v.Id {
				return fmt.Errorf("%s mène déjà à ce réseau privé.", other.Name)
			}
			// Given directly, its uses would carry more than the network.
			if len(v.Uses) > 0 {
				return errors.New("Retirez d’abord les îlots de cette connexion : ils recevront le réseau privé.")
			}
		}
		// A private network left without path keeps no use.
		if old != nil && old.Place != "" && old.Place != v.Place {
			if p := placeOf(s.state, old.Place); p != nil && !p.OnSite && len(p.Uses) > 0 {
				return fmt.Errorf("%s est attribué à des îlots et n’aurait plus de chemin : activez son accès sur place ou retirez d’abord ses îlots.", p.Name)
			}
		}
		prepare := func() error { return prepareKeys(v) }
		if ike {
			prepare = func() error { return prepareIKEv2(v, old) }
		}
		if err := prepare(); err != nil {
			return err
		}
		if v.Place == "" {
			if err := Validate(v); err != nil {
				return err
			}
		}
		if idx < 0 {
			s.state.Vpns = append(s.state.Vpns, v)
		} else {
			s.state.Vpns[idx] = v
		}
	case agentv1.Action_ACTION_DELETE:
		idx := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Id == r.Id })
		if idx < 0 {
			return errors.New("Connexion inconnue.")
		}
		if s.state.Vpns[idx].Policy != "" {
			return errOrgVPN
		}
		v := s.state.Vpns[idx]
		// Its private network keeps its uses only with another path.
		p := placeOf(s.state, v.Place)
		lost := len(v.Uses) > 0 || p != nil && !p.OnSite && len(p.Uses) > 0
		if lost && !s.allowed().Assign {
			return errors.New("Les attributions de cette connexion sont fixées sur cet ordinateur.")
		}
		if p != nil && !p.OnSite {
			p.Uses = nil
		}
		s.state.Vpns = slices.Delete(s.state.Vpns, idx, idx+1)
	case agentv1.Action_ACTION_ENROL_ORG_VPN:
		if err := s.enrol(r.Id, r.VpnAddresses, []byte(r.VpnCertificate)); err != nil {
			return err
		}
	case agentv1.Action_ACTION_SET_ORG_VPN_LOGIN:
		if err := s.setOrgLogin(r.Id, r.VpnIdentity, r.VpnPassword); err != nil {
			return err
		}
	case agentv1.Action_ACTION_SAVE_PLACE:
		if _, err := s.savePlace(r.Place); err != nil {
			return err
		}
	case agentv1.Action_ACTION_DELETE_PLACE:
		// A private network goes with its remote connection: the interface
		// shows them as one.
		p := placeOf(s.state, r.Id)
		if p == nil {
			return errors.New("Réseau privé inconnu.")
		}
		if p.Policy != "" {
			return errOrgVPN
		}
		if len(p.Uses) > 0 && !s.allowed().Assign {
			return errors.New("Les attributions de ce réseau privé sont fixées sur cet ordinateur.")
		}
		s.state.Vpns = slices.DeleteFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Place == p.Id })
		s.state.Places = slices.DeleteFunc(s.state.Places, func(q *agentv1.Place) bool { return q.Id == p.Id })
	case agentv1.Action_ACTION_SET_USES:
		uses, err := s.usesOf(r.Id)
		if err != nil {
			return err
		}
		// The computer uses the networks of the policy alone: one of the
		// person is in their space, absent before it opens (split.go).
		if kept, setBy := s.computerKept(); kept && slices.ContainsFunc(r.Uses, hostUse) {
			return errComputerUse(setBy)
		}
		if slices.ContainsFunc(r.Uses, hostUse) && !s.ofPolicy(r.Id) {
			return errors.New("Cet ordinateur n’utilise que les réseaux privés de son organisation.")
		}
		*uses = r.Uses
	case agentv1.Action_ACTION_SET_ENABLED:
		if kept, setBy := s.computerKept(); kept && r.Environment == HostEnvironment {
			return errComputerUse(setBy)
		}
		uses, err := s.usesOf(r.Id)
		if err != nil {
			return err
		}
		use := slices.IndexFunc(*uses, func(u *agentv1.Use) bool { return u.Environment == r.Environment })
		if use < 0 {
			return errors.New("Cette connexion n’est pas attribuée à cet îlot.")
		}
		if (*uses)[use].Required {
			return errors.New("Cette connexion est obligatoire pour cet îlot. Modifiez d’abord son attribution.")
		}
		(*uses)[use].On = r.Enabled
	case agentv1.Action_ACTION_SET_TUNNELS_ONLY:
		if !slices.Contains(s.environments, r.Environment) {
			return errors.New("Îlot inconnu.")
		}
		// The computer may go without direct Internet even without a private
		// network: its exceptions still pass (Plan).
		if r.Enabled && r.Environment != HostEnvironment && s.aside[r.Environment] == nil && len(ForEnvironment(s.effective, r.Environment)) == 0 {
			return errors.New("Attribuez d’abord un réseau privé à cet îlot.")
		}
		if !r.Enabled && s.bound(r.Environment).TunnelsOnly {
			return errImposed
		}
		if kept, setBy := s.computerKept(); kept && !r.Enabled && r.Environment == HostEnvironment {
			return errComputerKept(setBy)
		}
		only := slices.DeleteFunc(slices.Clone(s.state.TunnelsOnly), func(e string) bool { return e == r.Environment })
		if r.Enabled {
			only = append(only, r.Environment)
		}
		slices.Sort(only)
		s.state.TunnelsOnly = only
		if r.Environment != HostEnvironment {
			s.chosenDefaults(r.Environment).OutsideTunnelsAllowed = !r.Enabled
		}
	case agentv1.Action_ACTION_SET_LOCAL_NETWORK:
		if !slices.Contains(s.environments, r.Environment) || r.Environment == HostEnvironment {
			return errors.New("Îlot inconnu.")
		}
		if r.Enabled && s.bound(r.Environment).NoLocal {
			return errImposed
		}
		local := slices.DeleteFunc(slices.Clone(s.state.LocalNetwork), func(e string) bool { return e == r.Environment })
		if r.Enabled {
			local = append(local, r.Environment)
		}
		slices.Sort(local)
		s.state.LocalNetwork = local
		s.chosenDefaults(r.Environment).LocalDenied = !r.Enabled
	case agentv1.Action_ACTION_SET_ISLET_NETWORK:
		// Cutting is always possible; giving back, unless the policy
		// imposes it cut.
		if !slices.Contains(s.environments, r.Environment) || r.Environment == HostEnvironment {
			return errors.New("Îlot inconnu.")
		}
		if r.Enabled && s.bound(r.Environment).NoNetwork {
			return errImposed
		}
		cut := slices.DeleteFunc(slices.Clone(s.state.NoNetwork), func(e string) bool { return e == r.Environment })
		if !r.Enabled {
			cut = append(cut, r.Environment)
		}
		slices.Sort(cut)
		s.state.NoNetwork = cut
		s.chosenDefaults(r.Environment).NetworkAllowed = r.Enabled
	case agentv1.Action_ACTION_SET_WIRED, agentv1.Action_ACTION_SET_WIFI:
		// Without the network VM, a way may be given back, never taken.
		if !s.MediaChoice && !r.Enabled || !slices.Contains(s.environments, r.Environment) || r.Environment == HostEnvironment {
			return errors.New("Îlot inconnu.")
		}
		list, bound := &s.state.NoWired, s.bound(r.Environment).NoWired
		if r.Action == agentv1.Action_ACTION_SET_WIFI {
			list, bound = &s.state.NoWifi, s.bound(r.Environment).NoWiFi
		}
		if r.Enabled && bound {
			return errImposed
		}
		kept := slices.DeleteFunc(slices.Clone(*list), func(e string) bool { return e == r.Environment })
		if !r.Enabled {
			kept = append(kept, r.Environment)
		}
		slices.Sort(kept)
		*list = kept
		if r.Action == agentv1.Action_ACTION_SET_WIFI {
			s.chosenDefaults(r.Environment).WifiAllowed = r.Enabled
		} else {
			s.chosenDefaults(r.Environment).WiredAllowed = r.Enabled
		}
	case agentv1.Action_ACTION_RETRY:
		// The presence at the office is proved again too.
		s.driver.Moved()
	default:
		return errors.New("Action inconnue.")
	}
	return nil
}

// Wake asks for a refresh now, as when the computer is connected
// otherwise: the environments it keeps from the network close at once.
func (s *Service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// AtOffice tells whether a private network proves the presence of the
// computer on the network of its organisation now (ARCHITECTURE.md 9.2);
// never with a driver that cannot prove it.
func (s *Service) AtOffice() bool {
	d, ok := s.driver.(interface{ AtOffice() bool })
	return ok && d.AtOffice()
}

// NetworkChanged tells that the computer joined another network, got
// another address, or that its network now lets it out, after the page of a
// portal: the direct access at the office is cut when it returns
// (ARCHITECTURE.md 9.2), and the tunnels down try again at once (9.3). It
// does not wait for a change in progress.
func (s *Service) NetworkChanged() {
	s.driver.Moved()
	s.retry.Store(true)
	s.Wake()
}

func (s *Service) Run(ctx context.Context) error {
	s.mu.Lock()
	s.follow()
	err := s.driver.Apply(ctx, s.vpns())
	s.mu.Unlock()
	if err != nil {
		// System VMs may still be booting. Keep the host-enforced closure
		// and retry instead of repeatedly stopping them before they can start.
		stop, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		blockErr := s.driver.Block(stop)
		cancel()
		if blockErr != nil {
			return fmt.Errorf("initial network isolation: %v; closing: %w", err, blockErr)
		}
		log.Printf("network: initial configuration not ready: %v; closed until the next try", err)
	}
	ticker := time.NewTicker(refreshPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-ticker.C:
		}
		s.mu.Lock()
		before := s.snapshot()
		if s.retry.Swap(false) {
			s.driver.Retry()
		}
		if s.dropUnsaved || s.markUnsaved {
			s.dropComputerUses()
		}
		var err error
		if s.unread && s.reread() {
			s.follow()
			err = s.driver.Apply(ctx, s.vpns())
		} else {
			err = s.refresh(ctx)
		}
		// A key or an address of the server of a page, learned or changed,
		// is kept with its private network.
		if learned(s.state, s.effective) {
			if err := s.save(); err != nil {
				log.Printf("network: the key of the server of a page not saved: %v", err)
			}
		}
		if errors.Is(err, errNeedsApply) {
			err = s.driver.Apply(ctx, s.vpns())
		}
		if err != nil && ctx.Err() == nil {
			// A command that failed or lasted too long, as during a
			// shortage of memory, leaves the gate closed until the next
			// tick applies everything again: stopping would take the
			// system VMs, and the USB devices, down with osixia-atoll-agent.
			// Only a gate that cannot be closed stops it.
			log.Printf("network: %v; closed until the next try", err)
			if blockErr := s.driver.Block(ctx); blockErr != nil {
				s.mu.Unlock()
				return fmt.Errorf("%v; closing: %w", err, blockErr)
			}
		}
		s.auditTunnels()
		differs := !proto.Equal(before, s.snapshot())
		s.mu.Unlock()
		// A tunnel that came up or went down: the interface learns it now.
		if differs && s.Changed != nil {
			s.Changed()
		}
	}
}

// refresh refreshes the tunnels, or derives and applies them again when the
// certificate of the computer came into force or expired. Called with s.mu
// held.
func (s *Service) refresh(ctx context.Context) error {
	if !s.computerTurned() {
		return s.driver.Refresh(ctx, s.vpns())
	}
	if err := s.derive(); err != nil {
		return err
	}
	return s.driver.Apply(ctx, s.vpns())
}

// Shutdown waits for an in-flight change, then closes the gate permanently
// for this service instance. No late HTTP handler can reopen it afterwards.
func (s *Service) Shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return s.driver.Block(ctx)
}

// vpns is what the driver applies, the effective connections: never nil,
// which would close every environment, when no connection is saved (essai
// du 28 octobre 2026).
func (s *Service) vpns() []*agentv1.Vpn {
	if s.effective == nil {
		return []*agentv1.Vpn{}
	}
	return s.effective
}

// find is the effective connection id.
func (s *Service) find(id string) *agentv1.Vpn {
	for _, e := range s.effective {
		if e.Id == id {
			return e
		}
	}
	return nil
}

// runs tells whether env runs: the computer whenever it is behind the
// firewall VM, and every environment until the interface told which run.
func (s *Service) runs(env string) bool {
	// Kept from the network by cable and by Wi-Fi, it uses no tunnel.
	if slices.Contains(s.noWired(), env) && slices.Contains(s.noWifi(), env) {
		return false
	}
	if env == HostEnvironment {
		return s.HostBehind
	}
	return !s.runningKnown || slices.Contains(s.running, env)
}

// setRunning follows the environments that run: a tunnel none of them uses
// goes down, or up again. Nothing is saved: osixia-atoll-agent starts again taking
// every environment as running.
func (s *Service) setRunning(ctx context.Context, running []string) error {
	// An environment it does not know runs nothing it carries.
	list := slices.DeleteFunc(slices.Clone(running), func(env string) bool { return !slices.Contains(s.environments, env) })
	slices.Sort(list)
	list = slices.Compact(list)
	if s.runningKnown && slices.Equal(list, s.running) {
		return nil
	}
	learned(s.state, s.effective)
	previous, before, known := s.effective, s.running, s.runningKnown
	s.running, s.runningKnown = list, true
	if err := s.derive(); err != nil {
		s.effective, s.running, s.runningKnown = previous, before, known
		return err
	}
	if err := s.driver.Apply(ctx, s.vpns()); err != nil {
		return errors.New("L’application des réseaux privés a échoué. Le réseau concerné reste bloqué ; réessayez.")
	}
	return nil
}

// link gives the index of the link of env, at position i in the list.
func (s *Service) link(env string, i int) int {
	if index, ok := s.Links[env]; ok {
		return index
	}
	return i
}

// allowed are the permissions that apply now, those the policy leaves.
func (s *Service) allowed() Permissions {
	if s.Rights == nil {
		return AllRights
	}
	return s.Rights()
}

// ValidatePortable checks a received personal state without starting tunnels
// or writing keys to disk. take operates on a private copy only.
func ValidatePortable(state *agentv1.StoredState, environments []string) error {
	s := &Service{state: &agentv1.StoredState{Version: stateVersion}, environments: environments}
	return s.take(proto.Clone(state).(*agentv1.StoredState))
}
