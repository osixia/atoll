package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/policy"
)

func TestManagedIsletNetworkRequiresItsFilteredTAP(t *testing.T) {
	definition, err := (isletdomain.Domain{
		ID: "islet-00000001", UID: 64001, GID: 109, TAP: "at-env4", MAC: "52:54:00:10:20:30", PrivateDisk: true,
		GuestAgent: agentipc.ManagedGuestAgentSocket("islet-00000001"), Files: agentipc.ManagedFilesSocket("islet-00000001"),
		TPMSocket: agentipc.ManagedTPMSocket("islet-00000001"), MemoryMiB: 1024, CPUs: 1, Screens: 1,
	}).Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	if uid, mac, err := managedXMLIdentity([]byte(definition), "islet-00000001", "at-env4", "test", true); err != nil || uid != 64001 || mac != "52:54:00:10:20:30" {
		t.Fatalf("filtered interface: %d, %q, %v", uid, mac, err)
	}
	for _, input := range []string{
		strings.Replace(definition, "at-env4", "at-env5", 1),
		strings.Replace(definition, "type='ethernet'", "type='user'", 1),
		strings.Replace(definition, "<interface type='ethernet'>", "<interface type='ethernet'><source dev='other'/>", 1),
		strings.Replace(definition, "52:54:00:10:20:30", "53:54:00:10:20:30", 1),
		strings.Replace(definition, "state='down'", "state='up'", 1),
		strings.Replace(definition, "<audio id='1' type='none'/>", "", 1),
		strings.Replace(definition, "type='none'", "type='spice'", 1),
		strings.Replace(definition, "<seclabel model='dac' relabel='no'/>", "", 1),
		strings.Replace(definition, "relabel='no'/></source>", "relabel='yes'/></source>", 1),
		strings.Replace(definition, agentipc.ManagedGuestAgentSocket("islet-00000001"), agentipc.ManagedGuestAgentSocket("islet-00000002"), 1),
		strings.Replace(definition, agentipc.ManagedFilesSocket("islet-00000001"), "/run/user/1000/files.sock", 1),
		strings.Replace(definition, "<channel type='null'>", "<channel type='null'><source mode='bind' path='/run/x'/>", 1),
		strings.Replace(definition, "<channel type='null'>", "<channel type='pty'>", 1),
		strings.Replace(definition, isletdomain.PresenceChannel, "net.osixia.atoll.other", 1),
		strings.Replace(definition, "<source mode='bind' path='"+agentipc.ManagedFilesSocket("islet-00000001"), "<source mode='connect' path='"+agentipc.ManagedFilesSocket("islet-00000001"), 1),
	} {
		if _, _, err := managedXMLIdentity([]byte(input), "islet-00000001", "at-env4", "test", true); err == nil {
			t.Fatalf("unsafe interface accepted: %s", input)
		}
	}
}

func TestManagedNetworkChecksTheOriginalDiskOfALiveTransientIslet(t *testing.T) {
	const id = "islet-00000001"
	path := filepath.Join(agentipc.IsletStorage, "test", id, "disk.qcow2")
	def, err := (isletdomain.Domain{
		ID: id, UID: 64001, GID: 64001, TAP: "at-env4", MAC: "52:54:00:10:20:30",
		Disk: path, PrivateDisk: true, Transient: true, MemoryMiB: 1024, CPUs: 1, Screens: 1,
		TPMSocket: agentipc.ManagedTPMSocket(id),
	}).Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw string, inactive bool) error {
		_, _, err := managedXMLIdentity([]byte(raw), id, "at-env4", "test", inactive)
		return err
	}
	if err := check(def, true); err != nil {
		t.Fatal(err)
	}
	source := "<source file='" + path + "'><seclabel model='dac' relabel='no'/></source>"
	overlay := "<source file='" + path + ".TRANSIENT-" + agentipc.EnvironmentDomain(id) + "'/>"
	live := strings.Replace(def, source, overlay+"<backingStore type='file'>"+source+"</backingStore>", 1)
	if err := check(live, false); err != nil {
		t.Fatal(err)
	}
	if check(live, true) == nil {
		t.Fatal("temporary overlay accepted in the inactive definition")
	}
	for _, invalid := range []string{
		strings.Replace(live, "<transient/>", "", 1),
		strings.Replace(live, ".TRANSIENT-osixia-atoll-islet-00000001", ".TRANSIENT-osixia-atoll-islet-00000002", 1),
		strings.ReplaceAll(live, "/test/", "/other/"),
		strings.Replace(live, source, strings.Replace(source, path, path+".other", 1), 1),
		strings.Replace(live, source, source+source, 1),
		strings.Replace(live, source, "", 1),
		strings.Replace(live, "relabel='no'", "relabel='yes'", 1),
		strings.Replace(live, "at-env4", "at-env5", 1),
	} {
		if err := check(invalid, false); err == nil {
			t.Errorf("unsafe live definition accepted: %s", invalid)
		}
	}
}

func TestManagedIsletLifecycleUsesTheStationLock(t *testing.T) {
	var commands []string
	state := byte('3')
	virsh := func(_ context.Context, command string) ([]byte, error) {
		commands = append(commands, command)
		switch command {
		case "resume":
			state = '1'
		case "suspend":
			state = '3'
		case "shutdown":
			state = '5'
		}
		return []byte("state.state=" + string(state) + "\n"), nil
	}
	ctx := context.Background()
	for _, phase := range []agentv1.StationLock_Phase{
		agentv1.StationLock_PHASE_PAUSED, agentv1.StationLock_PHASE_LOCKED, agentv1.StationLock_PHASE_OFF,
	} {
		actions := []agentv1.Action{agentv1.Action_ACTION_MANAGED_ISLET_START}
		if phase != agentv1.StationLock_PHASE_OFF {
			actions = append(actions, agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN, agentv1.Action_ACTION_MANAGED_ISLET_KILL)
		}
		for _, action := range actions {
			if _, err := managedLifecycle(ctx, action, phase, virsh); err == nil {
				t.Fatalf("%s allowed in %s", action, phase)
			}
		}
	}
	if len(commands) != 0 {
		t.Fatalf("libvirt was called during refused requests: %v", commands)
	}
	if _, err := managedLifecycle(ctx, agentv1.Action_ACTION_MANAGED_ISLET_START, agentv1.StationLock_PHASE_UNSPECIFIED, virsh); err != nil {
		t.Fatal(err)
	}
	if _, err := managedLifecycle(ctx, agentv1.Action_ACTION_MANAGED_ISLET_PAUSE, agentv1.StationLock_PHASE_LOCKED, virsh); err != nil {
		t.Fatal(err)
	}
	if _, err := managedLifecycle(ctx, agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN, agentv1.StationLock_PHASE_UNSPECIFIED, virsh); err != nil {
		t.Fatal(err)
	}
	if want := []string{"domstats", "resume", "domstats", "domstats", "suspend", "domstats", "domstats", "resume", "shutdown", "domstats"}; !slices.Equal(commands, want) {
		t.Fatalf("libvirt commands: %v", commands)
	}
	// At the end of the lock, the islets close for the computer to turn off.
	for _, action := range []agentv1.Action{agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN, agentv1.Action_ACTION_MANAGED_ISLET_KILL} {
		if _, err := managedLifecycle(ctx, action, agentv1.StationLock_PHASE_OFF, virsh); err != nil {
			t.Fatalf("%s refused at the end of the lock: %v", action, err)
		}
	}
}

// Closing an islet in pause resumes it first: that resume goes through the
// admission of the islets (the separation of the archipelagos, the memory),
// and refused, the islet stays in pause, neither shut down nor forced off.
func TestManagedIsletCloseResumesThroughAdmission(t *testing.T) {
	unspecified := agentv1.StationLock_PHASE_UNSPECIFIED
	shutdown := agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN
	start := agentv1.Action_ACTION_MANAGED_ISLET_START
	for _, c := range []struct {
		action  agentv1.Action
		phase   agentv1.StationLock_Phase
		command string
		want    bool
	}{
		{start, unspecified, "start", true},
		{start, unspecified, "resume", true},
		{shutdown, unspecified, "resume", true},
		{shutdown, unspecified, "shutdown", false},
		{shutdown, agentv1.StationLock_PHASE_OFF, "resume", false},
		{agentv1.Action_ACTION_MANAGED_ISLET_KILL, unspecified, "destroy", false},
		{agentv1.Action_ACTION_MANAGED_ISLET_PAUSE, unspecified, "suspend", false},
	} {
		if got := admitsFirst(c.action, c.phase, c.command); got != c.want {
			t.Errorf("admitsFirst(%s, %s, %s) = %v", c.action, c.phase, c.command, got)
		}
	}
	var commands []string
	run := func(_ context.Context, command string) ([]byte, error) {
		if admitsFirst(shutdown, unspecified, command) {
			return nil, errors.New(errApart)
		}
		commands = append(commands, command)
		return []byte("state.state=3\n"), nil
	}
	if _, err := managedLifecycle(context.Background(), shutdown, unspecified, run); err == nil || err.Error() != errApart {
		t.Fatalf("closed beside a separated archipelago: %v", err)
	}
	if !slices.Equal(commands, []string{"domstats"}) {
		t.Fatalf("libvirt commands after a refused resume: %v", commands)
	}
}

// A fast start and shutdown can fit between two interface observations.
// The disk must already be protected when the command reaches libvirt,
// even across a restart and without a single SET_RUNNING.
func TestManagedStartRecordsUseBeforeLibvirt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	owners, err := envlist.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := owners.Add(envlist.Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{owner: e.Person, uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
	if err := owners.BindDomain(e.ID, d.owner, d.uuid, 1001); err != nil {
		t.Fatal(err)
	}
	lost := errors.New("lost reply")
	virsh := func(_ context.Context, command string) ([]byte, error) {
		reopened, err := envlist.Open(path, nil)
		if err != nil || command != "start" || !reopened.Entries()[0].Used() {
			t.Fatalf("disk unprotected at %s: %v", command, err)
		}
		return nil, lost
	}
	if _, err := (&managedIslets{}).start(t.Context(), d, owners, e.ID, virsh); !errors.Is(err, lost) || !owners.Entries()[0].Used() {
		t.Fatalf("uncertain start: %v", err)
	}
	if err := owners.SetManagedFresh(e.ID, d.owner, d.uuid, true); err != nil {
		t.Fatal(err)
	}
	if err := owners.Opened([]string{e.ID}); err != nil || !owners.Entries()[0].Fresh {
		t.Fatal("a delayed running notification undid the reset")
	}
	if _, err := (&managedIslets{}).start(t.Context(), d, owners, e.ID, virsh); !errors.Is(err, lost) {
		t.Fatal(err)
	}
	if err := owners.Reset(e.ID); err != nil || !owners.Entries()[0].Used() {
		t.Fatal("a delayed reset acknowledgement undid the next start")
	}
	if err := owners.SetManagedFresh(e.ID, d.owner, d.uuid, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := (&managedIslets{}).start(t.Context(), d, owners, e.ID, func(context.Context, string) ([]byte, error) {
		t.Fatal("started without a durable first use")
		return nil, nil
	}); err == nil {
		t.Fatal("first use write failure ignored")
	}
}

func TestManagedIsletRegistrationRejectsAliases(t *testing.T) {
	domains := &managedIslets{}
	const uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := domains.register("islet-00000001=" + uuid + "=alice"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"islet-00000001=" + uuid + "=bob", "islet-00000002=" + uuid + "=alice", "usb=" + uuid + "=alice", "islet-00000003=" + uuid} {
		if err := domains.register(value); err == nil {
			t.Fatalf("registered %q", value)
		}
	}
}

// Removal and reset of a managed islet go through the islets' own path,
// which undefines it first; another person learns nothing of it.
func TestManagedIsletRemovalStaysWithItsOwner(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	domains := &managedIslets{domains: map[string]*managedIslet{entry.ID: {owner: "alice"}}}
	current := "alice"
	calls := 0
	call := withManagedIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		calls++
		return &agentv1.Response{}
	}, domains, owners, func() string { return current }, func() bool { return true }, nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, func(string) error { return nil })
	for _, action := range []agentv1.Action{
		agentv1.Action_ACTION_REMOVE_ISLET, agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, agentv1.Action_ACTION_COMPLETE_ISLET_RESET,
	} {
		request := &agentv1.Request{Action: action, Environment: entry.ID}
		current = "bob"
		if reply := call(context.Background(), request); reply.GetError() != "Îlot inconnu." {
			t.Fatalf("%s disclosed another person's islet: %q", action, reply.GetError())
		}
		current = "alice"
		before := calls
		if reply := call(context.Background(), request); reply.GetError() != "" || calls != before+1 {
			t.Fatalf("%s did not reach the islets' path: %q", action, reply.GetError())
		}
	}
}

func TestUncheckedManagedIsletStaysUnavailable(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	domains := &managedIslets{}
	if err := domains.register(entry.ID + "=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee=alice"); err != nil {
		t.Fatal(err)
	}
	if err := domains.prepare(context.Background(), entry.ID, domains.registered(entry.ID)); err == nil {
		t.Fatal("an islet was checked without the agent's list")
	}
	if domains.lookup(entry.ID) != nil || len(domains.snapshot()) != 0 {
		t.Fatal("an unchecked islet is offered to the other paths")
	}
	calls := 0
	call := withManagedIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		calls++
		return &agentv1.Response{}
	}, domains, owners, func() string { return "alice" }, func() bool { return true }, nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, func(string) error { return nil })
	// Checked a moment ago: answered at once, without libvirt.
	reply := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_STATE, Environment: entry.ID})
	if !strings.Contains(reply.GetError(), "indisponible") || calls != 0 {
		t.Fatalf("unchecked islet: %q, %d calls", reply.GetError(), calls)
	}
}

func TestBoundIsletWithoutRegistrationStaysPrivate(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := owners.BindDomain(entry.ID, "alice", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 64001); err != nil {
		t.Fatal(err)
	}
	calls := 0
	call := withManagedIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		calls++
		return &agentv1.Response{}
	}, &managedIslets{}, owners, func() string { return "bob" }, func() bool { return true }, nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, func(string) error { return nil })
	reply := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_ISLET, Environment: entry.ID})
	if reply.GetError() != "Îlot inconnu." || calls != 0 {
		t.Fatalf("another person reached the removal: %q, %d calls", reply.GetError(), calls)
	}
}

func TestParseDomainStates(t *testing.T) {
	out := "Domain: 'osixia-atoll-islet-00000001'\n  state.state=1\n  state.reason=1\n\nDomain: 'osixia-atoll-islet-00000002'\n  state.state=5\n\nDomain: 'other'\n  state.state=99\n"
	states, seen := parseDomainStates(out)
	if len(states) != 2 || states["osixia-atoll-islet-00000001"] != agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING ||
		states["osixia-atoll-islet-00000002"] != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
		t.Fatalf("states: %v", states)
	}
	// One in a state not read is still seen: never told absent.
	if !seen["other"] || !seen["osixia-atoll-islet-00000001"] || seen["osixia-atoll-islet-00000003"] {
		t.Fatalf("seen: %v", seen)
	}
}

// The copy of an islet is refused by the agent itself when the policy
// refuses it, for every islet or for its instance (ARCHITECTURE.md 12.11).
func TestCopyRefusedByPolicy(t *testing.T) {
	off := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	signed := envlist.Entry{ID: "islet-00000001", Instance: "travail", Publisher: "osixia", PublisherIslet: "debian"}
	if copyRefused(policy.Policy{}, signed) {
		t.Fatal("refused without a policy")
	}
	if !copyRefused(policy.Policy{IsletCopies: off}, signed) {
		t.Fatal("allowed although every copy is refused")
	}
	proposed := &policy.Setting[policy.Permission]{Value: false}
	if copyRefused(policy.Policy{IsletCopies: proposed}, signed) {
		t.Fatal("a proposed refusal bound the person")
	}
}

// The firmware of an islet goes only to the copy just made of it: an islet
// never started over the image its last freeze made, once
// (ARCHITECTURE.md 12.11); never to another islet of the person.
func TestCopyFirmwareOnlyToTheCopyJustMade(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for range 3 {
		e, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	source, copy, other := ids[0], ids[1], ids[2]
	frozen := strings.Repeat("b", 64)
	for _, id := range []string{copy, other} {
		if err := owners.SetReference(id, "alice", frozen); err != nil {
			t.Fatal(err)
		}
	}
	// The other islet over that image was started since.
	uuid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := owners.BindDomain(other, "alice", uuid, 64001); err != nil {
		t.Fatal(err)
	}
	if err := owners.SetManagedFresh(other, "alice", uuid, false); err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{domains: map[string]*managedIslet{}}
	for _, id := range ids {
		d := &managedIslet{owner: "alice"}
		d.ready.Store(true)
		m.domains[id] = d
	}
	ctx := context.Background()
	refused := func(to string) bool {
		err := m.copyFirmware(ctx, source, m.lookup(source), to, owners, "alice")
		return err != nil && (strings.Contains(err.Error(), "no copy") || strings.Contains(err.Error(), "not the copy"))
	}
	if !refused(copy) {
		t.Fatal("firmware given without a freeze")
	}
	m.allowCopy(source, frozen)
	if !refused(other) {
		t.Fatal("firmware given to an islet already started")
	}
	if !refused(copy) {
		t.Fatal("authorization of the freeze used twice")
	}
	m.allowCopy(source, strings.Repeat("c", 64))
	if !refused(copy) {
		t.Fatal("firmware given to an islet over another image")
	}
	m.allowCopy(source, frozen)
	if print, ok := m.takeCopy(source); !ok || print != frozen {
		t.Fatal("authorization of the freeze lost")
	}
}

// The former version a renewal kept is past its days for the agent itself,
// which refuses to go back to it (REVERT_ISLET), whatever the interface shows.
func TestPreviousExpired(t *testing.T) {
	kept := time.Unix(1_000_000, 0)
	entry := envlist.Entry{ID: "islet-00000001", Instance: "travail", Publisher: "osixia", PublisherIslet: "debian",
		Previous: &envlist.Previous{Version: "1.0.0", Image: strings.Repeat("a", 64), KeptUnix: kept.Unix()}}
	p := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/debian", PreviousDays: &policy.Setting[int]{Value: 2, Imposed: true}}}}
	if previousExpired(policy.Policy{}, entry, kept.Add(1000*24*time.Hour)) {
		t.Fatal("expired without days in the policy")
	}
	if previousExpired(p, entry, kept.Add(47*time.Hour)) {
		t.Fatal("expired before its days")
	}
	if !previousExpired(p, entry, kept.Add(48*time.Hour)) {
		t.Fatal("kept past its days")
	}
	if previousExpired(p, envlist.Entry{ID: entry.ID}, kept.Add(48*time.Hour)) {
		t.Fatal("an islet without former version expired")
	}
}

// The memory and the processors the policy imposes are osixia-atoll-agent's, whatever
// the interface asks; what it only offers leaves the request
// (ARCHITECTURE.md 11.1.1).
func TestImposedAllotment(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice", Publisher: "osixia", Islet: "debian", Instance: "travail", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/debian",
		MemoryMiB: &policy.Setting[int]{Value: 4096, Imposed: true}, CPUs: &policy.Setting[int]{Value: 2}}}}
	m := &managedIslets{}
	if memory, cpus := m.imposedAllotment(entry.ID, owners, p, 16384, 8); memory != 4096 || cpus != 8 {
		t.Fatalf("imposed: %d MiB, %d processors", memory, cpus)
	}
	if memory, cpus := m.imposedAllotment(entry.ID, owners, policy.Policy{}, 16384, 8); memory != 16384 || cpus != 8 {
		t.Fatalf("without a policy: %d MiB, %d processors", memory, cpus)
	}
}

// An islet the interface keeps without a VM here is told absent, for it to
// be removed; one of another person, or before the admission, stays unknown.
func TestManagedIsletWithoutVMIsAbsent(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bobs, err := owners.Add(envlist.Identity{Person: "bob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, admitted := "alice", true
	call := withManagedIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{}
	}, &managedIslets{domains: map[string]*managedIslet{}}, owners, func() string { return current }, func() bool { return admitted }, nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, func(string) error { return nil })
	state := func(id string) *agentv1.Response {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_STATE, Environment: id})
	}
	if r := state("islet-00000004"); r.GetError() != "" || r.GetPilotIsletState() != agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT {
		t.Fatalf("islet without VM: %v %q", r.GetPilotIsletState(), r.GetError())
	}
	for _, id := range []string{bobs.ID, "../islet-00000004"} {
		if r := state(id); r.GetError() != "Îlot inconnu." || r.GetPilotIsletState() != agentv1.PilotIsletState_PILOT_ISLET_STATE_UNSPECIFIED {
			t.Fatalf("%s: %v %q", id, r.GetPilotIsletState(), r.GetError())
		}
	}
	admitted = false
	if r := state("islet-00000004"); r.GetError() != "Îlot inconnu." {
		t.Fatalf("before the admission: %v %q", r.GetPilotIsletState(), r.GetError())
	}
}

func TestIncompatibleIsletOnlyReportsStopped(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	owners, err := envlist.Open(filepath.Join(dir, "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := entry.ID
	t.Setenv("NAME", agentipc.EnvironmentDomain(id))
	script := `#!/bin/bash
case "$4" in
domname) echo "$NAME" ;;
domstats) echo "Domain: '$NAME'"; echo "state.state=$CODE" ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", owner: entry.Person}
	domains := &managedIslets{domains: map[string]*managedIslet{id: d}}
	d.incompatible.Store(true)
	for _, code := range []string{"1", "3", "4", "5", "7", "unknown"} {
		t.Setenv("CODE", code)
		got := d.unavailableState(context.Background(), id)
		var want agentv1.PilotIsletState
		if code == "5" {
			want = agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF
		}
		bulk := managedStates(context.Background(), domains, owners, entry.Person, nil, nil)
		if got != want || bulk.ManagedIsletStates[id] != want || d.ready.Load() {
			t.Fatalf("code %s: %v, %v", code, got, bulk)
		}
	}
	t.Setenv("CODE", "5")
	if other := managedStates(context.Background(), domains, owners, "bob", nil, nil); len(other.ManagedIsletStates) != 0 {
		t.Fatal("state disclosed to another person")
	}
}
