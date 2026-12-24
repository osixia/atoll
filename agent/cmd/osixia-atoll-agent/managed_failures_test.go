package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/policy"
)

// failingIslets are two open islets over a virsh whose files say their
// state and which commands fail.
type failingIslets struct {
	t       *testing.T
	dir     string
	m       *managedIslets
	ids     [2]string
	islets  [2]*managedIslet
	station *stationLock
	told    atomic.Int32
	call    func(context.Context, *agentv1.Request) *agentv1.Response
	replay  func(*agentv1.Request) *agentv1.Response
}

func newFailingIslets(t *testing.T) *failingIslets {
	t.Helper()
	pause, retry := networkPause, networkRetryTime
	networkPause, networkRetryTime = time.Millisecond, time.Hour
	f := &failingIslets{t: t, dir: t.TempDir(), station: newStationLock(nil, nil, nil)}
	script := `#!/bin/bash
d='` + f.dir + `' uuid="$5"
case "$4" in
domname) cat "$d/$uuid.name" ;;
domstats) echo "state.state=$(cat "$d/$uuid.state")" ;;
dumpxml) cat "$d/$uuid.xml" ;;
domif-setlink)
	[ -e "$d/$uuid.fail-$7" ] && exit 1
	echo "$7" >> "$d/$uuid.links" ;;
*) exit 1 ;;
esac
`
	f.write("virsh", script)
	if err := os.Chmod(filepath.Join(f.dir, "virsh"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", f.dir+":"+os.Getenv("PATH"))
	owners, err := envlist.Open(filepath.Join(f.dir, "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.m = &managedIslets{owners: owners, domains: map[string]*managedIslet{}}
	for i := range f.ids {
		entry, err := owners.Add(envlist.Identity{Person: "alice", Publisher: "osixia", Islet: "debian", Version: "1"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		uuid := fmt.Sprintf("aaaaaaaa-bbbb-cccc-dddd-%012d", i+1)
		if err := owners.BindDomain(entry.ID, "alice", uuid, 64001+i); err != nil {
			t.Fatal(err)
		}
		tap, mac := fmt.Sprintf("at-env%d", i+1), fmt.Sprintf("52:54:00:10:20:%02d", i+30)
		definition, err := (isletdomain.Domain{ID: entry.ID, UID: 64001 + i, GID: 109, TAP: tap, MAC: mac, PrivateDisk: true,
			TPMSocket: agentipc.ManagedTPMSocket(entry.ID), MemoryMiB: 1024, CPUs: 1, Screens: 1}).Definition("linux")
		if err != nil {
			t.Fatal(err)
		}
		f.write(uuid+".xml", asLibvirt(definition))
		f.write(uuid+".name", agentipc.EnvironmentDomain(entry.ID))
		f.write(uuid+".state", "1")
		d := &managedIslet{uuid: uuid, owner: "alice", tap: tap, mac: mac, network: true, display: &isletPilotDisplay{hypervisorUID: uint32(64001 + i)}}
		d.ready.Store(true)
		f.ids[i], f.islets[i], f.m.domains[entry.ID] = entry.ID, d, d
	}
	f.call = withManagedIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, f.m, owners,
		func() string { return "alice" }, func() bool { return true }, f.station, managedUSBAccess{},
		func() policy.Policy { return policy.Policy{} }, func(string) error { return nil })
	f.replay = func(*agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	f.m.boots.Store(&isletBoots{station: f.station, changed: func() { f.told.Add(1) },
		replay: func(_ context.Context, r *agentv1.Request) *agentv1.Response { return f.replay(r) }})
	t.Cleanup(func() {
		for _, d := range f.islets {
			d.boot.mu.Lock()
			d.boot.forgetFailures()
			d.boot.mu.Unlock()
		}
		// A try begun ends before the times go back.
		f.station.transition(func(agentv1.StationLock_Phase) {})
		networkPause, networkRetryTime = pause, retry
	})
	return f
}

func (f *failingIslets) write(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// failing makes the network of the islet i fail to plug, or work again.
func (f *failingIslets) failing(i int, on bool) {
	name := f.islets[i].uuid + ".fail-up"
	if on {
		f.write(name, "")
	} else if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *failingIslets) links(i int) []string {
	raw, _ := os.ReadFile(filepath.Join(f.dir, f.islets[i].uuid+".links"))
	return strings.Fields(string(raw))
}

func (f *failingIslets) armed(i int) bool {
	b := &f.islets[i].boot
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.networkRetry != nil
}

func (f *failingIslets) networkless() []string {
	ids, _ := f.m.failures("alice")
	return ids
}

// fail lets the close tries of the islet i end without network.
func (f *failingIslets) fail(i int) {
	f.t.Helper()
	f.failing(i, true)
	f.m.giveNetwork(f.ids[i], f.islets[i])
	if !slices.Contains(f.networkless(), f.ids[i]) || !f.armed(i) {
		f.t.Fatal("failure not told, or not tried again")
	}
}

// later is the try of the minute, at once.
func (f *failingIslets) later(i int) {
	d := f.islets[i]
	d.boot.mu.Lock()
	d.boot.disarmNetwork()
	d.boot.mu.Unlock()
	f.m.tryNetwork(f.ids[i], d, d.boot.run.Load(), laterTry)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(what)
}

// A network that cannot be plugged is told once, tried again by one timer
// until it is, for its islet alone.
func TestNetworkTriedAgain(t *testing.T) {
	f := newFailingIslets(t)
	f.m.giveNetwork(f.ids[0], f.islets[0])
	if f.networkless() != nil || f.armed(0) || f.told.Load() != 0 || !slices.Equal(f.links(0), []string{"up"}) {
		t.Fatal("a timer or a failure without cause")
	}
	f.fail(0)
	f.fail(1)
	if ids, _ := f.m.failures("bob"); ids != nil {
		t.Fatal("told to someone else")
	}
	f.later(0)
	if !f.armed(0) || f.told.Load() != 2 {
		t.Fatalf("a try that fails: told %d times", f.told.Load())
	}
	networkRetryTime = time.Millisecond
	f.failing(0, false)
	d := f.islets[0]
	d.boot.mu.Lock()
	d.boot.disarmNetwork()
	d.boot.mu.Unlock()
	f.m.armNetwork(f.ids[0], d)
	eventually(t, "not plugged by its timer", func() bool { return !slices.Contains(f.networkless(), f.ids[0]) })
	if f.armed(0) || !f.armed(1) || !slices.Equal(f.networkless(), []string{f.ids[1]}) || f.told.Load() != 3 {
		t.Fatal("the other islet changed, or a timer left")
	}
}

// Its checks failing is the same failure, its link put down each time.
func TestNetworkIdentityFailure(t *testing.T) {
	f := newFailingIslets(t)
	f.islets[0].display.hypervisorUID++
	f.m.giveNetwork(f.ids[0], f.islets[0])
	if !f.armed(0) || slices.Contains(f.links(0), "up") || len(f.links(0)) != networkTries {
		t.Fatal("plugged without its checks", f.links(0))
	}
	// Its link not known to be down is no mere network not plugged.
	f.write(f.islets[0].uuid+".fail-down", "")
	var unplugged networkNotPlugged
	if err := f.m.setNetwork(t.Context(), f.ids[0], f.islets[0]); err == nil || errors.As(err, &unplugged) {
		t.Fatalf("a failed cut: %v", err)
	}
}

// The stop, a new start, a network cut or an islet gone end the tries; a
// try armed before gives nothing afterwards.
func TestNetworkTriesEnd(t *testing.T) {
	for name, end := range map[string]func(*failingIslets){
		"stopped":   func(f *failingIslets) { f.m.followRun(f.ids[0], f.islets[0], "Stopped Destroyed") },
		"crashed":   func(f *failingIslets) { f.m.followRun(f.ids[0], f.islets[0], "Crashed Panicked") },
		"restarted": func(f *failingIslets) { f.islets[0].coldStart(context.Background(), &agentv1.Request{}) },
		"stop unseen": func(f *failingIslets) {
			f.write(f.islets[0].uuid+".state", "5")
			f.later(0)
		},
		"network no longer allowed": func(f *failingIslets) {
			f.station.transition(func(agentv1.StationLock_Phase) { f.islets[0].network = false })
			f.later(0)
		},
		"removed": func(f *failingIslets) {
			f.m.mu.Lock()
			delete(f.m.domains, f.ids[0])
			f.m.mu.Unlock()
			f.later(0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFailingIslets(t)
			f.fail(0)
			run := f.islets[0].boot.run.Load()
			f.failing(0, false)
			end(f)
			if f.armed(0) || f.networkless() != nil {
				t.Fatal("still failing")
			}
			if name == "restarted" {
				f.m.tryNetwork(f.ids[0], f.islets[0], run, laterTry)
				f.m.networkNotGiven(f.ids[0], f.islets[0], run)
				if f.armed(0) || f.networkless() != nil {
					t.Fatal("the former boot tells of the new one")
				}
			}
			if len(f.links(0)) != 0 {
				t.Fatal("plugged", f.links(0))
			}
		})
	}
}

// In pause the failure stays, without a timer; the resume tries again.
// Locked, no try, later.
func TestNetworkTriesPause(t *testing.T) {
	f := newFailingIslets(t)
	f.fail(0)
	f.m.followRun(f.ids[0], f.islets[0], "Suspended Paused")
	if f.armed(0) || len(f.networkless()) != 1 {
		t.Fatal("tried in pause")
	}
	f.failing(0, false)
	// A pause no event told.
	f.write(f.islets[0].uuid+".state", "3")
	f.later(0)
	if f.armed(0) || len(f.links(0)) != 0 || len(f.networkless()) != 1 {
		t.Fatal("plugged in pause")
	}
	f.write(f.islets[0].uuid+".state", "1")
	f.station.mu.Lock()
	f.station.phase = agentv1.StationLock_PHASE_LOCKED
	f.station.mu.Unlock()
	f.later(0)
	if !f.armed(0) || len(f.links(0)) != 0 {
		t.Fatal("plugged while locked")
	}
	f.station.mu.Lock()
	f.station.phase = agentv1.StationLock_PHASE_UNSPECIFIED
	f.station.mu.Unlock()
	f.m.followRun(f.ids[0], f.islets[0], "Suspended Paused")
	networkRetryTime = time.Millisecond
	f.m.followRun(f.ids[0], f.islets[0], "Resumed Unpaused")
	eventually(t, "not tried after its resume", func() bool { return f.networkless() == nil })
}

// A request that turns the network on ends as an answer does; a cut that
// fails stays an error, and ends the tries.
func TestNetworkRequestFails(t *testing.T) {
	f := newFailingIslets(t)
	ask := func(on bool) string {
		return f.call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_NETWORK, Environment: f.ids[0], Enabled: on}).GetError()
	}
	f.failing(0, true)
	if err := ask(true); err != "" {
		t.Fatalf("told twice: %s", err)
	}
	eventually(t, "failure not told", func() bool { return f.armed(0) })
	f.write(f.islets[0].uuid+".fail-down", "")
	if ask(false) == "" {
		t.Fatal("a failed cut hidden")
	}
	if f.armed(0) || f.networkless() != nil {
		t.Fatal("a cut told as a network not plugged")
	}
	f.failing(0, false)
	if err := ask(true); err != "" || f.networkless() != nil {
		t.Fatal(err)
	}
}

// A device that waited and is not given is told, without another try, until
// it is given, taken back, unplugged or its islet off.
func TestUSBNotGiven(t *testing.T) {
	f := newFailingIslets(t)
	plugged := fakePlugged(t, map[string]string{"usb:1-2": stickMark, "host:3:4": camMark})
	fakeHostUSB(t)("3-1", "4", "A")
	id, d := f.ids[0], f.islets[0]
	stick := &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2@" + stickMark, Environment: id}
	host := &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, Id: "3:4@" + camMark, Environment: id, Enabled: true}
	tries := 0
	refused := func(*agentv1.Request) *agentv1.Response { tries++; return &agentv1.Response{Error: "no"} }
	give := func() {
		asks := map[string]usbAsk{usbKey(stick): {stick, stickMark}, usbKey(host): {host, camMark}}
		d.boot.mu.Lock()
		d.boot.begin(asks)
		d.boot.mu.Unlock()
		f.m.give(id, d, asks)
	}
	usb := func() []*agentv1.IsletUsbFailure { _, usb := f.m.failures("alice"); return usb }
	f.replay = refused
	give()
	if got := usb(); len(got) != 2 || tries != 2 || got[0].BusId != "1-2@"+stickMark || got[0].OfComputer || got[1].BusId != "3-1@"+camMark || !got[1].OfComputer || got[0].Islet != id {
		t.Fatalf("%v after %d tries", got, tries)
	}
	if _, other := f.m.failures("bob"); other != nil {
		t.Fatal("told to someone else")
	}
	// Unplugged from the USB VM, plugged again on the same socket.
	told := f.told.Load()
	f.m.usbForget("usb:1-2", "another")
	if len(usb()) != 2 {
		t.Fatal("another device forgot this one")
	}
	f.m.usbForget("usb:1-2", stickMark)
	if got := usb(); len(got) != 1 || f.told.Load() == told {
		t.Fatal("told once unplugged", got)
	}
	// Unplugged from the computer.
	plugged.set("host:3:4", "")
	if usb() != nil {
		t.Fatal("told once unplugged from the computer")
	}
	// Unplugged while it waited.
	give()
	if got := usb(); len(got) != 1 || got[0].BusId != "1-2@"+stickMark {
		t.Fatal(got)
	}
	// Given elsewhere.
	f.m.usbGiven(f.islets[1], stick)
	if usb() != nil {
		t.Fatal("told once given")
	}
	// Taken back while it is given.
	f.replay = func(r *agentv1.Request) *agentv1.Response { f.m.usbTaken(r); return refused(r) }
	give()
	if usb() != nil {
		t.Fatal("told once taken back")
	}
	f.replay = refused
	give()
	f.m.followRun(id, d, "Stopped Shutdown")
	if usb() != nil {
		t.Fatal("told once off")
	}
	// A new start meanwhile: nothing of the former boot.
	f.replay = func(r *agentv1.Request) *agentv1.Response {
		d.coldStart(context.Background(), &agentv1.Request{})
		return refused(r)
	}
	give()
	if usb() != nil {
		t.Fatal("the former boot tells of the new one")
	}
}

// The marks of the devices of the tests (agentipc.USBRef).
const (
	stickMark = "00000000000000a1"
	camMark   = "00000000000000b2"
)

// fakeBus is what is plugged, by usbKey.
type fakeBus struct {
	mu      sync.Mutex
	devices map[string]string
}

func (b *fakeBus) set(key, identity string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.devices[key] = identity
}

func fakePlugged(t *testing.T, devices map[string]string) *fakeBus {
	t.Helper()
	b := &fakeBus{devices: devices}
	former := usbIdentity
	usbIdentity = func(_ *managedIslets, key string) string {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.devices[key]
	}
	t.Cleanup(func() { usbIdentity = former })
	return b
}

// What waits, and what a relaunch gives again, is for the device plugged
// when it was asked: another on the same socket, or the same one plugged
// again, gets nothing from it. On the USB VM as on the computer.
func TestUSBWaitsForTheSameDevice(t *testing.T) {
	for _, request := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2@" + stickMark},
		{Action: agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, Id: "3:4@" + stickMark, Enabled: true},
	} {
		key := usbKey(request)
		t.Run(key, func(t *testing.T) {
			f := newFailingIslets(t)
			plugged := fakePlugged(t, map[string]string{key: stickMark})
			id, d := f.ids[0], f.islets[0]
			request.Environment = id
			var given []string
			f.replay = func(r *agentv1.Request) *agentv1.Response {
				given = append(given, usbKey(r))
				return &agentv1.Response{}
			}
			wait := func() {
				d.boot.mu.Lock()
				d.boot.waiting = map[string]usbAsk{key: {request, stickMark}}
				d.boot.mu.Unlock()
			}
			nothing := func(what string) {
				t.Helper()
				if _, failed := f.m.failures("alice"); len(given) != 0 || failed != nil || len(d.boot.waiting) != 0 || len(d.boot.giving) != 0 {
					t.Fatalf("%s: given %v, told %v, waiting %v", what, given, failed, d.boot.waiting)
				}
			}
			give := func() {
				d.boot.mu.Lock()
				waiting := d.boot.waiting
				d.boot.waiting = nil
				d.boot.begin(waiting)
				d.boot.mu.Unlock()
				f.m.give(id, d, waiting)
			}
			// Another in its place, its unplugging not told yet.
			wait()
			plugged.set(key, "another")
			give()
			nothing("another device")
			// Absent.
			wait()
			plugged.set(key, "")
			give()
			nothing("no device")
			// Unplugged, told, then the same plugged again.
			wait()
			f.m.usbForget(key, stickMark)
			plugged.set(key, stickMark)
			give()
			nothing("plugged again")
			// During a relaunch too.
			d.boot.mu.Lock()
			d.boot.regiven = map[string]usbAsk{key: {request, stickMark}}
			d.boot.given = map[string]usbAsk{key: {request, stickMark}}
			d.boot.mu.Unlock()
			f.m.usbForget(key, "another")
			if len(d.boot.regiven) != 1 || len(d.boot.given) != 1 {
				t.Fatal("another device forgot this one")
			}
			f.m.usbForget(key, stickMark)
			if len(d.boot.regiven) != 0 || len(d.boot.given) != 0 {
				t.Fatal("a relaunch gives again a device unplugged")
			}
			// The one asked, still there.
			wait()
			give()
			if len(given) != 1 || given[0] != key {
				t.Fatalf("the device asked not given: %v", given)
			}
			// Asked, then gone while it is recorded.
			former := proto.CloneOf(request)
			former.Id = strings.Split(request.Id, "@")[0] + "@" + camMark
			f.m.usbGiven(d, former)
			if len(d.boot.given) != 0 {
				t.Fatal("a device gone recorded as given")
			}
		})
	}
}

// fakeHostUSB stands for the USB of the computer: it plugs a device of one
// HID function in, by its name on its bus, in the place of any other.
func fakeHostUSB(t *testing.T) func(name, device, serial string) {
	t.Helper()
	root := hostUSBRoot
	hostUSBRoot = t.TempDir()
	t.Cleanup(func() { hostUSBRoot = root })
	// A device and its configuration.
	descriptors := []byte{18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 0x78, 0x56, 0, 1, 0, 0, 0, 1,
		9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 3, 0, 0, 0}
	return func(name, device, serial string) {
		t.Helper()
		dir := filepath.Join(hostUSBRoot, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for file, value := range map[string]string{"busnum": "3", "devnum": device, "idVendor": "1234", "idProduct": "5678", "bDeviceClass": "00", "serial": serial, "descriptors": string(descriptors)} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Each plugging on the computer has its own address: the event of its
// kernel forgets the one unplugged, and nothing else.
func TestHostUSBChanged(t *testing.T) {
	f := newFailingIslets(t)
	plug := fakeHostUSB(t)
	plug("3-1", "4", "A")
	plug("3-2", "5", "B")
	d := f.islets[0]
	asks := map[string]usbAsk{}
	for _, key := range []string{"host:3:4", "host:3:5"} {
		identity := usbIdentity(f.m, key)
		if identity == "" {
			t.Fatalf("%s not read", key)
		}
		asks[key] = usbAsk{&agentv1.Request{}, identity}
	}
	asks["usb:1-2"] = usbAsk{&agentv1.Request{}, stickMark}
	d.boot.mu.Lock()
	d.boot.waiting = asks
	d.boot.given = map[string]usbAsk{"host:3:5": asks["host:3:5"]}
	d.boot.mu.Unlock()
	if had := f.m.hostUSBChanged(); len(had) != 0 {
		t.Fatalf("islets to look at: %v", had)
	}
	if len(d.boot.waiting) != 3 {
		t.Fatalf("forgotten while plugged: %v", d.boot.waiting)
	}
	// Plugged again on the same socket: another address.
	plug("3-1", "6", "A")
	f.m.hostUSBChanged()
	if _, ok := d.boot.waiting["host:3:4"]; ok || len(d.boot.waiting) != 2 {
		t.Fatalf("plugged again: %v", d.boot.waiting)
	}
	// Another at the same address.
	plug("3-2", "5", "C")
	if had := f.m.hostUSBChanged(); len(had) != 1 || had[f.ids[0]] != d {
		t.Fatalf("the islet that had it is not told: %v", had)
	}
	if _, ok := d.boot.waiting["usb:1-2"]; !ok || len(d.boot.waiting) != 1 {
		t.Fatalf("another device: %v", d.boot.waiting)
	}
}

// An islet that restarts gets again the device it had, once started, not
// another plugged on the same socket meanwhile, from one relaunch to the
// next.
func TestRelaunchGivesTheSameDevice(t *testing.T) {
	for _, request := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2@" + stickMark},
		{Action: agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, Id: "3:4@" + stickMark, Enabled: true},
	} {
		key := usbKey(request)
		t.Run(key, func(t *testing.T) {
			f := newFailingIslets(t)
			plugged := fakePlugged(t, map[string]string{key: stickMark})
			id, d := f.ids[0], f.islets[0]
			request.Environment = id
			f.write(d.uuid+".state", "5")
			given, meanwhile := 0, func() {}
			f.replay = func(r *agentv1.Request) *agentv1.Response {
				if r.Action == agentv1.Action_ACTION_MANAGED_ISLET_START {
					d.coldStart(context.WithValue(context.Background(), relaunchKey{}, true), r)
					meanwhile()
				} else {
					given++
					f.m.usbGiven(d, r)
				}
				return &agentv1.Response{}
			}
			f.m.usbGiven(d, request)
			relaunch := func() { f.m.relaunch(id, d, func() string { return "alice" }, func() {}) }
			relaunch()
			relaunch()
			if given != 2 || d.boot.given[key].identity != stickMark {
				t.Fatalf("the same device given %d times: %v", given, d.boot.given)
			}
			// Another during the third, its unplugging not told.
			meanwhile = func() { plugged.set(key, "another") }
			relaunch()
			if given != 2 || len(d.boot.given) != 0 || len(d.boot.regiven) != 0 {
				t.Fatalf("another device given: %d, %v", given, d.boot.given)
			}
			// Unplugged then plugged again while it starts.
			meanwhile = func() {}
			plugged.set(key, stickMark)
			f.m.usbGiven(d, request)
			meanwhile = func() { f.m.usbForget(key, stickMark) }
			relaunch()
			if given != 2 || len(d.boot.given) != 0 {
				t.Fatalf("a device plugged again given: %d", given)
			}
		})
	}
}

// A device of the USB VM that starts again is neither given nor forgotten:
// given once it is back, not told as a failure.
func TestUSBWaitsForTheVM(t *testing.T) {
	f := newFailingIslets(t)
	plugged := fakePlugged(t, map[string]string{})
	var away atomic.Bool
	away.Store(true)
	former := usbAway
	usbAway = func(_ *managedIslets, _, identity string) bool { return away.Load() && identity == stickMark }
	t.Cleanup(func() { usbAway = former })
	id, d := f.ids[0], f.islets[0]
	given := make(chan string, 4)
	f.replay = func(r *agentv1.Request) *agentv1.Response {
		given <- usbKey(r)
		return &agentv1.Response{}
	}
	stick := &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2@" + stickMark, Environment: id}
	asks := map[string]usbAsk{"usb:1-2": {stick, stickMark}}
	d.boot.mu.Lock()
	d.boot.begin(asks)
	d.boot.mu.Unlock()
	f.m.give(id, d, asks)
	d.boot.mu.Lock()
	waiting := len(d.boot.waiting)
	d.boot.mu.Unlock()
	if _, failed := f.m.failures("alice"); len(given) != 0 || waiting != 1 || failed != nil {
		t.Fatalf("given %d, waiting %d, told %v", len(given), waiting, failed)
	}
	plugged.set("usb:1-2", stickMark)
	away.Store(false)
	f.m.usbBack()
	select {
	case key := <-given:
		if key != "usb:1-2" {
			t.Fatal(key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not given once the VM is back")
	}
}

// Started again after its restart, an islet keeps the Secure Boot of its
// last start: the choice the interface gave with it, or what its definition
// says when the agent restarted since and forgot it.
func TestRelaunchKeepsSecureBoot(t *testing.T) {
	for _, on := range []bool{true, false} {
		f := newFailingIslets(t)
		id, d := f.ids[0], f.islets[0]
		raw, err := os.ReadFile(filepath.Join(f.dir, d.uuid+".xml"))
		if err != nil {
			t.Fatal(err)
		}
		if raw, _, err = isletdomain.WithSecureBoot(raw, on); err != nil {
			t.Fatal(err)
		}
		f.write(d.uuid+".xml", string(raw))
		f.write(d.uuid+".state", "5")
		var got *agentv1.Request
		f.replay = func(r *agentv1.Request) *agentv1.Response { got = r; return &agentv1.Response{} }
		relaunch := func() { f.m.relaunch(id, d, func() string { return "alice" }, func() {}) }
		if relaunch(); got == nil || got.ManagedSecureBoot != on || !got.ManagedSecureBootChosen {
			t.Fatalf("agent restarted, Secure Boot %v: %v", on, got)
		}
		d.coldStart(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id, ManagedSecureBoot: !on, ManagedSecureBootChosen: true})
		if relaunch(); got.ManagedSecureBoot == on || !got.ManagedSecureBootChosen {
			t.Fatalf("the choice of the last start lost: %v", got)
		}
	}
}
