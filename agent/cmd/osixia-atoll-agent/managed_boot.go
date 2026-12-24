package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"log"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/policy"
)

// The boot of an islet (ARCHITECTURE.md 11.1, « Réglages de démarrage
// vérifiés à chaque démarrage »): a restart its guest asks stops it, and
// osixia-atoll-agent starts it again itself, through the checks of every
// start; its network and its USB devices wait, once its system has answered
// one time, for it to answer again at each start. Its system answers by
// opening its port of presence or the channel of its Osixia Atoll service.

// isletBoot is what osixia-atoll-agent follows of the current boot of an
// islet.
type isletBoot struct {
	// restarting: stopped by a restart of its guest, started again by
	// osixia-atoll-agent (relaunch); told running meanwhile.
	restarting atomic.Bool
	// serviceUp: its system answered during this boot, as libvirt sees it;
	// what it was given then stays until it stops.
	serviceUp atomic.Bool
	// shutdownAt is when QEMU last told it stopped, Unix nanoseconds.
	shutdownAt atomic.Int64
	// start is the last start the interface asked, given again by a
	// relaunch.
	start atomic.Pointer[agentv1.Request]
	mu    sync.Mutex
	// given are the USB devices it holds, waiting the ones it is to have
	// once its service answers, by usbKey; under mu.
	// Each stands for the device present when it was asked. regiven are those
	// a relaunch under way gives again.
	given, waiting, regiven map[string]usbAsk
	// silence runs while an islet that has to answer runs without having
	// answered (arm); under mu. silent: it ran out.
	silence *time.Timer
	silent  atomic.Bool
	// run counts the boots: an answer read during a former one gives
	// nothing to the next.
	run atomic.Uint64
	// networkFailed: its network could not be plugged; networkRetry runs
	// until the next try, none in pause (managed_failures.go); under mu.
	networkFailed bool
	networkRetry  *time.Timer
	// giving are the USB devices give is giving, usbFailed those it could
	// not, by usbKey, with their identity; under mu.
	giving, usbFailed map[string]string
}

// answerTime is how long an islet runs without answering before it is told
// (ARCHITECTURE.md 11.1). Moved by tests.
var answerTime = 90 * time.Second

// maxWaitingUSB bounds the devices an islet waits for.
const maxWaitingUSB = 32

// islet boots wiring, set by main once the handler is built.
type isletBoots struct {
	// replay goes through the handler of the requests, every check
	// included: a relaunch, a device given once the service answers.
	replay func(context.Context, *agentv1.Request) *agentv1.Response
	usbNow func() *usbvm.Manager
	// station orders the network with the starts; changed
	// tells the interface.
	station *stationLock
	changed func()
}

// usbKey names the device a request gives or takes back: from the USB VM
// or from the computer.
func usbKey(r *agentv1.Request) string {
	at, _ := agentipc.CutUSBRef(r.Id)
	switch r.Action {
	case agentv1.Action_ACTION_USB_ATTACH, agentv1.Action_ACTION_USB_DETACH:
		return "usb:" + at
	case agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB:
		return "host:" + at
	}
	return ""
}

// hasGuestService tells whether the system of the islet answered once
// (envlist.Entry.GuestService).
func (m *managedIslets) hasGuestService(id string, d *managedIslet) bool {
	if m.owners == nil {
		return false
	}
	for _, e := range m.owners.Entries() {
		if e.ID == id {
			return e.GuestService && e.Person == d.owner && e.DomainUUID == d.uuid
		}
	}
	return false
}

// waitsAnswer tells whether the network and the USB devices of the islet
// wait for its system: the firmware, its menu and what boots before the
// system never get them in an islet that answered once. Its ports are read
// again first, an answer missed by the events counting. A network already
// plugged was given after an answer of this boot, which an agent started
// again since does not know.
func (m *managedIslets) waitsAnswer(ctx context.Context, id string, d *managedIslet) bool {
	if d.boot.serviceUp.Load() || !m.hasGuestService(id, d) {
		return false
	}
	run := d.boot.run.Load()
	a, err := readAnswer(ctx, d)
	return err != nil || !a.open && !a.plugged || !m.serviceAnswered(id, d, run)
}

// usbWaits tells whether the device request gives must wait for the system
// of the islet, and keeps it then to give once it answers. It waits for the device of the request alone: an error when it is no
// longer there.
func (m *managedIslets) usbWaits(ctx context.Context, id string, d *managedIslet, request *agentv1.Request) (bool, error) {
	if !m.waitsAnswer(ctx, id, d) {
		return false, nil
	}
	key, asked := usbKey(request), usbAsked(request)
	if asked == "" {
		return true, usbvm.ErrOther
	}
	// One already gone does not take the place of the one that waits.
	if m.usbUnplugged(key, asked) {
		return true, errUnplugged
	}
	m.usbSettled(key)
	d.boot.mu.Lock()
	if d.boot.waiting == nil {
		d.boot.waiting = map[string]usbAsk{}
	}
	if _, ok := d.boot.waiting[key]; ok || len(d.boot.waiting) < maxWaitingUSB {
		d.boot.waiting[key] = usbAsk{proto.CloneOf(request), asked}
		log.Printf("managed islet %s: %s waits for its system", id, key)
	}
	d.boot.mu.Unlock()
	// Read again once kept: unplugged before, no event tells it any more.
	if m.usbUnplugged(key, asked) {
		m.usbForget(key, asked)
		return true, errUnplugged
	}
	// Answered meanwhile: given now.
	if d.boot.serviceUp.Load() {
		go m.giveWaiting(id, d)
	}
	return true, nil
}

// usbGiven records a device given to the islet, given again after a
// relaunch.
func (m *managedIslets) usbGiven(d *managedIslet, request *agentv1.Request) {
	key, asked := usbKey(request), usbAsked(request)
	m.usbSettled(key)
	if asked == "" {
		return
	}
	d.boot.mu.Lock()
	if d.boot.given == nil {
		d.boot.given = map[string]usbAsk{}
	}
	if len(d.boot.given) < maxWaitingUSB {
		d.boot.given[key] = usbAsk{proto.CloneOf(request), asked}
	}
	d.boot.mu.Unlock()
	if m.usbUnplugged(key, asked) {
		m.usbForget(key, asked)
	}
}

// usbTaken forgets the device request takes back, from every islet.
func (m *managedIslets) usbTaken(request *agentv1.Request) {
	key := usbKey(request)
	if m == nil || key == "" {
		return
	}
	if mark := usbAsked(request); mark != "" {
		m.usbForget(key, mark)
		return
	}
	m.usbSettled(key)
	for _, d := range m.all() {
		d.boot.mu.Lock()
		delete(d.boot.given, key)
		delete(d.boot.waiting, key)
		delete(d.boot.regiven, key)
		d.boot.mu.Unlock()
	}
}

// coldStart begins a new boot of the islet: its system has to answer
// again, the devices of the former boot are forgotten, given again by the
// interface or by relaunch.
func (d *managedIslet) coldStart(ctx context.Context, request *agentv1.Request) {
	d.boot.run.Add(1)
	d.boot.serviceUp.Store(false)
	d.boot.silent.Store(false)
	if ctx.Value(relaunchKey{}) == nil {
		d.boot.start.Store(proto.CloneOf(request))
	}
	d.boot.mu.Lock()
	if ctx.Value(relaunchKey{}) == nil {
		d.boot.regiven = nil
	}
	d.boot.given, d.boot.waiting = nil, nil
	d.boot.disarm()
	d.boot.forgetFailures()
	d.boot.mu.Unlock()
}

// relaunchKey marks the context of a start relaunch gives.
type relaunchKey struct{}

// answer is what the running definition says of the system of an islet:
// whether it has its port of presence or the channel of its service open
// now, as libvirt reports it from QEMU, which the firmware never opens;
// and whether its network card is plugged.
type answer struct{ open, plugged bool }

// readAnswer is moved by tests.
var readAnswer = func(ctx context.Context, d *managedIslet) (answer, error) { return d.readAnswer(ctx) }

func (d *managedIslet) readAnswer(ctx context.Context) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid)
	if err != nil {
		return answer{}, err
	}
	return parseAnswer(raw)
}

func parseAnswer(raw []byte) (answer, error) {
	var def struct {
		Channels []struct {
			Target struct {
				Name  string `xml:"name,attr"`
				State string `xml:"state,attr"`
			} `xml:"target"`
		} `xml:"devices>channel"`
		Interfaces []struct {
			Link struct {
				State string `xml:"state,attr"`
			} `xml:"link"`
		} `xml:"devices>interface"`
	}
	var a answer
	if err := xml.Unmarshal(raw, &def); err != nil {
		return a, err
	}
	for _, c := range def.Channels {
		if c.Target.State == "connected" && (c.Target.Name == isletGuestChannel || c.Target.Name == isletdomain.PresenceChannel) {
			a.open = true
		}
	}
	for _, i := range def.Interfaces {
		a.plugged = a.plugged || i.Link.State != "down"
	}
	return a, nil
}

const isletGuestChannel = "net.osixia.atoll.guest-agent"

// serviceAnswered records the system of the islet answering for this boot,
// and for good the first time, then gives what waits for it; false when
// the answer was read during a former boot, run being the one read.
func (m *managedIslets) serviceAnswered(id string, d *managedIslet, run uint64) bool {
	if d.boot.run.Load() != run {
		return false
	}
	if d.boot.serviceUp.Swap(true) {
		return true
	}
	if m.owners != nil && !m.hasGuestService(id, d) {
		if err := m.owners.SetGuestService(id, d.owner, d.uuid, true); err != nil {
			log.Printf("managed islet %s: recording its answer: %v", id, err)
		} else {
			log.Printf("managed islet %s: its system answered, its network and USB devices wait for it from now on", id)
		}
	}
	d.boot.mu.Lock()
	d.boot.disarm()
	d.boot.mu.Unlock()
	d.boot.silent.Store(false)
	if boots := m.boots.Load(); boots != nil {
		boots.changed()
	}
	go m.giveWaiting(id, d)
	return true
}

// giveNetwork plugs the network of the islet if it may have it, in the
// order of the starts, tried again a few times, then told and tried again
// every minute (managed_failures.go).
func (m *managedIslets) giveNetwork(id string, d *managedIslet) {
	run := d.boot.run.Load()
	for try := range networkTries {
		if try > 0 {
			time.Sleep(time.Duration(try) * networkPause)
		}
		kind := closeTry
		if try == networkTries-1 {
			kind = lastTry
		}
		if m.tryNetwork(id, d, run, kind) {
			return
		}
	}
}

// giveWaiting gives the network, then the devices waiting for the system,
// each through every check of a request of the interface.
func (m *managedIslets) giveWaiting(id string, d *managedIslet) {
	m.giveNetwork(id, d)
	d.boot.mu.Lock()
	waiting := d.boot.waiting
	d.boot.waiting = nil
	d.boot.begin(waiting)
	d.boot.mu.Unlock()
	m.give(id, d, waiting)
}

// begin marks requests, taken out of the other lists in the same step, as
// being given: unplugged or taken back meanwhile, they are not. The caller
// holds mu.
func (b *isletBoot) begin(requests map[string]usbAsk) {
	if b.giving == nil {
		b.giving = map[string]string{}
	}
	for key, a := range requests {
		b.giving[key] = a.identity
	}
}

// give gives the devices of requests, begun, to the islet; one it cannot give is
// told to the interface, not tried again.
func (m *managedIslets) give(id string, d *managedIslet, requests map[string]usbAsk) {
	boots := m.boots.Load()
	if len(requests) == 0 || boots == nil {
		return
	}
	run := d.boot.run.Load()
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	for key, a := range requests {
		// Unplugged or taken back since it was asked: nothing is given.
		d.boot.mu.Lock()
		still := d.boot.giving[key] == a.identity
		d.boot.mu.Unlock()
		if still && usbAway(m, key, a.identity) {
			m.usbWaitsBack(id, d, run, key, a)
			continue
		}
		if !still || usbIdentity(m, key) != a.identity {
			log.Printf("managed islet %s: %s no longer the device asked", id, key)
			d.boot.mu.Lock()
			if d.boot.giving[key] == a.identity {
				delete(d.boot.giving, key)
			}
			d.boot.mu.Unlock()
			continue
		}
		if response := boots.replay(ctx, a.request); response.GetError() != "" {
			if usbAway(m, key, a.identity) {
				m.usbWaitsBack(id, d, run, key, a)
				continue
			}
			log.Printf("managed islet %s: %s not given: %s", id, key, response.GetError())
			m.usbNotGiven(d, run, key, a.identity)
		}
		d.boot.mu.Lock()
		delete(d.boot.giving, key)
		d.boot.mu.Unlock()
	}
}

// disarm stops counting; the caller holds mu.
func (b *isletBoot) disarm() {
	if b.silence != nil {
		b.silence.Stop()
		b.silence = nil
	}
}

// arm counts, from now, the time the running islet takes to answer.
func (m *managedIslets) arm(id string, d *managedIslet) {
	if d.boot.serviceUp.Load() || d.boot.silent.Load() || !m.hasGuestService(id, d) {
		return
	}
	d.boot.mu.Lock()
	defer d.boot.mu.Unlock()
	d.boot.disarm()
	var timer *time.Timer
	timer = time.AfterFunc(answerTime, func() {
		d.boot.mu.Lock()
		current := d.boot.silence == timer
		if current {
			d.boot.silence = nil
		}
		d.boot.mu.Unlock()
		if current {
			m.silenceOver(id, d)
		}
	})
	d.boot.silence = timer
}

// armAll counts for the islets running before the events were followed.
func (m *managedIslets) armAll() {
	for id, d := range m.all() {
		m.arm(id, d)
		m.armNetwork(id, d)
	}
	m.readRoom(context.Background())
}

// followRun counts only while the islet runs: a pause, the lock, stop the
// count, which begins again after; off, it is no longer silent.
func (m *managedIslets) followRun(id string, d *managedIslet, event string) {
	m.followRoom(id, event)
	word, _, _ := strings.Cut(event, " ")
	switch word {
	case "Started", "Resumed":
		m.arm(id, d)
		m.armNetwork(id, d)
	case "Suspended", "Stopped", "Crashed":
		d.boot.mu.Lock()
		d.boot.disarm()
		d.boot.disarmNetwork()
		if word != "Suspended" {
			d.boot.forgetFailures()
		}
		d.boot.mu.Unlock()
		if word != "Suspended" {
			d.boot.silent.Store(false)
		}
	}
}

// isletRuns tells whether the islet runs now. Moved by tests.
var isletRuns = func(ctx context.Context, id string, d *managedIslet) bool {
	virsh, err := managedDomain(ctx, id, d.uuid)
	if err != nil {
		return false
	}
	state, err := readPilotIsletState(ctx, virsh)
	return err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING
}

// silenceOver tells the interface an islet that ran answerTime without
// answering, read once more first.
func (m *managedIslets) silenceOver(id string, d *managedIslet) {
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	if !isletRuns(ctx, id, d) || !m.waitsAnswer(ctx, id, d) {
		return
	}
	d.boot.silent.Store(true)
	// Answered meanwhile: not silent.
	if d.boot.serviceUp.Load() {
		d.boot.silent.Store(false)
		return
	}
	log.Printf("managed islet %s: running for %v without an answer of its system, without network nor USB devices", id, answerTime)
	if boots := m.boots.Load(); boots != nil {
		boots.changed()
	}
}

// answers gives the islets of person whose system answered once, and those
// silent now, each in order.
func (m *managedIslets) answers(person string) (answering, silent []string) {
	if m == nil || m.owners == nil || person == "" {
		return nil, nil
	}
	for _, e := range m.owners.Entries() {
		if e.Person != person || !e.GuestService {
			continue
		}
		d := m.registered(e.ID)
		if d == nil || d.owner != person || d.uuid != e.DomainUUID {
			continue
		}
		answering = append(answering, e.ID)
		if d.boot.silent.Load() {
			silent = append(silent, e.ID)
		}
	}
	slices.Sort(answering)
	slices.Sort(silent)
	return answering, silent
}

// forgetGuestService makes the computer forget that the system of the islet
// answers, for the administrator alone (ARCHITECTURE.md 11.1): open, it gets
// its network and its USB devices now, then from its start, until it
// answers again.
func (m *managedIslets) forgetGuestService(id, current string) error {
	d := m.registered(id)
	if d == nil || d.owner != current || m.owners == nil {
		return errors.New("Îlot inconnu.")
	}
	if err := m.owners.SetGuestService(id, d.owner, d.uuid, false); err != nil {
		return err
	}
	d.boot.mu.Lock()
	d.boot.disarm()
	d.boot.mu.Unlock()
	d.boot.silent.Store(false)
	log.Printf("managed islet %s: its answer forgotten by the administrator", id)
	go m.giveWaiting(id, d)
	return nil
}

// managedGuestEventLine is an event of `virsh qemu-monitor-event`: the
// event, the domain and its data, bounded.
var managedGuestEventLine = regexp.MustCompile(`^event (SHUTDOWN|VSERPORT_CHANGE) at [0-9]{1,20}\.[0-9]{1,9} for domain '([^']{1,256})': (\{[^\n]{0,512}\})$`)

type guestEventData struct {
	Guest  bool   `json:"guest"`
	Reason string `json:"reason"`
	Open   bool   `json:"open"`
}

// watchGuestEvents follows, with one virsh process, the restarts the
// guests of the islets ask and the channels they open, as QEMU tells
// libvirt; started again as watchLifecycle.
func (m *managedIslets) watchGuestEvents(ctx context.Context, person func() string, changed func()) {
	pause := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := m.watchGuestEventsOnce(ctx, person, changed)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= 10*time.Second {
			pause = time.Second
		} else {
			pause = min(pause*2, 10*time.Second)
		}
		log.Printf("managed islets: guest events: %v; again in %v", err, pause)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (m *managedIslets) watchGuestEventsOnce(ctx context.Context, person func() string, changed func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "virsh", "-q", "-c", "qemu:///system", "qemu-monitor-event", "--loop", "--regex", "--event", "^(SHUTDOWN|VSERPORT_CHANGE)$")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// A channel opened before the subscription is read when a device
	// waits (usbWaits).
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 0, 512), 4096)
	for scanner.Scan() {
		m.guestEvent(scanner.Text(), person, changed)
	}
	err = scanner.Err()
	cancel()
	if waitErr := cmd.Wait(); err == nil {
		err = waitErr
	}
	if err == nil {
		err = errors.New("ended")
	}
	return err
}

// guestEvent handles a line of watchGuestEvents, for an islet of the open
// person only.
func (m *managedIslets) guestEvent(line string, person func() string, changed func()) {
	match := managedGuestEventLine.FindStringSubmatch(line)
	if match == nil {
		return
	}
	id, ok := strings.CutPrefix(match[2], "osixia-atoll-")
	if !ok || !managedIsletID.MatchString(id) || match[2] != agentipc.EnvironmentDomain(id) {
		return
	}
	d := m.registered(id)
	if d == nil || d.owner != person() || !d.ready.Load() {
		return
	}
	var data guestEventData
	if err := json.Unmarshal([]byte(match[3]), &data); err != nil {
		return
	}
	switch match[1] {
	case "SHUTDOWN":
		d.boot.shutdownAt.Store(time.Now().UnixNano())
		if data.Guest && data.Reason == "guest-reset" {
			go m.relaunch(id, d, person, changed)
		}
	case "VSERPORT_CHANGE":
		if !data.Open || d.boot.serviceUp.Load() {
			return
		}
		go func() {
			run := d.boot.run.Load()
			if a, err := readAnswer(context.Background(), d); err == nil && a.open {
				m.serviceAnswered(id, d, run)
			}
		}()
	}
}

// stopSeen waits, at most a moment, for the stop of the islet libvirt
// tells to be one QEMU told first, a restart of its guest marking it
// restarting before the interface reads its state.
func (m *managedIslets) stopSeen(id string) {
	d := m.registered(id)
	if d == nil {
		return
	}
	for range 20 {
		if time.Since(time.Unix(0, d.boot.shutdownAt.Load())) < 3*time.Second {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// relaunch starts again the islet its guest stopped asking a restart:
// once off, its USB devices taken back, it starts as the interface last
// started it, through every check of a start (its boot settings among
// them); those devices are given again once its system answers, at once
// if it never did. An islet the person closes meanwhile, or the computer
// locked, stays off.
func (m *managedIslets) relaunch(id string, d *managedIslet, person func() string, changed func()) {
	boots := m.boots.Load()
	if boots == nil || !d.boot.restarting.CompareAndSwap(false, true) {
		return
	}
	defer changed()
	d.boot.serviceUp.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	// Only an islet whose restarts stop it: one defined before restarts in
	// place until its next start (applyRebootStop).
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil || !rebootStops(raw) {
		d.boot.restarting.Store(false)
		return
	}
	off := false
	for range 300 {
		virsh, err := managedDomain(ctx, id, d.uuid)
		if err == nil {
			state, err := readPilotIsletState(ctx, virsh)
			if off = err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF; off {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	d.boot.mu.Lock()
	// Kept where an unplugging or a taking back forgets them (usbForget).
	given := maps.Clone(d.boot.given)
	d.boot.regiven, d.boot.given = d.boot.given, nil
	d.boot.mu.Unlock()
	defer func() {
		d.boot.mu.Lock()
		d.boot.regiven = nil
		d.boot.mu.Unlock()
	}()
	if usb := boots.usbNow; usb != nil {
		if vm := usb(); vm != nil {
			for key := range given {
				if bus, ok := strings.CutPrefix(key, "usb:"); ok && vm.Holder(bus) == id {
					vm.DetachBecause(bus, mdmjournal.ReasonIsletStopped)
				}
			}
		}
	}
	if !off || d.owner != person() || !d.boot.restarting.Load() {
		d.boot.restarting.Store(false)
		log.Printf("managed islet %s: not started again after its restart", id)
		return
	}
	start := d.boot.start.Load()
	if start == nil {
		// The agent restarted since its start: the settings of the
		// policy and those it keeps. Its Secure Boot too, as it last
		// started: turned off here, it would lose its boot variables.
		start = &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id}
		if _, changed, err := isletdomain.WithSecureBoot(raw, true); err == nil {
			start.ManagedSecureBoot, start.ManagedSecureBootChosen = !changed, true
		}
	}
	response := boots.replay(context.WithValue(ctx, relaunchKey{}, true), start)
	d.boot.restarting.Store(false)
	if response.GetError() != "" {
		log.Printf("managed islet %s: start again after its restart: %s", id, response.GetError())
		return
	}
	waits := m.hasGuestService(id, d)
	d.boot.mu.Lock()
	given, d.boot.regiven = d.boot.regiven, nil
	for _, a := range given {
		a.request.Environment = id
	}
	if waits {
		// In one step: never out of the lists an unplugging reads.
		if d.boot.waiting == nil {
			d.boot.waiting = map[string]usbAsk{}
		}
		for key, a := range given {
			if len(d.boot.waiting) < maxWaitingUSB {
				d.boot.waiting[key] = a
			}
		}
	} else {
		d.boot.begin(given)
	}
	d.boot.mu.Unlock()
	if !waits {
		m.give(id, d, given)
		return
	}
	if d.boot.serviceUp.Load() {
		m.giveWaiting(id, d)
	}
}

// rebootStops tells whether a restart of the guest stops the domain the
// definition raw describes.
func rebootStops(raw []byte) bool {
	_, changed, err := isletdomain.WithRebootStop(raw)
	return err == nil && !changed
}

// applyRebootStop makes a restart of the guest of the stopped islet stop
// it, for one defined before (isletdomain.WithRebootStop).
func (d *managedIslet) applyRebootStop(ctx context.Context) error {
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	definition, changed, err := isletdomain.WithRebootStop(raw)
	if err != nil || !changed {
		return unprepared(err)
	}
	if _, err := isletVirsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
		return err
	}
	log.Printf("managed islet %s: a restart of its guest stops it", d.uuid)
	return nil
}

// secureBootImposed tells whether the policy imposes Secure Boot on the
// islet id.
func (m *managedIslets) secureBootImposed(id string, owners *envlist.List, p policy.Policy) bool {
	named := policy.Named{Key: id}
	for _, e := range owners.Entries() {
		if e.ID == id {
			named = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
			break
		}
	}
	on, imposed := p.SecureBootOf(named, false, false)
	return on && imposed
}

// managedNVRAMTemplate is the template libvirt made the boot variables of
// the islet from, as its definition names it.
var managedNVRAMTemplate = regexp.MustCompile(`<nvram\b[^>]*\btemplate='([^'<>]{1,256})'`)

// bootSettings is what the worker of the vault answers to check-nvram.
type bootSettings struct {
	Absent  bool     `json:"absent,omitempty"`
	Changed []string `json:"changed,omitempty"`
}

// checkBootSettings reads the boot variables of the stopped islet, under
// its account, before it starts under the Secure Boot its policy imposes:
// Secure Boot cut, its keys changed, they are made again from the template,
// as at a change of the setting (applySecureBoot), with the same losses.
func (d *managedIslet) checkBootSettings(ctx context.Context, id string) error {
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	match := managedNVRAMTemplate.FindAllSubmatch(raw, -1)
	if len(match) != 1 {
		// Its variables come from a template libvirt chooses at its start.
		return nil
	}
	report, err := d.backup(ctx, id, "check-nvram", string(match[0][1]), 0)
	if err != nil {
		return err
	}
	var settings bootSettings
	if len(report) > 4096 || json.Unmarshal(report, &settings) != nil || len(settings.Changed) > 16 {
		return errors.New("unexpected boot settings report")
	}
	if settings.Absent || len(settings.Changed) == 0 {
		return nil
	}
	log.Printf("managed islet %s: boot settings changed (%.200s), boot variables made again", id, strings.Join(settings.Changed, ","))
	_, err = d.backup(ctx, id, "renew-nvram", "", 0)
	return err
}
