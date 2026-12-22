package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"log"
	"os"
	"os/exec"
	"regexp"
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
// start; its USB devices wait, once its Osixia Atoll service has answered
// one time, for that service to answer again at each start.

// isletBoot is what osixia-atoll-agent follows of the current boot of an
// islet.
type isletBoot struct {
	// restarting: stopped by a restart of its guest, started again by
	// osixia-atoll-agent (relaunch); told running meanwhile.
	restarting atomic.Bool
	// serviceUp: its Osixia Atoll service opened its channel during this
	// boot, as libvirt sees it.
	serviceUp atomic.Bool
	// shutdownAt is when QEMU last told it stopped, Unix nanoseconds.
	shutdownAt atomic.Int64
	// start is the last start the interface asked, given again by a
	// relaunch.
	start atomic.Pointer[agentv1.Request]
	mu    sync.Mutex
	// given are the USB devices it holds, waiting the ones it is to have
	// once its service answers, by usbKey; under mu.
	given, waiting map[string]*agentv1.Request
}

// maxWaitingUSB bounds the devices an islet waits for.
const maxWaitingUSB = 32

// islet boots wiring, set by main once the handler is built.
type isletBoots struct {
	// replay goes through the handler of the requests, every check
	// included: a relaunch, a device given once the service answers.
	replay func(context.Context, *agentv1.Request) *agentv1.Response
	usbNow func() *usbvm.Manager
}

// usbKey names the device a request gives or takes back: from the USB VM
// or from the computer.
func usbKey(r *agentv1.Request) string {
	switch r.Action {
	case agentv1.Action_ACTION_USB_ATTACH, agentv1.Action_ACTION_USB_DETACH:
		return "usb:" + r.Id
	case agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB:
		return "host:" + r.Id
	}
	return ""
}

// hasGuestService tells whether the service of the islet answered once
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

// usbWaits tells whether the device request gives must wait for the service
// of the islet, and keeps it then to give once the service answers: the
// firmware, its menu and what boots before the system never see a USB
// device of an islet whose service answered once. The channel is read
// again first, an answer missed by the events counting.
func (m *managedIslets) usbWaits(ctx context.Context, id string, d *managedIslet, request *agentv1.Request) bool {
	if d.boot.serviceUp.Load() || !m.hasGuestService(id, d) {
		return false
	}
	if up, err := serviceConnected(ctx, d); err == nil && up {
		m.serviceAnswered(id, d)
		return false
	}
	d.boot.mu.Lock()
	defer d.boot.mu.Unlock()
	if d.boot.waiting == nil {
		d.boot.waiting = map[string]*agentv1.Request{}
	}
	key := usbKey(request)
	if _, ok := d.boot.waiting[key]; ok || len(d.boot.waiting) < maxWaitingUSB {
		d.boot.waiting[key] = proto.CloneOf(request)
		log.Printf("managed islet %s: %s waits for its service", id, key)
	}
	// Answered meanwhile: given now.
	if d.boot.serviceUp.Load() {
		go m.giveWaiting(id, d)
	}
	return true
}

// usbGiven records a device given to the islet, given again after a
// relaunch.
func (m *managedIslets) usbGiven(d *managedIslet, request *agentv1.Request) {
	d.boot.mu.Lock()
	defer d.boot.mu.Unlock()
	if d.boot.given == nil {
		d.boot.given = map[string]*agentv1.Request{}
	}
	if len(d.boot.given) < maxWaitingUSB {
		d.boot.given[usbKey(request)] = proto.CloneOf(request)
	}
}

// usbTaken forgets a device taken back, from every islet.
func (m *managedIslets) usbTaken(key string) {
	if m == nil || key == "" {
		return
	}
	for _, d := range m.all() {
		d.boot.mu.Lock()
		delete(d.boot.given, key)
		delete(d.boot.waiting, key)
		d.boot.mu.Unlock()
	}
}

// coldStart begins a new boot of the islet: its service has to answer
// again, the devices of the former boot are forgotten, given again by the
// interface or by relaunch.
func (d *managedIslet) coldStart(ctx context.Context, request *agentv1.Request) {
	d.boot.serviceUp.Store(false)
	if ctx.Value(relaunchKey{}) == nil {
		d.boot.start.Store(proto.CloneOf(request))
	}
	d.boot.mu.Lock()
	d.boot.given, d.boot.waiting = nil, nil
	d.boot.mu.Unlock()
}

// relaunchKey marks the context of a start relaunch gives.
type relaunchKey struct{}

// serviceConnected reads whether the guest has its Osixia Atoll channel
// open now, as libvirt reports it from QEMU; the firmware never opens it.
// Moved by tests.
var serviceConnected = func(ctx context.Context, d *managedIslet) (bool, error) { return d.serviceConnected(ctx) }

func (d *managedIslet) serviceConnected(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid)
	if err != nil {
		return false, err
	}
	var def managedDefinition
	if err := xml.Unmarshal(raw, &def); err != nil {
		return false, err
	}
	for _, c := range def.Channels {
		if c.Target.Name == isletGuestChannel {
			return c.Target.State == "connected", nil
		}
	}
	return false, nil
}

const isletGuestChannel = "net.osixia.atoll.guest-agent"

// serviceAnswered records the service of the islet answering for this boot,
// and for good the first time, then gives the devices waiting for it.
func (m *managedIslets) serviceAnswered(id string, d *managedIslet) {
	if d.boot.serviceUp.Swap(true) {
		return
	}
	if m.owners != nil && !m.hasGuestService(id, d) {
		if err := m.owners.SetGuestService(id, d.owner, d.uuid, true); err != nil {
			log.Printf("managed islet %s: recording its service: %v", id, err)
		} else {
			log.Printf("managed islet %s: its service answered, its USB devices wait for it from now on", id)
		}
	}
	go m.giveWaiting(id, d)
}

// giveWaiting gives the devices waiting for the service, each through every
// check of a request of the interface.
func (m *managedIslets) giveWaiting(id string, d *managedIslet) {
	d.boot.mu.Lock()
	waiting := d.boot.waiting
	d.boot.waiting = nil
	d.boot.mu.Unlock()
	m.give(id, waiting)
}

func (m *managedIslets) give(id string, requests map[string]*agentv1.Request) {
	boots := m.boots.Load()
	if len(requests) == 0 || boots == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	for key, r := range requests {
		if response := boots.replay(ctx, r); response.GetError() != "" {
			log.Printf("managed islet %s: %s not given: %s", id, key, response.GetError())
		}
	}
}

// forgetGuestService makes the computer forget that the islet has the
// Osixia Atoll service, for the administrator alone (ARCHITECTURE.md 11.1):
// its USB devices no longer wait for it. Reached by no request before make
// proto (AVANCEMENT.md, « Démarrage des îlots »).
func (m *managedIslets) forgetGuestService(id, current string) error {
	d := m.registered(id)
	if d == nil || d.owner != current || m.owners == nil {
		return errors.New("Îlot inconnu.")
	}
	if err := m.owners.SetGuestService(id, d.owner, d.uuid, false); err != nil {
		return err
	}
	m.giveWaiting(id, d)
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
			if up, err := serviceConnected(context.Background(), d); err == nil && up {
				m.serviceAnswered(id, d)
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
// them); those devices are given again once its service answers, at once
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
	if raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive"); err != nil || !rebootStops(raw) {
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
	given := d.boot.given
	d.boot.given = nil
	d.boot.mu.Unlock()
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
		// policy and those it keeps.
		start = &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_START, Environment: id}
	}
	response := boots.replay(context.WithValue(ctx, relaunchKey{}, true), start)
	d.boot.restarting.Store(false)
	if response.GetError() != "" {
		log.Printf("managed islet %s: start again after its restart: %s", id, response.GetError())
		return
	}
	for _, r := range given {
		r.Environment = id
	}
	if !m.hasGuestService(id, d) {
		m.give(id, given)
		return
	}
	d.boot.mu.Lock()
	if d.boot.waiting == nil {
		d.boot.waiting = map[string]*agentv1.Request{}
	}
	for key, r := range given {
		if len(d.boot.waiting) < maxWaitingUSB {
			d.boot.waiting[key] = r
		}
	}
	d.boot.mu.Unlock()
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
		return err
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
