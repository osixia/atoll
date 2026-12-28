package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/accounts"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/sysvm"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/policy"
)

var managedIsletID = regexp.MustCompile(`^` + agentipc.IsletIDPattern + `$`)

// managedRetry spaces the checks of an islet left unavailable, so that the
// states the interface asks for do not query libvirt each time.
const managedRetry = 10 * time.Second

type managedIslet struct {
	uuid, owner     string
	architecture    string
	display         *isletPilotDisplay
	tap, mac        string
	companions      bool // audio or TPM may run; guarded by stationLock.transitions
	network         bool // guarded by stationLock.transitions
	hostUSBBlocked  atomic.Bool
	listener        *net.UnixListener
	speakerListener *net.UnixListener
	micListener     *net.UnixListener
	speaker         soundRelay
	microphone      soundRelay
	op              sync.Mutex
	// ready: tap, mac and display are checked and stay as they are.
	ready        atomic.Bool
	incompatible atomic.Bool // may report a confirmed stop, never ready on that basis
	memoryKills  atomic.Uint64
	// standby: paused, its memory sent to the swap of the host
	// (ACTION_MANAGED_ISLET_RECLAIM); it does not count in the memory
	// budget until it resumes (memoryBudget). Lost when osixia-atoll-agent
	// restarts: the islet then counts whole.
	standby atomic.Bool
	tried   time.Time // guarded by op
	// boot is what is followed of its current boot (managed_boot.go).
	boot isletBoot
}

// managedIslets keeps every registered islet. One that fails its checks
// stays registered but unavailable, and is checked again on request: a
// single islet, or libvirt not yet answering, never stops the agent.
type managedIslets struct {
	// lockPaused are the islets the lock paused, which the unlock resumes
	// (ARCHITECTURE.md 11.1.3); kept under stationLock.transitions.
	lockPaused map[string]bool
	// pausedFor is the revision of the lock for which every islet was
	// paused, confirmed by libvirt; 0 for none. Kept under
	// stationLock.transitions.
	pausedFor uint64
	// domain reaches the domain of an islet in libvirt, managedDomain
	// when nil; moved by tests.
	domain     func(ctx context.Context, id, uuid string) (func(context.Context, string) ([]byte, error), error)
	mu         sync.RWMutex
	domains    map[string]*managedIslet
	sessionUID int
	owners     *envlist.List
	listenFn   func(string, *managedIslet) error
	listeners  []*net.UnixListener
	speakers   *deviceAccess
	preparing  sync.Mutex
	// privateSpace is the space of a person, where the agent keeps their
	// personal references (islets.privateSpace).
	privateSpace func(string) (string, error)
	// prepared is the new version osixia-atoll-agent authorized for an islet
	// (isletupdate.State.Prepared).
	prepared           func(string) (isletupdate.Prepared, bool)
	revokedKeys        func() []string
	beginSwitch        func(string) error
	finishSwitch       func(string) error
	checkVersionChange func() error
	// withdrawRenewal forgets the renewal authorized for an islet and never
	// begun (isletupdate.State.WithdrawRenewal), before work goes on its disk.
	withdrawRenewal func(string) error
	// events counts the lifecycle events of the managed islets of the open
	// person (watchLifecycle).
	events atomic.Uint64
	// suspended tells whether the vault of the person is suspended, once
	// an operation under way on it has ended (vaults.suspendedNow); nil,
	// never.
	suspended func(context.Context) bool
	// budget checks the memory before an islet starts or leaves its
	// standby (ARCHITECTURE.md 11.1.1); none in tests.
	budget *memoryBudget
	// cohabit tells whether two islets may stay open together
	// (archipelagos.cohabit): under budget, none starts or resumes while
	// one it may not stay open with is in memory (ARCHITECTURE.md 10.2).
	cohabit func(a, b string) bool
	// copies are the frozen images FREEZE made, by the islet frozen: the
	// one copy each authorizes to take its firmware (copyFirmware).
	copiesMu sync.Mutex
	copies   map[string]string
	// restoreSealer reads the prints of the islets of the current import,
	// sealed in the space of the person (restore).
	restoreSealer *personaldir.Sealer
	// boots relaunches the islets their guest restarts and gives their
	// USB devices once their service answers (managed_boot.go).
	boots atomic.Pointer[isletBoots]
	// room follows the room left on the computer, and pauses the islets
	// before there is none (storage_room.go); nil in tests.
	room *storageRoom
	// install is the delay to restart in for an update of the system ready
	// (system_install.go); nil in an added session.
	install *systemInstall
}

// standbyDomains gives the domains of the islets in standby.
func (m *managedIslets) standbyDomains() map[string]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	standby := map[string]bool{}
	for id, d := range m.domains {
		if d.standby.Load() {
			standby[agentipc.EnvironmentDomain(id)] = true
		}
	}
	return standby
}

// vaultSuspended tells whether the vault of the person is suspended.
func (m *managedIslets) vaultSuspended(ctx context.Context) bool {
	return m != nil && m.suspended != nil && m.suspended(ctx)
}

// closingAction is what action does: at the end of the lock, the vault
// suspended, an islet closing is cut (cut), never resumed to close, its
// writes then waiting on the vault, nor its TPM and sound stopped, which
// would write there too (ARCHITECTURE.md 11.1.3); otherwise action itself.
func closingAction(action agentv1.Action, phase agentv1.StationLock_Phase, suspended func() bool) (_ agentv1.Action, cut bool) {
	closing := action == agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN || action == agentv1.Action_ACTION_MANAGED_ISLET_KILL
	if closing && phase == agentv1.StationLock_PHASE_OFF && suspended() {
		return agentv1.Action_ACTION_MANAGED_ISLET_KILL, true
	}
	return action, false
}

// cutAll cuts every islet still running or paused, at the end of a lock
// whose vault is suspended (ARCHITECTURE.md 11.1.3, « Extinction »): never
// resumed, nor its TPM and sound stopped, whose writes would wait on the
// vault; what was not saved in them is lost, as at a power cut. Under the
// gate of the islets, the phase still that of the turning off.
func (m *managedIslets) cutAll(ctx context.Context, station *stationLock) error {
	if m == nil {
		return nil
	}
	station.transitions.Lock()
	defer station.transitions.Unlock()
	if station.phaseNow() != agentv1.StationLock_PHASE_OFF {
		return nil
	}
	return m.destroyAll(ctx)
}

// cutEvery cuts the islets still on, whatever the lock: at the shutdown of
// the computer, their sessions over (shutdown_vault.go).
func (m *managedIslets) cutEvery(ctx context.Context, station *stationLock) error {
	if m == nil {
		return nil
	}
	station.transitions.Lock()
	defer station.transitions.Unlock()
	return m.destroyAll(ctx)
}

// destroyAll cuts every islet not off. The caller holds
// station.transitions.
func (m *managedIslets) destroyAll(ctx context.Context) error {
	var result error
	for id, domain := range m.snapshot() {
		check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
		virsh, err := m.virsh(check, id, domain.uuid)
		if err == nil {
			var state agentv1.PilotIsletState
			if state, err = readPilotIsletState(check, virsh); err == nil && state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
				_, err = virsh(check, "destroy")
			}
		}
		cancel()
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", id, err))
		}
	}
	return result
}

// lookup returns a checked islet only.
func (m *managedIslets) lookup(id string) *managedIslet {
	if d := m.registered(id); d != nil && d.ready.Load() {
		return d
	}
	return nil
}

// registered returns the islet, checked or not.
func (m *managedIslets) registered(id string) *managedIslet {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.domains[id]
}

// snapshot returns the checked islets.
func (m *managedIslets) snapshot() map[string]*managedIslet {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	ready := make(map[string]*managedIslet, len(m.domains))
	for id, d := range m.domains {
		if d.ready.Load() {
			ready[id] = d
		}
	}
	return ready
}

func (m *managedIslets) all() map[string]*managedIslet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return maps.Clone(m.domains)
}

func (m *managedIslets) register(value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, rest, ok := strings.Cut(value, "=")
	uuid, owner, hasOwner := strings.Cut(rest, "=")
	if !ok || !hasOwner || !managedIsletID.MatchString(id) || !isletPilotUUID.MatchString(uuid) || owner == "" || m.domains[id] != nil {
		return errors.New("expected a distinct managed islet as islet-ID=UUID=PERSON")
	}
	for _, existing := range m.domains {
		if existing.uuid == uuid {
			return errors.New("a system-libvirt domain cannot serve two managed islets")
		}
	}
	if m.domains == nil {
		m.domains = make(map[string]*managedIslet)
	}
	m.domains[id] = &managedIslet{uuid: uuid, owner: owner}
	return nil
}

// boundToDomain tells whether the agent's list gives the islet a domain of
// the system libvirt, even one that could not be registered.
// withoutVM tells whether id, an islet the interface has, is one of current
// without a VM to come: none bound to it, none of another person under its
// name. Whether no VM is defined for it, the caller checks.
func withoutVM(owners *envlist.List, id, current string) bool {
	return managedIsletID.MatchString(id) && !boundToDomain(owners, id) &&
		!slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool { return e.ID == id && e.Person != current })
}

func boundToDomain(owners *envlist.List, id string) bool {
	return slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool {
		return e.ID == id && e.DomainUUID != ""
	})
}

func managedDomain(ctx context.Context, id, uuid string) (func(context.Context, string) ([]byte, error), error) {
	out, err := isletVirsh(ctx, nil, "domname", uuid)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(out)) != agentipc.EnvironmentDomain(id) {
		return nil, errors.New("Impossible de vérifier l’identité de cet îlot.")
	}
	return func(ctx context.Context, action string) ([]byte, error) {
		if action == "domstats" {
			return isletVirsh(ctx, nil, action, uuid, "--state", "--raw")
		}
		if action == "domdisplay" {
			return isletVirsh(ctx, nil, action, uuid, "--type", "spice")
		}
		return isletVirsh(ctx, nil, action, uuid)
	}, nil
}

// validate registers the islets of the agent's list and checks each one.
// A failure leaves that islet unavailable and is only logged.
func (m *managedIslets) validate(ctx context.Context, sessionUID int, owners *envlist.List) {
	m.mu.Lock()
	m.sessionUID, m.owners = sessionUID, owners
	m.mu.Unlock()
	for _, entry := range owners.Entries() {
		if entry.DomainUUID == "" || m.registered(entry.ID) != nil {
			continue
		}
		if err := m.register(entry.ID + "=" + entry.DomainUUID + "=" + entry.Person); err != nil {
			log.Printf("managed islet %s: %v; left unavailable", entry.ID, err)
		}
	}
	for id, domain := range m.all() {
		check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
		if err := m.prepare(check, id, domain); err != nil {
			log.Printf("managed islet %s: %v; left unavailable", id, err)
		}
		cancel()
	}
}

// prepare checks a registered islet and makes it available. The caller
// holds its op lock, or runs before the agent serves requests.
func (m *managedIslets) prepare(ctx context.Context, id string, d *managedIslet) error {
	m.preparing.Lock()
	defer m.preparing.Unlock()
	m.mu.RLock()
	sessionUID, owners, listen := m.sessionUID, m.owners, m.listenFn
	m.mu.RUnlock()
	d.tried = time.Now()
	d.incompatible.Store(false)
	if d.ready.Load() {
		return nil
	}
	if owners == nil {
		return errors.New("managed islets are not configured yet")
	}
	if err := checkManagedLibvirtAccess(sessionUID); err != nil {
		return err
	}
	index, known := owners.Index(id)
	if !known || !owners.Owned(id, d.owner) {
		return errors.New("the managed islet does not belong to its configured owner")
	}
	if slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool {
		return e.ID == id && e.DomainUUID != "" && e.DomainUUID != d.uuid
	}) {
		return errors.New("configured domain differs from registered domain")
	}
	for _, e := range owners.Entries() {
		if e.ID == id {
			if err := checkIsletExecution(e.System, e.Arch()); err != nil {
				d.incompatible.Store(e.DomainUUID == d.uuid)
				return err
			}
			d.architecture = e.Arch()
		}
	}
	tap := vpn.Tap(index)
	uid, mac, err := d.qemuIdentity(ctx, id, tap, true)
	if err != nil {
		return err
	}
	if uid == sessionUID {
		return errors.New("the VM must have its own UID")
	}
	if runtimeIsletUID(uid) {
		if uid != isletUIDBase+index {
			return errors.New("the islet UID does not match its reservation")
		}
		if err := prepareIsletIdentity(ctx, uid, false); err != nil {
			return err
		}
	}
	for other, o := range m.snapshot() {
		if other != id && o.display.hypervisorUID == uint32(uid) {
			return errors.New("the VM must have its own UID")
		}
	}
	if err := owners.BindDomain(id, d.owner, d.uuid, uid); err != nil {
		return err
	}
	d.tap, d.mac = tap, mac
	// Unknown after a restart of the agent: checked once the islet is off.
	d.companions = true
	d.display = &isletPilotDisplay{sessionUID: uint32(sessionUID), hypervisorUID: uint32(uid), connections: make(map[net.Conn]net.Conn)}
	if listen != nil {
		if err := listen(id, d); err != nil {
			return err
		}
	}
	d.ready.Store(true)
	return nil
}

func checkManagedLibvirtAccess(uid int) error {
	account, err := accounts.LookupId(strconv.Itoa(uid))
	if err != nil {
		return err
	}
	groups, err := account.GroupIds()
	if err != nil {
		return err
	}
	for _, path := range []string{"/run/libvirt/libvirt-sock", "/run/libvirt/virtqemud-sock"} {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot check the system-libvirt socket credentials")
		}
		mode := info.Mode().Perm()
		if mode&0002 != 0 || mode&0200 != 0 && int(stat.Uid) == uid ||
			mode&0020 != 0 && slices.Contains(groups, strconv.FormatUint(uint64(stat.Gid), 10)) {
			return fmt.Errorf("the session account has direct write access to %s", path)
		}
	}
	return nil
}

func (d *managedIslet) qemuIdentity(ctx context.Context, id, tap string, inactive bool) (int, string, error) {
	args := []string{"dumpxml", d.uuid}
	if inactive {
		args = append(args, "--inactive")
	}
	out, err := isletVirsh(ctx, nil, args...)
	if err != nil {
		return 0, "", err
	}
	if err := managedXMLArchitecture(out, d.architecture); err != nil {
		return 0, "", err
	}
	return managedXMLIdentity(out, id, tap, d.owner, inactive)
}

type diskLabel struct {
	Model   string `xml:"model,attr"`
	Relabel string `xml:"relabel,attr"`
}

type managedDiskSource struct {
	File   string      `xml:"file,attr"`
	Labels []diskLabel `xml:"seclabel"`
}

type managedDisk struct {
	Type      string              `xml:"type,attr"`
	Device    string              `xml:"device,attr"`
	Source    []managedDiskSource `xml:"source"`
	Transient []struct{}          `xml:"transient"`
	Backing   []struct {
		Type   string              `xml:"type,attr"`
		Source []managedDiskSource `xml:"source"`
	} `xml:"backingStore"`
}

func (disk managedDisk) keepsOwner(id, owner string, inactive bool) bool {
	if len(disk.Source) != 1 || len(disk.Transient) > 1 {
		return false
	}
	source := disk.Source[0]
	if !inactive && len(disk.Transient) == 1 {
		// In the live XML libvirt inserts its disposable overlay. Only
		// the original disk immediately below it carries our DAC label.
		if !validPersonID(owner) || !managedIsletID.MatchString(id) || disk.Type != "file" || disk.Device != "disk" ||
			len(disk.Backing) != 1 || disk.Backing[0].Type != "file" || len(disk.Backing[0].Source) != 1 {
			return false
		}
		path := filepath.Join(agentipc.IsletStorage, owner, id, "disk.qcow2")
		if source.File != path+".TRANSIENT-"+agentipc.EnvironmentDomain(id) || len(source.Labels) != 0 {
			return false
		}
		source = disk.Backing[0].Source[0]
		if source.File != path {
			return false
		}
	}
	return slices.Contains(source.Labels, diskLabel{"dac", "no"})
}

func managedXMLIdentity(out []byte, id, tap, owner string, inactive bool) (int, string, error) {
	type stream struct {
		Name   string `xml:"name,attr"`
		Stream string `xml:"streamName,attr"`
	}
	var definition struct {
		Name   string `xml:"name"`
		Labels []struct {
			Model string `xml:"model,attr"`
			Type  string `xml:"type,attr"`
			Value string `xml:"label"`
		} `xml:"seclabel"`
		Interfaces []struct {
			Type   string     `xml:"type,attr"`
			Source []struct{} `xml:"source"`
			Target struct {
				Dev     string `xml:"dev,attr"`
				Managed string `xml:"managed,attr"`
			} `xml:"target"`
			Link struct {
				State string `xml:"state,attr"`
			} `xml:"link"`
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
		} `xml:"devices>interface"`
		Audio []struct {
			Type    string   `xml:"type,attr"`
			Runtime string   `xml:"runtimeDir,attr"`
			ID      string   `xml:"id,attr"`
			Input   []stream `xml:"input"`
			Output  []stream `xml:"output"`
		} `xml:"devices>audio"`
		Sound []struct {
			Model string `xml:"model,attr"`
			Audio []struct {
				ID string `xml:"id,attr"`
			} `xml:"audio"`
		} `xml:"devices>sound"`
		Hostdev  []managedHostdev        `xml:"devices>hostdev"`
		USBRedir []managedUSBRedirection `xml:"devices>redirdev"`
		Disks    []managedDisk           `xml:"devices>disk"`
		Channels []struct {
			Type   string `xml:"type,attr"`
			Source struct {
				Mode string `xml:"mode,attr"`
				Path string `xml:"path,attr"`
			} `xml:"source"`
			Target struct {
				Name string `xml:"name,attr"`
			} `xml:"target"`
		} `xml:"devices>channel"`
	}
	if err := xml.Unmarshal(out, &definition); err != nil {
		return 0, "", err
	}
	if definition.Name != agentipc.EnvironmentDomain(id) {
		return 0, "", errors.New("Impossible de vérifier l’identité de cet îlot.")
	}
	// Relabeling would hand the common references under the disk to this
	// UID, which could then rewrite the islets of other people.
	if len(definition.Disks) != 1 || !definition.Disks[0].keepsOwner(id, owner, inactive) {
		return 0, "", errors.New("the managed islet disk must keep its owner and that of its backing chain")
	}
	// Each channel is bound where only root can write, at its own path.
	sockets := map[string]string{
		"net.osixia.atoll.guest-agent": agentipc.ManagedGuestAgentSocket(id),
		"net.osixia.atoll.files":       agentipc.ManagedFilesSocket(id),
	}
	presence := false
	for _, channel := range definition.Channels {
		if channel.Type == "spicevmc" && channel.Target.Name == "com.redhat.spice.0" {
			continue
		}
		// The port of presence reaches nothing on the computer.
		if channel.Type == "null" && channel.Target.Name == isletdomain.PresenceChannel && channel.Source.Mode == "" && channel.Source.Path == "" && !presence {
			presence = true
			continue
		}
		if want, ok := sockets[channel.Target.Name]; !ok || channel.Type != "unix" || channel.Source.Mode != "bind" || channel.Source.Path != want {
			return 0, "", errors.New("unexpected managed islet channel")
		}
		delete(sockets, channel.Target.Name)
	}
	if len(definition.Audio) != 1 {
		return 0, "", errors.New("expected exactly one managed audio backend")
	}
	audio := definition.Audio[0]
	switch audio.Type {
	case "none":
		if len(definition.Sound) != 0 {
			return 0, "", errors.New("unexpected sound card")
		}
	case "pipewire":
		if audio.ID != "1" || audio.Runtime != agentipc.ManagedAudioRuntime(id) ||
			len(audio.Input) != 1 || audio.Input[0] != (stream{"osixia-atoll-microphone-" + id, "osixia-atoll-vm-microphone-" + id}) ||
			len(audio.Output) != 1 || audio.Output[0] != (stream{"osixia-atoll-speaker-" + id, "osixia-atoll-vm-speaker-" + id}) ||
			len(definition.Sound) != 1 || definition.Sound[0].Model != "ich9" || len(definition.Sound[0].Audio) != 1 || definition.Sound[0].Audio[0].ID != audio.ID {
			return 0, "", errors.New("unexpected islet audio routing")
		}
	default:
		return 0, "", errors.New("unexpected managed audio backend")
	}
	for _, dev := range definition.Hostdev {
		address, ok := parseHostUSBAlias(dev.Alias.Name)
		if inactive || !ok || dev.Type != "usb" || address.bus != dev.Source.Address.Bus || address.device != dev.Source.Address.Device {
			return 0, "", errors.New("the islet has an unmanaged host device")
		}
	}
	for _, device := range definition.USBRedir {
		bus, ok := aliasBus(device.Alias.Name)
		if inactive || !ok || device.Source.Path != agentipc.USBSocket(bus) {
			return 0, "", errors.New("the islet has an unmanaged USB redirection")
		}
	}
	mac := ""
	if len(definition.Interfaces) > 1 {
		return 0, "", errors.New("a managed islet may have only its own filtered interface")
	}
	if len(definition.Interfaces) == 1 {
		iface := definition.Interfaces[0]
		address, err := net.ParseMAC(iface.MAC.Address)
		if iface.Type != "ethernet" || len(iface.Source) != 0 || iface.Target.Dev != tap || iface.Target.Managed != "no" ||
			(inactive && iface.Link.State != "down") || err != nil || len(address) != 6 || address[0]&1 != 0 {
			return 0, "", errors.New("managed islet interface does not use its assigned TAP")
		}
		mac = address.String()
	}
	for _, label := range definition.Labels {
		if label.Model != "dac" || label.Type != "static" {
			continue
		}
		user, group, ok := strings.Cut(label.Value, ":")
		uid, uidErr := strconv.Atoi(user)
		gid, gidErr := strconv.Atoi(group)
		if ok && uidErr == nil && gidErr == nil && uid > 0 && gid > 0 && (!runtimeIsletUID(uid) || uid == gid) {
			return uid, mac, nil
		}
	}
	return 0, "", errors.New("system-libvirt domain has no statically assigned non-root UID and GID")
}

// listen opens the display socket of each checked islet, and of those
// checked later. An islet whose socket cannot be opened stays unavailable.
func (m *managedIslets) listen(gid int, person func() string, admitted func() bool, station *stationLock) func() {
	// The guest gateway reaches no islet before the person open is known
	// (vaultChanged gives it hers): one of another account may run.
	m.guestChannels("")
	m.mu.Lock()
	m.listenFn = func(id string, d *managedIslet) error {
		listener, err := d.listenDisplay(id, gid, person, admitted, station)
		if err != nil {
			return err
		}
		d.listener = listener
		if m.speakers != nil {
			d.speakerListener, err = m.speakers.listenSpeaker(id, d, gid)
			if err != nil {
				log.Printf("managed islet %s: speakers: %v", id, err)
			}
			d.micListener, err = m.speakers.listenMicrophone(id, d, gid)
			if err != nil {
				log.Printf("managed islet %s: microphone: %v", id, err)
			}
		}
		m.mu.Lock()
		m.listeners = append(m.listeners, listener)
		for _, l := range []*net.UnixListener{d.speakerListener, d.micListener} {
			if l != nil {
				m.listeners = append(m.listeners, l)
			}
		}
		m.mu.Unlock()
		return nil
	}
	listen := m.listenFn
	m.mu.Unlock()
	for id, domain := range m.snapshot() {
		if err := listen(id, domain); err != nil {
			domain.ready.Store(false)
			log.Printf("managed islet %s: display: %v; left unavailable", id, err)
		}
	}
	return func() {
		m.mu.Lock()
		for _, listener := range m.listeners {
			_ = listener.Close()
		}
		m.listeners = nil
		m.mu.Unlock()
		for _, d := range m.snapshot() {
			d.stopSound()
		}
		m.revokeSessionStreams("")
	}
}

func (domain *managedIslet) listenDisplay(id string, gid int, person func() string, admitted func() bool, station *stationLock) (*net.UnixListener, error) {
	path := agentipc.ManagedDisplaySocket(id)
	// QEMU never writes these directories: libvirt binds its channels
	// there, so an islet cannot put another socket in place of its own.
	for _, dir := range []string{filepath.Dir(path), filepath.Dir(agentipc.ManagedGuestAgentSocket(id))} {
		if err := rootDirectory(dir); err != nil {
			return nil, err
		}
	}
	listener, err := listenManagedSocket(path, gid)
	if err != nil {
		return nil, err
	}
	domain.display.allow = func() bool {
		return person() == domain.owner && admitted() && station.phaseNow() == agentv1.StationLock_PHASE_UNSPECIFIED
	}
	go domain.display.serve(listener)
	return listener, nil
}

func listenManagedSocket(path string, gid int) (*net.UnixListener, error) {
	if info, err := os.Lstat(path); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unsafe managed socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chown(path, 0, gid); err != nil {
		_ = listener.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func (m *managedIslets) revokeSessionStreams(keepOwner string) {
	for _, domain := range m.snapshot() {
		if domain.owner != keepOwner {
			domain.closeSound()
			domain.display.setEnabled(false)
		}
	}
}

func withManagedIslets(
	next func(context.Context, *agentv1.Request) *agentv1.Response,
	domains *managedIslets, owners *envlist.List, person func() string, admitted func() bool,
	station *stationLock, hostUSB managedUSBAccess, policyNow func() policy.Policy, authorizeReset func(id string) error,
) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, request *agentv1.Request) *agentv1.Response {
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_STATES {
			if !admitted() {
				return &agentv1.Response{}
			}
			return managedStates(ctx, domains, owners, person(), station, request.GetIslets())
		}
		switch request.Action {
		case agentv1.Action_ACTION_REMOVE_ISLET, agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, agentv1.Action_ACTION_COMPLETE_ISLET_RESET:
			if domain := domains.registered(request.Environment); domain != nil || boundToDomain(owners, request.Environment) {
				if current := person(); domain != nil && current != domain.owner || !owners.Owned(request.Environment, current) || !admitted() {
					return &agentv1.Response{Error: "Îlot inconnu."}
				}
			}
			// The removal undefines a managed islet first (removeDomain).
			return next(ctx, request)
		case agentv1.Action_ACTION_MANAGED_ISLET_STATE, agentv1.Action_ACTION_MANAGED_ISLET_START,
			agentv1.Action_ACTION_MANAGED_ISLET_PAUSE, agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN,
			agentv1.Action_ACTION_MANAGED_ISLET_DISPLAY, agentv1.Action_ACTION_MANAGED_ISLET_KILL, agentv1.Action_ACTION_MANAGED_ISLET_NETWORK,
			agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB_STATE,
			agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE,
			agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE,
			agentv1.Action_ACTION_MANAGED_ISLET_RESET, agentv1.Action_ACTION_MANAGED_ISLET_RECLAIM,
			agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE,
			agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION, agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE,
			agentv1.Action_ACTION_MANAGED_ISLET_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_RESOURCES,
			agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN, agentv1.Action_ACTION_REVERT_ISLET, agentv1.Action_ACTION_DROP_PREVIOUS_ISLET:
		default:
			response := next(ctx, request)
			if response.GetError() == "" && (request.Action == agentv1.Action_ACTION_SET_DEVICE_RULES ||
				request.Action == agentv1.Action_ACTION_SET_DEVICE_ACCESS || request.Action == agentv1.Action_ACTION_SET_POLICY ||
				request.Action == agentv1.Action_ACTION_SET_COMPUTER) {
				hostUSB.recheck(ctx, domains.snapshot(), person())
			}
			if response != nil {
				response.ManagedIsletEvents = domains.lifecycleEvents()
				if admitted() {
					response.ManagedIsletMemoryKills = domains.memoryKills(person())
					response.AnsweringIslets, response.SilentIslets = domains.answers(person())
					response.NetworklessIslets, response.IsletUsbFailures = domains.failures(person())
					response.StorageRoom = domains.room.State()
					response.SystemInstall = domains.install.State()
				}
				// The room the former versions kept by renewals take,
				// read by each islet's own account.
				// Those past the days of the policy go, without a reminder.
				// Locked, neither is done: both are work on the vault, and
				// the interface reads them again later.
				if request.Action == agentv1.Action_ACTION_ISLET_UPDATES && (station == nil || station.phaseNow() == agentv1.StationLock_PHASE_UNSPECIFIED) {
					kept := response.IsletPrevious[:0]
					for _, p := range response.IsletPrevious {
						d := domains.registered(p.Environment)
						if d == nil || d.owner != person() {
							continue
						}
						d.op.Lock()
						if domains.versionChangeBusy(owners, p.Environment) {
							d.op.Unlock()
							kept = append(kept, p)
							continue
						}
						if p.Expired {
							if _, err := d.backupWith(ctx, p.Environment, "drop-previous", "", 0, "", false, 0); err != nil {
								log.Printf("managed islet %s: former version past its days: %v", p.Environment, err)
							} else {
								left := previousImages(owners, p.Environment)
								if err := owners.DropPrevious(p.Environment); err != nil {
									log.Printf("managed islet %s: former version past its days: %v", p.Environment, err)
								} else {
									releaseImages(left...)
								}
							}
							d.op.Unlock()
							continue
						}
						p.Size = d.previousSize(ctx, p.Environment)
						d.op.Unlock()
						kept = append(kept, p)
					}
					response.IsletPrevious = kept
				}
			}
			return response
		}
		result := &agentv1.Response{}
		domain := domains.registered(request.Environment)
		current := person()
		if domain == nil || current != domain.owner || !owners.Owned(request.Environment, current) || !admitted() {
			// Its state asked, none defined and none to come: nothing to
			// close, the interface may let it be removed.
			if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_STATE && domain == nil && admitted() &&
				withoutVM(owners, request.Environment, current) {
				result.PilotIsletState = agentv1.PilotIsletState_PILOT_ISLET_STATE_ABSENT
				return result
			}
			result.Error = "Îlot inconnu."
			return result
		}
		domain.op.Lock()
		defer domain.op.Unlock()
		// Removed while this waited for it.
		if domains.registered(request.Environment) != domain {
			return &agentv1.Response{Error: "Îlot inconnu."}
		}
		// It only closes and shows what it still has open (withdrawals.go).
		if versionChangeConflicts(request.Action) && owners.Withdrawing(request.Environment) {
			return &agentv1.Response{Error: errIsletWithdrawn.Error()}
		}
		if !domain.ready.Load() {
			// A refused backup must not even trigger domain preparation.
			if !managedBackupAllowed(owners, domain, request) {
				return &agentv1.Response{Error: backupDenied}
			}
			err := errors.New("too soon after the previous check")
			if time.Since(domain.tried) >= managedRetry {
				check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
				err = domains.prepare(check, request.Environment, domain)
				cancel()
			}
			if err != nil {
				// A state request bearing an image also asks us to verify it.
				if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_STATE && request.Id == "" {
					if state := domain.unavailableState(ctx, request.Environment); state != 0 {
						return &agentv1.Response{PilotIsletState: state}
					}
				}
				log.Printf("managed islet %s: %v; still unavailable", request.Environment, err)
				return &agentv1.Response{Error: "Cet îlot est indisponible pour le moment. Réessayez dans un instant."}
			}
		}
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_STATE && request.Id != "" {
			matches := slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool {
				return e.ID == request.Environment && e.Person == current && e.Image == request.Id
			})
			if !matches {
				return &agentv1.Response{Error: "L’image du catalogue ne correspond pas à cet îlot."}
			}
		}
		switching, reverting := domains.versionChangePending(owners, request.Environment)
		if domains.checkVersionChange != nil && versionChangeConflicts(request.Action) {
			if err := domains.checkVersionChange(); err != nil {
				return &agentv1.Response{Error: err.Error()}
			}
		}
		retry := switching && !reverting && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION || reverting && !switching && request.Action == agentv1.Action_ACTION_REVERT_ISLET
		if (switching || reverting) && versionChangeConflicts(request.Action) && !retry {
			return &agentv1.Response{Error: "Le changement de version doit se terminer avant d’ouvrir ou de modifier cet îlot. Réessayez la mise à jour."}
		}
		if isManagedBackupAction(request.Action) {
			// Read the installed version after checking for an unfinished
			// switch and before marking a restored disk as used.
			if !managedBackupAllowed(owners, domain, request) {
				return &agentv1.Response{Error: backupDenied}
			}
			// A backup may restore work even on an islet just reset.
			// Protect it before the worker can write, including on error.
			if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE {
				if err := domains.forgetRenewal(request.Environment); err != nil {
					log.Printf("managed islet %s: renewal not begun: %v", request.Environment, err)
					return &agentv1.Response{Error: "La restauration de cet îlot n’a pas pu être préparée."}
				}
				if err := owners.SetManagedFresh(request.Environment, domain.owner, domain.uuid, false); err != nil {
					log.Printf("managed islet %s: recording backup restoration: %v", request.Environment, err)
					return &agentv1.Response{Error: "La restauration de cet îlot n’a pas pu être préparée."}
				}
			}
			return domain.backupRequest(ctx, request, owners)
		}
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_RESOURCES {
			check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
			defer cancel()
			resources, err := domain.resources(check, request.Environment)
			if err != nil {
				return &agentv1.Response{Error: "Ce que cet îlot utilise est indisponible."}
			}
			return &agentv1.Response{ManagedIsletResources: resources}
		}
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_RECLAIM {
			check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
			defer cancel()
			virsh, err := managedDomain(check, request.Environment, domain.uuid)
			if err == nil {
				var state agentv1.PilotIsletState
				state, err = readPilotIsletState(check, virsh)
				if err == nil && state != agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED {
					err = errors.New("the islet is not paused")
				}
			}
			if err == nil {
				err = domain.reclaimManaged(request.Environment)
			}
			// Under the lock of the budget: a start counting the memory
			// meanwhile still counts this islet whole.
			if err == nil && domains.budget != nil {
				domains.budget.mu.Lock()
				domain.standby.Store(true)
				domains.budget.mu.Unlock()
			}
			if err != nil {
				log.Printf("managed islet %s: reclaim: %v", request.Environment, err)
				return &agentv1.Response{Error: "La mémoire de cet îlot n’a pas pu être libérée."}
			}
			return &agentv1.Response{}
		}
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_RESET || request.Action == agentv1.Action_ACTION_MANAGED_ISLET_FREEZE ||
			request.Action == agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE || request.Action == agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION ||
			request.Action == agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE || request.Action == agentv1.Action_ACTION_MANAGED_ISLET_RESTORE ||
			request.Action == agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN ||
			request.Action == agentv1.Action_ACTION_REVERT_ISLET || request.Action == agentv1.Action_ACTION_DROP_PREVIOUS_ISLET {
			index := slices.IndexFunc(owners.Entries(), func(e envlist.Entry) bool { return e.ID == request.Environment && e.Person == current })
			if index < 0 || owners.Entries()[index].Image == "" {
				return &agentv1.Response{Error: "L’image d’origine de cet îlot n’est pas disponible."}
			}
			entry := owners.Entries()[index]
			switch request.Action {
			case agentv1.Action_ACTION_REVERT_ISLET:
				// Back on the former version its renewal kept
				// (ARCHITECTURE.md 12.9, « Îlot utilisé »), stopped.
				refusal, done := revertCheck(policyNow(), entry, request.Id, request.IsletUpdateVersion, time.Now())
				if refusal != nil {
					return refusal
				}
				if done {
					return &agentv1.Response{}
				}
				if err := domain.forgetSecureBoot(ctx); err != nil {
					log.Printf("managed islet %s: revert: Secure Boot: %v", request.Environment, err)
					return &agentv1.Response{Error: "Cet îlot n’a pas pu revenir à son ancienne version. Réessayez."}
				}
				nonce, err := owners.BeginRevert(request.Environment)
				if err != nil {
					log.Printf("managed islet %s: revert: %v", request.Environment, err)
					return &agentv1.Response{Error: "Cet îlot n’a pas pu revenir à son ancienne version. Réessayez."}
				}
				argument, _ := json.Marshal(versionChange{ID: nonce, Kind: "revert"})
				revert, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
				defer cancel()
				if _, err := domain.backupWith(revert, request.Environment, "revert", string(argument), 0, "", false, 0); err != nil {
					log.Printf("managed islet %s: revert: %v", request.Environment, err)
					return &agentv1.Response{Error: "Cet îlot n’a pas pu revenir à son ancienne version. Réessayez."}
				}
				if err := owners.Reverted(request.Environment); err != nil {
					log.Printf("managed islet %s: revert: %v", request.Environment, err)
					return &agentv1.Response{Error: "Cet îlot n’a pas pu revenir à son ancienne version. Réessayez."}
				}
				// The version it left, unless another islet stands on it.
				releaseImages(entry.Image, entry.Parent)
				return &agentv1.Response{}
			case agentv1.Action_ACTION_DROP_PREVIOUS_ISLET:
				drop, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
				defer cancel()
				if entry.Previous != nil {
					if _, err := domain.backupWith(drop, request.Environment, "drop-previous", "", 0, "", false, 0); err != nil {
						log.Printf("managed islet %s: drop previous: %v", request.Environment, err)
						return &agentv1.Response{Error: "L’ancienne version de cet îlot n’a pas pu être supprimée."}
					}
				}
				left := previousImages(owners, request.Environment)
				if err := owners.DropPrevious(request.Environment); err != nil {
					log.Printf("managed islet %s: drop previous: %v", request.Environment, err)
					return &agentv1.Response{Error: "L’ancienne version de cet îlot n’a pas pu être supprimée."}
				}
				releaseImages(left...)
				return &agentv1.Response{}
			case agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN:
				used := func(print string) bool {
					return slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool {
						return e.Person == current && (e.Image == print || e.Reference == print)
					})
				}
				if err := domains.discardFrozen(current, request.Id, used); err != nil {
					log.Printf("managed islet %s: discard frozen image: %v", request.Environment, err)
					return &agentv1.Response{Error: "Cette image n’a pas pu être retirée."}
				}
				return &agentv1.Response{}
			case agentv1.Action_ACTION_MANAGED_ISLET_FREEZE:
				// The policy that refuses copies binds here, where the
				// copy is made, not only in the interface (ARCHITECTURE.md 12.11).
				if p := policyNow(); copyRefused(p, entry) {
					return &agentv1.Response{Error: copyRefusal(p)}
				}
				print, err := domains.freeze(ctx, request.Environment, domain, entry)
				if err != nil {
					log.Printf("managed islet %s: freeze: %v", request.Environment, err)
					return withoutRoom(err, "L’état de cet îlot n’a pas pu être copié. Réessayez.")
				}
				domains.allowCopy(request.Environment, print)
				return &agentv1.Response{ManagedFrozenImage: print}
			case agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE:
				if err := domains.exportStage(ctx, request.Environment, domain, entry, request.Id, request.Enabled); err != nil {
					log.Printf("managed islet %s: export stage: %v", request.Environment, err)
					return withoutRoom(err, "Le disque de cet îlot n’a pas pu être préparé pour l’export.")
				}
				return &agentv1.Response{}
			case agentv1.Action_ACTION_MANAGED_ISLET_RESTORE:
				// From the current import only, never a disk the
				// interface names (ARCHITECTURE.md 8.6).
				begin := func() error {
					if err := domains.forgetRenewal(request.Environment); err != nil {
						return err
					}
					return owners.BeginManagedRestore(request.Environment, domain.owner, domain.uuid)
				}
				if err := domains.restore(ctx, request.Environment, domain, entry, begin); err != nil {
					log.Printf("managed islet %s: restore: %v", request.Environment, err)
					var shown restoreFailure
					if errors.As(err, &shown) && shown != "" {
						return &agentv1.Response{Error: string(shown)}
					}
					return withoutRoom(err, "Le disque de cet îlot n’a pas pu être préparé.")
				}
				return &agentv1.Response{}
			case agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION:
				if err := domains.switchVersion(ctx, request.Environment, domain, entry); err != nil {
					log.Printf("managed islet %s: new version: %v", request.Environment, err)
					auditIsletUpdate("islet", "switch", request.Environment, err)
					return &agentv1.Response{Error: "Cet îlot n’a pas pu prendre sa nouvelle version. Réessayez."}
				}
				return &agentv1.Response{}
			case agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE:
				// Its TPM and boot variables are part of the copy the policy
				// may refuse (ARCHITECTURE.md 12.11).
				if p := policyNow(); copyRefused(p, entry) {
					return &agentv1.Response{Error: copyRefusal(p)}
				}
				if err := domains.copyFirmware(ctx, request.Environment, domain, request.Id, owners, current); err != nil {
					log.Printf("managed islet %s: firmware copy to %s: %v", request.Environment, request.Id, err)
					return &agentv1.Response{Error: "L’état de démarrage de cet îlot n’a pas pu être copié."}
				}
				return &agentv1.Response{}
			}
			// The reset is checked again where it is done: an interface
			// that skipped its authorization does not reset (ARCHITECTURE.md 11.2).
			// Earlier clients promised to keep the backups.
			if !request.ConfirmIsletReset {
				return &agentv1.Response{Error: "Confirmez la suppression des sauvegardes avant de réinitialiser cet îlot."}
			}
			if err := authorizeReset(request.Environment); err != nil {
				return &agentv1.Response{Error: err.Error()}
			}
			// Over the reference the agent verified at its creation, never
			// one the interface names.
			ctx, cancel := context.WithTimeout(ctx, agentipc.TransferRequestTime)
			defer cancel()
			reference := entry.ReferenceOrImage()
			personal, err := domain.resetReference(ctx, request.Environment, reference)
			if err != nil {
				log.Printf("managed islet %s: reset: %v", request.Environment, err)
				return &agentv1.Response{Error: resetReferenceRefusal(err)}
			}
			if _, err := domain.backupWith(ctx, request.Environment, "reset", "", 0, reference, personal, 0); err != nil {
				return &agentv1.Response{Error: err.Error()}
			}
			// Still under domain.op: a new start cannot precede this write.
			if err := owners.SetManagedFresh(request.Environment, domain.owner, domain.uuid, true); err != nil {
				log.Printf("managed islet %s: recording reset: %v", request.Environment, err)
				return &agentv1.Response{Error: "La réinitialisation de cet îlot n’a pas pu être enregistrée."}
			}
			return &agentv1.Response{}
		}
		ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
		defer cancel()

		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB || request.Action == agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB_STATE {
			if request.GetEnabled() && station.State().Phase != agentv1.StationLock_PHASE_UNSPECIFIED {
				result.Error = "Cet ordinateur est verrouillé."
				return result
			}
			if _, err := managedDomain(ctx, request.Environment, domain.uuid); err != nil {
				result.Error = err.Error()
				return result
			}
			if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB {
				if !request.Enabled {
					domains.usbTaken(request)
				} else if waits, err := domains.usbWaits(ctx, request.Environment, domain, request); waits {
					// Given once its service answers (managed_boot.go).
					if err != nil {
						result.Error = err.Error()
					}
					return result
				}
			}
			response := hostUSB.call(ctx, domain, request)
			if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB && request.Enabled && response.GetError() == "" {
				domains.usbGiven(domain, request)
			}
			if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB && !request.Enabled && response.GetError() == "" {
				hostUSB.recheck(ctx, map[string]*managedIslet{request.Environment: domain}, current)
			}
			return response
		}

		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_START && domain.hostUSBBlocked.Load() {
			hostUSB.recheck(ctx, map[string]*managedIslet{request.Environment: domain}, current)
		}
		coldPrepared := false
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_START &&
			station.State().Phase == agentv1.StationLock_PHASE_UNSPECIFIED {
			virsh, err := managedDomain(ctx, request.Environment, domain.uuid)
			if err == nil {
				state, stateErr := readPilotIsletState(ctx, virsh)
				err = stateErr
				// Only an islet that is off: one paused keeps in memory the
				// work of the person, and one that starts again after a
				// restart of its guest was open.
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF && ctx.Value(relaunchKey{}) == nil {
					if err := domains.install.refuses(); err != nil {
						return &agentv1.Response{Error: err.Error()}
					}
				}
				// Before any tool opens the disk: the files under it come
				// from what the agent keeps, never from its header.
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					if err := domain.pinDiskChain(ctx, request.Environment, owners); err != nil {
						log.Printf("managed islet %s: disk chain before start: %.600q", request.Environment, err)
						return &agentv1.Response{Error: diskChainRefusal(err, func() bool { return authorizeReset(request.Environment) == nil })}
					}
				}
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					_, err = domain.backup(ctx, request.Environment, "recover", "", 0)
					coldPrepared = err == nil
					if err != nil {
						log.Printf("managed islet %s: disk recovery before start: %.600q", request.Environment, err)
						return &agentv1.Response{Error: "Impossible de préparer le disque de cet îlot pour le démarrage. Réessayez."}
					}
				}
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					memory, cpus := domains.imposedAllotment(request.Environment, owners, policyNow(), request.ManagedMemoryMib, request.ManagedCpus)
					err = domain.applyAllotment(ctx, memory, cpus, reserveMiB())
				}
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					on := domains.virtualization(request.Environment, owners, policyNow(), request.ManagedVirtualization, request.ManagedVirtualizationChosen)
					err = domain.applyVirtualization(ctx, on)
				}
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					on := domains.secureBoot(request.Environment, owners, policyNow(), request.ManagedSecureBoot, request.ManagedSecureBootChosen)
					err = domain.applySecureBoot(ctx, request.Environment, on)
				}
				// Each start, a relaunch after a restart of its guest
				// included, checks its boot settings and begins without its
				// USB devices (managed_boot.go).
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					err = domain.applyRebootStop(ctx)
				}
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF &&
					domains.secureBootImposed(request.Environment, owners, policyNow()) {
					if err := domain.checkBootSettings(ctx, request.Environment); err != nil {
						log.Printf("managed islet %s: boot settings: %.600q", request.Environment, err)
						return &agentv1.Response{Error: isletUnprepared}
					}
				}
				if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
					domain.coldStart(ctx, request)
				}
			}
			if err != nil {
				return &agentv1.Response{Error: err.Error()}
			}
		}
		// Any transition that can run a guest goes through the gate of the
		// lock (stationLock.transitions), never holding the mutex the unlock
		// and every response take: a lock beginning after a start pauses
		// that guest once the start is done.
		var err error
		station.transition(func(phase agentv1.StationLock_Phase) {
			var virsh func(context.Context, string) ([]byte, error)
			virsh, err = managedDomain(ctx, request.Environment, domain.uuid)
			if err == nil && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_NETWORK {
				switch {
				case request.Enabled && phase != agentv1.StationLock_PHASE_UNSPECIFIED:
					err = errors.New("Cet ordinateur est verrouillé.")
				case request.Enabled && domain.mac == "":
					err = errors.New("Cet îlot ne possède pas de connexion réseau.")
				default:
					domain.network = request.Enabled
					if !request.Enabled {
						// Cut: no longer tried, even if the cut fails.
						domains.networkSettled(domain)
					}
					if domain.mac != "" {
						result.PilotIsletState, err = readPilotIsletState(ctx, virsh)
						if err == nil && result.PilotIsletState != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
							err = domains.plugNetwork(ctx, request.Environment, domain)
						}
					}
				}
			} else if err == nil && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_DISPLAY {
				if phase != agentv1.StationLock_PHASE_UNSPECIFIED {
					err = errors.New("Cet ordinateur est verrouillé.")
				} else {
					var uri []byte
					uri, err = virsh(ctx, "domdisplay")
					if err == nil {
						path := systemDisplayPath(string(uri), "-osixia-atoll-islet-")
						if path == "" {
							err = errors.New("L’affichage local de l’îlot est indisponible.")
						} else {
							// Given under the mutex of the lock, checked
							// again: a lock that began meanwhile withdraws
							// the displays after its phase is set.
							station.mu.Lock()
							if station.phase != agentv1.StationLock_PHASE_UNSPECIFIED {
								err = errors.New("Cet ordinateur est verrouillé.")
							} else {
								domain.display.setPath(path)
								domain.display.setEnabled(true)
							}
							station.mu.Unlock()
						}
					}
				}
			} else if err == nil {
				if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_START && phase == agentv1.StationLock_PHASE_UNSPECIFIED {
					if domain.hostUSBBlocked.Load() {
						err = errors.New("Un périphérique interdit est encore relié à cet îlot. Retirez-le avant de reprendre.")
					} else {
						uid, mac, checkErr := domain.qemuIdentity(ctx, request.Environment, domain.tap, true)
						if checkErr != nil || uint32(uid) != domain.display.hypervisorUID || mac != domain.mac {
							err = errors.New("La définition de cet îlot a changé.")
						}
					}
				}
				if err == nil {
					run := func(ctx context.Context, command string) (out []byte, err error) {
						if command == "start" || command == "resume" {
							if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_START {
								if err := domains.admitRoom(ctx, request.Environment); err != nil {
									return nil, err
								}
							}
							defer func() {
								if err == nil {
									domains.room.opened(request.Environment)
								}
							}()
						}
						if domains.budget != nil && admitsFirst(request.Action, phase, command) {
							memory := command == "start" || domain.standby.Load()
							refusal := errMemoryIslet
							if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN {
								refusal = errMemoryClose
							}
							release, err := domains.admitIslet(ctx, request.Environment, domain, command, memory, refusal)
							if err != nil {
								return nil, err
							}
							defer release()
						}
						switch command {
						case "start", "resume", "shutdown", "destroy":
							defer func() {
								// Off or running again, it is no longer in
								// standby, whatever the outcome: counted
								// whole is the safe side.
								domain.standby.Store(false)
							}()
						}
						if command != "start" {
							return virsh(ctx, command)
						}
						// A running or paused guest may have stopped between the
						// two state reads. Never skip cold-start recovery.
						if !coldPrepared {
							return nil, errors.New("Cet îlot vient de s’éteindre. Réessayez.")
						}
						node := managedRenderNodeFor(owners.Entries(), request, policyNow(), renderNodePresent())
						stop, err := domain.startCompanions(ctx, request.Environment, node)
						if err != nil {
							log.Printf("managed islet %s: start companions: %.600q", request.Environment, err)
							return nil, errors.New(isletUnprepared)
						}
						out, err = domains.start(ctx, domain, owners, request.Environment, virsh)
						if err == nil {
							if err := domain.openGuestAgent(request.Environment); err != nil {
								log.Printf("managed islet %s: guest agent channel: %v", request.Environment, err)
							}
							return out, nil
						}
						if stop != nil {
							check, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentipc.RequestTime)
							defer cancel()
							if state, e := readPilotIsletState(check, virsh); e == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
								stop()
							}
						}
						log.Printf("managed islet %s: start: %.600q", request.Environment, err)
						return nil, errors.New("Cet îlot n’a pas pu démarrer. Réessayez.")
					}
					closing := request.Action == agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN || request.Action == agentv1.Action_ACTION_MANAGED_ISLET_KILL
					if closing {
						if phase == agentv1.StationLock_PHASE_UNSPECIFIED {
							domains.room.closing(request.Environment)
						}
						// Closed by the person: not started again.
						domain.boot.restarting.Store(false)
					}
					action, cut := closingAction(request.Action, phase, func() bool { return domains.vaultSuspended(ctx) })
					result.PilotIsletState, err = managedLifecycle(ctx, action, phase, run)
					if err == nil && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_STATE && domain.boot.restarting.Load() &&
						result.PilotIsletState == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
						// Started again by osixia-atoll-agent (relaunch).
						result.PilotIsletState = agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING
					}
					// Also an islet turned off from inside, seen by a state
					// request; locked, at the next state read unlocked, but
					// for the closing of the islets at the end of the lock.
					if err == nil && !cut && domain.companions && result.PilotIsletState == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF &&
						(closing || phase == agentv1.StationLock_PHASE_UNSPECIFIED) {
						if err := domain.stopCompanions(); err != nil {
							log.Printf("managed islet %s: %v", request.Environment, err)
						}
					}
				}
				if err == nil && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_START && domain.mac != "" {
					err = domains.plugNetwork(ctx, request.Environment, domain)
				}
				// The time it is given to stop, before the question to
				// force it (ARCHITECTURE.md 11.1.2).
				if err == nil && request.Action == agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN {
					result.CloseSeconds = uint32(domains.closeTime(request.Environment, owners, policyNow()) / time.Second)
				}
			}
		})
		if err != nil {
			result.Error = err.Error()
		}
		return result
	}
}

// start runs under d.op, like reset and switchVersion. Persist first use
// before handing the disk to libvirt: even if the agent stops here or the
// reply is lost, the guest may already have written to it. An uncertain
// start therefore never restores Fresh. A renewal never begun no longer
// may, for the same reason: it would erase that writing.
func (m *managedIslets) start(ctx context.Context, d *managedIslet, owners *envlist.List, id string, virsh func(context.Context, string) ([]byte, error)) ([]byte, error) {
	if err := m.forgetRenewal(id); err != nil {
		return nil, fmt.Errorf("withdrawing a renewal: %w", err)
	}
	if err := owners.SetManagedFresh(id, d.owner, d.uuid, false); err != nil {
		return nil, fmt.Errorf("recording first use: %w", err)
	}
	return virsh(ctx, "start")
}

// setNetwork plugs or unplugs the network card of the islet, left unplugged
// until its system answers when it has to (managed_boot.go). An allowed
// network that could not be plugged is a networkNotPlugged; a cut that
// failed, that of a failed check included, any other error. The caller holds
// stationLock.transitions.
func (m *managedIslets) setNetwork(ctx context.Context, id string, d *managedIslet) error {
	link := "down"
	if d.network && !m.waitsAnswer(ctx, id, d) {
		uid, mac, err := d.qemuIdentity(ctx, id, d.tap, false)
		if err != nil || uint32(uid) != d.display.hypervisorUID || mac != d.mac {
			log.Printf("managed islet %s: network kept down: identity check failed", id)
			_, cut := isletVirsh(ctx, nil, "domif-setlink", d.uuid, d.mac, "down")
			err := errors.New("Le raccordement réseau de cet îlot n’a pas pu être vérifié.")
			if cut != nil {
				return err
			}
			return networkNotPlugged{err}
		}
		link = "up"
	}
	_, err := isletVirsh(ctx, nil, "domif-setlink", d.uuid, d.mac, link)
	if err != nil && link == "up" {
		return networkNotPlugged{err}
	}
	return err
}

// admitsFirst tells whether command, run for action, goes through
// admitIslet first: a start, and any resume, that of a close too, which
// resumes a paused islet to stop it cleanly. Refused, an islet in pause
// stays in pause, its work kept: never forced off in its place. At the end
// of the lock (PHASE_OFF), the islets the lock paused are resumed one after
// the other to close for the computer to turn off, nobody using them.
func admitsFirst(action agentv1.Action, phase agentv1.StationLock_Phase, command string) bool {
	switch action {
	case agentv1.Action_ACTION_MANAGED_ISLET_START:
		return command == "start" || command == "resume"
	case agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN:
		return command == "resume" && phase == agentv1.StationLock_PHASE_UNSPECIFIED
	}
	return false
}

func managedLifecycle(ctx context.Context, action agentv1.Action, phase agentv1.StationLock_Phase, virsh func(context.Context, string) ([]byte, error)) (agentv1.PilotIsletState, error) {
	// Locked, no islet starts again nor is stopped; at the end of the lock
	// (PHASE_OFF), the islets close, cleanly first, for the computer to turn
	// off (ARCHITECTURE.md 11.1.3), but none starts.
	closing := action == agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN || action == agentv1.Action_ACTION_MANAGED_ISLET_KILL
	if phase != agentv1.StationLock_PHASE_UNSPECIFIED &&
		(action == agentv1.Action_ACTION_MANAGED_ISLET_START || closing && phase != agentv1.StationLock_PHASE_OFF) {
		return 0, errors.New("Cet ordinateur est verrouillé.")
	}
	state, err := readPilotIsletState(ctx, virsh)
	if err != nil {
		return 0, err
	}
	var command string
	switch action {
	case agentv1.Action_ACTION_MANAGED_ISLET_STATE:
		return state, nil
	case agentv1.Action_ACTION_MANAGED_ISLET_START:
		switch state {
		case agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF:
			command = "start"
		case agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED:
			command = "resume"
		}
	case agentv1.Action_ACTION_MANAGED_ISLET_PAUSE:
		if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING {
			command = "suspend"
		}
	case agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN:
		if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED {
			if _, err := virsh(ctx, "resume"); err != nil {
				return 0, err
			}
		}
		if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			command = "shutdown"
		}
	case agentv1.Action_ACTION_MANAGED_ISLET_KILL:
		if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			command = "destroy"
		}
	default:
		return 0, fmt.Errorf("unknown managed islet action %s", action)
	}
	if command != "" {
		if _, err := virsh(ctx, command); err != nil {
			return 0, err
		}
	}
	return readPilotIsletState(ctx, virsh)
}

// virsh reaches the domain of an islet in libvirt.
func (m *managedIslets) virsh(ctx context.Context, id, uuid string) (func(context.Context, string) ([]byte, error), error) {
	if m.domain != nil {
		return m.domain(ctx, id, uuid)
	}
	return managedDomain(ctx, id, uuid)
}

// pause pauses, once the computer is locked, every islet, under the gate of
// the islets (stationLock.transitions) and never the mutex of the lock: the
// unlock and the responses do not wait for libvirt meanwhile. All of them
// confirmed paused, it keeps the revision of the lock (pausedFor).
func (m *managedIslets) pause(ctx context.Context, station *stationLock) error {
	if m == nil {
		return nil
	}
	station.transitions.Lock()
	defer station.transitions.Unlock()
	station.mu.Lock()
	phase, revision := station.phase, station.revision
	station.mu.Unlock()
	m.pausedFor = 0
	if phase == agentv1.StationLock_PHASE_UNSPECIFIED {
		return nil
	}
	var result error
	for id, domain := range m.snapshot() {
		check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
		virsh, err := m.virsh(check, id, domain.uuid)
		running := false
		if err == nil {
			var state agentv1.PilotIsletState
			state, err = readPilotIsletState(check, virsh)
			running = err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING
		}
		if err == nil {
			err = pausePilotIslet(check, virsh)
		}
		cancel()
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", id, err))
			continue
		}
		if running {
			if m.lockPaused == nil {
				m.lockPaused = map[string]bool{}
			}
			m.lockPaused[id] = true
		}
	}
	if result == nil {
		m.pausedFor = revision
	}
	return result
}

// confirmPause confirms every islet paused for the lock at revision, which
// the preparation of the lock waits for: paused already, at once; otherwise
// paused again, in the order of the transitions.
func (m *managedIslets) confirmPause(ctx context.Context, station *stationLock, revision uint64) error {
	if m == nil {
		return nil
	}
	station.transitions.Lock()
	confirmed := m.pausedFor == revision
	station.transitions.Unlock()
	if confirmed {
		return nil
	}
	if err := m.pause(ctx, station); err != nil {
		return err
	}
	station.transitions.Lock()
	defer station.transitions.Unlock()
	if m.pausedFor != revision {
		return errStationWorkChanged
	}
	return nil
}

// resume starts again, at the unlock, the islets of owner that the lock
// paused and that are still paused; an islet paused before the lock stays
// paused (ARCHITECTURE.md 11.1.3). A lock that begins meanwhile stops it:
// the islets not yet resumed stay to resume at its end, the pause that
// follows that lock pausing again those already resumed.
func (m *managedIslets) resume(ctx context.Context, station *stationLock, owner string) error {
	station.transitions.Lock()
	defer station.transitions.Unlock()
	if station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED {
		return nil
	}
	m.pausedFor = 0
	paused := m.lockPaused
	m.lockPaused = nil
	if m.room != nil && len(paused) != 0 {
		m.room.look()
	}
	var result error
	for id := range paused {
		if station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED {
			if m.lockPaused == nil {
				m.lockPaused = map[string]bool{}
			}
			m.lockPaused[id] = true
			continue
		}
		domain := m.lookup(id)
		if domain == nil || domain.owner != owner || m.roomKeeps(id) {
			continue
		}
		check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
		virsh, err := m.virsh(check, id, domain.uuid)
		if err == nil {
			var state agentv1.PilotIsletState
			if state, err = readPilotIsletState(check, virsh); err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED {
				_, err = virsh(check, "resume")
			}
		}
		cancel()
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", id, err))
		}
	}
	return result
}

// rootDirectory makes dir and checks that root alone can change it and the
// two directories above it.
func rootDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	// The agent's UMask makes them 0700: the guest gateway, under its own
	// account, goes through them to the guest agent channel.
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0755); err != nil {
			return err
		}
	}
	for _, parent := range []string{dir, filepath.Dir(dir), filepath.Dir(filepath.Dir(dir))} {
		info, err := os.Lstat(parent)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe managed islet directory")
		}
	}
	return nil
}

// openGuestAgent lets the guest gateway, a system service with its own
// group, reach the guest agent channel libvirt bound for this islet's QEMU,
// started by the person open (guest_gateway.go).
func (d *managedIslet) openGuestAgent(id string) error {
	return d.guestChannel(id, true)
}

// removeDomain undefines a managed islet, has its account empty its
// directory, then removes the directory, its sockets and its registration.
// Each step can run again after an interruption.
func (m *managedIslets) removeDomain(ctx context.Context, entry envlist.Entry, sessionUID uint32) error {
	id := entry.ID
	if !managedIsletID.MatchString(id) || !isletPilotUUID.MatchString(entry.DomainUUID) || entry.QEMUUser <= 0 || uint32(entry.QEMUUser) == sessionUID {
		return errors.New("invalid managed islet")
	}
	d := m.registered(id)
	if d != nil {
		d.op.Lock()
		defer d.op.Unlock()
	}
	gid, err := managedIsletGroup(entry.QEMUUser)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
	defer cancel()
	uuids, err := sysvm.Virsh(ctx, nil, "list", "--all", "--uuid")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(string(uuids)), entry.DomainUUID) {
		if !managedDomainGone(ctx, id) {
			return errors.New("cannot confirm absence of the managed domain")
		}
	} else {
		virsh, err := managedDomain(ctx, id, entry.DomainUUID)
		if err != nil {
			return err
		}
		state, err := readPilotIsletState(ctx, virsh)
		if err != nil {
			return err
		}
		if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			return errors.New("the islet is not off")
		}
		if _, err := sysvm.Virsh(ctx, nil, "undefine", entry.DomainUUID, "--keep-nvram"); err != nil {
			return err
		}
	}
	if err := stopUnits(audioUnit(entry.DomainUUID), tpmUnit(entry.DomainUUID)); err != nil {
		return err
	}
	return m.removeStorage(ctx, entry, entry.QEMUUser, gid, sessionUID, d)
}

// removeStorage has the account uid of the islet of entry empty its
// directory, then removes the directory, its sockets, its registration d
// (nil, none) and its account. Its domain is gone, its services stopped.
func (m *managedIslets) removeStorage(ctx context.Context, entry envlist.Entry, uid int, gid uint32, sessionUID uint32, d *managedIslet) error {
	id := entry.ID
	storage := &vaultv1.ManagedStorage{Id: id, Uid: uint32(uid), Gid: gid}
	ask := func(op vaultv1.Operation, backup *vaultv1.ManagedBackup) error {
		r, err := callVault(ctx, &vaultv1.Request{Operation: op, Uid: sessionUID, Person: entry.Person, ManagedStorage: storage, ManagedBackup: backup})
		if err != nil {
			return err
		}
		if r.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
			return fmt.Errorf("vault operation %s failed", op)
		}
		return nil
	}
	disk := filepath.Join(agentipc.IsletStorage, entry.Person, id, "disk.qcow2")
	if err := ask(vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE, nil); err != nil {
		return err
	}
	if err := ask(vaultv1.Operation_OPERATION_MANAGED_BACKUP, &vaultv1.ManagedBackup{
		Action: "remove", Disk: disk, Uid: uint32(uid), Gid: gid,
	}); err != nil {
		return err
	}
	if err := ask(vaultv1.Operation_OPERATION_REMOVE_ISLET_STORAGE, nil); err != nil {
		return err
	}
	m.unregister(id, d)
	if err := errors.Join(
		os.RemoveAll(filepath.Dir(agentipc.ManagedDisplaySocket(id))),
		os.RemoveAll(filepath.Dir(agentipc.ManagedGuestAgentSocket(id)))); err != nil {
		return err
	}
	return removeIsletIdentity(uid)
}

// unregister forgets the registration d of the islet id, nil for none: its
// display closed, its socket no longer served.
func (m *managedIslets) unregister(id string, d *managedIslet) {
	if d == nil {
		return
	}
	d.ready.Store(false)
	d.stopSound()
	if d.display != nil {
		d.display.setEnabled(false)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, listener := range []*net.UnixListener{d.listener, d.speakerListener, d.micListener} {
		if listener == nil {
			continue
		}
		_ = listener.Close()
		m.listeners = slices.DeleteFunc(m.listeners, func(l *net.UnixListener) bool { return l == listener })
	}
	if m.domains[id] == d {
		delete(m.domains, id)
	}
}

// unboundUID is the account the agent gives the VM of the islet of entry
// when it defines it (defineManagedCatalogueIslet): that of its index.
func unboundUID(entry envlist.Entry) int { return isletUIDBase + entry.Index }

// unboundDomain finds the domain the creation of the islet of entry, stopped
// before its VM was bound (envlist.Entry.Defining), may have left: by its
// name, then checked as the agent defined it for this islet of this person
// (unboundDefinition), registered under no other UUID (d) and bound to no
// other islet. "" when libvirt has none by this name.
func (m *managedIslets) unboundDomain(ctx context.Context, entry envlist.Entry, d *managedIslet) (string, error) {
	name := agentipc.EnvironmentDomain(entry.ID)
	names, err := sysvm.Virsh(ctx, nil, "list", "--all", "--name")
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Fields(string(names)), name) {
		return "", nil
	}
	out, err := sysvm.Virsh(ctx, nil, "domuuid", name)
	if err != nil {
		return "", err
	}
	uuid := strings.TrimSpace(string(out))
	if !isletPilotUUID.MatchString(uuid) || d != nil && d.uuid != uuid {
		return "", errors.New("the libvirt domain is not the one registered for the islet")
	}
	m.mu.RLock()
	owners := m.owners
	m.mu.RUnlock()
	if owners != nil && slices.ContainsFunc(owners.Entries(), func(e envlist.Entry) bool { return e.DomainUUID == uuid }) {
		return "", errors.New("the libvirt domain is bound to another islet")
	}
	definition, err := sysvm.Virsh(ctx, nil, "dumpxml", uuid, "--inactive")
	if err != nil {
		return "", err
	}
	if err := unboundDefinition(definition, entry); err != nil {
		return "", err
	}
	return uuid, nil
}

// checkUnmade refuses unless nothing was made of the islet of entry, whose
// VM was never bound to it: no registration, no domain by its name, whatever
// it is, and no file in its directory of the space of its person, but what
// an interrupted creation of its disk staged (diskimage.CreateOverlay).
func (m *managedIslets) checkUnmade(ctx context.Context, entry envlist.Entry) error {
	if !managedIsletID.MatchString(entry.ID) || !validPersonID(entry.Person) || m.privateSpace == nil {
		return errors.New("invalid managed islet")
	}
	if m.registered(entry.ID) != nil {
		return errors.New("its VM is registered")
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
	defer cancel()
	names, err := sysvm.Virsh(ctx, nil, "list", "--all", "--name")
	if err != nil {
		return err
	}
	if slices.Contains(strings.Fields(string(names)), agentipc.EnvironmentDomain(entry.ID)) {
		return errors.New("its domain exists")
	}
	space, err := m.privateSpace(entry.Person)
	if err != nil {
		return err
	}
	files, err := os.ReadDir(filepath.Join(space, "islets", entry.ID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if slices.ContainsFunc(files, func(f os.DirEntry) bool { return !strings.HasPrefix(f.Name(), ".overlay-") }) {
		return errors.New("its directory is not empty")
	}
	return nil
}

// unboundDefinition checks that out, the inactive definition of a domain, is
// the one the agent makes for the islet of entry: its name, its channels,
// its interface on the TAP of its index, its UID that of its index, its
// disk in the directory of this islet of this person.
func unboundDefinition(out []byte, entry envlist.Entry) error {
	uid, _, err := managedXMLIdentity(out, entry.ID, vpn.Tap(entry.Index), entry.Person, true)
	if err != nil {
		return err
	}
	if uid != unboundUID(entry) {
		return errors.New("the libvirt domain does not have the UID of the islet")
	}
	var definition struct {
		Disks []managedDisk `xml:"devices>disk"`
	}
	if err := xml.Unmarshal(out, &definition); err != nil {
		return err
	}
	disk := filepath.Join(agentipc.IsletStorage, entry.Person, entry.ID, "disk.qcow2")
	if len(definition.Disks) != 1 || len(definition.Disks[0].Source) != 1 || definition.Disks[0].Source[0].File != disk {
		return errors.New("the libvirt domain does not have the disk of the islet")
	}
	return nil
}

// removeUnbound removes what the creation of the islet of entry, stopped
// before its VM was bound, may have left (ARCHITECTURE.md 12.10,
// « Révocation lors du retrait »): its domain, found by its name and
// checked as this islet's (unboundDomain), off, its services, its
// directory, its sockets, its registration and its account. Each step can
// run again after an interruption.
func (m *managedIslets) removeUnbound(ctx context.Context, entry envlist.Entry, sessionUID uint32) error {
	uid := unboundUID(entry)
	if !managedIsletID.MatchString(entry.ID) || !entry.Islet || entry.DomainUUID != "" || !validPersonID(entry.Person) ||
		!runtimeIsletUID(uid) || uint32(uid) == sessionUID {
		return errors.New("invalid managed islet")
	}
	d := m.registered(entry.ID)
	if d != nil {
		d.op.Lock()
		defer d.op.Unlock()
		if d.owner != entry.Person {
			return errors.New("the islet is registered for another person")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
	defer cancel()
	uuid, err := m.unboundDomain(ctx, entry, d)
	if err != nil {
		return err
	}
	if uuid == "" && d != nil {
		uuid = d.uuid
	}
	if uuid != "" {
		if err := m.undefineOff(ctx, entry.ID, uuid); err != nil {
			return err
		}
		if err := stopUnits(audioUnit(uuid), tpmUnit(uuid)); err != nil {
			return err
		}
	}
	gid, err := managedIsletGroup(uid)
	if err != nil {
		return err
	}
	return m.removeStorage(ctx, entry, uid, gid, sessionUID, d)
}

// undefineOff undefines the domain uuid of the islet id once libvirt says
// it is off; nothing when libvirt no longer has it.
func (m *managedIslets) undefineOff(ctx context.Context, id, uuid string) error {
	uuids, err := sysvm.Virsh(ctx, nil, "list", "--all", "--uuid")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(string(uuids)), uuid) {
		return nil
	}
	virsh, err := managedDomain(ctx, id, uuid)
	if err != nil {
		return err
	}
	state, err := readPilotIsletState(ctx, virsh)
	if err != nil {
		return err
	}
	if state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
		return errors.New("the islet is not off")
	}
	_, err = sysvm.Virsh(ctx, nil, "undefine", uuid, "--keep-nvram")
	return err
}

func (m *managedIslets) sessionUIDValue() uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return uint32(m.sessionUID)
}

// forget undefines the managed islet of a retired person, whose files go with
// their spaces: its domain, its services, the publication of its directory,
// its sockets and its registration. It must be off. One whose creation
// stopped before its VM was bound (envlist.Entry.Defining) has its domain
// looked for by its name (unboundDomain).
func (m *managedIslets) forget(ctx context.Context, entry envlist.Entry, sessionUID uint32) error {
	id := entry.ID
	uuid, uid := entry.DomainUUID, entry.QEMUUser
	if !managedIsletID.MatchString(id) || uuid != "" && !isletPilotUUID.MatchString(uuid) || uuid == "" && !entry.Defining {
		return errors.New("invalid managed islet")
	}
	d := m.registered(id)
	if d != nil {
		d.op.Lock()
		defer d.op.Unlock()
	}
	ctx, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
	defer cancel()
	if uuid == "" {
		uid = unboundUID(entry)
		if d != nil && d.owner != entry.Person || !runtimeIsletUID(uid) || uint32(uid) == sessionUID {
			return errors.New("invalid managed islet")
		}
		found, err := m.unboundDomain(ctx, entry, d)
		if err != nil {
			return err
		}
		uuid = found
		if uuid == "" && d != nil {
			uuid = d.uuid
		}
	}
	if uuid != "" {
		uuids, err := sysvm.Virsh(ctx, nil, "list", "--all", "--uuid")
		if err != nil {
			return err
		}
		if slices.Contains(strings.Fields(string(uuids)), uuid) {
			virsh, err := managedDomain(ctx, id, uuid)
			if err != nil {
				return err
			}
			if state, err := readPilotIsletState(ctx, virsh); err != nil || state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
				return errors.New("the islet of a retired person is not off")
			}
			if _, err := sysvm.Virsh(ctx, nil, "undefine", uuid, "--keep-nvram"); err != nil {
				return err
			}
		}
		if err := stopUnits(audioUnit(uuid), tpmUnit(uuid)); err != nil {
			return err
		}
	}
	if uid > 0 {
		gid, err := managedIsletGroup(uid)
		if err != nil {
			return err
		}
		r, err := callVault(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_UNPUBLISH_ISLET_STORAGE, Uid: sessionUID, Person: entry.Person,
			ManagedStorage: &vaultv1.ManagedStorage{Id: id, Uid: uint32(uid), Gid: gid}})
		if err != nil {
			return err
		}
		if r.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
			return errors.New("the islet's directory is still published")
		}
	}
	m.unregister(id, d)
	if err := errors.Join(
		os.RemoveAll(filepath.Dir(agentipc.ManagedDisplaySocket(id))),
		os.RemoveAll(filepath.Dir(agentipc.ManagedGuestAgentSocket(id)))); err != nil {
		return err
	}
	return removeIsletIdentity(uid)
}

// copyRefused tells whether the policy keeps the islet of entry from being
// copied: every islet, or this instance, imposed off (ARCHITECTURE.md 12.11).
func copyRefused(p policy.Policy, entry envlist.Entry) bool {
	return p.CopyRefused(policy.NamedIslet(entry.ID, entry.Instance, entry.Publisher, entry.PublisherIslet, true))
}

// copyRefusal says a copy refused by p, by whoever set it: the copies of
// every islet, or the rules of this one (ARCHITECTURE.md 8.2).
func copyRefusal(p policy.Policy) string {
	return "La copie de cet îlot est interdite " + refusedBy(p, "isletCopies", p.IsletCopiesRefused()) + "."
}

// previousExpired tells whether the former version entry keeps is past the
// days the policy keeps it (previousDays), at now. A return begun on it
// before then (its durable intent, RevertID) holds it until that return
// ends, the days past meanwhile (ARCHITECTURE.md 12.9, « Reprise du
// changement de version »): neither refused nor dropped half-way.
func previousExpired(p policy.Policy, entry envlist.Entry, now time.Time) bool {
	if entry.Previous == nil || entry.Previous.RevertID != "" {
		return false
	}
	_, _, _, days := p.RenewOf(policy.NamedIslet(entry.ID, entry.Instance, entry.Publisher, entry.PublisherIslet, true))
	return days > 0 && now.Unix() >= entry.Previous.KeptUnix+int64(days)*86400
}

// revertCheck tells whether the return of entry to its former version
// (image, version) may go on, at now: done when it already ended, a refusal
// otherwise, for good (ERROR_CODE_REVERT_REFUSED) unless the agent began it
// (ARCHITECTURE.md 12.9, « Reprise du changement de version »).
func revertCheck(p policy.Policy, entry envlist.Entry, image, version string, now time.Time) (*agentv1.Response, bool) {
	if entry.Previous == nil {
		if image != "" && entry.Image == image && entry.Version == version {
			return nil, true
		}
		return revertRefused("Aucune ancienne version de cet îlot n’est gardée."), false
	}
	if entry.Previous.Image != image || entry.Previous.Version != version {
		// A return begun stays to be resumed: never forgotten.
		if entry.Previous.RevertID != "" {
			return &agentv1.Response{Error: "L’ancienne version ne correspond pas à celle demandée."}, false
		}
		return revertRefused("L’ancienne version ne correspond pas à celle demandée."), false
	}
	// Past the days the policy keeps it, whatever the interface still
	// shows; a return begun before them is finished.
	if previousExpired(p, entry, now) {
		return revertRefused("L’ancienne version de cet îlot n’est plus gardée : elle ne peut plus être reprise."), false
	}
	return nil, false
}

// revertRefused refuses for good a return the agent never began: the
// interface forgets its intent rather than replay it (ARCHITECTURE.md 12.9).
func revertRefused(message string) *agentv1.Response {
	return &agentv1.Response{Error: message, ErrorCode: agentv1.ErrorCode_ERROR_CODE_REVERT_REFUSED}
}

// releaseImages removes the common images an islet left for another version
// of itself, unless another stands on them (islets.releaseImages); set by
// main, nothing before.
var releaseImages = func(prints ...string) {}

// previousImages are the image and the base of the former version the islet
// id keeps, none without.
func previousImages(owners *envlist.List, id string) []string {
	for _, e := range owners.Entries() {
		if e.ID == id && e.Previous != nil {
			return []string{e.Previous.Image, e.Previous.Parent}
		}
	}
	return nil
}

// The domain lock serializes these operations with an in-flight substitution.
func versionChangeConflicts(action agentv1.Action) bool {
	if isManagedBackupAction(action) {
		return true
	}
	switch action {
	case agentv1.Action_ACTION_MANAGED_ISLET_START, agentv1.Action_ACTION_MANAGED_ISLET_RESET,
		agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION, agentv1.Action_ACTION_REVERT_ISLET,
		agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, agentv1.Action_ACTION_MANAGED_ISLET_RESTORE,
		agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE, agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE,
		agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN, agentv1.Action_ACTION_DROP_PREVIOUS_ISLET:
		return true
	}
	return false
}

// forgetRenewal withdraws the renewal authorized for the islet id and never
// begun, before its disk takes new work, whatever the interface does with it.
func (m *managedIslets) forgetRenewal(id string) error {
	if m.withdrawRenewal == nil {
		return nil
	}
	return m.withdrawRenewal(id)
}

// holdStopped keeps the islet id off, checked in libvirt rather than told by
// the interface, until release is called: a renewal authorized meanwhile
// comes before any later start, which withdraws it. An islet without a VM
// has nothing to hold. Its lock is tried once, never waited for: the caller
// holds that of the islets, which every other islet needs, and what holds
// this one may wait for it. Busy, the islet is told unavailable.
func (m *managedIslets) holdStopped(id string) (release func(), err error) {
	d := m.registered(id)
	if d == nil {
		return func() {}, nil
	}
	if !d.op.TryLock() {
		return nil, errIsletUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	virsh, err := managedDomain(ctx, id, d.uuid)
	if err == nil {
		var state agentv1.PilotIsletState
		if state, err = readPilotIsletState(ctx, virsh); err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
			return d.op.Unlock, nil
		}
	}
	d.op.Unlock()
	if err != nil {
		log.Printf("managed islet %s: state before its renewal: %v", id, err)
		return nil, errIsletUnavailable
	}
	return nil, errIsletRunning
}

// withVersionChangeRefusal tells the interface that a new version refused
// was never begun: it forgets its intent of it rather than replay it. begun
// tells a change begun, or that cannot be told, whose intent stays.
func withVersionChangeRefusal(call func(context.Context, *agentv1.Request) *agentv1.Response, begun func(id string) bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, request *agentv1.Request) *agentv1.Response {
		response := call(ctx, request)
		if request.GetAction() != agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION || response.GetError() == "" {
			return response
		}
		room := response.ErrorCode == agentv1.ErrorCode_ERROR_CODE_NO_ROOM
		switch {
		case begun(request.Environment):
			// Stopped half-way for want of room, it still has to end.
			if room {
				response.ErrorCode = agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED
			}
		case !room:
			response.ErrorCode = agentv1.ErrorCode_ERROR_CODE_SWITCH_REFUSED
		}
		return response
	}
}

type versionChange struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Renew bool   `json:"renew,omitempty"`
	Keep  bool   `json:"keep,omitempty"`
}

// versionChangeBusy tells whether a change of version of the islet id is
// unfinished, or cannot be told: what it uses is then left alone, the
// former version a return stands on first (ARCHITECTURE.md 12.9).
func (m *managedIslets) versionChangeBusy(owners *envlist.List, id string) bool {
	switching, reverting := m.versionChangePending(owners, id)
	return switching || reverting || m.checkVersionChange != nil && m.checkVersionChange() != nil
}

func (m *managedIslets) versionChangePending(owners *envlist.List, id string) (bool, bool) {
	switching, reverting := false, false
	if m.prepared != nil {
		if p, ok := m.prepared(id); ok && p.Started {
			switching = true
		}
	}
	for _, e := range owners.Entries() {
		if e.ID == id && e.Previous != nil && e.Previous.RevertID != "" {
			reverting = true
		}
	}
	return switching, reverting
}
