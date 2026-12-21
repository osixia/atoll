package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
)

// BlueZ in the VM, driven for osixia-atoll-agent (ARCHITECTURE.md 11.6.4): its
// state, the commands of the person, the keys, and the pairing agent, which
// accepts only the pairing osixia-atoll-agent asked for.
const (
	bluezName     = "org.bluez"
	adapterIface  = "org.bluez.Adapter1"
	deviceIface   = "org.bluez.Device1"
	agentIface    = "org.bluez.Agent1"
	agentManager  = "org.bluez.AgentManager1"
	objectManager = "org.freedesktop.DBus.ObjectManager"
	properties    = "org.freedesktop.DBus.Properties"
	agentPath     = dbus.ObjectPath("/net/osixia/atoll/agent")
	rejected      = "org.bluez.Error.Rejected"
	// storage is where BlueZ keeps the keys, by adapter, then device.
	storage = "/var/lib/bluetooth"
)

// Bounds of what the VM sends: the names come from the devices around.
const (
	maxDevices   = 64
	maxStored    = 32
	maxInfo      = 4096
	maxName      = 248
	discoverTime = 30 * time.Second
	callTimeout  = 60 * time.Second
)

var addressPattern = regexp.MustCompile(`^[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)

type blue struct {
	bus *dbus.Conn
	// changed is told of each change of BlueZ, without waiting.
	changed chan struct{}

	mu sync.Mutex
	// pairing holds the devices osixia-atoll-agent asked to pair, with the error
	// the agent rejected one for.
	pairing map[dbus.ObjectPath]btvmv1.Error
	// codes holds, while it pairs, the code a device asks the person to type
	// on it, shown by the interface (ARCHITECTURE.md 11.6.4).
	codes map[dbus.ObjectPath]pairCode
	// answers waits, for each device that shows a code to compare, the answer
	// of the person.
	answers map[dbus.ObjectPath]chan bool
	setup   uint64
	name    string
	// Never send the keys of a pairing before its completion.
	addingKey bool
	// keysDirty asks to read the keys again: after a command, or when the
	// paired devices change.
	keysDirty bool
	paired    []string
	stop      *time.Timer
}

// newBlue registers the pairing agent and follows the changes of BlueZ.
func newBlue(bus *dbus.Conn) (*blue, error) {
	b := &blue{bus: bus, changed: make(chan struct{}, 1), pairing: map[dbus.ObjectPath]btvmv1.Error{}, keysDirty: true}
	if err := bus.Export(&pairAgent{b}, agentPath, agentIface); err != nil {
		return nil, err
	}
	manager := bus.Object(bluezName, "/org/bluez")
	if err := manager.Call(agentManager+".RegisterAgent", 0, agentPath, "DisplayYesNo").Err; err != nil {
		return nil, err
	}
	if err := manager.Call(agentManager+".RequestDefaultAgent", 0, agentPath).Err; err != nil {
		return nil, err
	}
	if err := bus.AddMatchSignal(dbus.WithMatchSender(bluezName)); err != nil {
		return nil, err
	}
	signals := make(chan *dbus.Signal, 64)
	bus.Signal(signals)
	go func() {
		for range signals {
			b.notify()
		}
	}()
	return b, nil
}

func (b *blue) notify() {
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

type objects = map[dbus.ObjectPath]map[string]map[string]dbus.Variant

func (b *blue) objects() (objects, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var o objects
	err := b.bus.Object(bluezName, "/").CallWithContext(ctx, objectManager+".GetManagedObjects", 0).Store(&o)
	return o, err
}

func get[T any](props map[string]dbus.Variant, name string) T {
	var zero T
	if v, ok := props[name]; ok {
		if t, ok := v.Value().(T); ok {
			return t
		}
	}
	return zero
}

// adapter is the first adapter, empty without one.
func adapter(o objects) (dbus.ObjectPath, map[string]dbus.Variant) {
	var path dbus.ObjectPath
	for p, ifaces := range o {
		if _, ok := ifaces[adapterIface]; ok && (path == "" || p < path) {
			path = p
		}
	}
	if path == "" {
		return "", nil
	}
	return path, o[path][adapterIface]
}

// clean keeps a text the devices around declare within what osixia-atoll-agent
// accepts: valid UTF-8, no control character, bounded.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	for len(s) > max {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// status reads the state of BlueZ.
func (b *blue) status() *btvmv1.Status {
	b.mu.Lock()
	s := &btvmv1.Status{Setup: b.setup}
	name := b.name
	b.mu.Unlock()
	o, err := b.objects()
	if err != nil {
		return s
	}
	path, a := adapter(o)
	if path == "" {
		return s
	}
	s.Adapter, s.Address = true, get[string](a, "Address")
	s.Powered, s.Discovering = get[bool](a, "Powered"), get[bool](a, "Discovering")
	// The name the devices around see, as osixia-atoll-agent gives it.
	if name != "" && get[string](a, "Alias") != name {
		if err := b.bus.Object(bluezName, path).Call(properties+".Set", 0, adapterIface, "Alias", dbus.MakeVariant(name)).Err; err != nil {
			log.Printf("alias: %v", err)
		}
	}
	var paired []string
	b.mu.Lock()
	codes := maps.Clone(b.codes)
	b.mu.Unlock()
	for p, ifaces := range o {
		d, ok := ifaces[deviceIface]
		if !ok || get[dbus.ObjectPath](d, "Adapter") != path {
			continue
		}
		address := get[string](d, "Address")
		if !addressPattern.MatchString(address) {
			continue
		}
		device := &btvmv1.Device{Address: address, Name: clean(get[string](d, "Name"), maxName), Icon: clean(get[string](d, "Icon"), 32),
			Paired: get[bool](d, "Paired"), Connected: get[bool](d, "Connected"), Trusted: get[bool](d, "Trusted"), Rssi: int32(get[int16](d, "RSSI"))}
		if c, ok := codes[p]; ok {
			device.PairingCode, device.PairingEntered, device.PairingConfirm = c.code, c.entered, c.confirm
		}
		// Nearby devices without a name are noise in the list.
		if device.Name == "" && !device.Paired {
			continue
		}
		if device.Paired {
			paired = append(paired, address)
		}
		s.Devices = append(s.Devices, device)
	}
	// The paired and connected first, then the strongest, within the bound.
	sort.Slice(s.Devices, func(i, j int) bool {
		x, y := s.Devices[i], s.Devices[j]
		if x.Paired != y.Paired {
			return x.Paired
		}
		if x.Rssi != y.Rssi {
			return x.Rssi > y.Rssi
		}
		return x.Address < y.Address
	})
	if len(s.Devices) > maxDevices {
		s.Devices = s.Devices[:maxDevices]
	}
	sort.Strings(paired)
	b.mu.Lock()
	if !slices.Equal(paired, b.paired) {
		b.paired, b.keysDirty = paired, true
	}
	b.mu.Unlock()
	return s
}

// keys reads the keys BlueZ keeps, nil when they need not be read again.
func (b *blue) keys(address string) *btvmv1.Keys {
	b.mu.Lock()
	if b.addingKey {
		b.mu.Unlock()
		return nil
	}
	dirty := b.keysDirty
	b.keysDirty = false
	b.mu.Unlock()
	if !dirty || !addressPattern.MatchString(address) {
		return nil
	}
	k := &btvmv1.Keys{Address: address}
	dirs, _ := os.ReadDir(filepath.Join(storage, address))
	for _, d := range dirs {
		if !d.IsDir() || !addressPattern.MatchString(d.Name()) || len(k.Stored) >= maxStored {
			continue
		}
		info, err := os.ReadFile(filepath.Join(storage, address, d.Name(), "info"))
		if err != nil || len(info) > maxInfo || !strings.Contains(string(info), "Key]") {
			continue
		}
		k.Stored = append(k.Stored, &btvmv1.Stored{Address: d.Name(), Info: info})
	}
	return k
}

// apply writes the keys osixia-atoll-agent keeps, before the adapter comes: BlueZ
// reads them when it appears. With the adapter there, only the name.
func (b *blue) apply(s *btvmv1.Setup) {
	o, err := b.objects()
	present := false
	if err == nil {
		path, _ := adapter(o)
		present = path != ""
	}
	if !present && addressPattern.MatchString(s.Address) {
		for _, k := range s.Stored {
			if !addressPattern.MatchString(k.Address) || len(k.Info) > maxInfo {
				continue
			}
			dir := filepath.Join(storage, s.Address, k.Address)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				log.Printf("keys: %v", err)
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, "info"), k.Info, 0o600); err != nil {
				log.Printf("keys: %v", err)
			}
		}
	}
	b.mu.Lock()
	b.setup, b.name, b.keysDirty = s.Generation, clean(s.Name, maxName), true
	b.mu.Unlock()
	b.notify()
}

// device finds the device of address, and the adapter.
func (b *blue) device(address string) (dbus.ObjectPath, dbus.ObjectPath, error) {
	o, err := b.objects()
	if err != nil {
		return "", "", err
	}
	path, _ := adapter(o)
	if path == "" {
		return "", "", errUnknown
	}
	for p, ifaces := range o {
		if d, ok := ifaces[deviceIface]; ok && get[dbus.ObjectPath](d, "Adapter") == path && get[string](d, "Address") == address {
			return p, path, nil
		}
	}
	return "", path, errUnknown
}

var errUnknown = errors.New("unknown device")

type queuedCommand struct {
	ctx context.Context
	*btvmv1.Command
}

// revoke bypasses the command queue. The cancelled operation cleans up
// any partial pairing before the next command runs.
func (b *blue) revoke() {
	b.mu.Lock()
	clear(b.pairing)
	clear(b.codes)
	for _, answer := range b.answers {
		select {
		case answer <- false:
		default:
		}
	}
	b.mu.Unlock()
	b.notify()
	if b.bus != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		b.discover(ctx, false)
	}
}

// command carries out a command of osixia-atoll-agent.
func (b *blue) command(batch context.Context, c *btvmv1.Command) btvmv1.Error {
	if batch.Err() != nil {
		return btvmv1.Error_ERROR_REJECTED
	}
	defer func() {
		b.mu.Lock()
		b.keysDirty = true
		b.mu.Unlock()
		b.notify()
	}()
	ctx, cancel := context.WithTimeout(batch, callTimeout)
	defer cancel()
	var address string
	switch a := c.Action.(type) {
	case *btvmv1.Command_Discover:
		return b.discover(ctx, a.Discover)
	case *btvmv1.Command_Pair:
		address = a.Pair
	case *btvmv1.Command_Connect:
		address = a.Connect
	case *btvmv1.Command_Disconnect:
		address = a.Disconnect
	case *btvmv1.Command_Forget:
		address = a.Forget
	default:
		return btvmv1.Error_ERROR_FAILED
	}
	if !addressPattern.MatchString(address) {
		return btvmv1.Error_ERROR_UNKNOWN_DEVICE
	}
	path, adapterPath, err := b.device(address)
	if err != nil {
		return btvmv1.Error_ERROR_UNKNOWN_DEVICE
	}
	device := b.bus.Object(bluezName, path)
	switch c.Action.(type) {
	case *btvmv1.Command_Pair, *btvmv1.Command_Connect:
		// Leave devices already admitted and connected alone. Only roll
		// back a pairing that this command could have created.
		var props map[string]dbus.Variant
		if err := device.CallWithContext(ctx, properties+".GetAll", 0, deviceIface).Store(&props); err != nil {
			return btvmv1.Error_ERROR_REJECTED
		}
		paired, known := props["Paired"].Value().(bool)
		if !known {
			return btvmv1.Error_ERROR_REJECTED
		}
		if paired && get[bool](props, "Connected") {
			return btvmv1.Error_ERROR_UNSPECIFIED
		}
		b.mu.Lock()
		b.addingKey = !paired
		b.mu.Unlock()
		defer func() { b.mu.Lock(); b.addingKey = false; b.mu.Unlock() }()
		var result btvmv1.Error
		if !paired && c.GetPair() != "" {
			result = b.pair(ctx, path, device)
		} else {
			result = failure(device.CallWithContext(ctx, deviceIface+".Connect", 0).Err)
		}
		if batch.Err() != nil {
			cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if !paired {
				device.CallWithContext(cleanup, deviceIface+".CancelPairing", 0)
			}
			device.CallWithContext(cleanup, deviceIface+".Disconnect", 0)
			if !paired {
				b.bus.Object(bluezName, adapterPath).CallWithContext(cleanup, adapterIface+".RemoveDevice", 0, path)
			}
			return btvmv1.Error_ERROR_REJECTED
		}
		return result
	case *btvmv1.Command_Disconnect:
		return failure(device.CallWithContext(ctx, deviceIface+".Disconnect", 0).Err)
	default:
		return failure(b.bus.Object(bluezName, adapterPath).CallWithContext(ctx, adapterIface+".RemoveDevice", 0, path).Err)
	}
}

// discover searches for the devices in range for discoverTime.
func (b *blue) discover(ctx context.Context, on bool) btvmv1.Error {
	o, err := b.objects()
	if err != nil {
		return btvmv1.Error_ERROR_FAILED
	}
	path, a := adapter(o)
	if path == "" {
		return btvmv1.Error_ERROR_UNKNOWN_DEVICE
	}
	obj := b.bus.Object(bluezName, path)
	b.mu.Lock()
	if b.stop != nil {
		b.stop.Stop()
		b.stop = nil
	}
	b.mu.Unlock()
	if !on {
		if get[bool](a, "Discovering") {
			return failure(obj.CallWithContext(ctx, adapterIface+".StopDiscovery", 0).Err)
		}
		return btvmv1.Error_ERROR_UNSPECIFIED
	}
	if ctx.Err() != nil {
		return btvmv1.Error_ERROR_REJECTED
	}
	if !get[bool](a, "Discovering") {
		if e := failure(obj.CallWithContext(ctx, adapterIface+".StartDiscovery", 0).Err); e != btvmv1.Error_ERROR_UNSPECIFIED {
			return e
		}
	}
	b.mu.Lock()
	b.stop = time.AfterFunc(discoverTime, func() { _ = obj.Call(adapterIface+".StopDiscovery", 0).Err })
	b.mu.Unlock()
	return btvmv1.Error_ERROR_UNSPECIFIED
}

// pair pairs the device, trusts it so that it reconnects, and connects
// it. A device that fails the pairing alone may pair on connecting, as a speaker
// tried did: the connection is tried then, and
// counts once the device is paired.
func (b *blue) pair(ctx context.Context, path dbus.ObjectPath, device dbus.BusObject) btvmv1.Error {
	b.mu.Lock()
	if ctx.Err() != nil {
		b.mu.Unlock()
		return btvmv1.Error_ERROR_REJECTED
	}
	b.pairing[path] = btvmv1.Error_ERROR_UNSPECIFIED
	b.mu.Unlock()
	err := device.CallWithContext(ctx, deviceIface+".Pair", 0).Err
	if ctx.Err() == nil && err != nil && dbusName(err) == "org.bluez.Error.AuthenticationFailed" && b.reason(path) == btvmv1.Error_ERROR_UNSPECIFIED {
		if device.CallWithContext(ctx, deviceIface+".Connect", 0).Err == nil {
			var v dbus.Variant
			if e := device.CallWithContext(ctx, properties+".Get", 0, deviceIface, "Paired").Store(&v); e == nil && v.Value() == true {
				err = nil
			}
		}
	}
	b.mu.Lock()
	reason := b.pairing[path]
	delete(b.pairing, path)
	_, shown := b.codes[path]
	delete(b.codes, path)
	b.mu.Unlock()
	if shown {
		b.notify()
	}
	if ctx.Err() != nil {
		return btvmv1.Error_ERROR_REJECTED
	}
	if reason != btvmv1.Error_ERROR_UNSPECIFIED {
		return reason
	}
	if e := failure(err); e != btvmv1.Error_ERROR_UNSPECIFIED {
		return e
	}
	if err := device.CallWithContext(ctx, properties+".Set", 0, deviceIface, "Trusted", dbus.MakeVariant(true)).Err; err != nil || ctx.Err() != nil {
		return btvmv1.Error_ERROR_REJECTED
	}
	return failure(device.CallWithContext(ctx, deviceIface+".Connect", 0).Err)
}

func (b *blue) reason(path dbus.ObjectPath) btvmv1.Error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pairing[path]
}

func dbusName(err error) string {
	var e dbus.Error
	if errors.As(err, &e) {
		return e.Name
	}
	return ""
}

// failure tells osixia-atoll-agent why BlueZ failed, without its words.
func failure(err error) btvmv1.Error {
	if err == nil {
		return btvmv1.Error_ERROR_UNSPECIFIED
	}
	name := dbusName(err)
	text := err.Error()
	switch {
	case strings.HasSuffix(name, "AlreadyExists"), strings.HasSuffix(name, "AlreadyConnected"):
		return btvmv1.Error_ERROR_UNSPECIFIED
	case strings.Contains(text, "br-connection-refused"), strings.Contains(text, "Connection refused"):
		return btvmv1.Error_ERROR_REFUSED
	case strings.HasSuffix(name, "AuthenticationTimeout"), strings.HasSuffix(name, "ConnectionAttemptFailed"),
		strings.Contains(text, "page-timeout"), strings.Contains(text, "Host is down"):
		return btvmv1.Error_ERROR_NO_ANSWER
	case strings.HasSuffix(name, "AuthenticationFailed"), strings.HasSuffix(name, "AuthenticationRejected"), strings.HasSuffix(name, "AuthenticationCanceled"):
		return btvmv1.Error_ERROR_REJECTED
	case strings.HasSuffix(name, "DoesNotExist"), strings.HasSuffix(name, "UnknownObject"):
		return btvmv1.Error_ERROR_UNKNOWN_DEVICE
	}
	log.Printf("bluez: %v", err)
	return btvmv1.Error_ERROR_FAILED
}

// pairAgent is the pairing agent of BlueZ: it accepts only the pairing
// osixia-atoll-agent asked for, for that device; the code a keyboard is to type is
// shown by the interface, a code to compare too, the person answering; a
// code to enter here is refused.
type pairAgent struct{ b *blue }

func (a *pairAgent) pairing(device dbus.ObjectPath) bool {
	a.b.mu.Lock()
	defer a.b.mu.Unlock()
	_, ok := a.b.pairing[device]
	return ok
}

func (a *pairAgent) reject(device dbus.ObjectPath, reason btvmv1.Error) *dbus.Error {
	a.b.mu.Lock()
	if _, ok := a.b.pairing[device]; ok {
		a.b.pairing[device] = reason
	}
	a.b.mu.Unlock()
	return dbus.NewError(rejected, []any{"rejected"})
}

func (a *pairAgent) Release() *dbus.Error { return nil }

// Cancel ends a request: a comparison waiting gets no for an answer.
func (a *pairAgent) Cancel() *dbus.Error {
	a.b.mu.Lock()
	defer a.b.mu.Unlock()
	for _, answer := range a.b.answers {
		select {
		case answer <- false:
		default:
		}
	}
	return nil
}

func (a *pairAgent) RequestAuthorization(device dbus.ObjectPath) *dbus.Error {
	if a.pairing(device) {
		return nil
	}
	log.Printf("agent: pairing of %s not asked for, rejected", device)
	return dbus.NewError(rejected, []any{"not asked for"})
}

func (a *pairAgent) AuthorizeService(device dbus.ObjectPath, _ string) *dbus.Error {
	if a.pairing(device) {
		return nil
	}
	return dbus.NewError(rejected, []any{"not trusted"})
}

// RequestConfirmation asks to compare a code. A speaker or a headset has
// no screen to show it on: for an audio device osixia-atoll-agent asked to pair,
// by the services it offers (audioOnly), it is accepted, as a pairing
// without code would be (risk accepted, ARCHITECTURE.md 11.6.4: someone
// near could step in during the pairing); a speaker tried asks it.
// Any other device, a phone, a computer, one that offers a
// keyboard or a mouse whatever its class, or one whose services are not
// known yet, shows the code: the interface shows it too and the person
// tells whether it is the same (Command.confirm), within confirmTime.
func (a *pairAgent) RequestConfirmation(device dbus.ObjectPath, passkey uint32) *dbus.Error {
	if !a.pairing(device) || passkey > 999999 {
		return a.reject(device, btvmv1.Error_ERROR_NEEDS_CODE)
	}
	if a.audio(device) && a.pairing(device) {
		return nil
	}
	answer := make(chan bool, 1)
	a.b.mu.Lock()
	if _, active := a.b.pairing[device]; !active {
		a.b.mu.Unlock()
		return dbus.NewError(rejected, []any{"cancelled"})
	}
	if a.b.answers == nil {
		a.b.answers = map[dbus.ObjectPath]chan bool{}
	}
	a.b.answers[device] = answer
	a.b.mu.Unlock()
	a.show(device, pairCode{code: fmt.Sprintf("%06d", passkey), confirm: true})
	defer func() {
		a.b.mu.Lock()
		delete(a.b.answers, device)
		delete(a.b.codes, device)
		a.b.mu.Unlock()
		a.b.notify()
	}()
	timer := time.NewTimer(confirmTime)
	defer timer.Stop()
	select {
	case same := <-answer:
		if same && a.pairing(device) {
			return nil
		}
	case <-timer.C:
	}
	return a.reject(device, btvmv1.Error_ERROR_REJECTED)
}

// confirmTime is how long the person may take to compare a code, within
// the minute BlueZ waits for its agent.
const confirmTime = 50 * time.Second

// confirm gives the answer of the person to the code the device address
// shows; a device that asks nothing gets nothing.
func (b *blue) confirm(c *btvmv1.Confirm) btvmv1.Error {
	if !addressPattern.MatchString(c.Address) {
		return btvmv1.Error_ERROR_UNKNOWN_DEVICE
	}
	path, _, err := b.device(c.Address)
	if err != nil {
		return btvmv1.Error_ERROR_UNKNOWN_DEVICE
	}
	b.mu.Lock()
	answer := b.answers[path]
	b.mu.Unlock()
	if answer == nil {
		return btvmv1.Error_ERROR_REJECTED
	}
	select {
	case answer <- c.Same:
	default:
	}
	return btvmv1.Error_ERROR_UNSPECIFIED
}

// audio tells an audio device that may pair without comparing a code.
func (a *pairAgent) audio(device dbus.ObjectPath) bool {
	var props map[string]dbus.Variant
	if err := a.b.bus.Object(bluezName, device).Call(properties+".GetAll", 0, deviceIface).Store(&props); err != nil {
		return false
	}
	return audioOnly(props)
}

// The services that tell the nature of a device, by the UUID BlueZ gives
// (Device1.UUIDs): those of the input plugin, a keyboard or a mouse, in
// Bluetooth (HID) and Bluetooth Low Energy (HOGP); those bluealsa serves, a
// speaker (A2DP sink) and a headset (hands-free, headset).
var (
	inputServices = []string{service(0x1124), service(0x1812)}
	audioServices = []string{service(0x110b), service(0x111e), service(0x1108), service(0x1131)}
)

// service is the UUID of a service of the Bluetooth base, as BlueZ writes it.
func service(short uint16) string {
	return fmt.Sprintf("0000%04x-0000-1000-8000-00805f9b34fb", short)
}

// maxServices bounds the services of a device read here.
const maxServices = 64

// audioOnly tells, by its properties, a device that declares itself an
// audio device, whose services are known and offer sound, and none of the
// input ones: whatever its class says, a device that may type or click
// compares its code. BlueZ reads the services of a new device once paired
// as often as not: until ServicesResolved they are not known, and the code
// is shown.
func audioOnly(props map[string]dbus.Variant) bool {
	if !strings.HasPrefix(get[string](props, "Icon"), "audio-") || !get[bool](props, "ServicesResolved") {
		return false
	}
	uuids := get[[]string](props, "UUIDs")
	if len(uuids) > maxServices {
		return false
	}
	audio := false
	for _, u := range uuids {
		u = strings.ToLower(u)
		if slices.Contains(inputServices, u) {
			return false
		}
		audio = audio || slices.Contains(audioServices, u)
	}
	return audio
}
func (a *pairAgent) RequestPinCode(device dbus.ObjectPath) (string, *dbus.Error) {
	return "", a.reject(device, btvmv1.Error_ERROR_NEEDS_CODE)
}
func (a *pairAgent) RequestPasskey(device dbus.ObjectPath) (uint32, *dbus.Error) {
	return 0, a.reject(device, btvmv1.Error_ERROR_NEEDS_CODE)
}

// DisplayPinCode shows the PIN an older keyboard is to type, which BlueZ
// drew: shown by the interface, for a pairing osixia-atoll-agent asked for only.
func (a *pairAgent) DisplayPinCode(device dbus.ObjectPath, pin string) *dbus.Error {
	if !a.pairing(device) || !pinPattern.MatchString(pin) {
		return a.reject(device, btvmv1.Error_ERROR_NEEDS_CODE)
	}
	a.show(device, pairCode{code: pin})
	return nil
}

var pinPattern = regexp.MustCompile(`^[0-9]{1,16}$`)

// show keeps the code device shows or asks the person to type, and tells
// the state.
func (a *pairAgent) show(device dbus.ObjectPath, c pairCode) {
	a.b.mu.Lock()
	if _, active := a.b.pairing[device]; !active {
		a.b.mu.Unlock()
		return
	}
	if a.b.codes == nil {
		a.b.codes = map[dbus.ObjectPath]pairCode{}
	}
	a.b.codes[device] = c
	a.b.mu.Unlock()
	a.b.notify()
}

// pairCode is a code shown while a device pairs, and its digits typed.
type pairCode struct {
	code    string
	entered uint32
	// confirm: the device shows it too, the person compares.
	confirm bool
}

// DisplayPasskey shows the code a keyboard is to type, then Enter, called
// again as its digits are typed: shown by the interface, for a pairing
// osixia-atoll-agent asked for. Any other is cancelled, no one asked for it.
func (a *pairAgent) DisplayPasskey(device dbus.ObjectPath, passkey uint32, entered uint16) *dbus.Error {
	if !a.pairing(device) || passkey > 999999 {
		a.reject(device, btvmv1.Error_ERROR_NEEDS_CODE)
		go a.b.bus.Object(bluezName, device).Call(deviceIface+".CancelPairing", 0)
		return nil
	}
	a.show(device, pairCode{code: fmt.Sprintf("%06d", passkey), entered: uint32(min(int(entered), 6))})
	return nil
}
