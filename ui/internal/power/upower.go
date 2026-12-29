package power

import (
	"context"
	"errors"
	"math"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// The session reads the actual profile. Only the agent asks for changes.

const (
	upowerName      = "org.freedesktop.UPower"
	upowerPath      = "/org/freedesktop/UPower"
	upowerDevice    = "org.freedesktop.UPower.Device"
	displayDevice   = "/org/freedesktop/UPower/devices/DisplayDevice"
	propertiesIface = "org.freedesktop.DBus.Properties"
)

// power-profiles-daemon, under its current name then its former one.
var profileServices = []struct{ name, path, iface string }{
	{"org.freedesktop.UPower.PowerProfiles", "/org/freedesktop/UPower/PowerProfiles", "org.freedesktop.UPower.PowerProfiles"},
	{"net.hadess.PowerProfiles", "/net/hadess/PowerProfiles", "net.hadess.PowerProfiles"},
}

var knownProfiles = []string{"performance", "balanced", "power-saver"}

const (
	pending        = "Lecture de l’alimentation…"
	unavailable    = "Alimentation du poste indisponible."
	noProfiles     = "Profils d’énergie indisponibles. Vérifiez power-profiles-daemon."
	refreshPeriod  = time.Minute
	retryPeriod    = 10 * time.Second
	signalDebounce = 500 * time.Millisecond
)

// Service follows the host power through UPower and power-profiles-daemon.
type Service struct {
	mu sync.Mutex
	// warning and shutdown are the thresholds of the computer
	// (SetThresholds), zero while none is known.
	warning, shutdown int
	state             State
	ups               *UPS
}

// SetUPS gives the UPS the USB VM reads, nil without one.
func (s *Service) SetUPS(ups *UPS) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ups = ups
}

// withUPS adds ups to a state of UPower: the reserve of a computer without
// one, beside the battery of a laptop.
func withUPS(st State, ups *UPS, warning, shutdown int) State {
	if ups == nil || st.UPS != nil || st.Source != SourceMains && st.Source != SourceBattery {
		return st
	}
	d := device{Type: typeUPS, IsPresent: true, Percentage: float64(ups.Percentage), TimeToEmpty: int64(ups.Minutes) * 60}
	switch {
	case ups.OnBattery:
		d.State = stateDischarging
	case ups.OnMains && ups.Charging:
		d.State = stateCharging
	case ups.OnMains && ups.Percentage == 100:
		d.State = stateFullyCharged
	case ups.OnMains:
		d.State = statePendingCharge
	default:
		d.Percentage = -1
	}
	if st.Source == SourceBattery {
		// Its time left is its own: no threshold applies to it.
		st.UPS = battery(d, true, warning, 0)
		return st
	}
	st.Source, st.Battery = SourceUPS, battery(d, true, warning, shutdown)
	return st
}

// SetThresholds gives the warning and the emergency shutdown of the
// computer, in percent, as osixia-atoll-agent applies them (ARCHITECTURE.md 10.3);
// the next reading uses them.
func (s *Service) SetThresholds(warning, shutdown int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.warning, s.shutdown = warning, shutdown
}

func New() *Service {
	return &Service{state: State{BatteryError: pending, Profiles: []Profile{}}}
}

// Current returns a copy of the state.
func (s *Service) Current() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return withUPS(clone(s.state), s.ups, s.warning, s.shutdown)
}

func clone(st State) State {
	st.Profiles = slices.Clone(st.Profiles)
	if st.Battery != nil {
		b := *st.Battery
		if b.Health != nil {
			health := *b.Health
			b.Health = &health
		}
		st.Battery = &b
	}
	return st
}

// Run follows the power state until ctx ends, calling changed after each
// change. It reconnects to the system bus after a failure.
func (s *Service) Run(ctx context.Context, changed func()) {
	for ctx.Err() == nil {
		err := s.follow(ctx, changed)
		if ctx.Err() != nil {
			return
		}
		s.publish(State{BatteryError: unavailable, ProfilesError: noProfiles, Profiles: []Profile{}}, changed)
		_ = err
		select {
		case <-ctx.Done():
		case <-time.After(retryPeriod):
		}
	}
}

func (s *Service) follow(ctx context.Context, changed func()) error {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	signals := make(chan *dbus.Signal, 32)
	conn.Signal(signals)
	for _, sender := range []string{upowerName, profileServices[0].name, profileServices[1].name} {
		if err := conn.AddMatchSignal(dbus.WithMatchSender(sender)); err != nil {
			return err
		}
	}
	ticker := time.NewTicker(refreshPeriod)
	defer ticker.Stop()
	for {
		st, err := s.read(conn)
		if err != nil {
			return err
		}
		s.publish(st, changed)
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-signals:
			if !ok {
				return errors.New("system bus closed")
			}
			// A change usually comes as a burst of property signals.
			time.Sleep(signalDebounce)
			for len(signals) > 0 {
				<-signals
			}
		case <-ticker.C:
		}
	}
}

func (s *Service) publish(st State, changed func()) {
	s.mu.Lock()
	same := reflect.DeepEqual(st, s.state)
	s.state = st
	s.mu.Unlock()
	if !same && changed != nil {
		changed()
	}
}

// device holds the UPower device properties used here.
type device struct {
	Type             uint32
	PowerSupply      bool
	IsPresent        bool
	Percentage       float64
	State            uint32
	TimeToEmpty      int64
	TimeToFull       int64
	WarningLevel     uint32
	EnergyFull       float64
	EnergyFullDesign float64
}

// UPower device types, states and warning levels.
const (
	typeBattery = 2
	typeUPS     = 3

	stateCharging         = 1
	stateDischarging      = 2
	stateEmpty            = 3
	stateFullyCharged     = 4
	statePendingCharge    = 5
	statePendingDischarge = 6

	warningLow = 3
)

func readDevice(conn *dbus.Conn, path dbus.ObjectPath) (device, error) {
	var props map[string]dbus.Variant
	if err := conn.Object(upowerName, path).Call(propertiesIface+".GetAll", 0, upowerDevice).Store(&props); err != nil {
		return device{}, err
	}
	return decodeDevice(props), nil
}

func decodeDevice(props map[string]dbus.Variant) device {
	var d device
	get := func(name string, into any) {
		if v, ok := props[name]; ok {
			_ = v.Store(into)
		}
	}
	get("Type", &d.Type)
	get("PowerSupply", &d.PowerSupply)
	get("IsPresent", &d.IsPresent)
	// UPower specifies a double. Reject missing or mistyped values,
	// including numeric values Variant.Store would silently convert.
	if percent, ok := props["Percentage"].Value().(float64); ok {
		d.Percentage = percent
	} else {
		d.Percentage = math.NaN()
	}
	get("State", &d.State)
	get("TimeToEmpty", &d.TimeToEmpty)
	get("TimeToFull", &d.TimeToFull)
	get("WarningLevel", &d.WarningLevel)
	get("EnergyFull", &d.EnergyFull)
	get("EnergyFullDesign", &d.EnergyFullDesign)
	return d
}

func (s *Service) read(conn *dbus.Conn) (State, error) {
	var paths []dbus.ObjectPath
	if err := conn.Object(upowerName, upowerPath).Call(upowerName+".EnumerateDevices", 0).Store(&paths); err != nil {
		return State{}, err
	}
	var devices []device
	complete := true
	for _, p := range paths {
		if d, err := readDevice(conn, p); err == nil {
			devices = append(devices, d)
		} else {
			complete = false
		}
	}
	display, err := readDevice(conn, displayDevice)
	if err != nil {
		return State{}, err
	}
	s.mu.Lock()
	warning, shutdown := s.warning, s.shutdown
	s.mu.Unlock()
	st := State{Threshold: shutdown}
	st.Source, st.Battery = supply(display, devices, warning, shutdown)
	if ups, ok := plugged(devices); ok && st.Source == SourceBattery {
		// Its time left is its own: no threshold applies to it.
		st.UPS = battery(ups, true, warning, 0)
	}
	if !complete && st.Battery != nil {
		st.Battery.Health = nil
	}
	s.readProfiles(conn, &st)
	return st, nil
}

// plugged is the UPS among devices, false without one.
func plugged(devices []device) (device, bool) {
	for _, d := range devices {
		if d.Type == typeUPS && d.IsPresent {
			return d, true
		}
	}
	return device{}, false
}

// ownBattery is the battery of the computer among devices, false without
// one: beside a UPS, the display device of UPower may be the UPS. Several
// count as one, by the energy each can hold, without a time left.
func ownBattery(devices []device) (device, bool) {
	var own []device
	for _, d := range devices {
		if d.Type == typeBattery && d.PowerSupply && d.IsPresent {
			own = append(own, d)
		}
	}
	if len(own) == 0 {
		return device{}, false
	}
	if len(own) == 1 {
		return own[0], true
	}
	all := device{Type: typeBattery, PowerSupply: true, IsPresent: true, State: own[0].State, WarningLevel: own[0].WarningLevel}
	var charge, full float64
	for _, d := range own {
		// One that discharges powers the computer, whatever the others do;
		// one that charges tells the mains.
		if d.State == stateDischarging || d.State == stateCharging && all.State != stateDischarging {
			all.State = d.State
		}
		all.WarningLevel = min(all.WarningLevel, d.WarningLevel)
		charge += d.Percentage * d.EnergyFull
		full += d.EnergyFull
	}
	all.Percentage = math.NaN()
	if full > 0 && !math.IsInf(full, 0) {
		all.Percentage = charge / full
	}
	return all, true
}

// supply chooses the power source, as osixia-atoll-agent does
// (ARCHITECTURE.md 10.3): the battery of a laptop, the combined one UPower
// shows as its display device or, beside a UPS, its own; otherwise a UPS;
// otherwise mains without any reserve.
func supply(display device, devices []device, warning, threshold int) (string, *Battery) {
	if ups, ok := plugged(devices); ok {
		if display, ok = ownBattery(devices); !ok {
			return SourceUPS, battery(ups, true, warning, threshold)
		}
	}
	if display.Type == typeBattery && display.IsPresent {
		b := battery(display, false, warning, threshold)
		b.Health = batteryHealth(devices)
		return SourceBattery, b
	}
	return SourceMains, nil
}

// batteryHealth uses physical laptop batteries: UPower's combined display
// device does not expose their design energy. Weight multiple batteries by
// energy rather than averaging percentages; never report a partial total.
func batteryHealth(devices []device) *int {
	var full, design float64
	for _, d := range devices {
		if d.Type != typeBattery || !d.PowerSupply || !d.IsPresent {
			continue
		}
		if !validEnergy(d.EnergyFull) || !validEnergy(d.EnergyFullDesign) {
			return nil
		}
		full += d.EnergyFull
		design += d.EnergyFullDesign
	}
	if !validEnergy(full) || !validEnergy(design) {
		return nil
	}
	// New batteries may slightly exceed their nominal capacity.
	health := int(math.Round(min(full/design, 1) * 100))
	return &health
}

func validEnergy(value float64) bool {
	return value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0)
}

func battery(d device, ups bool, warning, threshold int) *Battery {
	onMains := d.State != stateDischarging && d.State != stateEmpty && d.State != statePendingDischarge
	b := &Battery{
		// UPower reports an unknown state with a zero charge: never show
		// that as an empty battery.
		Measured: d.Percentage >= 0 && d.Percentage <= 100 && (d.State != 0 || d.Percentage > 0),
		Charging: d.State == stateCharging,
		OnMains:  onMains,
	}
	if !b.Measured {
		b.Status = "Charge inconnue"
		return b
	}
	b.Percentage = int(d.Percentage + 0.5)
	switch {
	case b.Charging && d.TimeToFull > 0:
		b.Minutes = int(d.TimeToFull / 60)
	case !onMains && d.TimeToEmpty > 0:
		b.Minutes = int(d.TimeToEmpty / 60)
		// The time that matters ends at the emergency shutdown, before empty.
		if threshold > 0 && b.Percentage > 0 {
			b.Minutes = b.Minutes * max(b.Percentage-threshold, 0) / b.Percentage
		}
	}
	if !onMains {
		if warning > 0 {
			b.Low = b.Percentage <= warning
		} else {
			b.Low = d.WarningLevel >= warningLow
		}
	}
	switch {
	case b.Charging:
		b.Status = "En charge"
	case d.State == stateFullyCharged:
		b.Status = "Chargée, sur secteur"
	case onMains:
		b.Status = "Sur secteur, charge en attente"
	case ups:
		b.Status = "Coupure de courant, sur la batterie de l’onduleur"
	default:
		b.Status = "Sur batterie"
	}
	return b
}

// readProfiles fills the energy profiles; their absence leaves the power
// source readable.
func (s *Service) readProfiles(conn *dbus.Conn, st *State) {
	st.Profiles = []Profile{}
	for _, svc := range profileServices {
		var props map[string]dbus.Variant
		if conn.Object(svc.name, dbus.ObjectPath(svc.path)).Call(propertiesIface+".GetAll", 0, svc.iface).Store(&props) != nil {
			continue
		}
		var list []map[string]dbus.Variant
		if v, ok := props["Profiles"]; ok {
			_ = v.Store(&list)
		}
		available := map[string]bool{}
		for _, p := range list {
			var id string
			if v, ok := p["Profile"]; ok && v.Store(&id) == nil {
				available[id] = true
			}
		}
		for _, id := range knownProfiles {
			st.Profiles = append(st.Profiles, Profile{ID: id, Available: available[id]})
		}
		if v, ok := props["ActiveProfile"]; ok {
			_ = v.Store(&st.ActiveProfile)
		}
		var degraded string
		if v, ok := props["PerformanceDegraded"]; ok {
			_ = v.Store(&degraded)
		}
		st.Degraded = degraded != ""
		st.CanSet = true
		return
	}
	st.ProfilesError = noProfiles
}
