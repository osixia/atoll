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

// The Wails backend reads UPower and power-profiles-daemon on the system bus,
// under the session account. In the target, a profile change goes through
// the agent (ARCHITECTURE.md 10.3); the prototype asks power-profiles-daemon
// directly, which polkit allows for the active local session.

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
	state   State
	conn    *dbus.Conn
	profile struct{ name, path, iface string }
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
	return clone(s.state)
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
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.conn = nil
		s.mu.Unlock()
	}()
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
	var d device
	get := func(name string, into any) {
		if v, ok := props[name]; ok {
			_ = v.Store(into)
		}
	}
	get("Type", &d.Type)
	get("PowerSupply", &d.PowerSupply)
	get("IsPresent", &d.IsPresent)
	get("Percentage", &d.Percentage)
	get("State", &d.State)
	get("TimeToEmpty", &d.TimeToEmpty)
	get("TimeToFull", &d.TimeToFull)
	get("WarningLevel", &d.WarningLevel)
	get("EnergyFull", &d.EnergyFull)
	get("EnergyFullDesign", &d.EnergyFullDesign)
	return d, nil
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
	if !complete && st.Battery != nil {
		st.Battery.Health = nil
	}
	s.readProfiles(conn, &st)
	return st, nil
}

// supply chooses the power source: a UPS when one is present, otherwise the
// combined laptop battery that UPower shows as its display device, otherwise
// mains without any reserve.
func supply(display device, devices []device, warning, threshold int) (string, *Battery) {
	for _, d := range devices {
		if d.Type == typeUPS && d.IsPresent {
			return SourceUPS, battery(d, true, warning, threshold)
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
		Percentage: int(d.Percentage + 0.5),
		// UPower reports an unknown state with a zero charge: never show
		// that as an empty battery.
		Measured: d.State != 0 || d.Percentage > 0,
		Charging: d.State == stateCharging,
		OnMains:  onMains,
	}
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
			b.Low = b.Measured && b.Percentage <= warning
		} else {
			b.Low = d.WarningLevel >= warningLow
		}
	}
	switch {
	case !b.Measured:
		b.Status = "Charge inconnue"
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
		s.mu.Lock()
		s.profile = svc
		s.mu.Unlock()
		return
	}
	st.ProfilesError = noProfiles
}

// SetProfile applies an available energy profile.
func (s *Service) SetProfile(id string) error {
	if !slices.Contains(knownProfiles, id) {
		return errors.New("Profil indisponible.")
	}
	s.mu.Lock()
	conn, svc := s.conn, s.profile
	available := slices.ContainsFunc(s.state.Profiles, func(p Profile) bool { return p.ID == id && p.Available })
	s.mu.Unlock()
	if conn == nil || svc.name == "" || !available {
		return errors.New("Profil indisponible.")
	}
	err := conn.Object(svc.name, dbus.ObjectPath(svc.path)).Call(propertiesIface+".Set", 0, svc.iface, "ActiveProfile", dbus.MakeVariant(id)).Err
	if err != nil {
		return errors.New("Le profil d’énergie n’a pas pu être appliqué.")
	}
	return nil
}
