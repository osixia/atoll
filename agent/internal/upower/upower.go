// Package upower reads the battery of the computer from UPower, on the
// system bus, for the warning and the emergency shutdown that osixia-atoll-agent
// decides (ARCHITECTURE.md 10.3). It follows the changes UPower signals,
// without polling.
package upower

import (
	"context"
	"log"
	"math"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	service       = "org.freedesktop.UPower"
	rootPath      = dbus.ObjectPath("/org/freedesktop/UPower")
	displayDevice = dbus.ObjectPath("/org/freedesktop/UPower/devices/DisplayDevice")
	deviceIface   = "org.freedesktop.UPower.Device"
	propsIface    = "org.freedesktop.DBus.Properties"

	typeBattery = 2
	typeUPS     = 3

	stateCharging         = 1
	stateDischarging      = 2
	stateEmpty            = 3
	stateFullyCharged     = 4
	statePendingCharge    = 5
	statePendingDischarge = 6

	// warningAction is UPower's last level, when it would act itself.
	warningAction = 5
)

// Reading is the reserve of the computer: a laptop battery or a UPS that
// UPower sees.
type Reading struct {
	// Measured: a reserve is there and its charge is known; never an
	// unknown charge taken for an empty one.
	Measured bool
	Laptop   bool
	// OnBattery: the reserve powers the computer.
	OnBattery bool
	// OnMains requires a known supply state, independently of Percentage.
	// When the source is unknown both flags are false.
	OnMains bool
	// Percentage is the charge, rounded.
	Percentage int
	// Action: UPower says the reserve is about to give out.
	Action bool
}

type device struct {
	Type, State, WarningLevel uint32
	IsPresent                 bool
	Percentage                float64
}

// Watch reads the reserve, then again at each change UPower signals, and
// gives each reading to changed; it reconnects after a loss of the bus or
// of UPower, until ctx ends. Without UPower, nothing is measured.
func Watch(ctx context.Context, changed func(Reading), profiles func()) {
	wait := time.Second
	for ctx.Err() == nil {
		err := watch(ctx, changed, profiles)
		if ctx.Err() != nil {
			return
		}
		log.Printf("battery: UPower not followed: %v", err)
		changed(Reading{})
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func watch(ctx context.Context, changed func(Reading), profiles func()) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	// The matches first: a change between the reading and the match would
	// be lost.
	for _, opts := range [][]dbus.MatchOption{
		{dbus.WithMatchSender(service), dbus.WithMatchInterface(propsIface), dbus.WithMatchMember("PropertiesChanged")},
		{dbus.WithMatchSender(service), dbus.WithMatchObjectPath(rootPath), dbus.WithMatchInterface(service)},
		{dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, service)},
	} {
		if err := conn.AddMatchSignalContext(ctx, opts...); err != nil {
			return err
		}
	}
	// Follow profile service restarts on the same connection. Failure to
	// subscribe must never disable the emergency battery guard.
	if profiles != nil {
		for _, name := range profileNames {
			_ = conn.AddMatchSignalContext(ctx, dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, name))
			_ = conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(name), dbus.WithMatchInterface(propsIface), dbus.WithMatchMember("PropertiesChanged"), dbus.WithMatchArg(0, name))
		}
	}
	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	changed(read(ctx, conn))
	if profiles != nil {
		profiles()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case signal, ok := <-signals:
			if !ok {
				return errBusClosed
			}
			// Coalesce each kind separately. A profile change should not
			// cause another enumeration of all battery devices.
			power, profile := false, false
			classify := func(s *dbus.Signal) {
				if s != nil && len(s.Body) > 0 && (s.Body[0] == profileNames[0] || s.Body[0] == profileNames[1]) {
					profile = true
				} else {
					power = true
				}
			}
			classify(signal)
			if !drain(signals, classify) {
				return errBusClosed
			}
			if power {
				changed(read(ctx, conn))
			}
			if profile && profiles != nil {
				profiles()
			}
		}
	}
}

type busError string

func (e busError) Error() string { return string(e) }

const errBusClosed = busError("system bus closed")

func drain(signals chan *dbus.Signal, consume func(*dbus.Signal)) bool {
	for {
		select {
		case signal, ok := <-signals:
			if !ok {
				return false
			}
			if consume != nil {
				consume(signal)
			}
		default:
			return true
		}
	}
}

// read reads the reserve: a UPS when one is present, else the combined
// laptop battery that UPower shows as its display device. A failure reads
// nothing measured.
func read(ctx context.Context, conn *dbus.Conn) Reading {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var paths []dbus.ObjectPath
	if err := conn.Object(service, rootPath).CallWithContext(ctx, service+".EnumerateDevices", 0).Store(&paths); err != nil {
		return Reading{}
	}
	// Bounded: the bus is the system's, not the person's, but a list
	// without end would only cost.
	if len(paths) > 64 {
		paths = paths[:64]
	}
	for _, p := range paths {
		if d, err := readDevice(ctx, conn, p); err == nil && d.Type == typeUPS && d.IsPresent {
			return reading(d)
		}
	}
	d, err := readDevice(ctx, conn, displayDevice)
	if err != nil || d.Type != typeBattery || !d.IsPresent {
		return Reading{}
	}
	return reading(d)
}

func readDevice(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath) (device, error) {
	var props map[string]dbus.Variant
	if err := conn.Object(service, path).CallWithContext(ctx, propsIface+".GetAll", 0, deviceIface).Store(&props); err != nil {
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
	d.State, _ = props["State"].Value().(uint32)
	get("WarningLevel", &d.WarningLevel)
	get("IsPresent", &d.IsPresent)
	// UPower specifies a double. Reject missing or mistyped values,
	// including numeric values Variant.Store would silently convert.
	if percent, ok := props["Percentage"].Value().(float64); ok {
		d.Percentage = percent
	} else {
		d.Percentage = math.NaN()
	}
	return d
}

// reading turns what UPower says of a device into a reading: an unknown
// state, or a charge out of bounds, is not measured.
func reading(d device) Reading {
	r := Reading{Laptop: d.Type == typeBattery}
	switch d.State {
	case stateCharging, stateFullyCharged, statePendingCharge:
		r.OnMains = true
	case stateDischarging, stateEmpty, statePendingDischarge:
		r.OnBattery = true
	default:
		return Reading{}
	}
	if !math.IsNaN(d.Percentage) && d.Percentage >= 0 && d.Percentage <= 100 {
		r.Measured = true
		r.Percentage = int(d.Percentage + 0.5)
		r.Action = d.WarningLevel >= warningAction
	}
	return r
}
