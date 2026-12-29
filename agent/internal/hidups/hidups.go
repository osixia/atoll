// Package hidups reads a UPS by its HID reports (USB HID, « Usage Tables for
// HID Power Devices »), in the USB system VM (ARCHITECTURE.md 10.3). It only
// reads: no order is ever sent to the UPS.
package hidups

import "slices"

// The usages read, page then usage.
const (
	usageShutdownImminent = 0x840069
	usageBelowLimit       = 0x850042
	usageTimeExpired      = 0x850043
	usageCharging         = 0x850044
	usageDischarging      = 0x850045
	usageFullyCharged     = 0x850046
	usageRemaining        = 0x850066
	usageFullCapacity     = 0x850067
	usageRunTime          = 0x850068
	usageCapacityMode     = 0x85002c
	usageACPresent        = 0x8500d0
)

var usagesRead = []uint32{usageShutdownImminent, usageBelowLimit, usageTimeExpired, usageCharging, usageDischarging,
	usageFullyCharged, usageRemaining, usageFullCapacity, usageRunTime, usageCapacityMode, usageACPresent}

// capacityPercent is the capacity mode whose capacities are in percent.
const capacityPercent = 2

// Bounds of a descriptor and of a report, those of the kernel being larger.
const (
	maxFields      = 256
	maxReportBytes = 1024
	maxStack       = 16
)

// kind is the kind of a report.
type kind int

const (
	input kind = iota
	feature
	output
)

// field is a value of a report: where it is, and what it tells.
type field struct {
	report       byte
	usage        uint32
	offset, size int
	signed       bool
}

// Layout is where the values read of a UPS are in its reports.
type Layout struct {
	// numbered: each report starts with its number.
	numbered         bool
	inputs, features []field
	// bits is the length of the feature reports, by number.
	bits map[byte]int
}

type globals struct {
	page        uint32
	min         int32
	size, count int
	report      byte
}

// Parse finds the values in a report descriptor; false for one out of the
// bounds, cut short, or that tells nothing read here.
func Parse(rd []byte) (*Layout, bool) {
	l := &Layout{bits: map[byte]int{}}
	var g globals
	var stack []globals
	var usages []uint32
	var usageMin uint32
	type key struct {
		k      kind
		report byte
	}
	offsets := map[key]int{}
	for i := 0; i < len(rd); {
		prefix := rd[i]
		if prefix == 0xfe {
			return nil, false
		}
		size := int(prefix & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(rd) {
			return nil, false
		}
		var data uint32
		for k := range size {
			data |= uint32(rd[i+1+k]) << (8 * k)
		}
		i += 1 + size
		// extended is a usage with its page.
		extended := g.page<<16 | data&0xffff
		if size == 4 {
			extended = data
		}
		switch prefix & 0xfc {
		case 0x04: // Usage Page
			g.page = data & 0xffff
		case 0x14: // Logical Minimum
			g.min = signExtend(data, size*8)
		case 0x74: // Report Size
			g.size = int(min(data, 1<<16))
		case 0x84: // Report ID
			if data == 0 || data > 0xff {
				return nil, false
			}
			g.report, l.numbered = byte(data), true
		case 0x94: // Report Count
			g.count = int(min(data, 1<<16))
		case 0xa4: // Push
			if len(stack) == maxStack {
				return nil, false
			}
			stack = append(stack, g)
		case 0xb4: // Pop
			if len(stack) == 0 {
				return nil, false
			}
			g, stack = stack[len(stack)-1], stack[:len(stack)-1]
		case 0x08: // Usage
			if len(usages) == maxFields {
				return nil, false
			}
			usages = append(usages, extended)
		case 0x18: // Usage Minimum
			usageMin = extended
		case 0x28: // Usage Maximum
			if extended < usageMin || int(extended-usageMin) >= maxFields-len(usages) {
				return nil, false
			}
			for u := usageMin; u <= extended; u++ {
				usages = append(usages, u)
			}
		case 0xa0, 0xc0: // Collection, End Collection
			usages, usageMin = nil, 0
		case 0x80, 0x90, 0xb0: // Input, Output, Feature
			at := key{map[byte]kind{0x80: input, 0x90: output, 0xb0: feature}[prefix&0xfc], g.report}
			start := offsets[at]
			if start+g.size*g.count > maxReportBytes*8 {
				return nil, false
			}
			offsets[at] = start + g.size*g.count
			// A variable, not an array. A constant without usage is padding;
			// with one it is a value, as some UPS say of all of theirs.
			if data&0x02 != 0 && g.size > 0 && g.size <= 32 && at.k != output {
				for n := range min(g.count, maxFields) {
					if len(usages) == 0 {
						break
					}
					f := field{report: g.report, usage: usages[min(n, len(usages)-1)], offset: start + n*g.size, size: g.size, signed: g.min < 0}
					fields := &l.inputs
					if at.k == feature {
						fields = &l.features
					}
					// The first of a usage: the others are those of another
					// battery or flow of the UPS.
					if !slices.Contains(usagesRead, f.usage) || slices.ContainsFunc(*fields, func(o field) bool { return o.usage == f.usage }) {
						continue
					}
					*fields = append(*fields, f)
				}
			}
			usages, usageMin = nil, 0
		}
	}
	for at, bits := range offsets {
		if at.k == feature {
			l.bits[at.report] = bits
		}
	}
	return l, len(l.inputs)+len(l.features) > 0
}

// Features are the feature reports to ask for: the number of each, and its
// length with the byte of its number.
func (l *Layout) Features() map[byte]int {
	reports := map[byte]int{}
	for _, f := range l.features {
		reports[f.report] = 1 + (l.bits[f.report]+7)/8
	}
	return reports
}

// Values are the last values a UPS gave, by usage.
type Values map[uint32]int64

// Input takes an input report, as hidraw gives it: its number first only
// when the reports have one.
func (l *Layout) Input(v Values, report []byte) {
	number := byte(0)
	if l.numbered {
		if len(report) == 0 {
			return
		}
		number, report = report[0], report[1:]
	}
	take(v, l.inputs, number, report)
}

// Feature takes the feature report number, as HIDIOCGFEATURE gives it: the
// byte of its number always first.
func (l *Layout) Feature(v Values, number byte, report []byte) {
	if len(report) == 0 {
		return
	}
	take(v, l.features, number, report[1:])
}

func take(v Values, fields []field, number byte, data []byte) {
	for _, f := range fields {
		if f.report != number || f.offset+f.size > len(data)*8 {
			continue
		}
		var raw uint32
		for b := range f.size {
			at := f.offset + b
			raw |= uint32(data[at/8]>>(at%8)&1) << b
		}
		v[f.usage] = int64(raw)
		if f.signed {
			v[f.usage] = int64(signExtend(raw, f.size))
		}
	}
}

func signExtend(v uint32, bits int) int32 {
	if bits == 0 || bits >= 32 {
		return int32(v)
	}
	shift := 32 - bits
	return int32(v<<shift) >> shift
}

// State is what a UPS tells: neither OnMains nor OnBattery when its supply
// is unknown.
type State struct {
	OnMains, OnBattery bool
	// Percentage is its charge, -1 when unknown.
	Percentage int
	// Minutes is the time left on battery, 0 when unknown.
	Minutes  int
	Charging bool
	// Critical: on battery, it is about to give out.
	Critical bool
}

// maxMinutes bounds the time left: some UPS give a filler when idle.
const maxMinutes = 24 * 60

// State is what the values tell.
func (v Values) State() State {
	s := State{Percentage: -1}
	is := func(usage uint32) bool { return v[usage] != 0 }
	switch ac, known := v[usageACPresent]; {
	case known:
		s.OnMains, s.OnBattery = ac != 0, ac == 0
	case is(usageDischarging):
		s.OnBattery = true
	case is(usageCharging) || is(usageFullyCharged):
		s.OnMains = true
	}
	if remaining, ok := v[usageRemaining]; ok && remaining >= 0 {
		mode, told := v[usageCapacityMode]
		full := v[usageFullCapacity]
		switch {
		case (!told || mode == capacityPercent) && remaining <= 100:
			s.Percentage = int(remaining)
		case told && mode != capacityPercent && full > 0 && remaining <= full:
			s.Percentage = int((remaining*100 + full/2) / full)
		}
	}
	if m := v[usageRunTime] / 60; m > 0 && m <= maxMinutes {
		s.Minutes = int(m)
	}
	s.Charging = s.OnMains && is(usageCharging)
	// Its own low limits only without a charge: with one, the threshold of
	// the computer decides.
	s.Critical = s.OnBattery && (is(usageShutdownImminent) || s.Percentage < 0 && (is(usageBelowLimit) || is(usageTimeExpired)))
	return s
}
