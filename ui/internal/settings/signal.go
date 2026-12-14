package settings

import (
	"cmp"
	"slices"
	"strings"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

// Both radios use four levels and hysteresis, in their own measurement units.
// Bluetooth levels describe received strength, not a distance estimate.
type signalBands struct {
	thresholds [3]int
	margin     int
}

var wifiBands = signalBands{thresholds: [3]int{25, 50, 75}, margin: 5}
var bluetoothBands = signalBands{thresholds: [3]int{-85, -70, -55}, margin: 5}

func (s signalBands) level(signal, previous int) int {
	if previous >= 0 && previous <= len(s.thresholds) {
		above := previous == 0 || signal >= s.thresholds[previous-1]-s.margin
		below := previous == len(s.thresholds) || signal < s.thresholds[previous]+s.margin
		if above && below {
			return previous
		}
	}
	level := 0
	for _, threshold := range s.thresholds {
		if signal >= threshold {
			level++
		}
	}
	return level
}

// SignalBars groups a Wi-Fi percentage into four levels, from 0 to 3.
func SignalBars(signal int) int { return wifiBands.level(signal, -1) }

// SteadyBars keeps the previous Wi-Fi level near a threshold.
func SteadyBars(signal, previous int) int { return wifiBands.level(signal, previous) }

// BluetoothBars applies the same stabilization to a Bluetooth RSSI in dBm.
func BluetoothBars(rssi, previous int) int { return bluetoothBands.level(rssi, previous) }

// ConnectionPriority keeps connected entries first, then saved/paired ones.
func ConnectionPriority(connected, saved bool) int {
	if connected {
		return 0
	}
	if saved {
		return 1
	}
	return 2
}

// SignalOrder describes a radio entry without tying its ordering to a protocol.
// Unknown signal levels use -1 and sort after all measured levels.
type SignalOrder struct {
	Priority int
	Level    int
	Name     string
	ID       string
}

// SortBySignal shares status, stabilized level and French name ordering.
func SortBySignal[T any](items []T, order func(T) SignalOrder) {
	// A collator has mutable scratch storage: never share one between calls.
	names := collate.New(language.French, collate.IgnoreCase, collate.IgnoreDiacritics)
	slices.SortFunc(items, func(a, b T) int {
		x, y := order(a), order(b)
		if c := cmp.Compare(x.Priority, y.Priority); c != 0 {
			return c
		}
		if c := cmp.Compare(y.Level, x.Level); c != 0 {
			return c
		}
		if c := names.CompareString(x.Name, y.Name); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
}
