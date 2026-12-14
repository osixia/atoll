package settings

import (
	"slices"
	"testing"
)

func TestRadioLevelsShareHysteresis(t *testing.T) {
	for _, tc := range []struct {
		name      string
		threshold int
		level     func(int, int) int
	}{
		{"wifi", 50, SteadyBars},
		{"bluetooth", -70, BluetoothBars},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := 1
			for _, offset := range []int{-1, 1, -2, 2, 4} {
				previous = tc.level(tc.threshold+offset, previous)
				if previous != 1 {
					t.Fatalf("small fluctuations changed level at offset %d", offset)
				}
			}
			if previous = tc.level(tc.threshold+5, previous); previous != 2 {
				t.Fatal("stronger signal never changed level")
			}
			for _, offset := range []int{1, -1, -4, -5} {
				previous = tc.level(tc.threshold+offset, previous)
				if previous != 2 {
					t.Fatalf("small drop changed level at offset %d", offset)
				}
			}
			if tc.level(tc.threshold-6, previous) != 1 {
				t.Fatal("weaker signal never changed level")
			}
		})
	}
}

func TestRadioUnknownAndInitialLevels(t *testing.T) {
	for _, tc := range []struct{ signal, want int }{{-10, 0}, {0, 0}, {24, 0}, {25, 1}, {49, 1}, {50, 2}, {74, 2}, {75, 3}, {100, 3}, {110, 3}} {
		if got := SignalBars(tc.signal); got != tc.want {
			t.Errorf("Wi-Fi %d: got %d, want %d", tc.signal, got, tc.want)
		}
	}
	for _, tc := range []struct{ signal, want int }{{-110, 0}, {-85, 1}, {-70, 2}, {-55, 3}, {0, 3}} {
		if got := BluetoothBars(tc.signal, -1); got != tc.want {
			t.Errorf("Bluetooth %d: got %d, want %d", tc.signal, got, tc.want)
		}
	}
}

func TestSharedSignalOrderHasDeterministicTies(t *testing.T) {
	entries := []SignalOrder{
		{Priority: 2, Level: -1, Name: "Absent", ID: "unknown"},
		{Priority: 2, Level: 1, Name: "Abri", ID: "weak"},
		{Priority: 2, Level: 3, Name: "Zèbre", ID: "z"},
		{Priority: 2, Level: 3, Name: "Été", ID: "b"},
		{Priority: 2, Level: 3, Name: "ete", ID: "a"},
		{Priority: 1, Level: 0, Name: "Jumelé", ID: "paired"},
		{Priority: 0, Level: -1, Name: "Connecté", ID: "connected"},
	}
	want := []string{"connected", "paired", "a", "b", "z", "weak", "unknown"}
	for range 4 {
		slices.Reverse(entries)
		SortBySignal(entries, func(entry SignalOrder) SignalOrder { return entry })
		for i, entry := range entries {
			if entry.ID != want[i] {
				t.Fatalf("unstable ordering: %+v", entries)
			}
		}
	}
}
