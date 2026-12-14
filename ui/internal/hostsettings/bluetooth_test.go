package hostsettings

import (
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
)

func measuredRSSI(value int16) *int16 { return &value }

func TestBluetoothReadsOptionalRSSI(t *testing.T) {
	adapter := dbus.ObjectPath("/org/bluez/hci0")
	objects := map[dbus.ObjectPath]map[string]map[string]dbus.Variant{
		adapter: {bluezAdapter: {"Powered": dbus.MakeVariant(true)}},
	}
	for _, tc := range []struct {
		address string
		rssi    any
	}{
		{"01", int16(-72)}, {"02", nil}, {"03", int32(-30)}, {"04", int16(0)},
	} {
		properties := map[string]dbus.Variant{"Adapter": dbus.MakeVariant(adapter), "Address": dbus.MakeVariant(tc.address), "Name": dbus.MakeVariant("Périphérique " + tc.address)}
		if tc.rssi != nil {
			properties["RSSI"] = dbus.MakeVariant(tc.rssi)
		}
		objects[dbus.ObjectPath(string(adapter)+"/dev_"+tc.address)] = map[string]map[string]dbus.Variant{bluezDevice: properties}
	}
	h := New()
	h.bt = bluetoothFromObjects(objects)
	h.steadyBluetooth(&h.bt)
	for _, it := range h.bt.items {
		switch it.ID {
		case "bt-01":
			if it.RSSI == nil || *it.RSSI != -72 || it.Bars != 1 {
				t.Fatalf("RSSI not read: %+v", it)
			}
		case "bt-02", "bt-03":
			if it.RSSI != nil || it.Bars != -1 {
				t.Fatalf("missing/invalid RSSI treated as strong: %+v", it)
			}
		case "bt-04":
			if it.RSSI == nil || it.Bars != 3 {
				t.Fatal("a measured zero RSSI was mistaken for an absent property")
			}
		}
	}
}

func TestBluetoothOrderAndSignalHistory(t *testing.T) {
	h := New()
	h.bt.Enabled = true
	h.bt.items = []item{
		{ID: "unknown", Name: "A sans mesure"},
		{ID: "weak", Name: "A faible", RSSI: measuredRSSI(-105)},
		{ID: "edge", Name: "Z limite", RSSI: measuredRSSI(-70)},
		{ID: "near", Name: "Écouteurs", RSSI: measuredRSSI(-65)},
		{ID: "paired", Name: "Z jumelé", Paired: true},
		{ID: "connected", Name: "Z connecté", Connected: true},
	}
	want := []string{"connected", "paired", "near", "edge", "weak", "unknown"}
	for _, rssi := range []int16{-70, -72, -69, -74, -75} {
		for i := range h.bt.items {
			if h.bt.items[i].ID == "edge" {
				h.bt.items[i].RSSI = measuredRSSI(rssi)
			}
		}
		slices.Reverse(h.bt.items)
		h.steadyBluetooth(&h.bt)
		for i, it := range h.bt.items {
			if it.ID != want[i] {
				t.Fatalf("Bluetooth order changed with a small fluctuation: %+v", h.bt.items)
			}
		}
	}
	// A fresh reading may temporarily omit RSSI. Keep its level, not a zero.
	h.bt.items = []item{{ID: "edge", Name: "Limite"}, {ID: "new", Name: "Nouveau"}}
	h.steadyBluetooth(&h.bt)
	if h.bt.items[0].ID != "edge" || h.bt.items[0].Bars != 2 || h.bt.items[1].Bars != -1 {
		t.Fatal("missing measurements discarded history or invented strength")
	}
	// Disappeared devices do not retain a previous discovery's strength.
	h.bt.items = nil
	h.steadyBluetooth(&h.bt)
	h.bt.items = []item{{ID: "edge", Name: "De retour"}}
	h.steadyBluetooth(&h.bt)
	if h.bt.items[0].Bars != -1 {
		t.Fatal("a new discovery reused a departed device's signal")
	}
	h.bt.items[0].RSSI = measuredRSSI(-50)
	h.steadyBluetooth(&h.bt)
	h.bt.Enabled = false
	h.steadyBluetooth(&h.bt)
	if len(h.btBars) != 0 || h.bt.items[0].Bars != -1 {
		t.Fatal("turning the radio off retained signal history")
	}
}
