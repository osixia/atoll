package settings

import (
	"slices"
	"strings"
	"unicode"
)

// How a device is named (ARCHITECTURE.md 10.4): first by the type this
// computer recognises, then, apart, by the name it gives itself, which may say
// anything.

var typeNames = map[string]string{
	KindStorage: "Stockage USB", KindSmartcard: "Lecteur de carte à puce", KindPrinter: "Imprimante",
	KindKeyboard: "Clavier", KindMouse: "Souris", KindNetwork: "Carte réseau",
	KindAudio: "Prise audio USB", KindCamera: "Caméra", KindAdapter: "Adaptateur Bluetooth", KindDock: "Station d’accueil", KindUPS: "Onduleur",
	KindSecurityKey: "Clé de sécurité",
}

// The Bluetooth kinds named otherwise than in USB, or only there.
var bluetoothTypeNames = map[string]string{KindAudio: "Périphérique audio", KindPhone: "Téléphone", KindComputer: "Ordinateur"}

// TypeName names the type of a device, by its bus when the kind says nothing
// more.
func TypeName(bus, kind string) string {
	if bus == BusBluetooth {
		if name, ok := bluetoothTypeNames[kind]; ok {
			return name
		}
	}
	if name, ok := typeNames[kind]; ok {
		return name
	}
	if bus == BusBluetooth {
		return "Périphérique Bluetooth"
	}
	return "Périphérique USB"
}

// Words of a name that say nothing of a device.
var emptyWords = []string{"usb", "bluetooth", "périphérique", "device"}

// AnnouncedName is the name a device gives itself, cleaned and bounded
// (DisplayName); empty when it has none or when it says no more than typeName.
func AnnouncedName(name, typeName string) string {
	words := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	}
	name = DisplayName(name, "")
	said := append(words(typeName), emptyWords...)
	if !slices.ContainsFunc(words(name), func(w string) bool { return !slices.Contains(said, w) }) {
		return ""
	}
	return name
}

// LabelDevices sets the Label of each device, its name in a sentence: its type
// alone or, when another device present or paired has the same, with the name
// it announces, said as such. Devices merely around, in Bluetooth, change
// nothing to the label of the others.
func LabelDevices(devices []Device) {
	known := func(d Device) bool { return d.Connected || d.Paired }
	for i := range devices {
		d := &devices[i]
		d.Label = d.Name
		if d.Announced != "" && slices.ContainsFunc(devices, func(o Device) bool {
			return o.ID != d.ID && o.Name == d.Name && (known(o) || !known(*d))
		}) {
			d.Label = d.Name + " (se présente comme : " + d.Announced + ")"
		}
	}
}
