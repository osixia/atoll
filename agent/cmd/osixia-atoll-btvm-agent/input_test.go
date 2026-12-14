package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBluetoothDevice(t *testing.T) {
	node := t.TempDir()
	write := func(name, content string) {
		p := filepath.Join(node, "device", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("id/bustype", "0005")
	write("uniq", "aa:bb:cc:dd:ee:ff")
	if address, ok := bluetoothDevice("", node); !ok || address != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("Bluetooth keyboard: %q %v", address, ok)
	}
	write("id/bustype", "0003")
	if _, ok := bluetoothDevice("", node); ok {
		t.Fatal("USB device taken as Bluetooth")
	}
	write("id/bustype", "0005")
	write("uniq", "not an address")
	if _, ok := bluetoothDevice("", node); ok {
		t.Fatal("invalid address accepted")
	}
}
