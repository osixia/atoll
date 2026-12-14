package sysvm

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pilotDeviceFixture struct {
	network string
	usb     string
	mac     string
}

func makePilotDevices(t *testing.T, ctx context.Context, dir string) pilotDeviceFixture {
	t.Helper()
	if os.Getenv("OSIXIA_ATOLL_ISLET_PILOT_DEVICES") != "1" {
		return pilotDeviceFixture{}
	}
	network := "atoll-probe-" + strings.ToLower(rand.Text())
	definition := []byte("<network><name>" + network + "</name></network>")
	if _, err := Virsh(ctx, definition, "net-create", "/dev/stdin"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := Virsh(cleanup, nil, "net-destroy", network); err != nil {
			t.Error(err)
		}
	})
	usb := filepath.Join(dir, "usb.raw")
	if err := os.WriteFile(usb, make([]byte, 1<<20), 0644); err != nil {
		t.Fatal(err)
	}
	var suffix [3]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	mac := fmt.Sprintf("52:54:00:%02x:%02x:%02x", suffix[0], suffix[1], suffix[2])
	return pilotDeviceFixture{network: network, usb: usb, mac: mac}
}

func (f pilotDeviceFixture) xml() string {
	if f.network == "" {
		return ""
	}
	return fmt.Sprintf(`<controller type="usb" model="qemu-xhci"/>
    <interface type="network"><mac address="%s"/><source network="%s"/><model type="virtio"/><link state="down"/></interface>`, f.mac, Escape(f.network))
}
