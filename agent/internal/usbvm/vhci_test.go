package usbvm

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestAuthorizeProbes checks that each interface authorized, and only those,
// is offered again to the drivers once all are: the kernel tried them while
// they were not yet authorized.
func TestAuthorizeProbes(t *testing.T) {
	root := t.TempDir()
	oldDevices, oldProbe := usbDevices, probeInterface
	t.Cleanup(func() { usbDevices, probeInterface = oldDevices, oldProbe })
	usbDevices = root
	var probed []string
	dev := filepath.Join(root, "2-1")
	probeInterface = func(name string) error {
		// The network card takes its data interface with it: both must be
		// authorized before either is offered.
		for _, other := range []string{"2-1:1.5", "2-1:1.6"} {
			if a, _ := os.ReadFile(filepath.Join(dev, other, "authorized")); string(a) != "1" {
				t.Errorf("%s offered before %s was authorized", name, other)
			}
		}
		probed = append(probed, name)
		return nil
	}
	for name, class := range map[string]string{"2-1:1.0": "ff", "2-1:1.1": "fe", "2-1:1.5": "02", "2-1:1.6": "0a"} {
		os.MkdirAll(filepath.Join(dev, name), 0o755)
		os.WriteFile(filepath.Join(dev, name, "bInterfaceClass"), []byte(class+"\n"), 0o644)
		os.WriteFile(filepath.Join(dev, name, "authorized"), []byte("0"), 0o644)
	}
	served, err := vhciAuthorize("2-1", func(c uint8) bool { return c != 0xfe })
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(served)
	slices.Sort(probed)
	if !slices.Equal(served, []uint8{0x02, 0x0a, 0xff}) {
		t.Errorf("served %x", served)
	}
	if !slices.Equal(probed, []string{"2-1:1.0", "2-1:1.5", "2-1:1.6"}) {
		t.Errorf("probed %v", probed)
	}
	if a, _ := os.ReadFile(filepath.Join(dev, "2-1:1.1", "authorized")); string(a) != "0" {
		t.Error("the interface not served was authorized")
	}
}

// TestCardsWaitForUdev checks that a network card is taken only once udev
// has handled it, under the name udev gave it, not the first of the kernel.
func TestCardsWaitForUdev(t *testing.T) {
	root, udev := t.TempDir(), t.TempDir()
	oldDevices, oldUdev := usbDevices, udevNet
	t.Cleanup(func() { usbDevices, udevNet = oldDevices, oldUdev })
	usbDevices, udevNet = root, udev
	net := filepath.Join(root, "2-1", "2-1:1.5", "net")
	first := filepath.Join(net, "eth0")
	os.MkdirAll(first, 0o755)
	os.WriteFile(filepath.Join(first, "address"), []byte("00:50:b6:27:70:7a\n"), 0o644)
	os.WriteFile(filepath.Join(first, "ifindex"), []byte("57\n"), 0o644)
	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Rename(first, filepath.Join(net, "enx0050b627707a"))
		os.WriteFile(filepath.Join(udev, "n57"), nil, 0o644)
	}()
	cards := vhciCards("2-1", 3*time.Second)
	if len(cards) != 1 || cards[0].name != "enx0050b627707a" || cards[0].mac != "00:50:b6:27:70:7a" {
		t.Fatalf("cards %v", cards)
	}
	if cards := vhciCards("2-9", 200*time.Millisecond); cards != nil {
		t.Errorf("cards of a device without any: %v", cards)
	}
}
