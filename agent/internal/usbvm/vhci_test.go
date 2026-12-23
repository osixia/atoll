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
		os.WriteFile(filepath.Join(dev, name, "bInterfaceSubClass"), []byte("00\n"), 0o644)
		os.WriteFile(filepath.Join(dev, name, "authorized"), []byte("0"), 0o644)
	}
	served, err := vhciAuthorize(t.Context(), "2-1", func(c, _ uint8) (bool, bool) { return c != 0xfe, c != 0xfe })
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
	cards := vhciCards(t.Context(), "2-1", 3*time.Second)
	if len(cards) != 1 || cards[0].name != "enx0050b627707a" || cards[0].mac != "00:50:b6:27:70:7a" {
		t.Fatalf("cards %v", cards)
	}
	if cards := vhciCards(t.Context(), "2-9", 200*time.Millisecond); cards != nil {
		t.Errorf("cards of a device without any: %v", cards)
	}
}

// TestLendServesSoundAndNCMOnly checks that a device lent has only its
// image, its sound and its network of NCM authorized on the computer, and
// that the image (ff) and the data of NCM (0a) are never offered to a
// driver of the kernel: no cdc_acm, RNDIS or MBIM, no driver of the
// vendor's interface (ARCHITECTURE.md 11.6.1).
func TestLendServesSoundAndNCMOnly(t *testing.T) {
	type want struct{ authorize, probe bool }
	for _, c := range []struct {
		class, subclass uint8
		network         bool
		want            want
	}{
		{0xff, 0x00, true, want{true, false}},
		{0x01, 0x01, false, want{true, true}},
		{0x02, 0x0d, true, want{true, true}},
		{0x0a, 0x00, true, want{true, false}},
		{0x02, 0x0d, false, want{false, false}},
		{0x0a, 0x00, false, want{false, false}},
		{0x02, 0x02, true, want{false, false}}, // cdc_acm, RNDIS
		{0x02, 0x06, true, want{false, false}}, // cdc_ether
		{0x02, 0x0e, true, want{false, false}}, // MBIM
		{0x03, 0x01, true, want{false, false}},
		{0x08, 0x06, true, want{false, false}},
		{0xfe, 0x01, true, want{false, false}},
	} {
		a, p := lendServed(c.network)(c.class, c.subclass)
		if (want{a, p}) != c.want {
			t.Errorf("class %02x/%02x network %v: %v %v, want %v", c.class, c.subclass, c.network, a, p, c.want)
		}
	}
}

// TestLendableChecksSysfs checks that the device the VM attached is lent
// only if the kernel of the computer reads it in sysfs as of a vendor that
// needs lending and as the very device decided on, its vendor, product and
// serial number, whatever the VM said of it.
func TestLendableChecksSysfs(t *testing.T) {
	root := t.TempDir()
	old := usbDevices
	t.Cleanup(func() { usbDevices = old })
	usbDevices = root
	for busID, attrs := range map[string]map[string]string{
		"2-1": {"idVendor": "17e9", "idProduct": "4307", "serial": "SN-0001"},
		"2-2": {"idVendor": "0bda", "idProduct": "4307", "serial": "SN-0001"},
		"2-3": {"idVendor": "17e9", "idProduct": "4308", "serial": "SN-0001"},
		"2-4": {"idVendor": "17e9", "idProduct": "4307", "serial": "SN-0002"},
		"2-5": {"idVendor": "17e9", "idProduct": "4307"},
	} {
		os.MkdirAll(filepath.Join(root, busID), 0o755)
		for name, value := range attrs {
			os.WriteFile(filepath.Join(root, busID, name), []byte(value+"\n"), 0o644)
		}
	}
	decided := lentIdentity{0x17e9, 0x4307, "SN-0001", 0}
	for busID, want := range map[string]bool{"2-1": true, "2-2": false, "2-3": false, "2-4": false, "2-5": false, "2-9": false} {
		if got := lendable(busID, decided); got != want {
			t.Errorf("lendable(%s): %v, want %v", busID, got, want)
		}
	}
	// A device without serial number is lent when decided so, and only then.
	if !lendable("2-5", lentIdentity{0x17e9, 0x4307, "", 0}) || lendable("2-1", lentIdentity{0x17e9, 0x4307, "", 0}) {
		t.Error("lendable without serial number")
	}
	// Never a vendor that does not need lending, even decided on.
	if lendable("2-2", lentIdentity{0x0bda, 0x4307, "SN-0001", 0}) {
		t.Error("lendable of a vendor that does not need lending")
	}
}
