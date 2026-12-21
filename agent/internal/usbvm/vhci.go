package usbvm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The side of the computer of a device lent over USB/IP (lend.go):
// vhci_hcd, the virtual USB controller of the kernel, whose ports take a
// socket. Paths and commands are variables for the tests.
var (
	vhciRoot = "/sys/devices/platform/vhci_hcd.0"
	modprobe = func(ctx context.Context) error {
		return exec.CommandContext(ctx, "/usr/sbin/modprobe", "vhci-hcd").Run()
	}
	// probeInterface asks the kernel to bind a driver to an interface.
	probeInterface = func(name string) error {
		return os.WriteFile("/sys/bus/usb/drivers_probe", []byte(name), 0)
	}
	// udevNet holds what udev knows of each network card it has handled,
	// by its index (n<ifindex>).
	udevNet = "/run/udev/data"
	// vhciWait bounds the time a device lent takes to appear on vhci_hcd,
	// and its interfaces.
	vhciWait = 10 * time.Second
)

// vhciFree is the state of a free port in the status of vhci_hcd
// (VDEV_ST_NULL, drivers/usb/usbip/usbip_common.h).
const vhciFree = "004"

// vhciPrepare loads vhci_hcd and makes its root hubs authorize no
// interface by default: osixia-atoll-agent authorizes those it serves, one by one.
// The devices themselves wait for osixia-atoll-agent as every USB device of the
// computer while the USB VM holds the controllers (authorized_default).
func vhciPrepare(ctx context.Context) error {
	if _, err := os.Stat(vhciRoot); err != nil {
		if err := modprobe(ctx); err != nil {
			return fmt.Errorf("vhci-hcd: %w", err)
		}
	}
	hubs, _ := filepath.Glob(filepath.Join(vhciRoot, "usb*", "interface_authorized_default"))
	if len(hubs) == 0 {
		return errors.New("vhci-hcd: no root hub")
	}
	for _, h := range hubs {
		if err := os.WriteFile(h, []byte("0"), 0); err != nil {
			return fmt.Errorf("vhci-hcd: %w", err)
		}
	}
	return nil
}

// vhciPort is a line of the status of vhci_hcd: "hub port sta spd dev
// sockfd local_busid".
type vhciPort struct {
	hub, state, busID string
	port              int
}

func vhciStatus() ([]vhciPort, error) {
	data, err := os.ReadFile(filepath.Join(vhciRoot, "status"))
	if err != nil {
		return nil, err
	}
	var ports []vhciPort
	for _, line := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		port, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		ports = append(ports, vhciPort{hub: f[0], port: port, state: f[2], busID: f[6]})
	}
	return ports, nil
}

// vhciFreePort is a free port of vhci_hcd, on its SuperSpeed hub for a
// SuperSpeed device (speed 5 and above).
func vhciFreePort(speed uint32) (int, error) {
	ports, err := vhciStatus()
	if err != nil {
		return 0, err
	}
	hub := "hs"
	if speed >= 5 {
		hub = "ss"
	}
	if i := slices.IndexFunc(ports, func(p vhciPort) bool { return p.hub == hub && p.state == vhciFree }); i >= 0 {
		return ports[i].port, nil
	}
	return 0, fmt.Errorf("vhci-hcd: no free %s port", hub)
}

// vhciAttach gives the socket fd to port, for the device devid of the VM
// at speed: the kernel holds its own reference to the socket.
func vhciAttach(port int, fd uintptr, devid, speed uint32) error {
	return os.WriteFile(filepath.Join(vhciRoot, "attach"), []byte(fmt.Sprintf("%d %d %d %d", port, fd, devid, speed)), 0)
}

// vhciDetach lets the device of port go: the kernel closes the socket, and
// the VM gives the device back to its drivers.
func vhciDetach(port int) error {
	return os.WriteFile(filepath.Join(vhciRoot, "detach"), []byte(strconv.Itoa(port)), 0)
}

// EndLendings lets go every device lent to the computer, for
// osixia-atoll recover.
func EndLendings() error { return vhciDetachAll() }

// vhciDetachAll lets go every device of vhci_hcd: those of a osixia-atoll-agent that
// stopped without ending its lendings.
func vhciDetachAll() error {
	ports, err := vhciStatus()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures error
	for _, p := range ports {
		if p.state != vhciFree {
			failures = errors.Join(failures, vhciDetach(p.port))
		}
	}
	return failures
}

// vhciDevice waits for the device of port on the computer and returns its
// bus identifier there.
func vhciDevice(ctx context.Context, port int) (string, error) {
	deadline := time.Now().Add(vhciWait)
	for {
		ports, err := vhciStatus()
		if err != nil {
			return "", err
		}
		i := slices.IndexFunc(ports, func(p vhciPort) bool { return p.port == port })
		if i < 0 || ports[i].state == vhciFree {
			return "", errors.New("vhci-hcd: the device left")
		}
		if ValidBusID(ports[i].busID) {
			if _, err := os.Stat(filepath.Join(usbDevices, ports[i].busID)); err == nil {
				return ports[i].busID, nil
			}
		}
		if time.Now().After(deadline) {
			return "", errors.New("vhci-hcd: the device did not appear")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// vhciAuthorize authorizes the device busID of the computer, then those of
// its interfaces whose class and subclass serve says the computer serves;
// the others stay unauthorized, no driver of the computer binding to them.
// It returns the classes authorized.
//
// The kernel offers the interfaces to the drivers as soon as the device is
// authorized, while they still are not, and does not offer them again when
// they become so (Documentation/usb/authorization.rst): each one authorized
// that serve says to probe is offered once more (probeInterface), once all
// are, or its network card or sound card would only appear by luck of
// timing.
func vhciAuthorize(ctx context.Context, busID string, serve func(class, subclass uint8) (authorize, probe bool)) ([]uint8, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := filepath.Join(usbDevices, busID)
	if err := os.WriteFile(filepath.Join(dir, "authorized"), []byte("1"), 0); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(vhciWait)
	for {
		interfaces, _ := filepath.Glob(filepath.Join(dir, busID+":*"))
		if len(interfaces) > 0 {
			var served []uint8
			var offered []string
			for _, i := range interfaces {
				raw, err := os.ReadFile(filepath.Join(i, "bInterfaceClass"))
				if err != nil {
					continue
				}
				class, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 16, 8)
				if err != nil {
					continue
				}
				raw, err = os.ReadFile(filepath.Join(i, "bInterfaceSubClass"))
				if err != nil {
					continue
				}
				subclass, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 16, 8)
				if err != nil {
					continue
				}
				authorize, probe := serve(uint8(class), uint8(subclass))
				if !authorize {
					continue
				}
				if err := ctx.Err(); err != nil {
					return served, err
				}
				if err := os.WriteFile(filepath.Join(i, "authorized"), []byte("1"), 0); err != nil {
					return served, err
				}
				if probe {
					offered = append(offered, filepath.Base(i))
				}
				served = append(served, uint8(class))
			}
			// Offered once all are authorized: a driver takes several
			// interfaces together (cdc_ncm its data one, snd-usb-audio
			// its streams) and fails on one still unauthorized. A driver
			// already bound, or none for the class, is no failure.
			for _, name := range offered {
				if err := ctx.Err(); err != nil {
					return served, err
				}
				_ = probeInterface(name)
			}
			return served, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("vhci-hcd: no interface appeared")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// vhciCard is a network card of a device lent: its interface on the
// computer and its address.
type vhciCard struct{ name, mac string }

// vhciCards waits, at most wait, for the network cards of the device busID
// of the computer, under its functions, and returns them; a name or an
// address out of form is left out. A card is taken only once udev has
// handled it (udevNet, as NetworkManager waits for): the kernel names it
// eth0 first, udev renames it (enx…) just after, and a card taken under its
// first name could no longer be found to be relayed.
func vhciCards(ctx context.Context, busID string, wait time.Duration) []vhciCard {
	deadline := time.Now().Add(wait)
	for {
		paths, _ := filepath.Glob(filepath.Join(usbDevices, busID, busID+":*", "net", "*"))
		var cards []vhciCard
		settled := true
		for _, p := range paths {
			name := filepath.Base(p)
			raw, err := os.ReadFile(filepath.Join(p, "address"))
			if err != nil || !cardName.MatchString(name) {
				continue
			}
			index, err := os.ReadFile(filepath.Join(p, "ifindex"))
			if err != nil {
				continue
			}
			if _, err := os.Stat(filepath.Join(udevNet, "n"+strings.TrimSpace(string(index)))); err != nil {
				settled = false
				continue
			}
			cards = append(cards, vhciCard{name: name, mac: strings.TrimSpace(string(raw))})
		}
		if !settled {
			cards = nil
		}
		if len(cards) > 0 || time.Now().After(deadline) {
			return cards
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// cardName is the form of the name of a network interface.
var cardName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
