package sysvm

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
)

// Account is the identity of the QEMU of one system VM: an account and a
// group of the same number, never shared with another VM, an islet nor
// libvirt (ARCHITECTURE.md 11.6, « Un compte par VM système »).
type Account struct {
	Name string
	UID  int
}

// accountBase starts the numbers of the system VMs, in the reserve of the
// islets (isletUIDBase of osixia-atoll-agent) but far after them. A number
// never changes hands: it is written here, not drawn.
const accountBase = 0x41540000 + 0x8000

// The accounts of the system VMs that run once at a time. The captive
// portal VM has its own, osixia-atoll-portal (osixia-atoll.sysusers).
var (
	USBAccount       = Account{"osixia-atoll-vm-usb", accountBase}
	BluetoothAccount = Account{"osixia-atoll-vm-bluetooth", accountBase + 1}
	VPNAccount       = Account{"osixia-atoll-vm-vpn", accountBase + 2}
	FirewallAccount  = Account{"osixia-atoll-vm-firewall", accountBase + 3}
	NetworkAccount   = Account{"osixia-atoll-vm-network", accountBase + 4}
)

// ConvertAccounts bounds the conversion VMs that run at once, each with its
// account: a send takes two islets, and an islet one send at a time.
const ConvertAccounts = 32

// ConvertAccount is the account of the conversion VM of slot, from 0 to
// ConvertAccounts-1.
func ConvertAccount(slot int) Account {
	return Account{"osixia-atoll-vm-convert-" + strconv.Itoa(slot), accountBase + 0x100 + slot}
}

// Accounts are all of them.
func Accounts() []Account {
	list := []Account{USBAccount, BluetoothAccount, VPNAccount, FirewallAccount, NetworkAccount}
	for slot := range ConvertAccounts {
		list = append(list, ConvertAccount(slot))
	}
	return list
}

// Seclabel makes QEMU run as a, its files left to root: QEMU reads the
// image as anyone does, and receives its sockets, links and consoles
// already open from libvirt.
func (a Account) Seclabel() string { return a.seclabel("no") }

// DeviceSeclabel is Seclabel for a VM given devices of the computer:
// libvirt gives a their nodes (the VFIO group, the USB device), in the
// private /dev of that VM alone. It would give a the image too, were it not
// on a read-only mount (run-osixia\x2datoll-vm.mount).
func (a Account) DeviceSeclabel() string { return a.seclabel("yes") }

func (a Account) seclabel(relabel string) string {
	return fmt.Sprintf("<seclabel type='static' model='dac' relabel='%s'><label>+%d:+%d</label></seclabel>", relabel, a.UID, a.UID)
}

// runsAs refuses a definition whose QEMU would not run as a, which libvirt
// would start under the account common to its VMs.
func runsAs(definition string, a Account) error {
	var d struct {
		Labels []struct {
			Type  string `xml:"type,attr"`
			Model string `xml:"model,attr"`
			Label string `xml:"label"`
		} `xml:"seclabel"`
	}
	if err := xml.Unmarshal([]byte(definition), &d); err != nil {
		return err
	}
	if len(d.Labels) != 1 || d.Labels[0].Type != "static" || d.Labels[0].Model != "dac" || a.UID <= 0 ||
		d.Labels[0].Label != fmt.Sprintf("+%d:+%d", a.UID, a.UID) {
		return errors.New("system VM without its own account")
	}
	return nil
}

// Create starts the system VM of definition under the account a, once
// prepare has published it. Without its account, the VM does not start: it
// never falls back to that of another.
func Create(ctx context.Context, virsh func(context.Context, []byte, ...string) ([]byte, error), prepare func(context.Context, Account) error, a Account, definition string) error {
	if err := Publish(ctx, prepare, a); err != nil {
		return err
	}
	return CreateAs(ctx, virsh, a, definition)
}

// Publish has prepare publish the account a.
func Publish(ctx context.Context, prepare func(context.Context, Account) error, a Account) error {
	if prepare == nil {
		return errors.New("account of the system VM not prepared")
	}
	bounded, cancel := context.WithTimeout(ctx, VirshTime)
	defer cancel()
	if err := prepare(bounded, a); err != nil {
		return fmt.Errorf("account %s: %w", a.Name, err)
	}
	return nil
}

// CreateAs starts the system VM of definition under the account a, published
// before (Publish).
func CreateAs(ctx context.Context, virsh func(context.Context, []byte, ...string) ([]byte, error), a Account, definition string) error {
	if err := runsAs(definition, a); err != nil {
		return err
	}
	_, err := virsh(ctx, []byte(definition), "create", "/dev/stdin")
	return err
}
