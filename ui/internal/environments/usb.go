package environments

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/settings"
)

// USB gives the USB devices to the islets of the Libvirt engine, through
// osixia-atoll-agent, which pilots their VMs: a device goes to a running or paused
// VM, and comes back when it leaves the VM, when the VM stops or when it is
// unplugged. A device of the host goes by its current address; a device of
// the USB system VM goes through the redirection USB of QEMU, to the socket
// the agent opens for it and relays to the VM (ARCHITECTURE.md 10.4, 11.6.1).
type USB struct {
	Manager *Manager
	// Agent gives the devices of the USB VM to the environments and takes
	// them back, and tells where they are; nil without the agent.
	Agent interface {
		AttachUSB(ctx context.Context, busID, environment string) error
		DetachUSB(ctx context.Context, busID string) error
		// USBHolders gives the environment identifier of each device given.
		USBHolders() map[string]string
		// USBCamera tells whether a device of the USB VM is a camera.
		USBCamera(busID string) bool
	}
	// changes serialises the attachments: two at once would give the device
	// twice to the VM, whose two connections would then end each other
	// (essai du 27 octobre 2026).
	changes sync.Mutex
}

// Running lists the environments whose VM runs or is paused, by
// identifier.
func (u *USB) Running() []string {
	var ids []string
	for _, s := range u.Manager.Statuses() {
		if s.State == StateRunning || s.State == StatePaused {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// Holders reads the USB devices given to the VMs that run, by their Place,
// and the identifier of the environment of each.
func (u *USB) Holders() map[settings.USBAddress]string {
	holders := map[settings.USBAddress]string{}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	for _, id := range u.Running() {
		if engine, ok := u.Manager.Engine.(*Libvirt); ok && engine.IsManaged(id) {
			response, err := engine.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB_STATE)
			if err == nil {
				for _, device := range response.GetManagedHostUsb() {
					bus, number, ok := strings.Cut(device, ":")
					b, busErr := strconv.Atoi(bus)
					d, deviceErr := strconv.Atoi(number)
					if ok && busErr == nil && deviceErr == nil && b > 0 && d > 0 {
						holders[settings.USBAddress{Bus: b, Device: d}] = id
					}
				}
			}
		}
	}
	// The agent decides where the devices of the USB VM are.
	if u.Agent != nil {
		for busID, id := range u.Agent.USBHolders() {
			if _, ok := Find(id); ok {
				holders[settings.USBAddress{VM: busID}] = id
			}
		}
	}
	return holders
}

func (u *USB) AttachUSB(environment string, a settings.USBAddress) error {
	u.changes.Lock()
	defer u.changes.Unlock()
	if u.Holders()[a.Place()] == environment {
		return nil
	}
	return u.change("attach-device", environment, a)
}

func (u *USB) DetachUSB(environment string, a settings.USBAddress) error {
	u.changes.Lock()
	defer u.changes.Unlock()
	if u.Holders()[a.Place()] != environment {
		return nil
	}
	return u.change("detach-device", environment, a)
}

// change attaches or detaches a USB device, in the running VM of the
// environment of that identifier only: the definition of the VM keeps no
// device. osixia-atoll-agent decides and gives it.
func (u *USB) change(action, environment string, a settings.USBAddress) error {
	e, ok := Find(environment)
	if !ok || a.Bus < 0 || a.Device < 0 || a.VM != "" && u.Agent == nil {
		return errors.New(errUnknown)
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	if engine, ok := u.Manager.Engine.(*Libvirt); ok && engine.IsManaged(e.ID) {
		if a.VM == "" {
			_, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{
				Action: agentv1.Action_ACTION_MANAGED_ISLET_HOST_USB, Environment: e.ID,
				Id: agentipc.USBRef(fmt.Sprintf("%d:%d", a.Bus, a.Device), a.Mark), Enabled: action == "attach-device",
			})
			return err
		}
		if action == "attach-device" {
			return u.Agent.AttachUSB(ctx, a.VM, e.ID)
		}
		return u.Agent.DetachUSB(ctx, a.VM)
	}
	return errors.New(errUnknown)
}
