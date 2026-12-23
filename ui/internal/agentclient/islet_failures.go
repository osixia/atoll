package agentclient

import (
	"regexp"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// IsletUSBFailure is a USB device still plugged that could not be given to
// the islet that waited for it: BusID in the USB VM or, OfComputer, on the
// computer.
type IsletUSBFailure struct {
	Islet, BusID string
	OfComputer   bool
}

// validBusID is the form of the reference of a USB device (agentipc.USBRef).
var validBusID = regexp.MustCompile(`^[0-9]{1,5}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}@[0-9a-f]{16}$`)

// isletFailures keeps the valid failures the agent gives, each once,
// maxIsletAnswers of each at most.
func isletFailures(networkless []string, usb []*agentv1.IsletUsbFailure) (without []string, failures []IsletUSBFailure) {
	for _, id := range networkless {
		if len(without) < maxIsletAnswers && validIslet.MatchString(id) && !slices.Contains(without, id) {
			without = append(without, id)
		}
	}
	for _, f := range usb {
		failure := IsletUSBFailure{Islet: f.GetIslet(), BusID: f.GetBusId(), OfComputer: f.GetOfComputer()}
		if len(failures) < maxIsletAnswers && validIslet.MatchString(failure.Islet) && validBusID.MatchString(failure.BusID) && !slices.Contains(failures, failure) {
			failures = append(failures, failure)
		}
	}
	return without, failures
}

// IsletFailures gives the islets whose network could not be plugged, which
// the agent tries again, and the USB devices it could not give to the islet
// that waited for them (ARCHITECTURE.md 11.1); none while it does not answer.
func (c *Client) IsletFailures() (networkless []string, usb []IsletUSBFailure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil, nil
	}
	return slices.Clone(c.networkless), slices.Clone(c.usbFailures)
}
