package agentclient

import (
	"context"
	"log"
	"slices"

	"github.com/osixia/atoll/contracts/devices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Holding is who holds a function of the computer that reads what comes from
// outside, the computer itself or its system VM (ARCHITECTURE.md 11.6.5), as
// osixia-atoll-agent decides it: the interface only proposes and passes on the
// confirmation of the person.
type Holding struct {
	// Function is tunnels, filtering, network, usb or bluetooth.
	Function string `json:"function"`
	// Holder is computer or vm.
	Holder           string `json:"holder"`
	VMPossible       bool   `json:"vmPossible"`
	ComputerPossible bool   `json:"computerPossible"`
	// WhyNotVM is why its VM cannot hold it, in words for the person.
	WhyNotVM string `json:"whyNotVM"`
	// Locked: the policy imposes the VM.
	Locked bool `json:"locked"`
	// Fallen: its VM kept failing, the computer holds it until Retry.
	Fallen bool `json:"fallen"`
	// TrialUntil, in milliseconds since 1970, 0 without a trial: the change
	// goes back to TrialFrom unless confirmed by then.
	TrialUntil int64  `json:"trialUntil"`
	TrialFrom  string `json:"trialFrom"`
	// Changing: the change asked is being applied, up to a minute.
	Changing bool `json:"changing"`
	// Failure tells why the last change failed, for the person.
	Failure string `json:"failure"`
	// The USB alone: the kinds of the devices plugged where the computer
	// keeps its sockets while the USB VM holds the others (contracts/devices),
	// and why: disk, hardware or check; empty without.
	UnprotectedKinds  []string `json:"unprotectedKinds"`
	UnprotectedReason string   `json:"unprotectedReason"`
}

var unprotectedReasons = map[agentv1.UnprotectedReason]string{
	agentv1.UnprotectedReason_UNPROTECTED_REASON_DISK:     "disk",
	agentv1.UnprotectedReason_UNPROTECTED_REASON_HARDWARE: "hardware",
	agentv1.UnprotectedReason_UNPROTECTED_REASON_CHECK:    "check",
}

// unprotected keeps the known kinds of the devices, 16 at most, and their
// reason, both or neither.
func unprotected(h *agentv1.Holding) ([]string, string) {
	reason := unprotectedReasons[h.UnprotectedReason]
	var kinds []string
	for _, k := range h.UnprotectedKinds {
		if len(kinds) < 16 && slices.Contains(knownKinds, k) && !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	if reason == "" || len(kinds) == 0 {
		return []string{}, ""
	}
	return kinds, reason
}

var knownKinds = []string{devices.KindStorage, devices.KindSmartcard, devices.KindPrinter, devices.KindKeyboard, devices.KindMouse, devices.KindNetwork,
	devices.KindAudio, devices.KindCamera, devices.KindPhone, devices.KindComputer, devices.KindAdapter, devices.KindDock, devices.KindOther, devices.KindUnknown}

var functions = map[agentv1.HeldFunction]string{
	agentv1.HeldFunction_HELD_FUNCTION_NETWORK:   "network",
	agentv1.HeldFunction_HELD_FUNCTION_USB:       "usb",
	agentv1.HeldFunction_HELD_FUNCTION_BLUETOOTH: "bluetooth",
}

func holderName(h agentv1.Holder) string {
	switch h {
	case agentv1.Holder_HOLDER_COMPUTER:
		return "computer"
	case agentv1.Holder_HOLDER_VM:
		return "vm"
	}
	return ""
}

// Holdings gives who holds each function, as the agent last told it, in its
// order; nil for an agent without them.
func (c *Client) Holdings() []Holding {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil
	}
	var list []Holding
	for _, h := range c.holdings {
		name, ok := functions[h.Function]
		holder := holderName(h.Holder)
		if !ok || holder == "" {
			continue
		}
		kinds, reason := unprotected(h)
		list = append(list, Holding{Function: name, Holder: holder, VMPossible: h.VmPossible, ComputerPossible: h.ComputerPossible,
			WhyNotVM: h.WhyNotVm, Locked: h.Locked, Fallen: h.Fallen, TrialUntil: h.TrialUntil * 1000, TrialFrom: holderName(h.TrialFrom), Changing: h.Changing, Failure: h.Failure,
			UnprotectedKinds: kinds, UnprotectedReason: reason})
	}
	return list
}

func heldFunction(name string) agentv1.HeldFunction {
	for f, n := range functions {
		if n == name {
			return f
		}
	}
	return agentv1.HeldFunction_HELD_FUNCTION_UNSPECIFIED
}

// ClaimSession tells osixia-atoll-agent that this interface runs the Osixia Atoll
// session: osixia-atoll-agent finds it from the process that calls, and asks logind.
// Run claims it again after the agent did not answer.
func (c *Client) ClaimSession(ctx context.Context) {
	c.mu.Lock()
	c.sessionWant = true
	c.mu.Unlock()
	c.claimSession(ctx)
}

func (c *Client) claimSession(ctx context.Context) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_CLAIM_SESSION})
	c.mu.Lock()
	defer c.mu.Unlock()
	// An agent without the holders answers as to an unknown action: no
	// session to claim there.
	c.sessionSent = response != nil
	if err != nil && response != nil {
		log.Printf("agent: session not claimed: %v", err)
	}
}

var groups = map[string]agentv1.ProtectionGroup{
	"network": agentv1.ProtectionGroup_PROTECTION_GROUP_NETWORK,
	"devices": agentv1.ProtectionGroup_PROTECTION_GROUP_DEVICES,
}

// TryGroup gives the functions of group (network, devices) to holder
// (computer or vm), step after step, the USB kept only once ConfirmHolder
// within 30 s; RevertHolder ends a trial at once; RetryHolder lets the VM
// hold a function again after its failures; GiveBack gives everything back
// to the computer and keeps it so.
func (c *Client) TryGroup(ctx context.Context, group, holder string) error {
	h := agentv1.Holder_HOLDER_UNSPECIFIED
	switch holder {
	case "computer":
		h = agentv1.Holder_HOLDER_COMPUTER
	case "vm":
		h = agentv1.Holder_HOLDER_VM
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_TRY, ProtectionGroup: groups[group], Holder: h})
}
func (c *Client) ConfirmHolder(ctx context.Context, function string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_CONFIRM, HeldFunction: heldFunction(function)})
}
func (c *Client) RevertHolder(ctx context.Context, function string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_REVERT, HeldFunction: heldFunction(function)})
}
func (c *Client) RetryHolder(ctx context.Context, function string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_RETRY, HeldFunction: heldFunction(function)})
}
func (c *Client) GiveBack(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_GIVE_BACK})
}

// LeaveSession tells osixia-atoll-agent that this Osixia Atoll session is ending
// (« Fermer la session »): it gives everything back to the computer at
// once, in the background, without keeping it so; Holdings follows it. The
// session is not claimed again.
func (c *Client) LeaveSession(ctx context.Context) error {
	c.mu.Lock()
	c.sessionWant = false
	c.mu.Unlock()
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_LEAVE_SESSION})
}

// Refresh reads the state of the agent at once.
func (c *Client) Refresh(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
}

// GivenBack tells whether the computer holds every function, as the agent
// last told it, none changing; true for an agent without them.
func (c *Client) GivenBack() bool {
	for _, h := range c.Holdings() {
		if h.Holder != "computer" || h.Changing {
			return false
		}
	}
	return true
}
