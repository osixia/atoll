package main

import (
	"context"
	"sync"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/buildinfo"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withDiagnostics handles only a fixed, read-only intention. It neither calls
// into a VM nor returns VPN configuration, device names or logs. The VPN VM
// and the firewall VM are always wanted (ARCHITECTURE.md 11.6.5): without
// them, unavailable. The others are wanted while their function is theirs:
// one the computer holds is disabled, not missing. The islets are failed
// while the agent refuses them all (isletsRefused).
//
// Every other response carries the state of the system VMs, for the
// anomaly of the bars (ARCHITECTURE.md 10.7): their identifier, their state
// and the fingerprint of their image, read once; never their versions, nor
// the islets, whose check reads the accounts of the computer.
func withDiagnostics(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, vpnNow func() *vpnvm.Manager, fwNow func() *fwvm.Manager, netNow func() *netvm.Manager, usbWanted, netWanted, isletsRefused func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	fingerprints := imageFingerprints{}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		full := r.Action == agentv1.Action_ACTION_DIAGNOSTICS
		var response *agentv1.Response
		if !full {
			response = call(ctx, r)
			if response == nil {
				return response
			}
		}
		usb, vpn, fw, network := usbNow(), vpnNow(), fwNow(), netNow()
		usbRequested, netRequested := usbWanted(), netWanted()
		var components []*agentv1.DiagnosticComponent
		if full {
			components = append(components, &agentv1.DiagnosticComponent{Id: "osixia-atoll-agent", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY, Version: buildinfo.Version()})
		}
		add := func(id string, requested bool, state agentv1.DiagnosticState, kernel, initramfs string) {
			if kernel == "" || !requested {
				state = agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
				if requested {
					state = agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
				}
			}
			c := &agentv1.DiagnosticComponent{Id: id, State: state}
			if kernel != "" && !full {
				c.Fingerprint = fingerprints.of(kernel, initramfs)
			}
			if kernel != "" && full {
				c.Fingerprint = sysvm.ImageVersion(kernel, initramfs)
				// An image without its versions, built before them, keeps
				// its fingerprint only.
				if version, tools, err := sysvm.ReadVersions(kernel); err == nil {
					c.Version = version
					for _, t := range tools {
						c.Tools = append(c.Tools, &agentv1.DiagnosticTool{Name: t.Name, Version: t.Version})
					}
				}
			}
			components = append(components, c)
		}
		var kernel, initramfs string
		var state agentv1.DiagnosticState
		if usb != nil {
			kernel, initramfs, state = usb.Config.Kernel, usb.Config.Initramfs, usb.DiagnosticState()
		}
		add("usbvm", usbRequested, state, kernel, initramfs)
		kernel, initramfs, state = "", "", 0
		if vpn != nil {
			kernel, initramfs, state = vpn.Config.Kernel, vpn.Config.Initramfs, vpn.DiagnosticState()
		}
		add("vpnvm", true, state, kernel, initramfs)
		kernel, initramfs, state = "", "", 0
		if fw != nil {
			kernel, initramfs, state = fw.Config.Kernel, fw.Config.Initramfs, fw.DiagnosticState()
		}
		add("fwvm", true, state, kernel, initramfs)
		kernel, initramfs, state = "", "", 0
		if network != nil {
			kernel, initramfs, state = network.Config.Kernel, network.Config.Initramfs, network.DiagnosticState()
		}
		add("netvm", netRequested, state, kernel, initramfs)
		if !full {
			response.Diagnostics = components
			return response
		}
		islets := agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
		if isletsRefused() {
			islets = agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED
		}
		components = append(components, &agentv1.DiagnosticComponent{Id: "islets", State: islets})
		return &agentv1.Response{Diagnostics: components}
	}
}

// imageFingerprints keeps the fingerprint of each image read, by the paths
// of its kernel and initramfs: the paths of a system VM are fixed while
// osixia-atoll-agent runs, and a response must not read a file.
type imageFingerprints struct {
	mu   sync.Mutex
	read map[[2]string]string
}

func (f *imageFingerprints) of(kernel, initramfs string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := [2]string{kernel, initramfs}
	if v, ok := f.read[key]; ok {
		return v
	}
	if f.read == nil {
		f.read = map[[2]string]string{}
	}
	f.read[key] = sysvm.ImageVersion(kernel, initramfs)
	return f.read[key]
}

// libvirtRefused tells whether the account of the session can write to the
// system libvirt itself, in its group libvirt for example: the agent then
// refuses every islet (checkManagedLibvirtAccess), which only its journal
// said. Unknown before the islets are configured: not refused.
func (m *managedIslets) libvirtRefused() bool {
	m.mu.RLock()
	uid, configured := m.sessionUID, m.owners != nil
	m.mu.RUnlock()
	return configured && checkManagedLibvirtAccess(uid) != nil
}
