// Package about collects a fixed public inventory for local support.
// No commands, service names or paths come from the frontend or guests.
package about

import (
	"context"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/buildinfo"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/oscommand"
)

type Component struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	State       string `json:"state"`
	Version     string `json:"version"`
	VersionKind string `json:"versionKind"`
	// Of a system VM: the fingerprint of its installed image and the
	// packages it holds.
	Fingerprint string `json:"fingerprint,omitempty"`
	Tools       []Tool `json:"tools,omitempty"`
}

// Tool is a package a system VM image holds.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// maxTools bounds the packages of an image the agent may report, as
// osixia-atoll-agent bounds them itself (sysvm.ReadVersions).
const maxTools = 512

type Report struct {
	CheckedAt  int64       `json:"checkedAt"`
	Components []Component `json:"components"`
}

type Collector struct {
	Agent   func(context.Context) ([]*agentv1.DiagnosticComponent, error)
	Gateway bool
	Run     func(context.Context, string, ...string) (string, error)
}

func inventory() []Component {
	return []Component{
		{ID: "osixia-atoll-ui", Name: "Interface Osixia Atoll", Description: "Affiche vos pages et vos réglages.", Kind: "service", VersionKind: "running"},
		{ID: "osixia-atoll-agent", Name: "Protection de cet ordinateur", Description: "Applique les autorisations et surveille les fonctions isolées.", Kind: "service", VersionKind: "running"},
		{ID: "osixia-atoll-guest-gateway", Name: "Liaison avec les îlots", Description: "Transmet les demandes des îlots à Osixia Atoll.", Kind: "service", VersionKind: "running"},
		{ID: "NetworkManager", Name: "Connexion au réseau", Description: "Gère le Wi-Fi et les connexions par câble.", Kind: "service", VersionKind: "installed"},
		{ID: "pipewire", Name: "Son", Description: "Transmet le son des haut-parleurs et du micro.", Kind: "service", VersionKind: "installed"},
		{ID: "bluetooth", Name: "Bluetooth", Description: "Relie les périphériques sans fil.", Kind: "service", VersionKind: "installed"},
		{ID: "upower", Name: "Alimentation", Description: "Suit la batterie et l’alimentation de cet ordinateur.", Kind: "service", VersionKind: "installed"},
		{ID: "usbvm", Name: "Périphériques USB", Description: "Isole les clés, claviers, souris et autres périphériques USB.", Kind: "machine", VersionKind: "image"},
		{ID: "vpnvm", Name: "Accès à distance", Description: "Établit les connexions VPN des îlots.", Kind: "machine", VersionKind: "image"},
		{ID: "fwvm", Name: "Protection du réseau", Description: "Filtre les connexions autorisées pour chaque îlot.", Kind: "machine", VersionKind: "image"},
		{ID: "netvm", Name: "Cartes réseau", Description: "Isole le Wi-Fi et les prises réseau de cet ordinateur.", Kind: "machine", VersionKind: "image"},
		{ID: "islets", Name: "Îlots", Description: "Ouvre vos îlots, chacun isolé des autres.", Kind: "service", VersionKind: "running"},
	}
}

func (c Collector) Collect(parent context.Context) Report {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	run := c.Run
	if run == nil {
		run = oscommand.Run
	}
	components := inventory()
	for i := range components {
		components[i].State = "unknown"
	}
	components[0].State, components[0].Version = "ready", buildinfo.Version()
	components[2].State = "unavailable"
	if c.Gateway {
		components[2].State = "ready"
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		if c.Agent == nil {
			return
		}
		values, err := c.Agent(ctx)
		if err != nil {
			components[1].State = "unavailable"
			return
		}
		// An older agent may not implement diagnostics: absent entries stay
		// unknown. Refuse duplicate or unexpected identifiers and long text.
		if len(values) > 6 {
			return
		}
		seen := map[string]bool{}
		for _, value := range values {
			if value == nil || seen[value.Id] || !validVersion(value.Version) || !validFingerprint(value.Fingerprint) {
				return
			}
			switch value.Id {
			case "osixia-atoll-agent", "usbvm", "vpnvm", "fwvm", "netvm", "islets":
			default:
				return
			}
			seen[value.Id] = true
		}
		for _, value := range values {
			for i := range components {
				if components[i].ID == value.Id {
					components[i].State = diagnosticState(value.State)
					components[i].Version = value.Version
					components[i].Fingerprint = value.Fingerprint
					// Packages that do not read are left out alone: they
					// must not hide the state of the computer.
					if !validTools(value.Tools) {
						continue
					}
					for _, t := range value.Tools {
						components[i].Tools = append(components[i].Tools, Tool{t.Name, t.Version})
					}
				}
			}
		}
	})
	for _, service := range []struct {
		index     int
		unit, pkg string
		user      bool
	}{{3, "NetworkManager.service", "network-manager", false}, {4, "pipewire.service", "pipewire", true}, {5, "bluetooth.service", "bluez", false}, {6, "upower.service", "upower", false}} {
		wg.Go(func() {
			args := []string{"show", "--property=LoadState,ActiveState", "--", service.unit}
			if service.user {
				args = append([]string{"--user"}, args...)
			}
			out, err := run(ctx, "/usr/bin/systemctl", args...)
			if err == nil {
				components[service.index].State = serviceState(out)
			}
			out, err = run(ctx, "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}\n${Version}", "--", service.pkg)
			if err == nil {
				status, version, _ := strings.Cut(strings.TrimSpace(out), "\n")
				if status == "installed" && validVersion(version) {
					components[service.index].Version = version
				}
			}
		})
	}
	wg.Wait()
	return Report{CheckedAt: time.Now().UnixMilli(), Components: components}
}

// validFingerprint accepts a SHA-256 in hexadecimal, or none.
func validFingerprint(s string) bool {
	if s == "" {
		return true
	}
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil && strings.ToLower(s) == s
}

// validTools accepts names and versions of packages, each at most once.
func validTools(tools []*agentv1.DiagnosticTool) bool {
	if len(tools) > maxTools {
		return false
	}
	seen := map[string]bool{}
	for _, t := range tools {
		if t == nil || t.Name == "" || len(t.Name) > 64 || t.Version == "" || len(t.Version) > 64 || seen[t.Name] ||
			!validVersion(t.Name) || !validVersion(t.Version) || strings.Contains(t.Name+t.Version, " ") {
			return false
		}
		seen[t.Name] = true
	}
	return true
}

// validVersion accepts printable ASCII: the versions are built as
// x.y.z-dev+revision.modified, those of the packages as Debian writes them.
func validVersion(s string) bool {
	return len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r > 126 }) < 0
}

func diagnosticState(state agentv1.DiagnosticState) string {
	switch state {
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY:
		return "ready"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE:
		return "unavailable"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED:
		return "disabled"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING:
		return "starting"
	case agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED:
		return "failed"
	default:
		return "unknown"
	}
}

func serviceState(out string) string {
	properties := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || properties[key] != "" {
			return "unknown"
		}
		properties[key] = value
	}
	if properties["LoadState"] == "not-found" {
		return "disabled"
	}
	if properties["LoadState"] != "loaded" {
		return "unknown"
	}
	switch properties["ActiveState"] {
	case "active":
		return "ready"
	case "inactive":
		return "off"
	case "activating", "reloading":
		return "starting"
	case "deactivating":
		return "stopping"
	case "failed":
		return "failed"
	default:
		return "unknown"
	}
}
