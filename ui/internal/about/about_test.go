package about

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestServiceStates(t *testing.T) {
	for _, tc := range []struct{ output, want string }{
		{"LoadState=loaded\nActiveState=active\n", "ready"},
		{"ActiveState=inactive\nLoadState=loaded\n", "off"},
		{"LoadState=loaded\nActiveState=activating", "starting"},
		{"LoadState=loaded\nActiveState=deactivating", "stopping"},
		{"LoadState=loaded\nActiveState=failed", "failed"},
		{"LoadState=not-found\nActiveState=inactive", "disabled"},
		{"LoadState=loaded\nActiveState=unknown", "unknown"},
		{"ActiveState=active", "unknown"},
		{"LoadState=error\nActiveState=active", "unknown"},
		{"LoadState=loaded\nActiveState=failed\nActiveState=active", "unknown"},
	} {
		if got := serviceState(tc.output); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.output, got, tc.want)
		}
	}
}

func noCommands(context.Context, string, ...string) (string, error) {
	return "", errors.New("unavailable")
}

func stateOf(r Report, id string) Component {
	for _, c := range r.Components {
		if c.ID == id {
			return c
		}
	}
	return Component{}
}

func TestDisconnectedAgentNeverKeepsHealthyMachines(t *testing.T) {
	c := Collector{Run: noCommands, Agent: func(context.Context) ([]*agentv1.DiagnosticComponent, error) {
		return nil, errors.New("disconnected")
	}}
	r := c.Collect(context.Background())
	if stateOf(r, "osixia-atoll-agent").State != "unavailable" {
		t.Fatal("agent failure not reported")
	}
	for _, id := range []string{"usbvm", "vpnvm", "fwvm", "pipewire"} {
		if got := stateOf(r, id); got.State != "unknown" || got.Version != "" {
			t.Fatalf("%s: unavailable observation looked healthy: %+v", id, got)
		}
	}
}

func TestAgentStatesAndInvalidResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []*agentv1.DiagnosticComponent
		want   string
	}{
		{"connected", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY}}, "ready"},
		{"missing", nil, "unknown"},
		{"duplicate", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: 1}, {Id: "usbvm", State: 2}}, "unknown"},
		{"unexpected", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: 1}, {Id: "guest-owned"}}, "unknown"},
		{"long-version", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: 1, Version: strings.Repeat("a", 129)}}, "unknown"},
		{"control-character", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: 1, Version: "version\nsecret"}}, "unknown"},
		{"fingerprint", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: 1, Fingerprint: "not hexadecimal"}}, "unknown"},
		{"tools", []*agentv1.DiagnosticComponent{{Id: "usbvm", State: 1, Version: "0.1.0-dev+483a70f062f6", Fingerprint: strings.Repeat("a", 64), Tools: []*agentv1.DiagnosticTool{{Name: "linux", Version: "7.0.0-38.38"}}}}, "ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Collector{Run: noCommands, Agent: func(context.Context) ([]*agentv1.DiagnosticComponent, error) { return tc.values, nil }}
			if got := stateOf(c.Collect(context.Background()), "usbvm").State; got != tc.want {
				t.Fatalf("%s, want %s", got, tc.want)
			}
		})
	}
}

func manyTools(n int) []*agentv1.DiagnosticTool {
	var tools []*agentv1.DiagnosticTool
	for i := range n {
		tools = append(tools, &agentv1.DiagnosticTool{Name: fmt.Sprintf("package-%d", i), Version: "1"})
	}
	return tools
}

// The packages of an image, refused, hide no state: neither that of its
// system VM nor that of the others.
func TestPackagesNeverHideTheStates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tools []*agentv1.DiagnosticTool
		kept  int
	}{
		{"many", manyTools(maxTools), maxTools},
		{"too-many", manyTools(maxTools + 1), 0},
		{"space", []*agentv1.DiagnosticTool{{Name: "linux", Version: "7.0 rc"}}, 0},
		{"twice", []*agentv1.DiagnosticTool{{Name: "linux", Version: "1"}, {Name: "linux", Version: "2"}}, 0},
		{"empty", []*agentv1.DiagnosticTool{{Name: "linux"}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Collector{Run: noCommands, Agent: func(context.Context) ([]*agentv1.DiagnosticComponent, error) {
				return []*agentv1.DiagnosticComponent{{Id: "netvm", State: 1, Tools: tc.tools}, {Id: "usbvm", State: 1}}, nil
			}}
			r := c.Collect(context.Background())
			if net, usb := stateOf(r, "netvm"), stateOf(r, "usbvm"); net.State != "ready" || usb.State != "ready" || len(net.Tools) != tc.kept {
				t.Fatalf("netvm %s with %d packages, usbvm %s", net.State, len(net.Tools), usb.State)
			}
		})
	}
}

func TestInstalledVersionsAndFixedCommands(t *testing.T) {
	c := Collector{Run: func(ctx context.Context, path string, args ...string) (string, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("unbounded command")
		}
		switch path {
		case "/usr/bin/systemctl":
			return "LoadState=loaded\nActiveState=active\n", nil
		case "/usr/bin/dpkg-query":
			return "installed\n1.2.3-1", nil
		default:
			t.Errorf("unexpected tool: %s", path)
			return "", errors.New("unexpected")
		}
	}}
	r := c.Collect(context.Background())
	for _, id := range []string{"NetworkManager", "pipewire", "bluetooth", "upower"} {
		got := stateOf(r, id)
		if got.State != "ready" || got.Version != "1.2.3-1" || got.VersionKind != "installed" {
			t.Fatalf("%s: %+v", id, got)
		}
	}
}

func TestImageVersionsReachTheInterface(t *testing.T) {
	c := Collector{Run: noCommands, Agent: func(context.Context) ([]*agentv1.DiagnosticComponent, error) {
		return []*agentv1.DiagnosticComponent{{Id: "fwvm", State: 1, Version: "0.1.0", Fingerprint: strings.Repeat("c", 64),
			Tools: []*agentv1.DiagnosticTool{{Name: "nftables", Version: "1.1.5-1"}}}}, nil
	}}
	got := stateOf(c.Collect(context.Background()), "fwvm")
	if got.Version != "0.1.0" || got.Fingerprint != strings.Repeat("c", 64) || len(got.Tools) != 1 || got.Tools[0] != (Tool{"nftables", "1.1.5-1"}) {
		t.Fatalf("%+v", got)
	}
}
