package desktop

import (
	"context"
	"reflect"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
	"google.golang.org/protobuf/proto"
)

// rulesAgent keeps the rules for the devices it is given, as osixia-atoll-agent.
type rulesAgent struct{ rules *agentv1.DeviceRules }

func (r *rulesAgent) Call(_ context.Context, req *agentv1.Request) (*agentv1.Response, error) {
	if req.Action == agentv1.Action_ACTION_SET_DEVICE_RULES {
		r.rules = proto.Clone(req.DeviceRules).(*agentv1.DeviceRules)
	}
	return &agentv1.Response{DeviceRules: proto.Clone(r.rules).(*agentv1.DeviceRules)}, nil
}

// The rules are osixia-atoll-agent's: none shown before it answers, every bus
// open; then its own, and changes go to it.
func TestDeviceRulesOfTheAgent(t *testing.T) {
	storage := settings.KindKey(settings.BusUSB, settings.KindStorage)
	agent := &rulesAgent{rules: &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Off: []string{storage}}}}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	if off := a.stationRules().Off; len(off) != 0 || !a.environmentPeripherals("debian").USB {
		t.Fatalf("rules before the agent %v", off)
	}
	_, _ = a.Agent.ReadPolicy(context.Background())
	if off := a.stationRules().Off; len(off) != 1 {
		t.Fatalf("rules of the agent %v", off)
	}
	if err := a.setEnvironmentPeripherals("debian", preferences.Peripherals{USB: true, Bluetooth: false}); err != nil {
		t.Fatal(err)
	}
	if i := agent.rules.Islets["debian"]; i.GetUsbClosed() || !i.GetBluetoothClosed() || len(agent.rules.GetComputer().GetOff()) != 1 {
		t.Fatalf("change not given to the agent: %v", agent.rules)
	}
}

// Without osixia-atoll-agent, a change of the rules fails rather than pass unseen.
func TestDeviceRulesNeedTheAgent(t *testing.T) {
	a := &App{Preferences: preferences.Load(""), Settings: newRadios()}
	if err := a.setRules("", settings.Rules{}); err == nil {
		t.Fatal("rules changed without the agent")
	}
}

// The kind a rule keeps goes to osixia-atoll-agent and comes back.
func TestDeviceRulesKeepTheKind(t *testing.T) {
	r := settings.Rules{Off: []string{}, Allow: []settings.DeviceRef{{Bus: "usb", Identity: "usb:1234:5678:A1", Name: "Bleue", Kind: settings.KindSecurityKey}},
		Deny: []settings.DeviceRef{{Bus: "usb", Identity: "usb:1234:5679:", Name: "Ancienne"}}}
	if got := rulesOf(ruleSetOf(r)); !reflect.DeepEqual(got, r) {
		t.Fatalf("got %+v, want %+v", got, r)
	}
}
