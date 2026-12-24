package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The thresholds of the battery and the wait of the start screen, received
// in an exchange with the MDM or set here, apply at once; the same values
// received again start nothing.
func TestConfigurationRechecksGuards(t *testing.T) {
	x := exchanging(t)
	open := false
	battery, countdowns, _ := testGuard(t)
	start, waits, _ := testStartGuard(&open)
	battery.rules = func() policy.BatteryRules { return x.policies.Computer().Battery() }
	start.minutes = func() int { return x.policies.Computer().StartOff() }
	told := 0
	battery.changed = func() { told++ }
	x.applied = func() { recheckGuards(battery, start) }
	give := func(revision uint64, name string, warning, shutdown, minutes int) {
		t.Helper()
		data, err := json.Marshal(policy.Computer{PublicName: &policy.Setting[string]{Value: name},
			BatteryWarning: &policy.Setting[int]{Value: warning}, BatteryShutdown: &policy.Setting[int]{Value: shutdown},
			StartScreenOff: &policy.Setting[int]{Value: minutes}})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: revision, Document: data}, x.enrollingComputer.mdm.Signer)
		if err != nil {
			t.Fatal(err)
		}
		x.mdm.gives(nil, revision, raw)
		x.sync(nil)
		if x.mdm.state.ComputerRevision != revision {
			t.Fatalf("revision %d, want %d", x.mdm.state.ComputerRevision, revision)
		}
	}

	battery.Update(onBattery(18))
	start.Activity(false)
	if battery.State().Low || len(*waits) != 1 || (*waits)[0].after != (policy.DefaultStartScreenOff-1)*time.Minute {
		t.Fatal("not at the defaults", battery.State(), len(*waits))
	}
	give(2, "Accueil", 20, 5, 5)
	if !battery.State().Low || told != 1 {
		t.Fatal("the warning waits for the next reading", told)
	}
	if len(*waits) != 2 || !(*waits)[0].stopped || (*waits)[1].after != 4*time.Minute {
		t.Fatal("the wait of the start screen keeps its former minutes", len(*waits))
	}
	// Only the name changes: the wait goes on, its last minute too.
	(*waits)[1].fire()
	offAt := start.OffAt()
	give(3, "Atelier", 20, 5, 5)
	if told != 1 || len(*waits) != 3 || offAt == 0 || start.OffAt() != offAt {
		t.Fatal("started again with nothing changed", told, len(*waits), offAt, start.OffAt())
	}
	battery.Update(onBattery(8))
	give(4, "Atelier", 20, 10, 5)
	if len(*countdowns) != 1 || battery.State().OffAt == 0 {
		t.Fatal("no countdown at the new shutdown threshold")
	}

	// Set here, by the same way.
	local, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start.minutes = func() int { return local.Computer().StartOff() }
	start.Activity(false)
	before := len(*waits)
	data, err := json.Marshal(policy.Computer{StartScreenOff: &policy.Setting[int]{Value: 30}})
	if err != nil {
		t.Fatal(err)
	}
	call := withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, local,
		func() string { return "" }, nil, nil, nil, func() { recheckGuards(battery, start) })
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: data}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if len(*waits) != before+1 || (*waits)[before].after != 29*time.Minute {
		t.Fatal("the configuration set here does not start the wait again", len(*waits)-before)
	}
}

// What a change of policy applies (policyChanged, main.go) holds both
// guards: nothing else rechecks them.
func TestPolicyChangeHoldsGuards(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(data), "\n\tpolicyChanged := func() {\n")
	body, _, ended := strings.Cut(body, "\n\t}\n")
	if !found || !ended || !strings.Contains(body, "\n\t\trecheckGuards(battery, startScreen.Load())\n") {
		t.Fatal("policyChanged does not recheck the battery and the start screen")
	}
}
