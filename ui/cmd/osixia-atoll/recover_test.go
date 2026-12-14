package main

import (
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"testing"
)

func TestReturned(t *testing.T) {
	var list []*agentv1.Holding
	for _, f := range []agentv1.HeldFunction{agentv1.HeldFunction_HELD_FUNCTION_NETWORK, agentv1.HeldFunction_HELD_FUNCTION_BLUETOOTH, agentv1.HeldFunction_HELD_FUNCTION_USB} {
		if returned(list) {
			t.Fatal("accepted incomplete list")
		}
		list = append(list, &agentv1.Holding{Function: f, Holder: agentv1.Holder_HOLDER_COMPUTER})
	}
	if !returned(list) {
		t.Fatal("all functions returned")
	}
	list[0].Changing = true
	if returned(list) {
		t.Fatal("change in progress")
	}
	list[0].Changing = false
	list[0].Holder = agentv1.Holder_HOLDER_VM
	if returned(list) {
		t.Fatal("function still isolated")
	}
}
