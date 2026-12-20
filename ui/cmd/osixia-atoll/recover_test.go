package main

import (
	"bytes"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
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

func TestOptionalRecovery(t *testing.T) {
	for _, installed := range []bool{false, true} {
		var out bytes.Buffer
		if run([]string{"help"}, &out, installed) != 0 ||
			bytes.Contains(out.Bytes(), []byte("recover")) != installed ||
			!bytes.Contains(out.Bytes(), []byte("islet")) {
			t.Fatalf("recovery installed %t: %s", installed, &out)
		}
	}
	var out bytes.Buffer
	if run([]string{"recover"}, &out, false) != 2 || bytes.Contains(out.Bytes(), []byte("recover")) {
		t.Fatalf("accepted unavailable command: %s", &out)
	}
}
