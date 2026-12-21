package main

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestStartAccessibilitySources(t *testing.T) {
	a := &agentv1.StartAccessibility{Imposed: []string{"screenReader", "voiceSpeed"}, OrganizationImposed: []string{"voiceSpeed"}}
	response := &agentv1.Response{Input: &agentv1.InputSettings{Accessibility: a}}
	view := startAccessibility(response)
	if !view.Imposed.ScreenReader || !view.Imposed.VoiceSpeed || view.Imposed.HighContrast || len(view.By) != 2 || view.By["screenReader"] != "par l’administrateur" || view.By["voiceSpeed"] != "par votre organisation" {
		t.Fatal(view)
	}
	a.OrganizationImposed = nil
	if got := startAccessibility(response).By["voiceSpeed"]; got != "par l’administrateur" {
		t.Fatal(got)
	}
}
