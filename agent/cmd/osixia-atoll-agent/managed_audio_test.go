package main

import (
	"os"
	"strings"
	"testing"
)

// The sound server of an islet keeps its own confinement (PA-114 3.6.3,
// ARCHITECTURE.md 10.1): each property once, none dropped.
func TestAudioHardening(t *testing.T) {
	seen := map[string]string{}
	for i := 0; i < len(audioHardening); i += 2 {
		if audioHardening[i] != "-p" || i+1 == len(audioHardening) {
			t.Fatalf("malformed property at %d: %q", i, audioHardening[i:])
		}
		name, value, ok := strings.Cut(audioHardening[i+1], "=")
		if !ok {
			t.Fatalf("property without value: %q", audioHardening[i+1])
		}
		if _, twice := seen[name]; twice {
			t.Fatalf("property %s given twice", name)
		}
		seen[name] = value
	}
	want := map[string]string{
		"NoNewPrivileges": "yes", "CapabilityBoundingSet": "", "PrivateDevices": "yes",
		"PrivateNetwork": "yes", "RestrictAddressFamilies": "AF_UNIX", "RestrictNamespaces": "yes",
		"RestrictRealtime": "yes", "MemoryDenyWriteExecute": "yes", "ProtectKernelModules": "yes",
		"SystemCallArchitectures": "native", "SystemCallFilter": "@system-service",
	}
	for name, value := range want {
		if got, ok := seen[name]; !ok || got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
}

// PipeWire starts through the launcher its AppArmor profile is attached to
// (agent/deploy/apparmor/osixia-atoll-audio), never directly.
func TestAudioProfileAttachedToLauncher(t *testing.T) {
	profile, err := os.ReadFile("../../deploy/apparmor/osixia-atoll-audio")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(profile), "\nprofile osixia-atoll-audio "+audioLauncher+" ") {
		t.Fatalf("the profile is not attached to %s", audioLauncher)
	}
}
