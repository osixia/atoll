package capture

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestNativeGateExpiresAndErasesSamples(t *testing.T) {
	if result := nativeGateSelfTest(); result != 0 {
		t.Fatalf("native gate failed case %d", result)
	}
}

func TestVoiceProfileMatchesUserChoices(t *testing.T) {
	var args map[string]any
	if err := json.Unmarshal([]byte(voiceArgs("name", `target"with\quotes`)), &args); err != nil {
		t.Fatal(err)
	}
	options := args["aec.args"].(map[string]any)
	for name, want := range map[string]bool{"webrtc.noise_suppression": false, "webrtc.high_pass_filter": true, "webrtc.gain_control": true, "webrtc.voice_detection": true, "webrtc.transient_suppression": false, "webrtc.mobile_mode": false} {
		if options[name] != want {
			t.Fatalf("%s: %v", name, options[name])
		}
	}
	if args["capture.props"].(map[string]any)["target.object"] != `target"with\quotes` {
		t.Fatal("target not safely encoded")
	}
}

// Opt-in live graph test: only records our synthetic, closed source, never
// a physical microphone. The recorder is forbidden to fall back elsewhere.
func TestClosedSourceDeliversOnlySilence(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_CAPTURE_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_CAPTURE_TEST=1 for a live PipeWire graph")
	}
	source, err := Open("osixia-atoll-microphone-test")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/pw-record", "--target", "osixia-atoll-microphone-test", "--properties", `node.dont-fallback=true node.dont-reconnect=true`, "--raw", "--rate", "48000", "--channels", "1", "--format", "s16", "-")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	data := make([]byte, 9600)
	if _, err := io.ReadFull(out, data); err != nil {
		t.Fatal(err)
	}
	for _, v := range data {
		if v != 0 {
			t.Fatal("closed gate delivered nonzero samples")
		}
	}
	if err := source.Refresh(false, "", 0); err != nil {
		t.Fatal(err)
	}
}

func TestVoiceModuleLoadsOnlyWhileRequested(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_CAPTURE_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_CAPTURE_TEST=1 for a live graph")
	}
	// The treatment captures only our synthetic silent source.
	signal, err := Open("osixia-atoll-microphone-test-signal")
	if err != nil {
		t.Fatal(err)
	}
	defer signal.Close()
	voice, err := Open("osixia-atoll-microphone-test-voice")
	if err != nil {
		t.Fatal(err)
	}
	defer voice.Close()
	if voice.VoiceLoaded() {
		t.Fatal("module loaded before activation")
	}
	if err := voice.Refresh(true, "osixia-atoll-microphone-test-signal", time.Second, true); err != nil {
		t.Fatal(err)
	}
	if !voice.VoiceLoaded() {
		t.Fatal("module not loaded on activation")
	}
	if err := voice.Refresh(false, "", 0); err != nil {
		t.Fatal(err)
	}
	if voice.VoiceLoaded() {
		t.Fatal("module remains loaded after deactivation")
	}
}

func TestUnavailableGraphRevokesActiveCapture(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_CAPTURE_TEST") != "1" {
		t.Skip("requires a live synthetic PipeWire graph")
	}
	signal, err := Open(Prefix + "test-health-signal")
	if err != nil {
		t.Fatal(err)
	}
	defer signal.Close()
	source, err := Open(Prefix + "test-health-source")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := source.Refresh(true, Prefix+"test-health-signal", time.Second, true); err != nil {
		t.Fatal(err)
	}
	if !source.VoiceLoaded() {
		t.Fatal("treatment did not activate")
	}
	m := &Manager{Available: func() bool { return false }, sources: map[string]*Source{"test-health-source": source}, targets: map[string]string{"test-health-source": Prefix + "test-health-signal"}, voice: true}
	m.Decided(true, []string{"test-health-source"})
	m.refresh()
	if source.VoiceLoaded() {
		t.Fatal("lost graph left capture/treatment active")
	}
}
