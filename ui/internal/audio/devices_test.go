package audio

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

const audioGraphFixture = `[
 {"id":10,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":101,"node.name":"speaker","node.description":"Haut-parleurs intégrés"}}},
 {"id":11,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":"102","node.name":"headset","node.description":"Casque USB"}}},
 {"id":20,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","object.serial":201,"node.name":"microphone","node.description":"Microphone intégré"}}},
 {"id":21,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","object.serial":202,"node.name":"usb-mic","node.nick":"Microphone USB"}}},
 {"id":30,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Stream/Input/Audio","object.serial":301,"node.name":"application"}}},
 {"id":40,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"},"metadata":[
  {"subject":0,"key":"default.audio.sink","value":{"name":"speaker"}},
  {"subject":0,"key":"default.audio.source","value":{"name":"microphone"}},
  {"subject":0,"key":"default.configured.audio.sink","value":{"name":"headset"}}
 ]}
]`

func fixtureAudioTopology(t *testing.T) topology {
	t.Helper()
	var graph topology
	err := watchGraph(strings.NewReader(audioGraphFixture), func(next topology) { graph = next })
	if !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	return graph
}

func TestAudioDiscoveryOnlyListsSinksAndSourcesAndActualDefaults(t *testing.T) {
	graph := fixtureAudioTopology(t)
	speakers, microphones := deviceLists(graph)
	// Alphabetical order, whatever the default device.
	if len(speakers) != 2 || len(microphones) != 2 || speakers[0].ID != "102" || speakers[0].Default || speakers[1].ID != "101" || !speakers[1].Default || microphones[0].ID != "201" || !microphones[0].Default || microphones[1].Name != "Microphone USB" {
		t.Fatalf("incorrect discovery: %+v %+v", speakers, microphones)
	}
	graph.DefaultSink = "headset"
	speakers, _ = deviceLists(graph)
	if speakers[0].ID != "102" || !speakers[0].Default || speakers[1].ID != "101" || speakers[1].Default {
		t.Fatalf("selection reordered the list: %+v", speakers)
	}
}

func TestDeviceLimitKeepsDefault(t *testing.T) {
	devices := make([]Device, maxDevices+5)
	for i := range devices {
		devices[i] = Device{ID: string(rune('a' + i%26)), Name: "device"}
	}
	devices[len(devices)-1].Default = true
	kept := limitDevices(devices)
	if len(kept) != maxDevices || !kept[maxDevices-1].Default {
		t.Fatal("default device dropped by the limit")
	}
}

func TestAudioGraphPartialChangesRemovalAndIDReuse(t *testing.T) {
	stream := audioGraphFixture + `
 [{"id":20,"type":"PipeWire:Interface:Node","info":{"params":{"Props":[{"mute":true}]}}}]
 [{"id":40,"metadata":[{"subject":0,"key":"default.audio.source","value":{"name":"usb-mic"}}]}]
 [{"id":21}]
 [{"id":21,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":999,"node.name":"replacement"}}}]
 [{"id":40,"metadata":[{"subject":0,"key":"default.audio.sink","value":null}]}]
 [{"id":40}]
 `
	var graphs []topology
	err := watchGraph(strings.NewReader(stream), func(graph topology) { graphs = append(graphs, graph) })
	if !errors.Is(err, io.EOF) || len(graphs) != 7 {
		t.Fatalf("updates=%d error=%v", len(graphs), err)
	}
	if graphs[1].Nodes[20].Name != "microphone" || graphs[1].Nodes[20].Serial != "201" {
		t.Fatal("partial update lost identity")
	}
	if graphs[2].DefaultSource != "usb-mic" || graphs[0].DefaultSource != "microphone" {
		t.Fatal("metadata snapshots mutated")
	}
	if _, exists := graphs[3].Nodes[21]; exists {
		t.Fatal("removed node stayed selectable")
	}
	if graphs[0].Nodes[21].Serial != "202" || graphs[4].Nodes[21].Serial != "999" {
		t.Fatal("graph snapshots share mutable maps")
	}
	if graphs[5].DefaultSink != "" || graphs[6].DefaultSource != "" {
		t.Fatal("removed default stayed selected")
	}
}

func TestAudioSelectionRejectsWrongTypesStaleSerialsAndArguments(t *testing.T) {
	graph := fixtureAudioTopology(t)
	for _, tc := range []struct{ class, serial, target string }{
		{sinkClass, "102", "11"}, {sourceClass, "202", "21"},
		{sinkClass, "201", ""}, {sourceClass, "101", ""}, {sinkClass, "301", ""},
		{sinkClass, "999", ""}, {sinkClass, "--help", ""}, {sourceClass, "0", ""}, {sourceClass, "0201", ""},
		{sinkClass, "18446744073709551616", ""}, {"Stream/Input/Audio", "301", ""},
	} {
		calls := 0
		run := func(_ context.Context, path string, args ...string) (string, error) {
			calls++
			if path != "/usr/bin/wpctl" || strings.Join(args, " ") != "set-default "+tc.target {
				t.Fatalf("unexpected command %s %v", path, args)
			}
			return "", nil
		}
		err := selectDevice(context.Background(), graph, run, tc.class, tc.serial)
		if (err == nil) != (tc.target != "") || (calls == 1) != (tc.target != "") {
			t.Fatalf("class=%s serial=%s calls=%d error=%v", tc.class, tc.serial, calls, err)
		}
	}
	// Reusing a numeric node ID never authorizes the old serial.
	graph.Nodes[11] = pipeWireProps{Serial: json.Number("999"), MediaClass: sinkClass, Name: "replacement"}
	if err := selectDevice(context.Background(), graph, func(context.Context, string, ...string) (string, error) {
		t.Fatal("stale serial caused a mutation")
		return "", nil
	}, sinkClass, "102"); err == nil {
		t.Fatal("reused ID accepted old serial")
	}
}

func TestSelectionActivatesAndChecksTheNodesOwnRoute(t *testing.T) {
	graph := topology{
		Nodes: map[uint32]pipeWireProps{69: {Serial: "3222", MediaClass: sinkClass, Name: "speaker", DeviceID: "51", ProfileDevice: "3"}},
		Devices: map[uint32]routes{51: routesOf([]pipeWireRoute{
			{Index: new(uint32(2)), Direction: "Output", Available: "yes", Devices: []uint32{2}},
			{Index: new(uint32(3)), Direction: "Output", Available: "unknown", Devices: []uint32{3}},
		})},
		DefaultSink: "speaker", ActiveRoutes: map[routeKey]uint32{{51, 2}: 2},
	}
	var calls []string
	run := func(_ context.Context, path string, args ...string) (string, error) {
		if path != "/usr/bin/wpctl" {
			t.Fatalf("unexpected executable %s", path)
		}
		calls = append(calls, strings.Join(args, " "))
		return "", nil
	}
	if err := selectDevice(context.Background(), graph, run, sinkClass, "3222"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ";") != "set-route 69 3;set-default 69" {
		t.Fatalf("commands %v", calls)
	}
	if selectionApplied(graph, sinkClass, "3222") {
		t.Fatal("default alone accepted with inactive speaker route")
	}
	graph.ActiveRoutes[routeKey{51, 3}] = 3
	if !selectionApplied(graph, sinkClass, "3222") {
		t.Fatal("active speaker route rejected")
	}
	delete(graph.Nodes, 69)
	graph.DefaultSink = ""
	if selectionApplied(graph, sinkClass, "3222") {
		t.Fatal("missing device accepted")
	}
}

func TestRouteActivationFailureDoesNotChangeTheDefault(t *testing.T) {
	graph := topology{
		Nodes:   map[uint32]pipeWireProps{69: {Serial: "3222", MediaClass: sinkClass, Name: "speaker", DeviceID: "51", ProfileDevice: "3"}},
		Devices: map[uint32]routes{51: routesOf([]pipeWireRoute{{Index: new(uint32(3)), Direction: "Output", Available: "unknown", Devices: []uint32{3}}})},
	}
	err := selectDevice(context.Background(), graph, func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] != "set-route" {
			t.Fatal("default changed after activation failure")
		}
		return "", errors.New("route refused")
	}, sinkClass, "3222")
	if err == nil {
		t.Fatal("activation failure hidden")
	}
}

func TestActiveRouteSnapshotsKeepPartialUpdatesAndRemoval(t *testing.T) {
	const fixture = `[
{"id":51,"type":"PipeWire:Interface:Device","info":{"params":{"Route":[{"index":2,"device":2}]}}}
]
[{"id":51,"type":"PipeWire:Interface:Device","info":{"props":{}}}]
[{"id":51,"type":"PipeWire:Interface:Device","info":{"params":{"Route":[{"index":3,"device":3}]}}}]
[{"id":51}]`
	var graphs []topology
	if err := watchGraph(strings.NewReader(fixture), func(g topology) { graphs = append(graphs, g) }); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if len(graphs) < 3 {
		t.Fatalf("snapshots %d", len(graphs))
	}
	if graphs[0].ActiveRoutes[routeKey{51, 2}] != 2 {
		t.Fatal("old snapshot mutated")
	}
	last := graphs[len(graphs)-1]
	if len(last.ActiveRoutes) != 0 {
		t.Fatal("removed card routes retained")
	}
}

func TestAudioSelectionReportsToolFailure(t *testing.T) {
	err := selectDevice(context.Background(), fixtureAudioTopology(t), func(context.Context, string, ...string) (string, error) { return "", errors.New("WirePlumber refused") }, sourceClass, "201")
	if err == nil {
		t.Fatal("failed selection reported as successful")
	}
}

func TestAudioGraphBoundsRetainedProperties(t *testing.T) {
	oversized := strings.Replace(audioGraphFixture, "Haut-parleurs intégrés", strings.Repeat("x", 2049), 1)
	if err := watchGraph(strings.NewReader(oversized), func(topology) { t.Fatal("oversized audio properties published") }); err == nil {
		t.Fatal("unbounded retained description")
	}
	if err := applyMetadata(&topology{}, json.RawMessage(`[{"subject":0,"key":"default.audio.sink","value":{"name":"`+strings.Repeat("x", 1025)+`"}}]`)); err == nil {
		t.Fatal("unbounded retained default name")
	}
}

func TestMissingMicrophoneLeavesSpeakersUsable(t *testing.T) {
	c := testService()
	before := c.Feedback()
	update := c.Current()
	update.Microphone = Level{}
	update.MicrophoneError = "Aucun microphone détecté."
	update.Microphones = []Device{}
	c.publish(update)
	if c.Feedback() != before || c.Current().Error != "" || c.Current().MicrophoneError == "" {
		t.Fatal("missing input broke output")
	}
}

// Invalid devices and levels are refused before any command.
func TestInvalidSelectionAndLevelsRefused(t *testing.T) {
	c := testService()
	for _, id := range []string{"--help", "0", "1a"} {
		if err := c.SelectSpeaker(id); err == nil {
			t.Fatalf("invalid speaker %q accepted", id)
		}
	}
	for _, volume := range []int{-1, 101} {
		if err := c.SetMicrophoneVolume(volume); err == nil {
			t.Fatal("invalid microphone volume accepted")
		}
	}
}

func TestLiveAudioDiscovery(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_TEST_LIVE") != "1" {
		t.Skip("requires the host PipeWire session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	graph, err := readTopology(ctx)
	if err != nil {
		t.Fatal(err)
	}
	speakers, microphones := deviceLists(graph)
	t.Logf("read %d speakers and %d microphones", len(speakers), len(microphones))
}

func TestLiveSelectedAudioRoutes(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_TEST_LIVE") != "1" {
		t.Skip("requires the host PipeWire session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	graph, err := readTopology(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []string{sinkClass, sourceClass} {
		name := effectiveDefault(graph, class)
		found := false
		for _, props := range graph.Nodes {
			if props.MediaClass != class || props.Name != name {
				continue
			}
			found = true
			if !selectionApplied(graph, class, props.Serial.String()) {
				t.Errorf("default %s %s has no active matching route", class, name)
			}
		}
		if !found {
			t.Errorf("default %s missing from the graph", class)
		}
	}
}

func TestLiveDevicesMonitor(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_TEST_LIVE") != "1" {
		t.Skip("requires the host PipeWire session")
	}
	c := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan Update, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx, func(update Update) {
			select {
			case updates <- update:
			default:
			}
		})
	}()
	deadline := time.After(5 * time.Second)
	ready := false
	for !ready {
		select {
		case update := <-updates:
			if update.DevicesError == "" {
				ready = true
				t.Logf("monitored %d speakers and %d microphones", len(update.Speakers), len(update.Microphones))
			}
		case <-deadline:
			t.Fatal("device topology never became available")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("audio devices monitor leaked")
	}
}

func TestUnpluggedJacksAreHidden(t *testing.T) {
	const fixture = `[
 {"id":50,"type":"PipeWire:Interface:Device","info":{"props":{},"params":{"EnumRoute":[
  {"name":"analog-input-mic","direction":"Input","available":"no"},
  {"name":"analog-output-lineout","direction":"Output","available":"yes"}]}}},
 {"id":10,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":101,"node.name":"internal-out","node.description":"Audio interne","device.id":50}}},
 {"id":20,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","object.serial":201,"node.name":"internal-in","node.description":"Audio interne","device.id":50}}},
 {"id":21,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","object.serial":202,"node.name":"usb-mic","node.description":"Micro USB"}}},
 {"id":40,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"},"metadata":[
  {"subject":0,"key":"default.audio.source","value":{"name":"usb-mic"}}]}
]
[{"id":50,"type":"PipeWire:Interface:Device","info":{"props":{},"params":{"EnumRoute":[
  {"name":"analog-input-mic","direction":"Input","available":"yes"},
  {"name":"analog-output-lineout","direction":"Output","available":"yes"}]}}}]`
	var graphs []topology
	err := watchGraph(strings.NewReader(fixture), func(next topology) { graphs = append(graphs, next) })
	if !errors.Is(err, io.EOF) || len(graphs) != 2 {
		t.Fatalf("graphs %d, err %v", len(graphs), err)
	}
	speakers, microphones := deviceLists(graphs[0])
	if len(speakers) != 1 || len(microphones) != 1 || microphones[0].ID != "202" {
		t.Fatalf("unplugged input listed: %+v %+v", speakers, microphones)
	}
	// Plugging a microphone into the jack lists the input again.
	_, microphones = deviceLists(graphs[1])
	if len(microphones) != 2 {
		t.Fatalf("plugged input missing: %+v", microphones)
	}
	// The device in use stays listed even when unplugged.
	graphs[0].DefaultSource = "internal-in"
	_, microphones = deviceLists(graphs[0])
	if len(microphones) != 2 {
		t.Fatalf("default input hidden: %+v", microphones)
	}
}

func TestEachAudioPortUsesItsOwnAvailability(t *testing.T) {
	const fixture = `[
 {"id":50,"type":"PipeWire:Interface:Device","info":{"props":{},"params":{"EnumRoute":[
 {"direction":"Output","available":"no","devices":[0]},
 {"direction":"Output","available":"unknown","devices":[3]},
 {"direction":"Input","available":"no","devices":[4]},
 {"direction":"Input","available":"unknown","devices":[5]}]}}},
 {"id":10,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":101,"node.name":"hdmi","device.id":50,"card.profile.device":0}}},
 {"id":11,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":102,"node.name":"speaker","device.id":50,"card.profile.device":3}}},
 {"id":20,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","object.serial":201,"node.name":"external-mic","device.id":50,"card.profile.device":4}}},
 {"id":21,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","object.serial":202,"node.name":"internal-mic","device.id":50,"card.profile.device":5}}}
 ]
 [{"id":50,"type":"PipeWire:Interface:Device","info":{"props":{},"params":{"EnumRoute":[
 {"direction":"Output","available":"yes","devices":[0]},
 {"direction":"Output","available":"unknown","devices":[3]},
 {"direction":"Input","available":"yes","devices":[4]},
 {"direction":"Input","available":"unknown","devices":[5]}]}}}]`
	var graphs []topology
	if err := watchGraph(strings.NewReader(fixture), func(graph topology) { graphs = append(graphs, graph) }); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	speakers, mics := deviceLists(graphs[0])
	if len(speakers) != 1 || speakers[0].ID != "102" || len(mics) != 1 || mics[0].ID != "202" {
		t.Fatalf("unavailable ports retained: %v %v", speakers, mics)
	}
	speakers, mics = deviceLists(graphs[1])
	if len(speakers) != 2 || len(mics) != 2 {
		t.Fatalf("plugged ports not restored: %v %v", speakers, mics)
	}
}

// A Bluetooth headset is listed as any other device of the computer.
func TestBluetoothDevicesAreListed(t *testing.T) {
	graph := topology{Nodes: map[uint32]pipeWireProps{
		1: {MediaClass: sinkClass, Name: "alsa_output", Description: "Haut-parleurs", Serial: "11"},
		2: {MediaClass: sinkClass, Name: "bluez_output.AA_BB_CC_DD_EE_FF.1", Description: "Casque", Serial: "12"},
		3: {MediaClass: sourceClass, Name: "bluez_input.AA_BB_CC_DD_EE_FF.0", Description: "Casque", Serial: "13"},
	}}
	if speakers, microphones := deviceLists(graph); len(speakers) != 2 || len(microphones) != 1 {
		t.Fatalf("headset not listed: %+v %+v", speakers, microphones)
	}
}

// testService is a service with known devices, without PipeWire.
func testService() *Service {
	return &Service{state: Update{Audio: Level{Volume: 62}, Microphone: Level{Volume: 75},
		Speakers:    []Device{{ID: "102", Name: "Casque USB"}, {ID: "101", Name: "Haut-parleurs intégrés", Default: true}},
		Microphones: []Device{{ID: "201", Name: "Microphone intégré", Default: true}, {ID: "202", Name: "Microphone USB"}}}}
}
