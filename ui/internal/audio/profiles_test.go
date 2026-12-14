package audio

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

// The card of the portable of 9 novembre 2026: its speakers in profile 2
// only, its headphone jack, unplugged, in profile 1 only, in use.
const profileFixture = `[
 {"id":51,"type":"PipeWire:Interface:Device","info":{"props":{"object.serial":51,"device.description":"Alder Lake"},"params":{
  "Profile":[{"index":1}],
  "EnumRoute":[
   {"index":2,"direction":"Output","description":"HDMI 1","available":"yes","profiles":[2,1],"devices":[2]},
   {"index":3,"direction":"Output","description":"Speaker","available":"unknown","profiles":[2],"devices":[3]},
   {"index":4,"direction":"Input","description":"Stereo Microphone","available":"no","profiles":[2],"devices":[4]},
   {"index":6,"direction":"Output","description":"Headphones","available":"no","profiles":[1],"devices":[6]}]}}},
 {"id":56,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":5600,"node.name":"hdmi1","node.description":"Alder Lake HDMI 1","device.id":51,"card.profile.device":2}}},
 {"id":40,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"},"metadata":[
  {"subject":0,"key":"default.audio.sink","value":{"name":"hdmi1"}}]}
]`

func profileTopology(t *testing.T) topology {
	t.Helper()
	var graph topology
	if err := watchGraph(strings.NewReader(profileFixture), func(next topology) { graph = next }); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	return graph
}

func TestPortsOfOtherProfilesAreOffered(t *testing.T) {
	speakers, microphones := deviceLists(profileTopology(t))
	// HDMI 1 as its node; the speakers of profile 2; not the headphone jack,
	// unplugged, nor the microphone of profile 2, unplugged.
	if len(speakers) != 2 || speakers[0].Name != "Alder Lake HDMI 1" || speakers[1].ID != "route-51-3" || speakers[1].Name != "Alder Lake Speaker" || speakers[1].Default {
		t.Fatalf("speakers %+v", speakers)
	}
	if len(microphones) != 0 {
		t.Fatalf("an unplugged input of another profile is offered: %+v", microphones)
	}
}

func TestRouteIDsAreReadStrictly(t *testing.T) {
	if serial, index, ok := parseRouteID("route-51-3"); !ok || serial != "51" || index != 3 {
		t.Fatalf("route-51-3: %q %d %t", serial, index, ok)
	}
	for _, id := range []string{"51", "route-51", "route--3", "route-0-3", "route-51-03", "route-51-3-4", "route-51-70000", "route-x-3", "route-51-"} {
		if _, _, ok := parseRouteID(id); ok {
			t.Errorf("%q accepted", id)
		}
	}
}

func TestChoosingAPortOfAnotherProfileTurnsTheCard(t *testing.T) {
	graph := profileTopology(t)
	var calls []string
	run := func(_ context.Context, path string, args ...string) (string, error) {
		calls = append(calls, path+" "+strings.Join(args, " "))
		return "", nil
	}
	// Once turned, the card has a node for its speakers.
	turned := profileTopology(t)
	turned.Nodes[103] = pipeWireProps{MediaClass: sinkClass, Serial: "10300", Name: "speaker", DeviceID: "51", ProfileDevice: "3"}
	read := func(context.Context) (topology, error) { return turned, nil }
	serial, err := switchProfile(context.Background(), graph, run, read, sinkClass, "51", 3)
	if err != nil || serial != "10300" {
		t.Fatalf("serial %q, err %v", serial, err)
	}
	if strings.Join(calls, ";") != "/usr/bin/wpctl set-profile 51 2" {
		t.Fatalf("commands %v", calls)
	}
	// A port of the profile in use, unplugged, of the other direction or
	// unknown is never switched to.
	for _, c := range []struct {
		class string
		index uint32
	}{{sinkClass, 2}, {sinkClass, 6}, {sourceClass, 3}, {sinkClass, 9}} {
		calls = nil
		if _, err := switchProfile(context.Background(), graph, run, read, c.class, "51", c.index); err == nil || len(calls) > 0 {
			t.Errorf("port %d (%s): err %v, commands %v", c.index, c.class, err, calls)
		}
	}
	if _, err := switchProfile(context.Background(), graph, run, read, sinkClass, "52", 3); err == nil {
		t.Error("another card accepted")
	}
}

// The dock of 18 novembre 2026: PipeWire names the node in use by its
// profile (« Stéréo analogique »); the list names it by its port, as the
// port of the other profile, so that choosing one moves neither.
const dockFixture = `[
 {"id":70,"type":"PipeWire:Interface:Device","info":{"props":{"object.serial":70,"device.description":"Dock"},"params":{
  "Profile":[{"index":3}],
  "Route":[{"index":2,"device":4,"direction":"Output"}],
  "EnumRoute":[
   {"index":2,"direction":"Output","description":"Haut-parleurs","available":"unknown","profiles":[3],"devices":[4]},
   {"index":3,"direction":"Output","description":"Sortie numérique (S/PDIF)","available":"unknown","profiles":[6],"devices":[9]}]}}},
 {"id":71,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Sink","object.serial":7100,"node.name":"dock","node.description":"Dock Stéréo analogique","device.id":70,"card.profile.device":4}}},
 {"id":40,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"},"metadata":[
  {"subject":0,"key":"default.audio.sink","value":{"name":"dock"}}]}
]`

func TestPortInUseNamedAsTheOthers(t *testing.T) {
	var graph topology
	if err := watchGraph(strings.NewReader(dockFixture), func(next topology) { graph = next }); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	speakers, _ := deviceLists(graph)
	if len(speakers) != 2 || speakers[0].Name != "Dock Haut-parleurs" || !speakers[0].Default || speakers[1].Name != "Dock Sortie numérique (S/PDIF)" {
		t.Fatalf("speakers %+v", speakers)
	}
}

// Choosing the microphone of the dock keeps its speakers: of the profiles
// that offer it, PipeWire first gives « input only » (19), and the duplex (1)
// keeps the speakers in use; with no port in use, its first one.
func TestChoosingAMicrophoneKeepsTheSpeakers(t *testing.T) {
	const fixture = `[
 {"id":70,"type":"PipeWire:Interface:Device","info":{"props":{"object.serial":70,"device.description":"Dock"},"params":{
  "Profile":[{"index":3}],
  "Route":[{"index":2,"device":4,"direction":"Output"}],
  "EnumRoute":[
   {"index":0,"direction":"Input","description":"Microphone","available":"unknown","profiles":[19,1,4],"devices":[0]},
   {"index":2,"direction":"Output","description":"Haut-parleurs","available":"unknown","profiles":[3,1,2],"devices":[4]}]}}}
]`
	var graph topology
	if err := watchGraph(strings.NewReader(fixture), func(next topology) { graph = next }); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	var calls []string
	run := func(_ context.Context, path string, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "", nil
	}
	turned := graph
	turned.Nodes = map[uint32]pipeWireProps{72: {MediaClass: sourceClass, Serial: "7200", Name: "mic", DeviceID: "70", ProfileDevice: "0"}}
	read := func(context.Context) (topology, error) { return turned, nil }
	if _, err := switchProfile(context.Background(), graph, run, read, sourceClass, "70", 0); err != nil {
		t.Fatal(err)
	}
	clear(graph.ActiveRoutes)
	if _, err := switchProfile(context.Background(), graph, run, read, sourceClass, "70", 0); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ";") != "set-profile 70 1;set-profile 70 19" {
		t.Fatalf("commands %v", calls)
	}
}
