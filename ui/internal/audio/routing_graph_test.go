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

	"github.com/osixia/atoll/ui/internal/oscommand"
)

const routingInitial = `[
 {"id":10,"type":"PipeWire:Interface:Client","info":{"props":{"application.process.id":100}}},
 {"id":20,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Stream/Output/Audio","client.id":10,"node.name":"guest"},"params":{"Props":[{"mute":false}]}}},
 {"id":50,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"},"metadata":[{"subject":20,"key":"target.object","value":"speaker"},{"subject":0,"key":"default.audio.source","value":{"name":"microphone"}}]}
]`

func TestRoutingGraphPartialUpdatesAndImmutableSnapshots(t *testing.T) {
	var graph routingGraph
	apply := func(raw string) {
		t.Helper()
		if _, err := graph.apply(json.RawMessage(raw)); err != nil {
			t.Fatal(err)
		}
	}
	apply(routingInitial)
	before := graph.snapshot()
	apply(`[{"id":20,"info":{"params":{"Props":[{"mute":true}]}}},{"id":50,"metadata":[{"subject":0,"key":"default.audio.source","value":{"name":"headset"}}]}]`)
	if graph.objects[20].Info.Props["client.id"] != float64(10) || !*graph.objects[20].Info.Params.Props[0].Mute {
		t.Fatal("partial update discarded identity or mute")
	}
	if m := graph.objects[50].Metadata; len(m) != 1 || metadataName(m[0].Value) != "headset" {
		t.Fatalf("default microphone not updated: %+v", m)
	}
	if *before[1].Info.Params.Props[0].Mute || metadataName(before[2].Metadata[0].Value) != "microphone" {
		t.Fatal("published snapshot mutated after an update")
	}
	apply(`[{"id":20,"info":{"props":{"node.name":"renamed"}}}]`)
	if before[1].Info.Props["node.name"] != "guest" {
		t.Fatal("published properties mutated")
	}
}

func TestRoutingGraphRemovalReuseAndMetadataClear(t *testing.T) {
	var graph routingGraph
	for _, raw := range []string{routingInitial, `[{"id":10,"info":null},{"id":20,"info":null},{"id":20,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Stream/Input/Audio"}}},{"id":50,"metadata":[{"subject":0,"key":null}]}]`} {
		if _, err := graph.apply(json.RawMessage(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := graph.objects[10]; ok {
		t.Fatal("removed client retained")
	}
	if _, ok := graph.objects[20].Info.Props["client.id"]; ok {
		t.Fatal("reused ID inherited guest identity")
	}
	if len(graph.objects[50].Metadata) != 0 {
		t.Fatal("removed metadata retained")
	}
	if _, err := graph.apply(json.RawMessage(`[{"id":20,"type":"PipeWire:Interface:Port"}]`)); err != nil {
		t.Fatal(err)
	}
	if _, ok := graph.objects[20]; ok {
		t.Fatal("changed object type retained old stream")
	}
}

func TestRoutingGraphRejectsInvalidOrOversizedState(t *testing.T) {
	for _, raw := range []string{
		`[{"id":-1,"type":"PipeWire:Interface:Node"}]`,
		`[{"id":1,"type":"PipeWire:Interface:Node","info":{"props":{"client.id":{}}}}]`,
		`[{"id":1,"type":"PipeWire:Interface:Node","info":{"props":{"node.name":"` + strings.Repeat("x", 4097) + `"}}}]`,
	} {
		var graph routingGraph
		if _, err := graph.apply(json.RawMessage(raw)); err == nil {
			t.Fatal("invalid routing state accepted")
		}
	}
	var graph routingGraph
	for i := 0; i < 4097; i++ {
		raw, _ := json.Marshal([]map[string]any{{"id": i, "type": "PipeWire:Interface:Client"}})
		_, err := graph.apply(raw)
		if i == 4096 && err == nil {
			t.Fatal("unbounded object count")
		}
		if i < 4096 && err != nil {
			t.Fatal(err)
		}
	}
}

func TestSharedGraphIncludesMicrophoneUnplugEvents(t *testing.T) {
	stream := `[
 {"id":1,"type":"PipeWire:Interface:Device","info":{"params":{"EnumRoute":[{"direction":"Input","available":"yes","devices":[0]}]}}},
 {"id":2,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","node.name":"microphone","device.id":1,"card.profile.device":0}}}
]
[{"id":1,"type":"PipeWire:Interface:Device","info":{"params":{"EnumRoute":[{"direction":"Input","available":"no","devices":[0]}]}}}]
`
	var available []bool
	err := watchGraph(strings.NewReader(stream), func(topology) {}, func(objects []GraphObject, graph topology) {
		available = append(available, sourceNames(graph)["microphone"])
	})
	if !errors.Is(err, io.EOF) || len(available) != 2 || !available[0] || available[1] {
		t.Fatalf("availability updates=%v error=%v", available, err)
	}
}

func BenchmarkSharedRoutingGraphRead(b *testing.B) {
	var graph routingGraph
	if _, err := graph.apply(json.RawMessage(routingInitial)); err != nil {
		b.Fatal(err)
	}
	service := &Service{}
	service.publishGraph(graph.snapshot(), topology{}, true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !service.RoutingGraph().Ready {
			b.Fatal("graph unavailable")
		}
	}
}

// Read-only baseline for the full dump Sound used to execute on every tick.
func BenchmarkLiveFullRoutingGraphRead(b *testing.B) {
	if os.Getenv("OSIXIA_ATOLL_TEST_LIVE") != "1" {
		b.Skip("requires the host user's PipeWire session")
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := oscommand.Run(ctx, "/usr/bin/pw-dump")
		cancel()
		if err != nil {
			b.Fatal(err)
		}
		var objects []GraphObject
		if err := json.Unmarshal([]byte(out), &objects); err != nil {
			b.Fatal(err)
		}
	}
}

func metadataName(v any) string {
	m, _ := v.(map[string]any)
	name, _ := m["name"].(string)
	return name
}

// Only what muting and the microphone gates read is kept: no links, no
// stream targets, no default speaker.
func TestRoutingGraphKeepsOnlyWhatItUses(t *testing.T) {
	var graph routingGraph
	if _, err := graph.apply(json.RawMessage(`[{"id":30,"type":"PipeWire:Interface:Link","info":{"output-node-id":20,"input-node-id":40}},{"id":50,"type":"PipeWire:Interface:Metadata","props":{"metadata.name":"default"},"metadata":[{"subject":20,"key":"target.object","value":"speaker"},{"subject":0,"key":"default.audio.sink","value":{"name":"speaker"}}]}]`)); err != nil {
		t.Fatal(err)
	}
	if _, ok := graph.objects[30]; ok || len(graph.objects[50].Metadata) != 0 {
		t.Fatalf("unused objects kept: %+v", graph.objects)
	}
}
