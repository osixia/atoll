package audio

import (
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/ui/internal/capture"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// GraphObject is the part of pw-dump needed for muting streams and feeding
// the microphone gates.
// Published snapshots are immutable and never contain ports or audio samples.
type GraphObject struct {
	ID       int             `json:"id"`
	Type     string          `json:"type"`
	Props    map[string]any  `json:"props"`
	Metadata []GraphMetadata `json:"metadata"`
	Info     struct {
		Props  map[string]any `json:"props"`
		Params struct {
			Props []struct {
				Mute *bool `json:"mute"`
			} `json:"Props"`
		} `json:"params"`
	} `json:"info"`
}

type GraphMetadata struct {
	Subject int    `json:"subject"`
	Key     string `json:"key"`
	Value   any    `json:"value"`
}

// GraphSnapshot belongs to the one persistent audio monitor. Consumers may
// read its slices and maps but must not mutate them. Ready becomes false on
// any loss or rejection of that monitor; stale routes must never feed a mic.
type GraphSnapshot struct {
	Objects          []GraphObject
	AvailableSources map[string]bool
	Ready            bool
}

func (s *Service) RoutingGraph() GraphSnapshot {
	s.graphMu.Lock()
	defer s.graphMu.Unlock()
	return s.graph
}

func (s *Service) publishGraph(objects []GraphObject, topology topology, ready bool) {
	s.graphMu.Lock()
	s.graph = GraphSnapshot{Objects: objects, AvailableSources: sourceNames(topology), Ready: ready}
	s.graphMu.Unlock()
	if s.GraphChanged != nil {
		s.GraphChanged()
	}
}

// Keep only bounded properties used by captureTargets.
var routingProperties = map[string]bool{
	"media.class": true, "node.name": true,
	"client.id": true, "application.process.id": true,
	"priority.session": true,
	"metadata.name":    true,
}

func mergeRoutingProperties(old, next map[string]any) (map[string]any, error) {
	props := maps.Clone(old)
	if props == nil {
		props = map[string]any{}
	}
	for key, value := range next {
		if !routingProperties[key] {
			continue
		}
		switch v := value.(type) {
		case nil:
			delete(props, key)
			continue
		case string:
			if len(v) > 4096 {
				return nil, errors.New("PipeWire routing property exceeds limit")
			}
		case float64:
		default:
			return nil, errors.New("invalid PipeWire routing property")
		}
		props[key] = value
	}
	return props, nil
}

type routingGraph struct {
	objects map[int]GraphObject
	sizes   map[int]int
	bytes   int
}

// apply merges partial updates: omitted properties survive; removal discards
// all state so a reused ID can never inherit a former client's identity.
func (g *routingGraph) apply(raw json.RawMessage) (bool, error) {
	var batch []struct {
		ID       int             `json:"id"`
		Type     string          `json:"type"`
		Props    map[string]any  `json:"props"`
		Metadata []GraphMetadata `json:"metadata"`
		Info     *struct {
			Props  map[string]any `json:"props"`
			Params *struct {
				Props []struct {
					Mute *bool `json:"mute"`
				} `json:"Props"`
			} `json:"params"`
		} `json:"info"`
	}
	if err := json.Unmarshal(raw, &batch); err != nil {
		return false, err
	}
	if g.objects == nil {
		g.objects = map[int]GraphObject{}
		g.sizes = map[int]int{}
	}
	dirty := false
	for _, next := range batch {
		if next.ID < 0 || uint64(next.ID) > 1<<32-1 {
			return false, errors.New("invalid PipeWire object ID")
		}
		old, exists := g.objects[next.ID]
		if next.Type == "" && next.Info == nil && next.Metadata == nil && next.Props == nil {
			if exists {
				delete(g.objects, next.ID)
				g.bytes -= g.sizes[next.ID]
				delete(g.sizes, next.ID)
				dirty = true
			}
			continue
		}
		kind := next.Type
		if kind == "" {
			kind = old.Type
		}
		switch kind {
		case "PipeWire:Interface:Node", "PipeWire:Interface:Client", "PipeWire:Interface:Metadata":
		default:
			if exists {
				delete(g.objects, next.ID)
				g.bytes -= g.sizes[next.ID]
				delete(g.sizes, next.ID)
				dirty = true
			}
			continue
		}
		object := old
		if next.Type != "" && next.Type != old.Type {
			object = GraphObject{}
		}
		object.ID, object.Type = next.ID, kind
		var err error
		object.Props, err = mergeRoutingProperties(object.Props, next.Props)
		if err != nil {
			return false, err
		}
		if next.Info != nil {
			object.Info.Props, err = mergeRoutingProperties(object.Info.Props, next.Info.Props)
			if err != nil {
				return false, err
			}
			if next.Info.Params != nil && next.Info.Params.Props != nil {
				if len(next.Info.Params.Props) > 256 {
					return false, errors.New("too many PipeWire stream properties")
				}
				object.Info.Params.Props = next.Info.Params.Props
			}
		}
		if next.Metadata != nil {
			object.Metadata = slices.Clone(object.Metadata)
			for _, entry := range next.Metadata {
				if entry.Key == "" {
					object.Metadata = slices.DeleteFunc(object.Metadata, func(m GraphMetadata) bool { return m.Subject == entry.Subject })
					continue
				}
				if entry.Key != "default.audio.source" {
					continue
				}
				if entry.Subject < 0 || uint64(entry.Subject) > 1<<32-1 {
					return false, errors.New("invalid PipeWire metadata subject")
				}
				if entry.Value != nil {
					value, err := json.Marshal(entry.Value)
					if err != nil || len(value) > 4096 {
						return false, errors.New("PipeWire routing metadata exceeds limit")
					}
				}
				index := slices.IndexFunc(object.Metadata, func(m GraphMetadata) bool { return m.Subject == entry.Subject && m.Key == entry.Key })
				if index >= 0 && reflect.DeepEqual(object.Metadata[index].Value, entry.Value) {
					continue
				}
				if index >= 0 {
					object.Metadata = slices.Delete(object.Metadata, index, index+1)
				}
				if entry.Value != nil {
					object.Metadata = append(object.Metadata, entry)
				}
			}
			if len(object.Metadata) > 4096 {
				return false, errors.New("too many PipeWire routing metadata entries")
			}
		}
		// Non-default metadata is unrelated to the microphone.
		if kind == "PipeWire:Interface:Metadata" && object.Props["metadata.name"] != "default" {
			if exists {
				delete(g.objects, next.ID)
				g.bytes -= g.sizes[next.ID]
				delete(g.sizes, next.ID)
				dirty = true
			}
			continue
		}
		if exists && reflect.DeepEqual(old, object) {
			continue
		}
		encoded, err := json.Marshal(object)
		if err != nil {
			return false, err
		}
		g.bytes += len(encoded) - g.sizes[next.ID]
		g.sizes[next.ID] = len(encoded)
		g.objects[next.ID] = object
		if len(g.objects) > 4096 || g.bytes > 4<<20 {
			return false, errors.New("PipeWire routing graph exceeds limit")
		}
		dirty = true
	}
	return dirty, nil
}

func (g *routingGraph) snapshot() []GraphObject {
	objects := make([]GraphObject, 0, len(g.objects))
	for _, object := range g.objects {
		objects = append(objects, object)
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].ID < objects[j].ID })
	return objects
}

func sourceNames(graph topology) map[string]bool {
	names := map[string]bool{}
	for _, props := range graph.Nodes {
		if props.MediaClass == sourceClass && !strings.HasPrefix(props.Name, capture.Prefix) && pluggedIn(graph, props) {
			names[props.Name] = true
		}
	}
	return names
}
