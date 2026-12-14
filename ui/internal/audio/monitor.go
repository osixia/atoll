package audio

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/osixia/atoll/ui/internal/oscommand"
)

func (s *Service) refresh(ctx context.Context) {
	s.io.Lock()
	defer s.io.Unlock()
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s.readAndPublish(readCtx)
}

// Run belongs to the ordinary user's Wails process. pw-dump is a
// persistent, read-only event source; wpctl handles the user-facing volume scale.
// One refresh per relevant burst also avoids feedback loops from wpctl's own
// PipeWire client objects. There is no periodic audio polling.
func (s *Service) Run(ctx context.Context, notify func(Update)) {
	s.mu.Lock()
	s.notify = notify
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.notify = nil; s.mu.Unlock() }()
	for ctx.Err() == nil {
		_ = s.monitorOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		s.io.Lock()
		s.topology = topology{}
		s.publish(Update{Error: unavailable, MicrophoneError: unavailable, DevicesError: unavailable, Speakers: []Device{}, Microphones: []Device{}})
		s.io.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (s *Service) monitorOnce(ctx context.Context) error {
	defer s.publishGraph(nil, topology{}, false)
	processCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := oscommand.Command(processCtx, "/usr/bin/pw-dump", "-m", "-N")
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { stop(); stdout.Close(); _ = cmd.Wait() }()
	changed := make(chan topology, 1)
	done := make(chan error, 1)
	go func() {
		err := watchGraph(stdout, func(graph topology) {
			select {
			case <-changed:
			default:
			}
			changed <- graph
		}, func(objects []GraphObject, graph topology) {
			s.publishGraph(objects, graph, true)
		})
		// Invalidate on the reader goroutine, before any slower UI refresh or
		// subprocess wait can delay revoking the microphone targets.
		s.publishGraph(nil, topology{}, false)
		done <- err
	}()
	defer func() { stdout.Close(); <-done }()
	// A quiet graph still needs one initial state, even before its first dump.
	s.refresh(ctx)
	var timer *time.Timer
	var tick <-chan time.Time
	var latest topology
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			// Keep the completion available to the cleanup above.
			done <- err
			return err
		case graph := <-changed:
			latest = graph
			if tick == nil {
				timer = time.NewTimer(45 * time.Millisecond)
				tick = timer.C
			}
		case <-tick:
			tick = nil
			s.io.Lock()
			s.topology = latest
			readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			s.readAndPublish(readCtx)
			cancel()
			s.io.Unlock()
		}
	}
}

type pipeWireProps struct {
	MediaClass    string      `json:"media.class"`
	MetadataName  string      `json:"metadata.name"`
	Name          string      `json:"node.name"`
	Description   string      `json:"node.description"`
	Nick          string      `json:"node.nick"`
	Serial        json.Number `json:"object.serial"`
	DeviceID      json.Number `json:"device.id"`
	ProfileDevice json.Number `json:"card.profile.device"`
	// DeviceDescription names a sound card (card).
	DeviceDescription string `json:"device.description"`
}

// pipeWireRoute is a port of a sound card, such as a jack, with its
// availability ("yes", "no" or "unknown").
type pipeWireRoute struct {
	Index     *uint32  `json:"index"`
	Device    *uint32  `json:"device"`
	Priority  int      `json:"priority"`
	Direction string   `json:"direction"`
	Available string   `json:"available"`
	Devices   []uint32 `json:"devices"`
	// Profiles offer the port; Description names it (card).
	Profiles    []uint32 `json:"profiles"`
	Description string   `json:"description"`
}

type pipeWireObject struct {
	ID       uint32          `json:"id"`
	Type     string          `json:"type"`
	Props    pipeWireProps   `json:"props"`
	Metadata json.RawMessage `json:"metadata"`
	Info     *struct {
		Props  pipeWireProps `json:"props"`
		Params *struct {
			EnumRoute []pipeWireRoute `json:"EnumRoute"`
			Route     []pipeWireRoute `json:"Route"`
			// Profile is the profile in use of a card.
			Profile []struct {
				Index *uint32 `json:"index"`
			} `json:"Profile"`
		} `json:"params"`
	} `json:"info"`
}

// pw-dump writes consecutive JSON arrays (initial graph, then partial updates).
// Only sink/source/default-metadata IDs are retained. Clients/ports are ignored.
func watchPipeWire(r io.Reader, changed func()) error {
	return watchGraph(r, func(topology) { changed() })
}

func watchGraph(r io.Reader, changed func(topology), routingChanged ...func([]GraphObject, topology)) error {
	budget := &dumpBudget{reader: r}
	decoder := json.NewDecoder(budget)
	relevant := make(map[uint32]string)
	graph := topology{Nodes: map[uint32]pipeWireProps{}, Devices: map[uint32]routes{}, ActiveRoutes: map[routeKey]uint32{}, Cards: map[uint32]card{}}
	first := true
	var routing routingGraph
	routingReady := false
	for {
		budget.remaining = 8 << 20
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		var batch []pipeWireObject
		if err := json.Unmarshal(raw, &batch); err != nil {
			return err
		}
		dirty := first
		first = false
		for _, object := range batch {
			wasRelevant := relevant[object.ID]
			node := false
			if object.Type == "PipeWire:Interface:Node" && object.Info != nil {
				props := mergeProps(graph.Nodes[object.ID], object.Info.Props)
				if props.MediaClass == sinkClass || props.MediaClass == sourceClass {
					if len(props.Name) > 1024 || len(props.Description) > 2048 || len(props.Nick) > 1024 || len(props.Serial) > 20 {
						return errors.New("PipeWire audio properties exceed limits")
					}
					node = true
					relevant[object.ID] = props.MediaClass
					graph.Nodes[object.ID] = props
				} else if wasRelevant != "" {
					delete(graph.Nodes, object.ID)
					delete(relevant, object.ID)
				}
			}
			// Card routes tell whether anything is plugged into a jack. An
			// update without params keeps the previous routes.
			if object.Type == "PipeWire:Interface:Device" && object.Info != nil && object.Info.Params != nil && object.Info.Params.EnumRoute != nil {
				if len(object.Info.Params.EnumRoute) > 256 {
					return errors.New("PipeWire device routes exceed limits")
				}
				for _, route := range object.Info.Params.EnumRoute {
					if len(route.Devices) > 256 {
						return errors.New("PipeWire route devices exceed limits")
					}
				}
				graph.Devices[object.ID] = routesOf(object.Info.Params.EnumRoute)
				relevant[object.ID] = "device"
				dirty = true
			}
			// The profile in use and the ports of a card, for the ports of its
			// other profiles; an update keeps what it does not carry.
			if object.Type == "PipeWire:Interface:Device" && object.Info != nil {
				c, known := graph.Cards[object.ID]
				props := object.Info.Props
				if len(props.Serial) > 20 || len(props.DeviceDescription) > 2048 {
					return errors.New("PipeWire card properties exceed limits")
				}
				if props.Serial != "" {
					c.Serial = props.Serial.String()
				}
				if props.DeviceDescription != "" {
					c.Description = props.DeviceDescription
				}
				if params := object.Info.Params; params != nil {
					if params.EnumRoute != nil {
						c.Routes = nil
						for _, route := range params.EnumRoute {
							if len(route.Profiles) > 256 || len(route.Description) > 2048 {
								return errors.New("PipeWire card routes exceed limits")
							}
							c.Routes = append(c.Routes, route)
						}
					}
					if len(params.Profile) > 0 && params.Profile[0].Index != nil {
						index := *params.Profile[0].Index
						c.Profile = &index
					}
				}
				if known || c.Serial != "" || c.Routes != nil || c.Profile != nil {
					graph.Cards[object.ID] = c
					relevant[object.ID] = "device"
					dirty = true
				}
			}
			if object.Type == "PipeWire:Interface:Device" && object.Info != nil && object.Info.Params != nil && object.Info.Params.Route != nil {
				if len(object.Info.Params.Route) > 256 {
					return errors.New("PipeWire active routes exceed limits")
				}
				for key := range graph.ActiveRoutes {
					if key.Card == object.ID {
						delete(graph.ActiveRoutes, key)
					}
				}
				for _, route := range object.Info.Params.Route {
					if route.Device != nil && route.Index != nil {
						graph.ActiveRoutes[routeKey{object.ID, *route.Device}] = *route.Index
					}
				}
				relevant[object.ID] = "device"
				dirty = true
			}
			metadata := object.Type == "PipeWire:Interface:Metadata" && object.Props.MetadataName == "default"
			if metadata {
				relevant[object.ID] = "metadata"
			}
			if metadata || wasRelevant == "metadata" {
				if err := applyMetadata(&graph, object.Metadata); err != nil {
					return err
				}
			}
			if wasRelevant != "" || node || metadata {
				dirty = true
			}
			// Removal records contain only an ID, with no type or info.
			if object.Type == "" && object.Info == nil && len(object.Metadata) == 0 {
				delete(relevant, object.ID)
				delete(graph.Nodes, object.ID)
				delete(graph.Devices, object.ID)
				delete(graph.Cards, object.ID)
				for key := range graph.ActiveRoutes {
					if key.Card == object.ID {
						delete(graph.ActiveRoutes, key)
					}
				}
				if wasRelevant == "metadata" {
					graph.DefaultSink, graph.DefaultSource = "", ""
				}
			}
		}
		if len(relevant) > 4096 {
			return errors.New("too many PipeWire audio objects")
		}
		if dirty {
			nodes := make(map[uint32]pipeWireProps, len(graph.Nodes))
			for id, props := range graph.Nodes {
				nodes[id] = props
			}
			devices := make(map[uint32]routes, len(graph.Devices))
			for id, r := range graph.Devices {
				devices[id] = r
			}
			active := make(map[routeKey]uint32, len(graph.ActiveRoutes))
			for key, route := range graph.ActiveRoutes {
				active[key] = route
			}
			cards := make(map[uint32]card, len(graph.Cards))
			for id, c := range graph.Cards {
				cards[id] = c
			}
			changed(topology{Nodes: nodes, Devices: devices, DefaultSink: graph.DefaultSink, DefaultSource: graph.DefaultSource, ActiveRoutes: active, Cards: cards})
		}
		if len(routingChanged) > 0 {
			routingDirty, err := routing.apply(raw)
			if err != nil {
				return err
			}
			if routingDirty || dirty || !routingReady {
				routingReady = true
				routingChanged[0](routing.snapshot(), graph)
			}
		}
	}
}

type dumpBudget struct {
	reader    io.Reader
	remaining int
}

func (r *dumpBudget) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errors.New("PipeWire event exceeds size limit")
	}
	if len(p) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.reader.Read(p)
	r.remaining -= n
	return n, err
}
