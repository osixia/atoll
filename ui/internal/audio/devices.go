package audio

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/ui/internal/capture"
	"github.com/osixia/atoll/ui/internal/speaker"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/ui/internal/oscommand"
)

const sinkClass = "Audio/Sink"
const sourceClass = "Audio/Source"

type topology struct {
	Nodes                      map[uint32]pipeWireProps
	Devices                    map[uint32]routes // sound cards, by PipeWire ID
	DefaultSink, DefaultSource string
	ActiveRoutes               map[routeKey]uint32
	// Cards are the sound cards with their profiles (profiles.go).
	Cards map[uint32]card
}

type routeKey struct{ Card, Profile uint32 }

// routes summarises the jacks of a sound card, per direction.
type routes struct {
	Input, InputAvailable         bool
	Output, OutputAvailable       bool
	ByProfile                     map[uint32]routes
	InputRoute, OutputRoute       *uint32
	inputPriority, outputPriority int
}

func routesOf(list []pipeWireRoute) routes {
	r := routes{ByProfile: map[uint32]routes{}}
	for _, route := range list {
		r.add(route)
		for _, device := range route.Devices {
			profile := r.ByProfile[device]
			profile.add(route)
			r.ByProfile[device] = profile
		}
	}
	return r
}

func (r *routes) add(route pipeWireRoute) {
	available := route.Available != "no"
	switch route.Direction {
	case "Input":
		r.Input = true
		r.InputAvailable = r.InputAvailable || available
		if available && route.Index != nil && (r.InputRoute == nil || route.Priority > r.inputPriority) {
			r.InputRoute, r.inputPriority = route.Index, route.Priority
		}
	case "Output":
		r.Output = true
		r.OutputAvailable = r.OutputAvailable || available
		if available && route.Index != nil && (r.OutputRoute == nil || route.Priority > r.outputPriority) {
			r.OutputRoute, r.outputPriority = route.Index, route.Priority
		}
	}
}

// Only a route belonging to this node's profile device may be activated.
func nodeRoute(graph topology, props pipeWireProps) (routeKey, *uint32) {
	card, err := strconv.ParseUint(props.DeviceID.String(), 10, 32)
	if err != nil {
		return routeKey{}, nil
	}
	profile, err := strconv.ParseUint(props.ProfileDevice.String(), 10, 32)
	if err != nil {
		return routeKey{}, nil
	}
	key := routeKey{uint32(card), uint32(profile)}
	r := graph.Devices[key.Card].ByProfile[key.Profile]
	if props.MediaClass == sinkClass {
		return key, r.OutputRoute
	}
	return key, r.InputRoute
}

// pluggedIn reports whether a sink or source can be used: a card whose jacks
// in that direction are all unplugged is not, like in the desktop settings.
// Nodes without known card routes, such as most USB devices, are usable.
func pluggedIn(graph topology, props pipeWireProps) bool {
	id, err := strconv.ParseUint(props.DeviceID.String(), 10, 32)
	if err != nil {
		return true
	}
	r, ok := graph.Devices[uint32(id)]
	if !ok {
		return true
	}
	if profile, err := strconv.ParseUint(props.ProfileDevice.String(), 10, 32); err == nil {
		if specific, found := r.ByProfile[uint32(profile)]; found {
			r = specific
		}
	}
	if props.MediaClass == sinkClass {
		return !r.Output || r.OutputAvailable
	}
	return !r.Input || r.InputAvailable
}

func validSerial(id string) bool {
	value, err := strconv.ParseUint(id, 10, 64)
	return err == nil && value > 0 && strconv.FormatUint(value, 10) == id
}

// deviceLists gives the speakers and the microphones to choose from, a
// Bluetooth speaker or headset as any other (ARCHITECTURE.md 10.4).
func deviceLists(graph topology) ([]Device, []Device) {
	speakers, microphones := []Device{}, []Device{}
	for _, props := range graph.Nodes {
		// The gates and sinks of the islets are no device of the computer.
		if strings.HasPrefix(props.Name, capture.Prefix) || strings.HasPrefix(props.Name, speaker.Prefix) {
			continue
		}
		if !validSerial(props.Serial.String()) || props.Name == "" {
			continue
		}
		label := portLabel(graph, props)
		if label == "" {
			label = props.Description
		}
		if label == "" {
			label = props.Nick
		}
		if label == "" {
			label = props.Name
		}
		runes := []rune(label)
		label = string(runes[:min(len(runes), 256)])
		device := Device{ID: props.Serial.String(), Name: label}
		device.Default = props.Name == graph.DefaultSink || props.Name == graph.DefaultSource
		// The device in use stays listed even if its jack is unplugged.
		if !device.Default && !pluggedIn(graph, props) {
			continue
		}
		switch props.MediaClass {
		case sinkClass:
			device.Default = props.Name == graph.DefaultSink
			speakers = append(speakers, device)
		case sourceClass:
			device.Default = props.Name == graph.DefaultSource
			microphones = append(microphones, device)
		}
	}
	// The ports of the other profiles of the cards, as the desktop settings
	// offer them: the speakers while the profile of the headphone jack is in
	// use, for instance.
	speakers = append(speakers, otherProfileDevices(graph, sinkClass)...)
	microphones = append(microphones, otherProfileDevices(graph, sourceClass)...)
	for _, devices := range [][]Device{speakers, microphones} {
		// A stable order: selecting a device must not reorder the list.
		sort.Slice(devices, func(i, j int) bool {
			if a, b := strings.ToLower(devices[i].Name), strings.ToLower(devices[j].Name); a != b {
				return a < b
			}
			return devices[i].ID < devices[j].ID
		})
	}
	return limitDevices(speakers), limitDevices(microphones)
}

// portLabel names the node of a sound card as otherProfileDevices names
// the ports of its other profiles: the card, then its port in use. PipeWire
// names some by their profile instead (« Stéréo analogique »): a port would
// then change names, and place in the list, when chosen. Empty when the node
// has no known port.
func portLabel(graph topology, props pipeWireProps) string {
	key, route := nodeRoute(graph, props)
	if active, ok := graph.ActiveRoutes[key]; ok {
		route = &active
	}
	c, ok := graph.Cards[key.Card]
	if route == nil || !ok || c.Description == "" {
		return ""
	}
	for _, r := range c.Routes {
		if r.Index != nil && *r.Index == *route && r.Description != "" {
			return strings.TrimSpace(c.Description + " " + r.Description)
		}
	}
	return ""
}

const maxDevices = 128

// limitDevices bounds a list, keeping the default device if it falls beyond
// the limit.
func limitDevices(devices []Device) []Device {
	if len(devices) <= maxDevices {
		return devices
	}
	kept := devices[:maxDevices]
	for _, d := range devices[maxDevices:] {
		if d.Default {
			kept[maxDevices-1] = d
		}
	}
	return kept
}

// AvailableSourceNames also includes headsets reserved for an environment;
// their owner is checked separately before a protected gate is fed.
func (s *Service) AvailableSourceNames() map[string]bool {
	s.io.Lock()
	defer s.io.Unlock()
	names := map[string]bool{}
	for _, props := range s.topology.Nodes {
		if props.MediaClass == sourceClass && !strings.HasPrefix(props.Name, capture.Prefix) && pluggedIn(s.topology, props) {
			names[props.Name] = true
		}
	}
	return names
}

// A fresh bounded dump is used only when selecting a device. Normal discovery
// and hotplug updates use the existing persistent pw-dump monitor.
func readTopology(ctx context.Context) (topology, error) {
	processCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := oscommand.Command(processCtx, "/usr/bin/pw-dump", "-N")
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return topology{}, err
	}
	if err := cmd.Start(); err != nil {
		return topology{}, err
	}
	var graph topology
	err = watchGraph(stdout, func(next topology) { graph = next })
	stdout.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		cancel()
	}
	waitErr := cmd.Wait()
	if !errors.Is(err, io.EOF) {
		return topology{}, err
	}
	if waitErr != nil {
		return topology{}, waitErr
	}
	if graph.Nodes == nil {
		graph.Nodes = map[uint32]pipeWireProps{}
	}
	return graph, nil
}

func selectDevice(ctx context.Context, graph topology, run func(context.Context, string, ...string) (string, error), class, serial string) error {
	if !validSerial(serial) || (class != sinkClass && class != sourceClass) {
		return errors.New("Périphérique audio invalide.")
	}
	for id, props := range graph.Nodes {
		if props.Serial.String() != serial || props.MediaClass != class || props.Name == "" {
			continue
		}
		// ID comes from a fresh graph, never from the web view. A stale serial
		// cannot select a different node merely because its numeric ID was reused.
		if _, route := nodeRoute(graph, props); route != nil {
			if _, err := run(ctx, "/usr/bin/wpctl", "set-route", strconv.FormatUint(uint64(id), 10), strconv.FormatUint(uint64(*route), 10)); err != nil {
				return errors.New("Impossible d’activer la prise de ce périphérique audio.")
			}
		}
		if _, err := run(ctx, "/usr/bin/wpctl", "set-default", strconv.FormatUint(uint64(id), 10)); err != nil {
			return errors.New("Impossible de sélectionner ce périphérique audio.")
		}
		return nil
	}
	return errors.New("Ce périphérique n’est plus disponible. Choisissez-en un autre.")
}

func (s *Service) SelectSpeaker(id string) error    { return s.selectDefault(sinkClass, id) }
func (s *Service) SelectMicrophone(id string) error { return s.selectDefault(sourceClass, id) }

func (s *Service) selectDefault(class, id string) error {
	// A port of another profile of a card (profiles.go), or a node.
	routeCard, routeIndex, port := parseRouteID(id)
	if !port && !validSerial(id) {
		return errors.New("Périphérique audio invalide.")
	}
	s.io.Lock()
	defer s.io.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	graph, err := readTopology(ctx)
	if err != nil {
		return errors.New("Les périphériques audio ne répondent pas pour le moment. Réessayez dans un instant.")
	}
	// Its card turns to a profile that offers it first: its node is then
	// selected as any other.
	if port {
		serial, err := switchProfile(ctx, graph, oscommand.Run, readTopology, class, routeCard, routeIndex)
		if err != nil {
			return err
		}
		if graph, err = readTopology(ctx); err != nil {
			return errors.New("Les périphériques audio ne répondent pas pour le moment. Réessayez dans un instant.")
		}
		id = serial
	}
	if err := selectDevice(ctx, graph, oscommand.Run, class, id); err != nil {
		return err
	}
	// The metadata event supplies the actual default; never optimistically mark
	// an output as selected. WirePlumber may keep the previous device, for
	// example when nothing is plugged into the chosen jack: report it.
	for attempt := 0; attempt < 5; attempt++ {
		time.Sleep(200 * time.Millisecond)
		graph, err := readTopology(ctx)
		if err != nil {
			break
		}
		if selectionApplied(graph, class, id) {
			return nil
		}
	}
	return errors.New("Ce périphérique n’a pas pu être utilisé : sa sélection ou sa prise n’a pas été activée.")
}

func selectionApplied(graph topology, class, serial string) bool {
	name := serialName(graph, class, serial)
	if name == "" || effectiveDefault(graph, class) != name {
		return false
	}
	for _, props := range graph.Nodes {
		if props.MediaClass != class || props.Serial.String() != serial {
			continue
		}
		key, route := nodeRoute(graph, props)
		if route == nil {
			return true
		}
		active, ok := graph.ActiveRoutes[key]
		return ok && active == *route
	}
	return false
}

func effectiveDefault(graph topology, class string) string {
	if class == sinkClass {
		return graph.DefaultSink
	}
	return graph.DefaultSource
}

func serialName(graph topology, class, serial string) string {
	for _, props := range graph.Nodes {
		if props.Serial.String() == serial && props.MediaClass == class {
			return props.Name
		}
	}
	return ""
}

func mergeProps(old, next pipeWireProps) pipeWireProps {
	if next.MediaClass != "" {
		old.MediaClass = next.MediaClass
	}
	if next.Name != "" {
		old.Name = next.Name
	}
	if next.Description != "" {
		old.Description = next.Description
	}
	if next.Nick != "" {
		old.Nick = next.Nick
	}
	if next.Serial != "" {
		old.Serial = next.Serial
	}
	if next.DeviceID != "" {
		old.DeviceID = next.DeviceID
	}
	if next.ProfileDevice != "" {
		old.ProfileDevice = next.ProfileDevice
	}
	return old
}

func applyMetadata(graph *topology, raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var entries []struct {
		Subject uint32          `json:"subject"`
		Key     string          `json:"key"`
		Value   json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Subject != 0 {
			continue
		}
		if entry.Key == "" {
			graph.DefaultSink, graph.DefaultSource = "", ""
			continue
		}
		if entry.Key != "default.audio.sink" && entry.Key != "default.audio.source" {
			continue
		}
		var value struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(entry.Value, &value); err != nil && strings.TrimSpace(string(entry.Value)) != "null" {
			return err
		}
		if len(value.Name) > 1024 {
			return errors.New("PipeWire default name exceeds limit")
		}
		if entry.Key == "default.audio.sink" {
			graph.DefaultSink = value.Name
		} else {
			graph.DefaultSource = value.Name
		}
	}
	return nil
}
