package audio

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// card is a sound card as its profiles see it: the profile in use and its
// ports, each with the profiles that offer it. One card may offer its
// speakers and its headphone jack in two profiles only (UCM): the system
// may keep the one of the jack, unplugged, and the speakers then have no
// node (9 novembre 2026). The ports of the other profiles are offered too,
// as in the desktop settings, and choosing one turns the card to its
// profile (otherProfileDevices, switchProfile).
type card struct {
	Serial, Description string
	Profile             *uint32
	Routes              []pipeWireRoute
}

const routePrefix = "route-"

// routeID names the port index of the card serial in the lists: never a
// PipeWire ID, which another object may take again.
func routeID(serial string, index uint32) string {
	return routePrefix + serial + "-" + strconv.FormatUint(uint64(index), 10)
}

// parseRouteID reads a routeID strictly: from the web view, it is checked
// again against a fresh graph before use.
func parseRouteID(id string) (serial string, index uint32, ok bool) {
	rest, found := strings.CutPrefix(id, routePrefix)
	if !found {
		return "", 0, false
	}
	serial, port, found := strings.Cut(rest, "-")
	if !found || !validSerial(serial) {
		return "", 0, false
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || strconv.FormatUint(value, 10) != port {
		return "", 0, false
	}
	return serial, uint32(value), true
}

// offered tells a port of another profile than the one in use, in the
// direction of class, that may be plugged in.
func offered(c card, r pipeWireRoute, class string) bool {
	direction := "Output"
	if class == sourceClass {
		direction = "Input"
	}
	return c.Profile != nil && r.Index != nil && r.Direction == direction && r.Available != "no" &&
		len(r.Profiles) > 0 && !slices.Contains(r.Profiles, *c.Profile)
}

// otherProfileDevices lists the ports of the other profiles of the cards,
// named as their nodes would be: the card, then the port.
func otherProfileDevices(graph topology, class string) []Device {
	devices := []Device{}
	for _, c := range graph.Cards {
		if !validSerial(c.Serial) {
			continue
		}
		for _, r := range c.Routes {
			if !offered(c, r, class) {
				continue
			}
			label := []rune(strings.TrimSpace(c.Description + " " + r.Description))
			devices = append(devices, Device{ID: routeID(c.Serial, *r.Index), Name: string(label[:min(len(label), 256)])})
		}
	}
	return devices
}

// keptProfile is the profile to turn the card c to for its port r: of those
// that offer it, in the order of PipeWire, the first one it prefers, the
// first that also keeps the port in use in the other direction. Choosing the
// microphone of a dock must not take its speakers away, the sound going back
// to those of the computer: PipeWire puts « input only » first.
func keptProfile(graph topology, id uint32, c card, r pipeWireRoute) uint32 {
	for key, index := range graph.ActiveRoutes {
		if key.Card != id {
			continue
		}
		for _, other := range c.Routes {
			if other.Index == nil || *other.Index != index || other.Direction == r.Direction {
				continue
			}
			for _, profile := range r.Profiles {
				if slices.Contains(other.Profiles, profile) {
					return profile
				}
			}
		}
	}
	return r.Profiles[0]
}

// switchProfile turns the card of the port to a profile that offers it,
// then waits for the node of that port, whose serial it returns, for the
// usual selection. Only on the choice of the person, never by itself.
func switchProfile(ctx context.Context, graph topology, run func(context.Context, string, ...string) (string, error), read func(context.Context) (topology, error), class, serial string, index uint32) (string, error) {
	for id, c := range graph.Cards {
		if c.Serial != serial {
			continue
		}
		for _, r := range c.Routes {
			if r.Index == nil || *r.Index != index {
				continue
			}
			if !offered(c, r, class) {
				return "", errors.New("Ce périphérique n’est plus disponible. Choisissez-en un autre.")
			}
			// The ID of the card from the fresh graph.
			if _, err := run(ctx, "/usr/bin/wpctl", "set-profile", strconv.FormatUint(uint64(id), 10), strconv.FormatUint(uint64(keptProfile(graph, id, c, r)), 10)); err != nil {
				return "", errors.New("Impossible de passer la carte son sur ce périphérique.")
			}
			for attempt := 0; attempt < 10; attempt++ {
				select {
				case <-ctx.Done():
					return "", errors.New("Ce périphérique n’a pas pu être utilisé : la carte son n’a pas changé à temps.")
				case <-time.After(200 * time.Millisecond):
				}
				next, err := read(ctx)
				if err != nil {
					continue
				}
				for _, props := range next.Nodes {
					device, err := strconv.ParseUint(props.ProfileDevice.String(), 10, 32)
					if err == nil && props.DeviceID.String() == strconv.FormatUint(uint64(id), 10) && props.MediaClass == class &&
						slices.Contains(r.Devices, uint32(device)) && validSerial(props.Serial.String()) {
						return props.Serial.String(), nil
					}
				}
			}
			return "", errors.New("Ce périphérique n’a pas pu être utilisé : la carte son n’a pas changé à temps.")
		}
	}
	return "", errors.New("Ce périphérique n’est plus disponible. Choisissez-en un autre.")
}
