package environments

import (
	"github.com/osixia/atoll/ui/internal/capture"
	"sort"
	"strings"
)

// Pick the physical source before feeding the host-controlled gate: the
// default, else the one of highest priority, the same for every environment.
// Never record another gate or the monitor of a speaker as a microphone.
func captureTargets(objects []pwObject, available ...map[string]bool) map[string]string {
	defaultName := ""
	var devices []device
	for _, o := range objects {
		if o.Type == "PipeWire:Interface:Metadata" && o.Props["metadata.name"] == "default" {
			for _, m := range o.Metadata {
				if m.Subject == 0 && m.Key == "default.audio.source" {
					defaultName = metadataText(m.Value)
				}
			}
		}
		if o.Type != "PipeWire:Interface:Node" || o.Info.Props["media.class"] != sourceClass {
			continue
		}
		name, _ := o.Info.Props["node.name"].(string)
		if name == "" || strings.HasPrefix(name, capture.Prefix) {
			continue
		}
		if len(available) > 0 && !available[0][name] {
			continue
		}
		devices = append(devices, device{id: o.ID, name: name, priority: number(o.Info.Props["priority.session"])})
	}
	if len(devices) == 0 {
		return map[string]string{}
	}
	sort.Slice(devices, func(i, j int) bool {
		if (devices[i].name == defaultName) != (devices[j].name == defaultName) {
			return devices[i].name == defaultName
		}
		if devices[i].priority != devices[j].priority {
			return devices[i].priority > devices[j].priority
		}
		return devices[i].id < devices[j].id
	})
	targets := map[string]string{}
	for _, env := range List() {
		targets[env.ID] = devices[0].name
	}
	return targets
}
