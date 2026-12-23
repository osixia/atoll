package preferences

import "encoding/json"

// Portable rewrites only fields that contain local islet identifiers. Host
// screens, audio ports, resource allocations and remembered peripherals are
// chosen again on the destination computer.
func Portable(raw []byte, ids map[string]string) ([]byte, bool, error) {
	var v values
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false, err
	}
	v.EnvironmentScreens = nil
	v.EnvironmentAudio = nil
	v.EnvironmentResources = nil
	v.PrimaryScreen = ""
	v.DeviceLast = nil
	omitted := false
	v.EnvironmentBackups = portableMap(v.EnvironmentBackups, ids, &omitted)
	v.EnvironmentColors = portableMap(v.EnvironmentColors, ids, &omitted)
	v.EnvironmentIcons = portableMap(v.EnvironmentIcons, ids, &omitted)
	v.EnvironmentNetwork = portableMap(v.EnvironmentNetwork, ids, &omitted)
	v.EnvironmentMultiScreen = portableMap(v.EnvironmentMultiScreen, ids, &omitted)
	v.EnvironmentBackground = portableMap(v.EnvironmentBackground, ids, &omitted)
	v.EnvironmentVirtualization = portableMap(v.EnvironmentVirtualization, ids, &omitted)
	v.EnvironmentGraphics3D = portableMap(v.EnvironmentGraphics3D, ids, &omitted)
	v.EnvironmentSecureBoot = portableMap(v.EnvironmentSecureBoot, ids, &omitted)
	v.EnvironmentGroups = portableMap(v.EnvironmentGroups, ids, &omitted)
	var order []string
	for _, id := range v.HomeOrder.Environments {
		if next := ids[id]; next != "" {
			order = append(order, next)
		} else {
			omitted = true
		}
	}
	v.HomeOrder.Environments = order
	v.Shown = nil // Import never opens copied guest sessions automatically.
	next := ids[v.DefaultIslet]
	omitted = omitted || v.DefaultIslet != "" && next == ""
	v.DefaultIslet = next
	data, err := json.Marshal(v)
	return data, omitted, err
}
func portableMap[T any](from map[string]T, ids map[string]string, omitted *bool) map[string]T {
	out := map[string]T{}
	for id, value := range from {
		if next := ids[id]; next != "" {
			out[next] = value
		} else {
			*omitted = true
		}
	}
	return out
}
