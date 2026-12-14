package environments

import "strconv"

// What Sound and the microphone gates read of the PipeWire graph. A
// Bluetooth speaker or headset is a device of the computer as any other: the
// host does not route it to one environment (ARCHITECTURE.md 10.4).

const (
	sourceClass = "Audio/Source"
)

// device is a source of the host.
type device struct {
	id       int
	name     string
	priority int
}

// metadataText reads a value of the metadata: a string, a number, or an
// object with a name (the defaults).
func metadataText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case map[string]any:
		name, _ := t["name"].(string)
		return name
	}
	return ""
}
