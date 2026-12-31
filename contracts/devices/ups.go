package devices

// The HID usage pages of a UPS (USB HID, « Usage Tables for HID Power
// Devices »).
const (
	powerDevicePage   = 0x84
	batterySystemPage = 0x85
)

// IsUPS tells whether a report descriptor declares the function of a UPS: an
// application collection of one of its pages, whatever else it declares. A
// descriptor cut short is judged on what it says before.
func IsUPS(rd []byte) bool {
	var page uint32
	usage, depth := uint32(0), 0
	for i := 0; i < len(rd); {
		prefix := rd[i]
		if prefix == 0xfe { // long item: its size, then its tag
			if i+1 >= len(rd) {
				return false
			}
			i += 3 + int(rd[i+1])
			continue
		}
		size := int(prefix & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(rd) {
			return false
		}
		var data uint32
		for k := range size {
			data |= uint32(rd[i+1+k]) << (8 * k)
		}
		i += 1 + size
		switch prefix & 0xfc {
		case 0x04: // Usage Page
			page = data & 0xffff
		case 0x08: // Usage
			usage = page<<16 | data&0xffff
			if size == 4 {
				usage = data
			}
		case 0xa0: // Collection
			if p := usage >> 16; depth == 0 && data == 0x01 && (p == powerDevicePage || p == batterySystemPage) {
				return true
			}
			depth++
			usage = 0
		case 0xc0: // End Collection
			depth = max(depth-1, 0)
			usage = 0
		}
	}
	return false
}

// WithUPS is kind, the one the functions of a USB device tell (USBKind,
// VMUSBKind), once ups tells it is a UPS (IsUPS): one that could go to an
// islet, by the policy alone included, becomes a UPS, whatever else it
// declares; one refused, or that serves the computer already, keeps its kind.
func WithUPS(kind string, ups bool) string {
	if toIslets, _ := Admitted(kind, false); ups && (toIslets || kind == KindUnknown) {
		return KindUPS
	}
	return kind
}
