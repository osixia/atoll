package devices

// fidoUsagePage and ctapHID are the usages of the FIDO function of a
// security key (FIDO CTAP, « USB HID »).
const (
	fidoUsagePage = 0xf1d0
	ctapHID       = 0x01
)

// IsFIDO tells whether a report descriptor declares the FIDO function
// alone: one application collection, of the usage CTAPHID of the page FIDO,
// without report numbers, as security keys do, whose reports then pass as
// they are. Anything else, a keyboard beside it, a descriptor cut short or
// a long item, is not.
func IsFIDO(rd []byte) bool {
	var page, usage uint32
	depth, applications, fido := 0, 0, false
	for i := 0; i < len(rd); {
		prefix := rd[i]
		if prefix == 0xfe {
			return false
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
			page = data
		case 0x84: // Report ID
			return false
		case 0x08: // Usage
			if depth == 0 {
				usage = data
				if size == 4 {
					page, usage = data>>16, data&0xffff
				}
			}
		case 0xa0: // Collection
			if depth == 0 {
				applications++
				fido = data == 0x01 && page == fidoUsagePage && usage == ctapHID
			}
			depth++
		case 0xc0: // End Collection
			if depth == 0 {
				return false
			}
			depth--
		}
	}
	return depth == 0 && applications == 1 && fido
}

// KindSecurityKey is a security key as the screens name it (ARCHITECTURE.md
// 10.4): never the kind of a device the rules or the policy decide with,
// which stays the one of its functions.
const KindSecurityKey = "security-key"

// ShownKind is the kind a USB device is shown as: a security key when fido
// tells its FIDO function (IsFIDO) and it has nothing beside it but what such
// keys do, a reader of smart cards, a keyboard; else kind, so that a storage,
// a camera or a network card is never shown as a mere key.
func ShownKind(kind string, fido bool) string {
	if fido && (kind == KindOther || kind == KindSmartcard || kind == KindKeyboard) {
		return KindSecurityKey
	}
	return kind
}
