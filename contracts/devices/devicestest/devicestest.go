// Package devicestest writes the USB descriptors of the devices of the
// tests.
package devicestest

import "github.com/osixia/atoll/contracts/devices"

// Descriptors are those of a device whose configurations each hold these
// functions, as the descriptors file of sysfs gives them.
func Descriptors(configurations ...[]devices.Interface) []byte {
	raw := []byte{18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 0x78, 0x56, 0, 1, 0, 0, 0, byte(len(configurations))}
	for n, interfaces := range configurations {
		total := 9 + 9*len(interfaces)
		raw = append(raw, 9, 2, byte(total), byte(total>>8), byte(len(interfaces)), byte(n+1), 0, 0x80, 50)
		for i, it := range interfaces {
			raw = append(raw, 9, 4, byte(i), 0, 0, byte(it.Class), byte(it.Subclass), byte(it.Protocol), 0)
		}
	}
	return raw
}
