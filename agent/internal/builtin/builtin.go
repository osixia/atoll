// Package builtin tells whether the computer has a keyboard of its own, not
// on USB (ARCHITECTURE.md 2.1, « Claviers et souris retenus, et l’écran de
// connexion »): one the host reads itself, through PS/2, I2C or SPI, which
// lets the start screen go without the USB VM. Read from sysfs, which the
// kernel writes: its values are bounded, read strictly all the same.
package builtin

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The buses of a keyboard of the computer itself (linux/input.h): never
// USB, nor the virtual devices osixia-atoll-agent itself makes (uinput).
var ownBuses = map[uint64]bool{0x11: true /* i8042 */, 0x18: true /* I2C */, 0x1c: true /* SPI */}

// The keys of a keyboard one types a secret on: letters of the three rows
// (KEY_Q 16, KEY_A 30, KEY_Z 44), and Enter (28); a power button, a lid
// or a camera button has none.
var typingKeys = []int{16, 28, 30, 44}

// Root is where sysfs lists the input devices.
var Root = "/sys/class/input"

// Keyboard tells whether the computer has a keyboard of its own.
func Keyboard() bool {
	entries, err := os.ReadDir(Root)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "input") {
			continue
		}
		dir := filepath.Join(Root, e.Name())
		bus, err := strconv.ParseUint(read(filepath.Join(dir, "id", "bustype")), 16, 16)
		if err != nil || !ownBuses[bus] {
			continue
		}
		if hasKeys(read(filepath.Join(dir, "capabilities", "key"))) {
			return true
		}
	}
	return false
}

// read gives the first line of a small file of sysfs, empty when missing.
func read(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(line)
}

// hasKeys tells whether the bitmap of keys, as sysfs writes it (words in
// hexadecimal, the highest first, separated by spaces), has every typing
// key.
func hasKeys(bitmap string) bool {
	words := strings.Fields(bitmap)
	if len(words) == 0 || len(words) > 64 {
		return false
	}
	// The word size of the kernel: 64 bits where a word has more than 8
	// digits, as is the case on the computers we run on; 32 otherwise.
	size := 32
	for _, w := range words {
		if len(w) > 8 {
			size = 64
		}
	}
	for _, key := range typingKeys {
		i := len(words) - 1 - key/size
		if i < 0 {
			return false
		}
		v, err := strconv.ParseUint(words[i], 16, 64)
		if err != nil || v&(1<<(key%size)) == 0 {
			return false
		}
	}
	return true
}
