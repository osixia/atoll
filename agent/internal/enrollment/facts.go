package enrollment

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	contract "github.com/osixia/atoll/contracts/enrollment"
	"golang.org/x/sys/unix"
)

// DMIDir is where the kernel shows what the firmware says of the computer
// (DMI/SMBIOS).
const DMIDir = "/sys/class/dmi/id"

// maxDMIFile bounds what is read of one file of DMIDir: a longer text is
// refused, never cut.
const maxDMIFile = 4 << 10

// DMI is the manufacturer, the model and the serial number the firmware
// gives (sys_vendor, product_name, product_serial in dir), each as
// DMIText cleans it: empty when it cannot be read or is not a text a
// request may carry. The firmware is untrusted: these are what the
// computer says, never a proof.
func DMI(dir string) (manufacturer, model, serial string) {
	read := func(name string) string { return DMIText(readDMI(filepath.Join(dir, name))) }
	return read("sys_vendor"), read("product_name"), read("product_serial")
}

// DMIText cleans a text of the firmware: the spaces and the line break
// around it trimmed; empty when it is longer than a request carries or
// holds anything but printable UTF-8 (contract.ValidDeviceText).
func DMIText(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if !contract.ValidDeviceText(s, contract.MaxDeviceText) {
		return ""
	}
	return s
}

// readDMI reads one file of the firmware, nil when it cannot: a regular
// file, never a link followed nor anything that could block, read
// bounded.
func readDMI(path string) []byte {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxDMIFile+1))
	if err != nil || len(b) > maxDMIFile {
		return nil
	}
	return b
}
