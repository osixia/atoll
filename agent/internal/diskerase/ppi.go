package diskerase

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PPIDir is where the kernel gives the Physical Presence Interface of the
// firmware (Documentation/ABI/testing/sysfs-driver-ppi; TCG PC Client
// Platform Physical Presence Interface Specification 1.30): what the system
// asks the firmware to do to the TPM at the next start.
const PPIDir = "/sys/class/tpm/tpm0/ppi"

// Of that specification. Request 5 is, for a TPM 2.0, TPM2_ClearControl(NO)
// then TPM2_Clear by the platform: it goes past what the first start of our
// ISO forbids to the system. Request 0 takes back the one before.
const (
	ppiNone  = "0"
	ppiClear = "5"

	// The answers of tcg_operations that let the system ask.
	ppiConfirmed   = "3" // someone at the computer confirms
	ppiUnconfirmed = "4"
)

// ErrNotOffered: the firmware does not let the system ask for the TPM to
// be cleared, or not in a way known here.
var ErrNotOffered = errors.New("the firmware does not offer to clear the TPM")

// Asked is a request the firmware holds, not a TPM cleared: whoever is at
// the computer may refuse it.
type Asked struct {
	// Restart: the firmware reads the request at a restart, and may lose it
	// if the computer is turned off.
	Restart bool
	// Confirm: the firmware first asks someone to confirm.
	Confirm bool
}

// AskClear asks the firmware, by the interface in dir, to clear the TPM at
// the next start. An error means that nothing was asked, or was taken back.
// To be called once the whole disk is erased: until then an erasing cut
// must be able to start again, and root opens by the TPM.
func AskClear(dir string) (Asked, error) {
	operations, err := readPPI(dir, "tcg_operations")
	if err != nil {
		return Asked{}, fmt.Errorf("%w: %w", ErrNotOffered, err)
	}
	var asked Asked
	switch status := ppiStatus(operations, ppiClear); status {
	case ppiConfirmed:
		asked.Confirm = true
	case ppiUnconfirmed:
	default:
		return Asked{}, fmt.Errorf("%w: status %q", ErrNotOffered, status)
	}
	// Before the request: one that could not be carried on is not made.
	transition, err := readPPI(dir, "transition_action")
	if err != nil {
		return Asked{}, fmt.Errorf("%w: %w", ErrNotOffered, err)
	}
	switch action, _, _ := strings.Cut(transition, ":"); action {
	case "0", "1": // none, shutdown
	case "2":
		asked.Restart = true
	default: // specific to a system, or an error
		return Asked{}, fmt.Errorf("%w: transition %q", ErrNotOffered, transition)
	}
	err = writePPI(dir, ppiClear)
	if err == nil {
		var pending string
		if pending, err = readPPI(dir, "request"); err == nil && pending != ppiClear {
			err = fmt.Errorf("request %q read back", pending)
		}
	}
	if err != nil {
		return Asked{}, errors.Join(fmt.Errorf("clear not asked: %w", err), writePPI(dir, ppiNone))
	}
	return asked, nil
}

// ppiStatus is the status of a request in tcg_operations, a line
// "<request> <status>: <description>" each; empty when it is not there, or
// there twice.
func ppiStatus(operations, request string) string {
	found := ""
	for line := range strings.Lines(operations) {
		name, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name != request {
			continue
		}
		status, _, ok := strings.Cut(rest, ":")
		if !ok || found != "" {
			return ""
		}
		found = status
	}
	return found
}

func readPPI(dir, name string) (string, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	defer f.Close()
	// A file of sysfs is a page.
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return strings.TrimSpace(string(b)), err
}

// writePPI writes a request, in one write, to a file already there.
func writePPI(dir, request string) error {
	f, err := os.OpenFile(filepath.Join(dir, "request"), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(request)
	return errors.Join(err, f.Close())
}
