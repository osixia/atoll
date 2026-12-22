// The sound server of an islet (PipeWire and its WirePlumber) starts under
// the AppArmor profile attached to this executable, as the TPM does
// (osixia-atoll-swtpm): a profile given by the unit, under
// NoNewPrivileges=, would be stacked with "unconfined", which can refuse
// the descriptors QEMU passes to PipeWire.
package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/apparmor"
)

// confined accepts the Atoll profile alone, in complain mode while it is
// observed (agent/deploy/apparmor/osixia-atoll-audio), never another,
// unconfined or stacked.
func confined(label string) bool {
	return label == "osixia-atoll-audio (enforce)\n" || label == "osixia-atoll-audio (complain)\n"
}

// runtime is the private directory of the islet's sound, the only one its
// server may use (agentipc.ManagedAudioRuntime).
func runtime(dir string) bool {
	id, ok := strings.CutSuffix(strings.TrimPrefix(dir, "/run/osixia-atoll/managed-islets/"), "/audio")
	return ok && agentipc.ValidIsletID(id) && dir == agentipc.ManagedAudioRuntime(id)
}

func main() {
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	// Without its profile only in an added session whose Linux has
	// AppArmor off (apparmor.Waived), never on our ISO.
	profiled := err == nil && confined(string(label)) || apparmor.Waived()
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if !profiled || os.Geteuid() == 0 || !runtime(dir) {
		fmt.Fprintln(os.Stderr, "pipewire: expected the islet account, its sound directory and the Atoll profile")
		os.Exit(1)
	}
	// AppArmor's ix rule keeps the profile across the exec, and for the
	// WirePlumber PipeWire starts.
	const binary = "/usr/bin/pipewire"
	if err := syscall.Exec(binary, append([]string{binary}, os.Args[1:]...), []string{"LC_ALL=C", "XDG_RUNTIME_DIR=" + dir}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
