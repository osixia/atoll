// The islet's TPM starts under a profile attached to this executable.
// Changing profiles after dropping privileges can stack "unconfined" on
// Ubuntu, preventing the transfer of QEMU's anonymous data socket.
package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/osixia/atoll/contracts/apparmor"
)

func confined(label string) bool {
	return label == "osixia-atoll-swtpm (enforce)\n"
}

func main() {
	// Refuse a missing, permissive or stacked profile before opening any
	// state. AppArmor's ix rule keeps this profile across the exec.
	// Without its profile only in an added session whose Linux has
	// AppArmor off (apparmor.Waived), never on our ISO.
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	profiled := err == nil && confined(string(label)) || apparmor.Waived()
	if !profiled || os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "swtpm: expected the islet account and the enforced Atoll profile")
		os.Exit(1)
	}
	const binary = "/usr/bin/swtpm"
	if err := syscall.Exec(binary, append([]string{binary}, os.Args[1:]...), []string{"LC_ALL=C"}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
