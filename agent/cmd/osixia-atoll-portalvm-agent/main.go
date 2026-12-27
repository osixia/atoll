// Command osixia-atoll-portalvm-agent is the init of the VM of the pages of
// captive portals (ARCHITECTURE.md 9.4), started by package vminit: Firefox
// alone, in the cage kiosk, on the read-only disk of the VM, checked by
// dm-verity (system.go). The browser of islet creation runs the same image
// in another profile (ARCHITECTURE.md 12.8).
//
// The computer gives each opening through fw_cfg (vars.go), and takes the
// snapshot every opening restores once the VM tells on its console that the
// browser runs and is calm (ready.go). The VM has no channel to
// osixia-atoll-agent, and nothing of an opening remains: what it writes is
// in its memory.
package main

import (
	"log"
	"os"

	"github.com/osixia/atoll/agent/internal/vminit"
)

func main() {
	vminit.Start("osixia-atoll-portalvm-agent: ")
	if err := mountSystem(); err != nil {
		log.Fatalf("system: %v", err)
	}
	if err := describeDevices("/sys", udevData); err != nil {
		log.Fatalf("devices: %v", err)
	}
	// The first opening chooses the profile, before the browser starts: that
	// of the snapshot, which the following ones keep.
	first := waitOpening("")
	profile := first.profile
	if err := os.WriteFile(policiesFile, policies[profile], 0o644); err != nil {
		log.Fatalf("policies: %v", err)
	}
	log.Printf("profile %s", profile)
	renew := make(chan struct{}, 1)
	go network(renew)
	// The browser opens itself the page it starts with, which it would not
	// take from another program while it starts.
	s := &session{profile: profile, page: first.startURL}
	s.start()
	go ready()
	if profile == profileCreation {
		go export()
	}
	for o := first; ; {
		log.Printf("opening %s, page %q", o.number, o.startURL)
		o = waitOpening(o.number)
		// A snapshot restored: the clock and the address are those of the
		// moment it was taken.
		followClock()
		select {
		case renew <- struct{}{}:
		default:
		}
		if o.startURL != "" {
			s.open(o.startURL)
		}
	}
}
