package main

import (
	"context"
	"log"
	"os"
	"time"
)

// At the shutdown of the computer, osixia-atoll-agent closes the vault of the
// person itself (ARCHITECTURE.md 11.1.2), once nothing of hers runs: the
// announce of logind comes while her session is still on, its files open
// in her space. So it waits for systemd to stop it, which it does after
// every session (Before=systemd-user-sessions.service), libvirt and the
// service of the vaults still there (After=), then cuts the islets still
// on and closes the vault. A vault suspended stays as it is, its key
// already out of the memory: unmounting it would block. Whatever fails,
// systemd unmounts it afterwards, as without osixia-atoll-agent.

// stopAfterAnnounce bounds the wait for the stop after the announce: a
// shutdown that does not come leaves osixia-atoll-agent to be started again.
const stopAfterAnnounce = 5 * time.Minute

// closeAtShutdownTime bounds the cut of the islets and the closing, within
// the time systemd gives a service to stop (90 s).
const closeAtShutdownTime = time.Minute

// closeVaultAtShutdown waits for stopped, the stop of the service, then
// closes the vault v for why, the islets cut by cut first.
func closeVaultAtShutdown(stopped <-chan os.Signal, v *vaults, why closeReason, cut func(context.Context) error) {
	select {
	case <-stopped:
	case <-time.After(stopAfterAnnounce):
		log.Fatal("shutdown announced but not done: osixia-atoll-agent starts again")
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeAtShutdownTime)
	defer cancel()
	v.State(ctx)
	if !v.open.Load() {
		return
	}
	if v.suspendedNow(ctx) {
		log.Print("shutdown: the vault suspended stays as it is")
		// Its key already out of the memory, the computer turning off: closed.
		v.marks.follow(v.person(), false, why)
		return
	}
	if err := cut(ctx); err != nil {
		log.Printf("shutdown: islets not cut: %v", err)
	}
	if err := v.closeFor(ctx, why); err != nil {
		log.Printf("shutdown: the vault not closed, systemd unmounts it: %v", err)
		return
	}
	log.Print("shutdown: the vault closed")
}
