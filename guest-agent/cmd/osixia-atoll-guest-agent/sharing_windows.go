package main

import (
	"github.com/osixia/atoll/guest-agent/internal/desktop"
	"github.com/osixia/atoll/guest-agent/internal/transfer"
	"log"
)

func sharingHelper(args []string) bool {
	if len(args) != 1 || args[0] != "refresh-sharing" {
		return false
	}
	if err := desktop.SharingInSession(transfer.SendAvailable()); err != nil {
		log.Printf("sharing menu: %v", err)
	}
	// And the keyboard of the computer, which the service kept.
	if err := desktop.KeyboardInSession(); err != nil {
		log.Printf("keyboard: %v", err)
	}
	return true
}
