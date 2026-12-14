package main

import (
	"github.com/osixia/atoll/guest-agent/internal/desktop"
	"os"
)

func openWebURLHelper(args []string) bool {
	if len(args) == 0 || args[0] != "--open-web-url" {
		return false
	}
	if len(args) != 2 || desktop.OpenWebURLInSession([]byte(args[1])) != nil {
		os.Exit(1)
	}
	return true
}
