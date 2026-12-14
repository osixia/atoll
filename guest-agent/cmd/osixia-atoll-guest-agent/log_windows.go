package main

import (
	"log"
	"os"
	"path/filepath"
)

// Without a console, its messages go to a file beside the program, started
// afresh each time so that it stays small. The vioserial driver opens its ports
// to SYSTEM and administrators only, so the program runs as SYSTEM, from a folder
// only administrators can write to: nothing there can be replaced from a session.
func init() {
	// The send command runs in the session: the log is the one of the service.
	if len(os.Args) > 1 && os.Args[1] == "send" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	f, err := os.Create(filepath.Join(filepath.Dir(exe), "osixia-atoll-guest-agent.log"))
	if err == nil {
		log.SetOutput(f)
	}
}
