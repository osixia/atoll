//go:build headless

package main

import (
	"fmt"
	"os"
)

// Built with -tags headless, for a server or a CI without a desktop: the
// commands only, no window (ARCHITECTURE.md 12.9).
func supervise() {
	fmt.Fprintln(os.Stderr, "Cet osixia-atoll-islet est construit sans fenêtre : utilisez ses commandes (osixia-atoll-islet -h).")
	os.Exit(2)
}

// windowCommand is never given: supervise starts no window.
const windowCommand = "__window"

func ui() { supervise() }
