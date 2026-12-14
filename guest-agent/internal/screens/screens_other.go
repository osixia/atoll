//go:build !windows

package screens

import "errors"

// A Linux guest turns on its screens from what the SPICE agent receives.
func ensureScreens(int) error { return nil }

// Extend only serves Windows.
func Extend(int) error { return errors.New("--extend-screens is only for Windows") }
