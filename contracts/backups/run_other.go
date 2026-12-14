//go:build !linux

package backups

import "os/exec"

func keepCommandWithParent(*exec.Cmd) {}
