package oscommand

import (
	"fmt"
	"os"
)

// userSessionEnv adds the session bus to the runtime directory.
func userSessionEnv() []string {
	env := userAudioEnv()
	if bus := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); bus != "" {
		env = append(env, "DBUS_SESSION_BUS_ADDRESS="+bus)
	}
	return env
}

// userWaylandEnv adds the compositor socket to the runtime directory.
func userWaylandEnv() []string {
	env := userAudioEnv()
	if display := os.Getenv("WAYLAND_DISPLAY"); display != "" {
		env = append(env, "WAYLAND_DISPLAY="+display)
	}
	return env
}

func userAudioEnv() []string {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = fmt.Sprintf("/run/user/%d", os.Geteuid())
	}
	return []string{"XDG_RUNTIME_DIR=" + runtimeDir}
}
