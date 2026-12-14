// Package oscommand invokes fixed OS tools without a shell, with bounded output.
package oscommand

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
)

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 64*1024 {
		return 0, errors.New("command output exceeded limit")
	}
	return b.Buffer.Write(p)
}

func Command(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket"}
	// PipeWire needs the user's runtime directory; retain only this explicit key.
	if path == "/usr/bin/wpctl" || path == "/usr/bin/pw-dump" || path == "/usr/bin/pw-play" || path == "/usr/bin/pw-record" || path == "/usr/bin/pipewire" {
		cmd.Env = append(cmd.Env, userAudioEnv()...)
	}
	// gsettings writes through dconf on the session bus.
	if path == "/usr/bin/gsettings" || path == "/usr/bin/systemctl" {
		cmd.Env = append(cmd.Env, userSessionEnv()...)
	}
	// virsh reaches the libvirt session of the user through its runtime
	// directory, and reads its client configuration under its home.
	if path == "/usr/bin/virsh" {
		cmd.Env = append(cmd.Env, userAudioEnv()...)
		if home := os.Getenv("HOME"); home != "" {
			cmd.Env = append(cmd.Env, "HOME="+home)
		}
	}
	// The screen tools talk to the compositor of the session.
	if path == "/usr/bin/wlr-randr" || path == "/usr/bin/kanshi" || path == "/usr/bin/swayidle" || path == "/usr/bin/wlsunset" || path == "/usr/bin/wlopm" {
		cmd.Env = append(cmd.Env, userWaylandEnv()...)
	}
	return cmd
}

func Run(ctx context.Context, path string, args ...string) (string, error) {
	cmd := Command(ctx, path, args...)
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = &limitedBuffer{}
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}
