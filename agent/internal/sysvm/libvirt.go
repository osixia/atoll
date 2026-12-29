package sysvm

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// VirshTime is the default deadline for operations without an explicit budget.
const VirshTime = 15 * time.Second

// Virsh runs virsh on the system libvirt with args, stdin as its input.
func Virsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	out, err := RunVirsh(ctx, stdin, args...)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, fmt.Errorf("virsh %s: %w", args[0], err)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil, fmt.Errorf("virsh %s: %s", args[0], bytes.TrimSpace(exit.Stderr))
	}
	return out, err
}

// RunVirsh preserves the exit status for callers that must not expose
// stderr. Left without an answer, it has Frozen look at libvirt.
func RunVirsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	out, err := runVirsh(ctx, stdin, args...)
	if errors.Is(err, context.DeadlineExceeded) {
		noteUnanswered()
	}
	return out, err
}

func runVirsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, VirshTime)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "virsh", append([]string{"-q", "-c", "qemu:///system"}, args...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return out, nil
}

// Inactive checks the active domains, including paused ones. A failed
// query cannot establish that the domain is inactive.
func Inactive(ctx context.Context, virsh func(context.Context, []byte, ...string) ([]byte, error), name string) (bool, error) {
	out, err := virsh(ctx, nil, "list", "--name")
	if err != nil {
		return false, err
	}
	return !slices.Contains(strings.Fields(string(out)), name), nil
}

// Stop confirms that a system VM is inactive before the computer may
// take its devices. A successful destroy alone is not confirmation.
func Stop(ctx context.Context, virsh func(context.Context, []byte, ...string) ([]byte, error), name string) error {
	if name == "" {
		return errors.New("missing system VM name")
	}
	ctx, cancel := context.WithTimeout(ctx, VirshTime)
	defer cancel()
	if virsh == nil {
		virsh = Virsh
	}
	if inactive, _ := Inactive(ctx, virsh, name); inactive {
		return nil
	}
	_, stopErr := virsh(ctx, nil, "destroy", name)
	inactive, checkErr := Inactive(ctx, virsh, name)
	if inactive {
		return nil
	}
	return errors.Join(fmt.Errorf("libvirt did not confirm %s stopped", name), stopErr, checkErr)
}

// Escape escapes s for a libvirt definition.
func Escape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// ChannelPath finds, in the live definition of a VM, the socket libvirt
// placed for its virtio-serial port.
func ChannelPath(definition []byte, port string) (string, error) {
	var d struct {
		Channels []struct {
			Source struct {
				Path string `xml:"path,attr"`
			} `xml:"source"`
			Target struct {
				Name string `xml:"name,attr"`
			} `xml:"target"`
		} `xml:"devices>channel"`
	}
	if err := xml.Unmarshal(definition, &d); err != nil {
		return "", err
	}
	for _, c := range d.Channels {
		if c.Target.Name == port && c.Source.Path != "" {
			return c.Source.Path, nil
		}
	}
	return "", fmt.Errorf("no socket for port %s", port)
}
