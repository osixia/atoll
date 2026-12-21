package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestQEMUDisplay(t *testing.T) {
	helpExit := exec.Command("false").Run()
	const spice = "spice options:\n  gl=<bool (on/off)>\n"
	const device = "virtio-vga-gl options:\n  max_outputs=<uint32>\n"
	for _, tc := range []struct {
		name, spice, device string
		fail                bool
		want                string
	}{
		{"partial", "", "", false, ""},
		{"complete", spice, device, false, ""},
		{"no spice", "", device, false, "spice"},
		{"missing device with exit zero", spice, "Device 'virtio-vga-gl' not found", false, "virtio-vga-gl"},
		{"wrong device", spice, "virtio-vga options:\n  max_outputs=<uint32>", false, "virtio-vga-gl"},
		{"empty help", spice, "virtio-vga-gl options:\n", false, "virtio-vga-gl"},
		{"command failed", spice, device, true, "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := t.TempDir()
			if tc.name != "partial" {
				agent := filepath.Join(tree, "usr/libexec/osixia-atoll/osixia-atoll-agent")
				if err := os.MkdirAll(filepath.Dir(agent), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(agent, nil, 0755); err != nil {
					t.Fatal(err)
				}
			}
			output := func(_ context.Context, root string, args ...string) (string, error) {
				if root != tree || tc.name == "partial" {
					t.Fatalf("unexpected probe in %s", root)
				}
				switch strings.Join(args, " ") {
				case "qemu-system-x86_64 -spice help":
					return tc.spice, helpExit
				case "qemu-system-x86_64 -device virtio-vga-gl,help":
					if tc.fail {
						return tc.device, errors.New("failed")
					}
					return tc.device, nil
				}
				t.Fatalf("unexpected command %v", args)
				return "", nil
			}
			err := checkQEMUDisplay(context.Background(), tree, output)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLibvirtDrivers(t *testing.T) {
	for _, path := range []string{
		"usr/lib/x86_64-linux-gnu/libvirt/connection-driver/libvirt_driver_secret.so",
		"usr/lib/systemd/system/libvirtd.service.d/10-secret.conf",
	} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			tree := t.TempDir()
			if err := checkLibvirtDrivers(tree); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(tree, path)
			if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, nil, 0644); err != nil {
				t.Fatal(err)
			}
			if err := checkLibvirtDrivers(tree); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("expected rejection of %s, got %v", path, err)
			}
		})
	}
}
