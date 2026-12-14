package audio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestUSBPriorityDefaultAndReversibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), usbPriorityFile)
	restarts := 0
	run := func(_ context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/wireplumber" {
			return "Compiled with libwireplumber 0.5.13", nil
		}
		if name != "/usr/bin/systemctl" || strings.Join(args, " ") != "--user restart wireplumber.service" {
			t.Fatalf("unexpected command: %s %v", name, args)
		}
		restarts++
		return "", nil
	}
	p := newUSBPriorityPolicy(path, run)
	if !p.Current().Available || p.Current().Enabled {
		t.Fatal(p.Current())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) || restarts != 0 {
		t.Fatal("default changed the system")
	}
	if err := p.Set(true); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	for _, value := range []string{"~alsa_output.usb.*", "~alsa_input.usb.*", "priority.session = " + strconv.Itoa(ReducedUSBPriority)} {
		if !strings.Contains(string(data), value) {
			t.Fatal("missing generic rule", value)
		}
	}
	if strings.Contains(string(data), "priority.driver") || strings.Contains(string(data), "node.disabled") {
		t.Fatal("selection rule altered device operation")
	}
	if err := p.Set(true); err != nil || restarts != 1 {
		t.Fatal("repeated change restarted audio", err, restarts)
	}
	if !newUSBPriorityPolicy(path, run).Current().Enabled {
		t.Fatal("setting was not persisted")
	}
	if err := p.Set(false); err != nil || restarts != 2 {
		t.Fatal(err, restarts)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("disable left the rule installed")
	}
}

func TestUSBPriorityRollbackAndExternalConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), usbPriorityFile)
	restarts := 0
	p := newUSBPriorityPolicy(path, func(_ context.Context, name string, _ ...string) (string, error) {
		if name == "/usr/bin/wireplumber" {
			return "wireplumber 0.5.13", nil
		}
		restarts++
		if restarts == 1 {
			return "", errors.New("restart failed")
		}
		return "", nil
	})
	if err := p.Set(true); err == nil || p.Current().Enabled || restarts != 2 {
		t.Fatal("failed restart not rolled back", err, p.Current(), restarts)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed enable left a rule behind")
	}
	if err := os.WriteFile(path, []byte("# independently edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(true); err == nil || restarts != 2 {
		t.Fatal("external configuration overwritten")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "# independently edited" {
		t.Fatal("external contents changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", path); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(true); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestUSBPriorityOldVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), usbPriorityFile)
	p := newUSBPriorityPolicy(path, func(context.Context, string, ...string) (string, error) { return "wireplumber 0.4.17", nil })
	if p.Current().Available || p.Set(true) == nil {
		t.Fatal("old configuration syntax accepted")
	}
}
