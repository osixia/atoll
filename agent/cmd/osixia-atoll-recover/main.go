// osixia-atoll-recover gives the computer back its network, its USB devices
// and its Bluetooth when osixia-atoll-agent does not (ARCHITECTURE.md 13.4): run as
// root by pkexec, its polkit rule naming it alone, it takes no argument and
// reads nothing from the person. It notes first that the computer holds
// everything, stops osixia-atoll-agent, notes it again, so that
// osixia-atoll-agent takes nothing back at its start, stops the system VMs of
// Osixia Atoll, whose cards libvirt gives back to their drivers, authorizes
// the USB devices again, then starts osixia-atoll-agent again. It touches no
// other VM and no other device.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
)

const holdersFile = "/var/lib/osixia-atoll/agent/holders.json"

// The system VMs of Osixia Atoll, and nothing else.
var systemVMs = []string{"osixia-atoll-bluetooth", "osixia-atoll-usb", "osixia-atoll-network", "osixia-atoll-firewall", "osixia-atoll-vpn"}

func main() {
	if os.Geteuid() != 0 || len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "À lancer par « osixia-atoll recover ».")
		os.Exit(2)
	}
	// The ISO never hands its devices back, including when its agent is down.
	if _, err := os.Stat("/usr/lib/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-iso.conf"); !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "La récupération est réservée à une installation sur un système Linux existant.")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	err := recoverComputer(ctx, recovery{
		save:    func() error { return holders.GiveAllBack(holdersFile) },
		run:     run,
		active:  activeVMs,
		devices: restoreDevices,
	})
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Récupération incomplète.", err)
		os.Exit(1)
	}
	fmt.Println("Le réseau, l’USB et le Bluetooth sont rendus à cet ordinateur.")
}

type recovery struct {
	save    func() error
	run     func(context.Context, string, ...string) error
	active  func(context.Context) (map[string]bool, error)
	devices func(context.Context) error
}

func recoverComputer(ctx context.Context, r recovery) error {
	const systemctl = "/usr/bin/systemctl"
	const unit = "osixia-atoll-agent.service"
	// Do not change the next boot or stop a running agent if libvirt is
	// already unavailable. The actual inventory is taken after shutdown.
	if _, err := r.active(ctx); err != nil {
		return err
	}
	if err := r.save(); err != nil {
		return fmt.Errorf("Enregistrement impossible : %w", err)
	}
	fmt.Println("– Arrêt d’Osixia Atoll.")
	if err := r.run(ctx, systemctl, "stop", unit); err != nil {
		return err
	}
	// Again now that nothing writes there any more: osixia-atoll-agent, until
	// it stopped, may have kept what it had in memory over the first note.
	// Without this one, the devices are given back but the agent, which
	// could take them again, stays stopped.
	noted := r.save()
	fmt.Println("– Arrêt des protections.")
	running, err := r.active(ctx)
	if err != nil {
		return fmt.Errorf("Osixia Atoll reste arrêté. Vérification impossible : %w", err)
	}
	var failures error
	for _, vm := range systemVMs {
		if running[vm] {
			failures = errors.Join(failures, r.run(ctx, virsh, "-c", "qemu:///system", "destroy", vm))
		}
	}
	// Restarting the agent with the new settings also enables USB admission.
	// Neither path is safe while a device may still belong to a system VM.
	remaining, err := r.active(ctx)
	if err != nil {
		return errors.Join(failures, fmt.Errorf("Osixia Atoll reste arrêté. Vérification impossible : %w", err))
	}
	for _, vm := range systemVMs {
		if remaining[vm] {
			return errors.Join(failures, fmt.Errorf("Osixia Atoll reste arrêté. Arrêt non confirmé : %s", vm))
		}
	}
	fmt.Println("– Retour des périphériques à cet ordinateur.")
	err = r.devices(ctx)
	if err != nil {
		return errors.Join(failures, fmt.Errorf("Osixia Atoll reste arrêté. %w", err))
	}
	if noted != nil {
		return errors.Join(failures, fmt.Errorf("Osixia Atoll reste arrêté. Enregistrement impossible : %w", noted))
	}
	fmt.Println("– Redémarrage d’Osixia Atoll.")
	return errors.Join(failures, r.run(ctx, systemctl, "start", unit))
}

func restoreDevices(ctx context.Context) error {
	if err := usbvm.EndLendings(); err != nil {
		return err
	}
	if err := setAuthorization("/sys/module/usbcore/parameters/authorized_default"); err != nil {
		return err
	}
	// The controllers before their ports, again while some are not given
	// back: libvirt may still be returning a controller.
	links := netvm.RemoveLinks(ctx, nil)
	held := usbvm.ReleaseAll()
	failures := func() error { return errors.Join(links, held) }
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		if err := ctx.Err(); err != nil {
			return errors.Join(failures(), err)
		}
		if held != nil {
			held = usbvm.ReleaseAll()
		}
		if err := authorizeUSB("/sys/bus/usb/devices", "/sys/bus/usb/drivers_probe"); err != nil {
			return errors.Join(failures(), err)
		}
		select {
		case <-ctx.Done():
			return errors.Join(failures(), ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
	return failures()
}

const virsh = "/usr/bin/virsh"

// activeVMs are the VMs libvirt runs, by their names, which virsh does not
// translate: those not running are not stopped, rather than their error
// read.
func activeVMs(ctx context.Context) (map[string]bool, error) {
	cmd := exec.CommandContext(ctx, virsh, "-q", "-c", "qemu:///system", "list", "--name")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("virsh list : %w", err)
	}
	running := map[string]bool{}
	for _, name := range strings.Fields(string(out)) {
		running[name] = true
	}
	return running, nil
}

func run(ctx context.Context, path string, args ...string) error {
	if out, err := exec.CommandContext(ctx, path, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s : %w %s", filepath.Base(path), args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func setAuthorization(path string) error {
	if err := os.WriteFile(path, []byte("1"), 0); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(b)) != "1" {
		return fmt.Errorf("Autorisation USB non confirmée : %s", path)
	}
	return nil
}

func authorizeUSB(root, probe string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var failures error
	for _, e := range entries {
		path := filepath.Join(root, e.Name(), "authorized")
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if strings.TrimSpace(string(b)) != "0" {
			continue
		}
		if err := setAuthorization(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				failures = errors.Join(failures, err)
			}
			continue
		}
		if strings.Contains(e.Name(), ":") {
			failures = errors.Join(failures, os.WriteFile(probe, []byte(e.Name()), 0))
		}
	}
	return failures
}
