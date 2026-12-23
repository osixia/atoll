// Command osixia-atoll-erase erases this computer for good, on our ISO
// (ARCHITECTURE.md 6.0, « Effacer cet ordinateur »). osixia-atoll-agent,
// which alone authorizes it, starts osixia-atoll-erase.service:
//
//   - --prepare, its start, makes the plan and keeps it in root;
//   - --arm, its stop, puts this program and the plan in /run/initramfs,
//     where systemd goes once every service is stopped and the disks are
//     unmounted; run there as /shutdown, it erases, says how it went, and
//     turns the computer off, or restarts it for the firmware to clear the
//     TPM;
//   - --resume, at a start that finds a plan, the erasing cut before its
//     end, does the same at once, before data is opened.
//
// Static: at the end, nothing of the system is left but itself.
package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/diskerase"
	"github.com/osixia/atoll/contracts/apparmor"
)

const (
	// planDir holds the plan, in the /var of root, common to its two
	// versions of the system, never on data; root alone writes there.
	planDir  = "/var/lib/osixia-atoll-erase"
	planName = "plan.json"
	// exitRoot is where systemd goes at the end (systemd-shutdown),
	// exitPlan the plan there.
	exitRoot = "/run/initramfs"
	exitPlan = "osixia-atoll-erase.json"
)

func main() {
	log.SetFlags(0)
	// Process 1, in place of systemd-shutdown.
	if os.Getpid() == 1 {
		last()
	}
	if !apparmor.OnISO() || os.Geteuid() != 0 || len(os.Args) != 2 {
		log.Fatal("only on the ISO of Osixia Atoll, by its services")
	}
	var err error
	switch os.Args[1] {
	case "--prepare":
		err = prepare(diskerase.Host, planDir)
	case "--arm":
		err = arm(planDir, exitRoot, "/proc/self/exe")
	case "--resume":
		err = resume()
	default:
		err = errors.New("unknown argument")
	}
	if err != nil {
		log.Fatal(err)
	}
}

// prepare keeps the plan in dir, on the disk before it returns: from there
// on, whatever happens, the computer is erased. Failed, no plan is left.
func prepare(host diskerase.System, dir string) error {
	p, err := host.Plan()
	if err != nil {
		return err
	}
	b, err := p.Encode()
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	path := filepath.Join(dir, planName)
	if err := writeSynced(path, b, 0o600); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	log.Printf("erase: planned, %d partitions, whole disk %v", len(p.Parts), p.Long())
	return nil
}

// arm puts the program and the plan of dir where systemd goes at the end.
func arm(dir, exit, program string) error {
	b, err := os.ReadFile(filepath.Join(dir, planName))
	if err != nil {
		return err
	}
	if _, err := diskerase.Decode(b); err != nil {
		return err
	}
	for _, d := range []string{"", "dev", "proc", "sys", "run", "oldroot"} {
		if err := os.MkdirAll(filepath.Join(exit, d), 0o755); err != nil {
			return err
		}
	}
	if err := writeSynced(filepath.Join(exit, exitPlan), b, 0o600); err != nil {
		return err
	}
	self, err := os.ReadFile(program)
	if err != nil {
		return err
	}
	// Over the program dracut leaves there, whose place it takes.
	return writeSynced(filepath.Join(exit, "shutdown"), self, 0o755)
}

// resume turns the computer off at once, straight to the last program. It
// does not return: what comes after it at the start would open data.
func resume() error {
	log.Print("erase: cut before its end, taken up")
	if err := arm(planDir, exitRoot, "/proc/self/exe"); err != nil {
		return err
	}
	if out, err := exec.Command("/usr/bin/systemctl", "--force", "--no-wall", "poweroff").CombinedOutput(); err != nil {
		return fmt.Errorf("poweroff: %w: %s", err, out)
	}
	// Not select {}, which Go takes for a deadlock.
	for {
		time.Sleep(time.Hour)
	}
}

// writeSynced puts b at path at once, whole or not at all.
func writeSynced(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Fsync(int(f.Fd()))
}
