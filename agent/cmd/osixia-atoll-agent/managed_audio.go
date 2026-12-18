package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	isletpw "github.com/osixia/atoll/agent/deploy/pipewire"
	"github.com/osixia/atoll/agent/internal/accounts"
	"github.com/osixia/atoll/contracts/agentipc"
)

func audioUnit(uuid string) string { return "osixia-atoll-audio-" + uuid + ".service" }
func tpmUnit(uuid string) string   { return "osixia-atoll-tpm-" + uuid + ".service" }

// stopUnits stops units, loaded or not, and confirms none still runs.
func stopUnits(units ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A unit never started makes stop fail: only what remains counts.
	_ = exec.CommandContext(ctx, "/usr/bin/systemctl", append([]string{"stop"}, units...)...).Run()
	for _, unit := range units {
		out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit).Output()
		state := strings.TrimSpace(string(out))
		if err != nil || (state != "inactive" && state != "failed") {
			return errors.New("L’arrêt d’un service de cet îlot n’a pas pu être confirmé.")
		}
	}
	return nil
}

func (d *managedIslet) stopAudio() {
	d.speaker.stop()
	if stopUnits(audioUnit(d.uuid)) == nil {
		d.companions = false
	}
}

// stopCompanions stops the audio server and the TPM emulator of an islet
// that is off, including those left by an agent that restarted meanwhile.
func (d *managedIslet) stopCompanions() error {
	d.speaker.stop()
	if err := stopUnits(audioUnit(d.uuid), tpmUnit(d.uuid)); err != nil {
		return err
	}
	d.companions = false
	return nil
}

func (d *managedIslet) startAudio(ctx context.Context, id string, gid uint32) error {
	d.speaker.stop()
	dir := agentipc.ManagedAudioRuntime(id)
	parent := filepath.Dir(dir)
	expected, err := managedIsletGroup(int(d.display.hypervisorUID))
	if err != nil || expected != gid {
		return errors.New("private islet audio group required")
	}
	if !runtimeIsletUID(int(d.display.hypervisorUID)) {
		account, err := accounts.LookupId(strconv.FormatUint(uint64(d.display.hypervisorUID), 10))
		if err != nil {
			return err
		}
		group, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
		if err != nil || group.Name != account.Username || !strings.HasPrefix(group.Name, "osixia-atoll-islet-") {
			return errors.New("private islet audio group required")
		}
	}
	for _, name := range []string{"speaker.pcm", "microphone.pcm"} {
		path := filepath.Join(parent, name)
		// Only the service may replace entries in parent. A new inode
		// disconnects stale descriptors and discards queued samples.
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := syscall.Mkfifo(path, 0600); err != nil {
			return err
		}
		// The mode first, while the agent owns the pipe: it has not
		// CAP_FOWNER to change it once given.
		if err := os.Chmod(path, 0660); err != nil {
			return err
		}
		owner := 0
		if name == "microphone.pcm" {
			owner = int(d.display.sessionUID)
		}
		if err := os.Chown(path, owner, int(gid)); err != nil {
			return err
		}
	}
	config := strings.NewReplacer("@ISLET@", id, "@RUNTIME@", parent).Replace(isletpw.Config)
	// The listener creates and validates this root-owned parent before accepting
	// requests. Write beside the guest-owned runtime, never inside it as root.
	file, err := os.CreateTemp(parent, ".audio-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(config)
	if err := errors.Join(writeErr, file.Chmod(0644), file.Close()); err != nil {
		return err
	}
	path := filepath.Join(parent, "pipewire.conf")
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--service-type=exec",
		// Not bound to the agent: a restart of the agent must not cut the
		// sound of a running islet. It stops once the islet is seen off.
		"--unit="+audioUnit(d.uuid), "--uid="+strconv.FormatUint(uint64(d.display.hypervisorUID), 10),
		"--gid="+strconv.FormatUint(uint64(gid), 10),
		"-p", "RuntimeDirectory="+strings.TrimPrefix(dir, "/run/"), "-p", "RuntimeDirectoryMode=0700",
		"-p", "UMask=0077", "-p", "PrivateDevices=yes", "-p", "ProtectHome=yes", "-p", "ProtectSystem=strict", "-p", "ReadWritePaths="+filepath.Join(parent, "speaker.pcm")+" "+filepath.Join(parent, "microphone.pcm"),
		"-p", "NoNewPrivileges=yes", "-p", "RestrictAddressFamilies=AF_UNIX", "--setenv=XDG_RUNTIME_DIR="+dir,
		"/usr/bin/pipewire", "-c", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pipewire: %w: %.300s", err, out)
	}
	d.companions = true
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		info, err := os.Lstat(filepath.Join(dir, "pipewire-0"))
		if err == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if ok && stat.Uid == d.display.hypervisorUID && stat.Gid == gid && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0600 {
				d.speaker.start()
				return nil
			}
			d.stopAudio()
			return errors.New("invalid private audio socket")
		}
		if !errors.Is(err, os.ErrNotExist) {
			d.stopAudio()
			return err
		}
		select {
		case <-wait.Done():
			d.stopAudio()
			return wait.Err()
		case <-tick.C:
		}
	}
}
