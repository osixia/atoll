package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

// Only a cold start needs a new swtpm. Its persistent state is inside the
// published vault and its socket directory lives only as long as the unit.
// swtpmProfile is the AppArmor profile swtpm runs under
// (agent/deploy/apparmor/osixia-atoll-swtpm), loaded by the package.
const swtpmProfile = "osixia-atoll-swtpm"

func (d *managedIslet) startCompanions(ctx context.Context, id string) (stopAll func(), resultErr error) {
	if uid := int(d.display.hypervisorUID); runtimeIsletUID(uid) {
		if err := prepareIsletIdentity(ctx, uid); err != nil {
			return nil, err
		}
	}
	// The islet is off: what still runs is left from a previous start.
	if err := d.stopCompanions(); err != nil {
		return nil, err
	}
	raw, err := sysvm.Virsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return nil, err
	}
	b, err := managedDiskDefinition(raw, id, d.uuid, d.display.hypervisorUID, diskForStart)
	if err != nil {
		return nil, err
	}
	var def struct {
		Audio struct {
			Type    string `xml:"type,attr"`
			Runtime string `xml:"runtimeDir,attr"`
		} `xml:"devices>audio"`
	}
	if err := xml.Unmarshal(raw, &def); err != nil {
		return nil, err
	}
	if def.Audio.Type == "pipewire" {
		if def.Audio.Runtime != agentipc.ManagedAudioRuntime(id) {
			return nil, errors.New("invalid private audio runtime")
		}
		if err := d.startAudio(ctx, id, b.Gid); err != nil {
			return nil, err
		}
		defer func() {
			if resultErr != nil {
				d.stopAudio()
				return
			}
			stopTPM := stopAll
			stopAll = func() {
				if stopTPM != nil {
					stopTPM()
				}
				d.stopAudio()
			}
		}()
	}
	if b.Tpm == "" || !strings.HasPrefix(b.Disk, agentipc.IsletStorage+"/") {
		return nil, nil
	}
	if b.Tpm != filepath.Join(agentipc.IsletStorage, d.owner, id, "tpm") {
		return nil, errors.New("invalid managed TPM state")
	}
	b.Action = "prepare-tpm"
	reply, err := callVault(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP, ManagedBackup: b})
	if err != nil {
		return nil, err
	}
	if reply.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		return nil, errors.New("La puce de sécurité de cet îlot est indisponible.")
	}
	unit := tpmUnit(d.uuid)
	socket := agentipc.ManagedTPMSocket(id)
	runtime := strings.TrimPrefix(filepath.Dir(socket), "/run/")
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--service-type=exec", "--unit="+unit,
		"--uid="+strconv.FormatUint(uint64(b.Uid), 10), "--gid="+strconv.FormatUint(uint64(b.Gid), 10),
		"-p", "RuntimeDirectory="+runtime, "-p", "RuntimeDirectoryMode=0700", "-p", "UMask=0077",
		"-p", "NoNewPrivileges=yes", "-p", "PrivateDevices=yes", "-p", "ProtectHome=yes",
		"-p", "ProtectSystem=strict", "-p", "ReadWritePaths="+filepath.Dir(b.Disk), "-p", "RestrictAddressFamilies=AF_UNIX",
		// The profile of Atoll, from its package, never that of the
		// distribution: without it loaded, swtpm does not start.
		"-p", "AppArmorProfile="+swtpmProfile,
		"/usr/bin/swtpm", "socket", "--tpm2", "--terminate", "--ctrl", "type=unixio,path="+socket+",mode=0600",
		"--tpmstate", "dir="+b.Tpm+",mode=0600,lock")
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("swtpm: %w: %.300s", err, out)
	}
	stop := func() { _ = stopUnits(unit) }
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		info, err := os.Lstat(socket)
		if err == nil {
			st, ok := info.Sys().(*syscall.Stat_t)
			if ok && st.Uid == b.Uid && st.Gid == b.Gid && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0600 {
				return stop, nil
			}
			stop()
			return nil, errors.New("invalid managed TPM socket")
		}
		if !errors.Is(err, os.ErrNotExist) {
			stop()
			return nil, err
		}
		select {
		case <-wait.Done():
			stop()
			return nil, wait.Err()
		case <-tick.C:
		}
	}
}
