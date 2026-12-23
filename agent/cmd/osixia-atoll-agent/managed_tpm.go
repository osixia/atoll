package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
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
	"github.com/osixia/atoll/contracts/isletdomain"
)

const swtpmLauncher = "/usr/libexec/osixia-atoll/osixia-atoll-swtpm"

// withTPM gives the stopped islet id, defined before every islet had its
// TPM, the one a new islet has (ARCHITECTURE.md 11.1, 11.2.2), before
// anything reads or changes its state: its first cold start then begins
// with an empty state, which prepare-tpm makes, and its backups, copies and
// version changes carry it. raw is its inactive definition; the one libvirt
// keeps is given back.
func (d *managedIslet) withTPM(ctx context.Context, id string, raw []byte, virsh func(context.Context, []byte, ...string) ([]byte, error)) ([]byte, error) {
	definition, changed, err := isletdomain.WithManagedTPM(raw, id)
	if err != nil {
		return nil, err
	}
	if !changed {
		return raw, nil
	}
	if _, err := virsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
		return nil, err
	}
	log.Printf("managed islet %s: virtual TPM added", id)
	raw, err = virsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return nil, err
	}
	// A libvirt that dropped it would start the islet without its TPM.
	if _, changed, err := isletdomain.WithManagedTPM(raw, id); err != nil || changed {
		return nil, errors.New("libvirt did not keep the TPM of the islet")
	}
	return raw, nil
}

// Only a cold start needs a new swtpm. Its persistent state is inside the
// published vault and its socket directory lives only as long as the unit.
func (d *managedIslet) startCompanions(ctx context.Context, id, node string) (stopAll func(), resultErr error) {
	if uid := int(d.display.hypervisorUID); runtimeIsletUID(uid) {
		if err := prepareIsletIdentity(ctx, uid, node != ""); err != nil {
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
	definition, changed, err := isletdomain.WithGraphics3D(raw, node)
	if err != nil {
		return nil, err
	}
	if changed {
		if _, err := sysvm.Virsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
			return nil, err
		}
		raw, err = sysvm.Virsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
		if err != nil {
			return nil, err
		}
		if _, changed, err := isletdomain.WithGraphics3D(raw, node); err != nil || changed {
			return nil, errors.New("libvirt did not keep the graphics of the islet")
		}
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
	return startTPM(ctx, b, tpmUnit(d.uuid), agentipc.ManagedTPMSocket(id))
}

// The steps of a TPM start, moved by tests: the vault makes its state
// directory, systemd starts swtpm, and its socket is awaited so long.
var (
	prepareTPMState = func(ctx context.Context, b *vaultv1.ManagedBackup) error {
		reply, err := callVault(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP, ManagedBackup: b})
		if err != nil {
			return err
		}
		if reply.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
			return errors.New("La puce de sécurité de cet îlot est indisponible.")
		}
		return nil
	}
	launchTPM = func(cmd *exec.Cmd) ([]byte, error) { return cmd.CombinedOutput() }
	stopTPM   = func(unit string) { _ = stopUnits(unit) }
	tpmWait   = 5 * time.Second
)

// startTPM starts the swtpm of the stopped islet b as unit, under its
// identity, serving socket, with its state new when it has none, and gives
// what stops it. Any failure leaves it stopped: the islet does not start
// without its TPM.
func startTPM(ctx context.Context, b *vaultv1.ManagedBackup, unit, socket string) (func(), error) {
	b.Action = "prepare-tpm"
	if err := prepareTPMState(ctx, b); err != nil {
		return nil, err
	}
	runtime := strings.TrimPrefix(filepath.Dir(socket), "/run/")
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--service-type=exec", "--unit="+unit,
		"--uid="+strconv.FormatUint(uint64(b.Uid), 10), "--gid="+strconv.FormatUint(uint64(b.Gid), 10),
		"-p", "RuntimeDirectory="+runtime, "-p", "RuntimeDirectoryMode=0700", "-p", "UMask=0077",
		"-p", "NoNewPrivileges=yes", "-p", "PrivateDevices=yes", "-p", "ProtectHome=yes",
		"-p", "ProtectSystem=strict", "-p", "ReadWritePaths="+filepath.Dir(b.Disk), "-p", "RestrictAddressFamilies=AF_UNIX",
		// The launcher verifies the attached AppArmor profile, then execs
		// swtpm in the same process, still under the islet's account.
		swtpmLauncher, "socket", "--tpm2", "--terminate", "--ctrl", "type=unixio,path="+socket+",mode=0600",
		"--tpmstate", "dir="+b.Tpm+",mode=0600,lock")
	if out, err := launchTPM(cmd); err != nil {
		// A unit that started then failed may remain until collected.
		stopTPM(unit)
		return nil, fmt.Errorf("swtpm: %w: %.300s", err, out)
	}
	stop := func() { stopTPM(unit) }
	wait, cancel := context.WithTimeout(ctx, tpmWait)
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
			return nil, fmt.Errorf("waiting for swtpm control socket: %w", wait.Err())
		case <-tick.C:
		}
	}
}
