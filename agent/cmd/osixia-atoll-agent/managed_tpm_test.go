package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
)

const tpmTestID = "islet-00000001"

func tpmTestDomain(architecture string, transient bool) isletdomain.Domain {
	dir := agentipc.IsletStorage + "/0123456789abcdef/" + tpmTestID
	return isletdomain.Domain{
		Architecture: architecture, ID: tpmTestID, UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", UID: 64001, GID: 64001,
		PrivateDisk: true, Transient: transient, Disk: dir + "/disk.qcow2", NVRAM: dir + "/uefi-vars.fd",
		TPMSocket: agentipc.ManagedTPMSocket(tpmTestID), MemoryMiB: 1024, CPUs: 1, Screens: 1,
	}
}

// A Linux islet has its TPM as a Windows one (ARCHITECTURE.md 11.1): its
// state beside its disk, which every cold start prepares, an ephemeral one
// renewing it, and which backups, copies and version changes carry.
func TestLinuxIsletKeepsItsTPMState(t *testing.T) {
	for _, architecture := range []string{"amd64", "arm64"} {
		for _, transient := range []bool{false, true} {
			d := tpmTestDomain(architecture, transient)
			raw, err := d.Definition("linux")
			if err != nil {
				t.Fatal(err)
			}
			b, err := managedDiskDefinition([]byte(raw), d.ID, d.UUID, uint32(d.UID), diskForStart)
			if err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join(filepath.Dir(d.Disk), "tpm"); b.Tpm != want {
				t.Fatalf("%s: TPM state %q, want %q", architecture, b.Tpm, want)
			}
			if transient != (b.Action == "recover-transient") {
				t.Fatalf("%s: ephemeral %v, action %q", architecture, transient, b.Action)
			}
			if !transient {
				if c, err := managedDiskDefinition([]byte(raw), d.ID, d.UUID, uint32(d.UID), diskForChange); err != nil || c.Tpm != b.Tpm {
					t.Fatalf("%s: backups without the TPM: %v %v", architecture, c, err)
				}
			}
		}
	}
}

// legacyDefinition is the definition of a Linux islet the agent wrote before
// every islet had its TPM.
func legacyDefinition(t *testing.T, architecture string) string {
	t.Helper()
	raw, err := tpmTestDomain(architecture, false).Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	legacy := regexp.MustCompile(`(?s)<tpm .*?</tpm>`).ReplaceAllString(raw, "")
	if strings.Contains(legacy, "<tpm") {
		t.Fatal("fixture still has its TPM")
	}
	return legacy
}

// An islet defined before, open while Atoll is updated, gets its TPM once
// stopped, before anything reads its state: libvirt keeps it, then it starts
// with an empty state. One that libvirt does not keep, or refuses, does not
// start.
func TestLegacyIsletGetsItsTPMOnceStopped(t *testing.T) {
	d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", owner: "0123456789abcdef"}
	for _, architecture := range []string{"amd64", "arm64"} {
		kept := []byte(legacyDefinition(t, architecture))
		var calls []string
		virsh := func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
			calls = append(calls, args[0])
			switch args[0] {
			case "define":
				kept = slices.Clone(stdin)
				return nil, nil
			case "dumpxml":
				return kept, nil
			}
			return nil, errors.New("unexpected virsh " + args[0])
		}
		raw, err := d.withTPM(context.Background(), tpmTestID, kept, virsh)
		if err != nil || !slices.Equal(calls, []string{"define", "dumpxml"}) {
			t.Fatalf("%s: %v %v", architecture, calls, err)
		}
		b, err := managedDiskDefinition(raw, tpmTestID, d.uuid, 64001, diskForStart)
		if err != nil || b.Tpm != filepath.Join(agentipc.IsletStorage, d.owner, tpmTestID, "tpm") {
			t.Fatalf("%s: %v %v", architecture, b, err)
		}
		// Once there, the definition is left as it is.
		calls = nil
		if again, err := d.withTPM(context.Background(), tpmTestID, raw, virsh); err != nil || len(calls) != 0 || string(again) != string(raw) {
			t.Fatalf("%s: defined again: %v %v", architecture, calls, err)
		}
	}
	legacy := []byte(legacyDefinition(t, "amd64"))
	refused := func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "define" {
			return nil, errors.New("virsh define: refused")
		}
		return legacy, nil
	}
	if raw, err := d.withTPM(context.Background(), tpmTestID, legacy, refused); err == nil || raw != nil {
		t.Fatal("an islet libvirt refused its TPM is prepared")
	}
	dropped := func(_ context.Context, _ []byte, args ...string) ([]byte, error) { return legacy, nil }
	if raw, err := d.withTPM(context.Background(), tpmTestID, legacy, dropped); err == nil || raw != nil {
		t.Fatal("an islet whose TPM libvirt dropped is prepared")
	}
}

// startTPM leaves no swtpm when a step fails, for the islet not to start
// without its TPM: its state not prepared, systemd refusing it, its socket
// never there or not the islet's.
func TestStartTPMFailures(t *testing.T) {
	dir := t.TempDir()
	b := &vaultv1.ManagedBackup{
		Disk: filepath.Join(dir, "disk.qcow2"), Tpm: filepath.Join(dir, "tpm"),
		Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid()),
	}
	socket := filepath.Join(dir, "ctrl.sock")
	prepare, launch, stop, wait := prepareTPMState, launchTPM, stopTPM, tpmWait
	t.Cleanup(func() { prepareTPMState, launchTPM, stopTPM, tpmWait = prepare, launch, stop, wait })
	tpmWait = 200 * time.Millisecond
	var prepared, launched, stopped int
	var args []string
	prepareErr, launchErr := error(nil), error(nil)
	var serve func()
	prepareTPMState = func(_ context.Context, r *vaultv1.ManagedBackup) error {
		prepared++
		if r.Action != "prepare-tpm" {
			t.Errorf("action %q", r.Action)
		}
		return prepareErr
	}
	launchTPM = func(cmd *exec.Cmd) ([]byte, error) {
		launched++
		args = cmd.Args
		if launchErr == nil && serve != nil {
			serve()
		}
		return nil, launchErr
	}
	stopTPM = func(unit string) {
		if unit != "osixia-atoll-tpm-test.service" {
			t.Errorf("stopped %q", unit)
		}
		stopped++
	}
	run := func() (func(), error) {
		prepared, launched, stopped = 0, 0, 0
		_ = os.Remove(socket)
		return startTPM(context.Background(), b, "osixia-atoll-tpm-test.service", socket)
	}

	prepareErr = errors.New("La puce de sécurité de cet îlot est indisponible.")
	if s, err := run(); err == nil || s != nil || launched != 0 {
		t.Fatalf("state not prepared: %v launched %d", err, launched)
	}
	prepareErr, launchErr = nil, errors.New("exit status 1")
	if s, err := run(); err == nil || s != nil || stopped != 1 {
		t.Fatalf("systemd refused: %v stopped %d", err, stopped)
	}
	launchErr = nil
	if s, err := run(); !errors.Is(err, context.DeadlineExceeded) || s != nil || stopped != 1 {
		t.Fatalf("no socket: %v stopped %d", err, stopped)
	}
	// A file, or a socket others may join, is not the TPM of the islet.
	serve = func() { _ = os.WriteFile(socket, nil, 0600) }
	if s, err := run(); err == nil || s != nil || stopped != 1 {
		t.Fatalf("not a socket: %v stopped %d", err, stopped)
	}
	var listener net.Listener
	listen := func(mode os.FileMode) func() {
		return func() {
			l, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			listener = l
			if err := os.Chmod(socket, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	serve = listen(0666)
	if s, err := run(); err == nil || s != nil || stopped != 1 {
		t.Fatalf("open socket: %v stopped %d", err, stopped)
	}
	listener.Close()
	serve = listen(0600)
	s, err := run()
	if err != nil || s == nil || prepared != 1 || launched != 1 || stopped != 0 {
		t.Fatalf("started: %v prepared %d launched %d stopped %d", err, prepared, launched, stopped)
	}
	listener.Close()
	s()
	if stopped != 1 {
		t.Fatal("not stopped with the islet")
	}
	// The launcher under the islet's account, its state beside the disk.
	for _, want := range []string{swtpmLauncher, "--unit=osixia-atoll-tpm-test.service", "--tpmstate", "dir=" + b.Tpm + ",mode=0600,lock", "type=unixio,path=" + socket + ",mode=0600", "NoNewPrivileges=yes"} {
		if !slices.Contains(args, want) {
			t.Errorf("no %q in %v", want, args)
		}
	}
}
