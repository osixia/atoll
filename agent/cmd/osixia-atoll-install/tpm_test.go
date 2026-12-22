package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	"github.com/osixia/atoll/agent/internal/tpmclear"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
	"github.com/osixia/atoll/agent/internal/vmtest"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

func TestInstallationTPMAvailability(t *testing.T) {
	device := filepath.Join(t.TempDir(), "absent")
	unavailable := func(string) (transport.TPMCloser, error) { return nil, os.ErrPermission }
	for _, sys := range []string{t.TempDir(), chainFixture(t, "1", 0).tpm} {
		if err := checkInstallationTPM(sys, device, unavailable); err != nil {
			t.Fatal(err)
		}
	}
	sys := chainFixture(t, "2", 0).tpm
	for _, version := range []string{"2", "invalid", ""} {
		name := filepath.Join(sys, "tpm0/tpm_version_major")
		if version == "" {
			if err := os.Remove(name); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(name, []byte(version), 0600); err != nil {
			t.Fatal(err)
		}
		checkStoppedBeforeErase(t, checkInstallationTPM(sys, device, unavailable), false)
	}
}

func checkStoppedBeforeErase(t *testing.T, err error, used bool) {
	t.Helper()
	var stop *stopError
	if !errors.As(err, &stop) || stop.Written || stop.Kind != installv1.StopKind_STOP_KIND_PROTECTION || errors.Is(err, errTPMInUse) != used {
		t.Fatalf("unexpected installer result: %v", err)
	}
}

// Only ever speak to the disposable emulator's Unix socket. Clearing it
// models the user's firmware action, not an installer operation.
func TestInstallationAfterFirmwareClear(t *testing.T) {
	sys := chainFixture(t, "2", 0).tpm
	socket := vmtest.SWTPM(t)
	chip, err := linuxudstpm.Open(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer chip.Close()
	check := func() error { return checkInstallationTPM(sys, socket, linuxudstpm.Open) }
	fresh := func() {
		t.Helper()
		if err := check(); err != nil {
			t.Fatal(err)
		}
	}
	used := func() {
		t.Helper()
		checkStoppedBeforeErase(t, check(), true)
		checkStoppedBeforeErase(t, check(), true)
		if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(chip); err != nil {
			t.Fatal(err)
		}
		fresh()
	}
	fresh()
	fresh()
	for _, index := range []uint32{tpmcounter.Index, tpmcounter.SecurityIndex} {
		_, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: tpm2.TPMHandle(index), NameAlg: tpm2.TPMAlgSHA256, Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, NT: tpm2.TPMNTCounter, NoDA: true}, DataSize: 8,
		})}).Execute(chip)
		if err != nil {
			t.Fatal(err)
		}
		used()
	}
	for _, handle := range []tpm2.TPMHandle{tpm2.TPMRHLockout, tpm2.TPMRHOwner, tpm2.TPMRHEndorsement} {
		_, err := (tpm2.HierarchyChangeAuth{AuthHandle: handle, NewAuth: tpm2.TPM2BAuth{Buffer: []byte("test")}}).Execute(chip)
		if err != nil {
			t.Fatal(err)
		}
		used()
	}
	// A TPM that refuses its clear: the first start could not clear it.
	// The firmware lifts the ban by the platform before its own clear.
	if err := tpmclear.Forbid(chip); err != nil {
		t.Fatal(err)
	}
	checkStoppedBeforeErase(t, check(), true)
	allow := []byte{0x80, 0x02, 0, 0, 0, 28, 0, 0, 0x01, 0x27, 0x40, 0, 0, 0x0c, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0, 0}
	if rsp, err := chip.Send(allow); err != nil || len(rsp) < 10 || binary.BigEndian.Uint32(rsp[6:]) != 0 {
		t.Fatalf("%x %v", rsp, err)
	}
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(chip); err != nil {
		t.Fatal(err)
	}
	fresh()
}
