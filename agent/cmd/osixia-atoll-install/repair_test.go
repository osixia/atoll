package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/bootchain"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

func TestRepairOf(t *testing.T) {
	d := bootchain.Digest
	sealed := bootchain.Keys{PK: d([]byte("pk")), KEK: d([]byte("kek")), DB: d([]byte("db")), DBX: d(nil)}
	srk := make([]byte, 64)
	srk[10] = 7
	h := bootchain.Header{Sealed: true, Chain: &sealed, SRK: append([]byte{0x81, 0, 0, 1}, srk...)}
	empty := bootchain.Keys{PK: d(nil), KEK: d(nil), DB: d(nil), DBX: d(nil)}
	otherDBX := empty
	otherDBX.DBX = d([]byte("revoked"))
	otherProduct := sealed
	otherProduct.DB = d([]byte("rotated"))
	otherSRK := append([]byte(nil), srk...)
	otherSRK[10] = 8
	for _, c := range []struct {
		name              string
		h                 bootchain.Header
		product, firmware bootchain.Keys
		srk               []byte
		setup, secure     bool
		want              repairKind
	}{
		{"firmware reset", h, sealed, empty, srk, true, false, repairEnroll},
		{"Secure Boot off", h, sealed, sealed, srk, false, false, repairSecureBoot},
		{"other TPM", h, sealed, empty, otherSRK, true, false, noRepair},
		{"no TPM key", h, sealed, empty, nil, true, false, noRepair},
		{"dbx changed", h, sealed, otherDBX, srk, true, false, noRepair},
		{"other product keys", h, otherProduct, empty, srk, true, false, noRepair},
		{"never sealed", bootchain.Header{Provisional: []int{1}}, sealed, empty, srk, true, false, noRepair},
		{"no chain token", bootchain.Header{Sealed: true, SRK: h.SRK}, sealed, empty, srk, true, false, noRepair},
		{"other keys, Secure Boot off", h, sealed, otherProduct, srk, false, false, noRepair},
		{"Secure Boot on", h, sealed, sealed, srk, false, true, noRepair},
	} {
		if got, why := repairOf(c.h, c.product, c.firmware, c.srk, c.setup, c.secure); got != c.want {
			t.Errorf("%s: %v (%s)", c.name, got, why)
		}
	}
}

func TestInstalledRoot(t *testing.T) {
	sys := t.TempDir()
	for _, p := range []struct{ disk, part, name string }{
		{"sda", "sda1", "ESP"}, {"vda", "vda1", "osixia-atoll-esp"}, {"vda", "vda2", rootLabel}, {"sdb", "sdb2", rootLabel},
	} {
		dir := filepath.Join(sys, p.disk, p.part)
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "uevent"), []byte("MAJOR=8\nDEVTYPE=partition\nPARTNAME="+p.name+"\n"), 0o644)
	}
	// The key of the installation is never taken.
	if got := installedRoot(sys, "sdb"); got != "/dev/vda2" {
		t.Fatal(got)
	}
	if got := installedRoot(sys, "vda"); got != "/dev/sdb2" {
		t.Fatal(got)
	}
}

func TestWindowRepair(t *testing.T) {
	w := newWindow()
	call := func(a installv1.Action) string { return w.call(context.Background(), &installv1.Request{Action: a}).Error }
	if call(installv1.Action_ACTION_REPAIR) == "" {
		t.Fatal("repair outside its phase")
	}
	w.update(func(s *installv1.State) { s.Phase, s.SecureBootOff = installv1.Phase_PHASE_REPAIR, true })
	if call(installv1.Action_ACTION_REPAIR) == "" {
		t.Fatal("repair with Secure Boot off: nothing to enroll")
	}
	if e := call(installv1.Action_ACTION_REINSTALL); e != "" || <-w.repairs {
		t.Fatal(e)
	}
	w.update(func(s *installv1.State) { s.SecureBootOff = false })
	if e := call(installv1.Action_ACTION_REPAIR); e != "" || !<-w.repairs {
		t.Fatal(e)
	}
	if e := call(installv1.Action_ACTION_POWER_OFF); e != "" {
		t.Fatal(e)
	}
}
