package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/firmware"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// overIntegrity: the seal of sealFixture and data, both opened over their
// integrity devices, as libcryptsetup maps them.
func overIntegrity(t *testing.T) diskSeal {
	s, _ := sealFixture(t, 1, "db-list")
	for _, v := range []struct{ name, dm, dif, part string }{{"root", "dm-1", "dm-0", "vda2"}, {dataVolume, "dm-3", "dm-2", "vda4"}} {
		os.RemoveAll(filepath.Join(s.sysBlock, v.dm))
		os.RemoveAll(filepath.Join(s.sysBlock, v.dif))
		os.Remove(filepath.Join(s.mapper, v.name))
		for _, d := range []string{v.dm + "/slaves/" + v.dif, v.dif + "/slaves/" + v.part, v.dif + "/dm"} {
			if err := os.MkdirAll(filepath.Join(s.sysBlock, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		os.WriteFile(filepath.Join(s.sysBlock, v.dif, "dm/name"), []byte(v.name+"_dif\n"), 0o644)
		if err := os.Symlink(filepath.Join(s.sysBlock, v.dm), filepath.Join(s.mapper, v.name)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// The locks of root are on its partition, under the integrity device too.
func TestBackingUnderIntegrity(t *testing.T) {
	s := overIntegrity(t)
	if dev, err := s.backing("root"); err != nil || dev != "/dev/vda2" {
		t.Fatal(dev, err)
	}
	if !diskAuthenticated(s) || diskEncrypted(s) != factYes {
		t.Fatal("authenticated disk not seen")
	}
	// Over a volume that is not its integrity device: nothing told.
	os.WriteFile(filepath.Join(s.sysBlock, "dm-0/dm/name"), []byte("other\n"), 0o644)
	if dev, err := s.backing("root"); err == nil {
		t.Fatal("backing over another volume", dev)
	}
	if diskAuthenticated(s) {
		t.Fatal("authenticated over another volume")
	}
	plain := withData(t, 1)
	if dev, err := plain.backing("root"); err != nil || dev != "/dev/vda2" || diskAuthenticated(plain) {
		t.Fatal(dev, err)
	}
}

// The tables of the device mapper of cryptsetup 2.8 on Linux 7.
const (
	cryptTable     = "0 2031880 crypt capi:authenc(hmac(sha256),xts(aes))-plain64 :96:logon:cryptsetup:4c6c9486-9ed9-4cbb-a990-25ed06f2f528-d0 0 252:0 0 2 integrity:32:aead sector_size:4096\n"
	integrityTable = "0 2031880 integrity 253:1 32768 32 J 7 block_size:4096 interleave_sectors:32768 buffer_sectors:128 journal_sectors:16368 journal_watermark:50 commit_time:10000 fix_padding\n"
	plainTable     = "0 2064384 crypt aes-xts-plain64 :64:logon:cryptsetup:6ef7d3c5-a555-4958-a592-08df4db868ed-d0 0 253:2 32768\n"
)

func TestCheckDisks(t *testing.T) {
	for _, c := range []struct {
		name  string
		table map[string]string
		fails bool
	}{
		{"as installed", nil, false},
		{"root without its journal", map[string]string{"root_dif": strings.Replace(integrityTable, " J 7 ", " D 4 ", 1)}, true},
		{"data without its journal", map[string]string{dataVolume + "_dif": strings.Replace(integrityTable, " J 7 ", " D 4 ", 1)}, true},
		{"data in recovery", map[string]string{dataVolume + "_dif": strings.Replace(integrityTable, " J 7 ", " R 4 ", 1)}, true},
		{"data without tags", map[string]string{dataVolume: plainTable}, true},
		{"data not encrypted", map[string]string{dataVolume: strings.Replace(cryptTable, "xts(aes)", "ecb(cipher_null)", 1)}, true},
		{"data by two tables", map[string]string{dataVolume: cryptTable + cryptTable}, true},
		{"nothing told", map[string]string{"root": ""}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := overIntegrity(t)
			s.run = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
				if name != "dmsetup" || len(args) != 2 || args[0] != "table" {
					return nil, errors.New("not expected")
				}
				if table, ok := c.table[args[1]]; ok {
					return []byte(table), nil
				}
				if strings.HasSuffix(args[1], "_dif") {
					return []byte(integrityTable), nil
				}
				return []byte(cryptTable), nil
			}
			if err := checkDisks(context.Background(), s); (err != nil) != c.fails {
				t.Fatal(err)
			}
		})
	}
	// A volume put in place without integrity: refused by the kernel's
	// links alone.
	if err := checkDisks(context.Background(), withData(t, 1)); err == nil {
		t.Fatal("volumes without integrity accepted")
	}
}

func TestDiskState(t *testing.T) {
	asked, changes := false, 0
	of := func(iso bool, s diskSeal) *diskState {
		return newDiskState(iso, s, func() bool { return asked }, func() { changes++ })
	}
	d := of(true, withData(t, 1))
	if d.shown() != firmware.Absent || d.watch() != nil {
		t.Fatal("neither asked nor there", d.shown())
	}
	call := withDisk(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{Firmware: &agentv1.FirmwareProtections{}}
	}, d)
	// A file taken after the installation asks for it: said, never
	// believed in place.
	asked = true
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE})
	if r.Firmware.AuthenticatedDisk != agentv1.FirmwareProtection_FIRMWARE_PROTECTION_OFF || changes != 1 || len(r.Diagnostics) != 0 {
		t.Fatal(r, changes)
	}
	// In an added session, nothing is asked of the disk.
	if d := of(false, withData(t, 1)); d.shown() != firmware.Absent {
		t.Fatal("added session", d.shown())
	}
	d, changes = of(true, overIntegrity(t)), 0
	if d.shown() != firmware.On || d.watch() == nil {
		t.Fatal("authenticated", d.shown())
	}
	d.watch()()
	d.watch()()
	if changes != 1 {
		t.Fatal("a sector refused told", changes)
	}
	call = withDisk(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, d)
	r = call(context.Background(), &agentv1.Request{})
	if len(r.Diagnostics) != 1 || r.Diagnostics[0].Id != "disk" || r.Diagnostics[0].State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
		t.Fatal(r)
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS}); len(r.Diagnostics) != 0 {
		t.Fatal("among the fixed components", r)
	}
}

// The MDM reads the gap, never the protection believed in place.
func TestAuthenticatedDiskForTheMDM(t *testing.T) {
	sources, _, _ := mdmStateFixture(t)
	if s := sources.mdmState(); s.Protections.DiskAuthenticated || s.Protections.DiskAuthenticationAsked || s.DiskDamaged {
		t.Fatal(s)
	}
	yes := func() bool { return true }
	sources.authenticated = newDiskState(true, withData(t, 1), yes, func() {})
	if p := sources.mdmState().Protections; p.DiskAuthenticated || !p.DiskAuthenticationAsked || !p.DiskEncrypted {
		t.Fatal(p)
	}
	sources.authenticated = newDiskState(true, overIntegrity(t), yes, func() {})
	sources.authenticated.damage()
	if s := sources.mdmState(); !s.Protections.DiskAuthenticated || !s.Protections.DiskAuthenticationAsked || !s.DiskDamaged {
		t.Fatal(s)
	}
}

// Asked by the file the installation or an import kept, not by one that
// does not read.
func TestAuthenticatedDiskAsked(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policies"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if authenticatedDiskAsked(dir, store) {
		t.Fatal("asked without a file")
	}
	for _, asked := range []bool{true, false} {
		raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: testOrg.Authorities(), AuthenticatedDisk: asked}, testOrg.Signer, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, orgfile.Name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := authenticatedDiskAsked(dir, store); got != asked {
			t.Fatal(got)
		}
		raw[len(raw)-1] ^= 1
		os.WriteFile(filepath.Join(dir, orgfile.Name), raw, 0o600)
		if authenticatedDiskAsked(dir, store) {
			t.Fatal("asked by a changed file")
		}
	}
}
