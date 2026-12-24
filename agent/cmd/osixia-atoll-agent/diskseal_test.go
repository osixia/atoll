package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/osixia/atoll/agent/internal/bootchain"
	"github.com/osixia/atoll/agent/internal/tpmclear"
	"github.com/osixia/atoll/agent/internal/vmtest"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// testPCRPublic is a public key of the PCR 11 policy, as the tree has it.
func testPCRPublic(t *testing.T) []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func readKey(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func flagValue(args []string, name string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

// sealFixture: firmware variables, enrollment files, one volume "root"
// over vda2, its header as the installation leaves it: the provisional
// lock in key slot 0, the key of root in key slot 1.
func sealFixture(t *testing.T, secureBoot byte, db string) (diskSeal, *fakeRoot) {
	dir := t.TempDir()
	s := diskSeal{efivars: filepath.Join(dir, "efivars"), enroll: filepath.Join(dir, "enroll"),
		mapper: filepath.Join(dir, "mapper"), sysBlock: filepath.Join(dir, "block"),
		locks: rootLocks{key: filepath.Join(dir, "keys", "osixia-atoll-root.key")}}
	for _, d := range []string{s.efivars, s.enroll, s.mapper, filepath.Join(s.sysBlock, "dm-0/slaves/vda2"), filepath.Dir(s.locks.key)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(s.locks.key, []byte("root key"), 0o400)
	os.Symlink(filepath.Join(s.sysBlock, "dm-0"), filepath.Join(s.mapper, "root"))
	setSecureBoot(s, secureBoot)
	write := func(name, guid string, v []byte) {
		os.WriteFile(filepath.Join(s.efivars, name+"-"+guid), append([]byte{0x27, 0, 0, 0}, v...), 0o644)
	}
	write("SetupMode", efiGlobal, []byte{0})
	lists := map[string]string{"PK": "pk-list", "KEK": "kek-list", "db": "db-list"}
	for name, list := range lists {
		auth := make([]byte, 16+4)
		binary.LittleEndian.PutUint32(auth[16:], 8+16+3)
		auth = append(auth, make([]byte, 8+16+3-4)...)
		os.WriteFile(filepath.Join(s.enroll, name+".auth"), append(auth, list...), 0o644)
	}
	write("PK", efiGlobal, []byte(lists["PK"]))
	write("KEK", efiGlobal, []byte(lists["KEK"]))
	write("db", efiImageDB, []byte(db))
	os.WriteFile(filepath.Join(s.enroll, pcrPublicName), testPCRPublic(t), 0o644)
	f := newFakeRoot(map[int]rootSlot{0: {provisional: true, srk: "tpm"}, 1: {file: "root key"}})
	s.run = f.run
	return s, f
}

func setSecureBoot(s diskSeal, on byte) {
	os.WriteFile(filepath.Join(s.efivars, "SecureBoot-"+efiGlobal), []byte{0x27, 0, 0, 0, on}, 0o644)
}

// testTPM is a disposable TPM (swtpm) as the first start uses it, its
// commands noted with those of the header, a power cut before any.
type testTPM struct {
	t      *testing.T
	chip   transport.TPMCloser
	f      *fakeRoot
	clears int
}

// withSWTPM gives s a disposable TPM, under whose storage key the
// installation sealed the provisional lock.
func withSWTPM(t *testing.T, s *diskSeal, f *fakeRoot) *testTPM {
	chip, err := linuxudstpm.Open(vmtest.SWTPM(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chip.Close() })
	tpm := &testTPM{t: t, chip: chip, f: f}
	f.srk = tpm.storageKey
	for n, slot := range f.slots {
		if slot.provisional {
			slot.srk = tpm.storageKey()
			f.slots[n] = slot
		}
	}
	s.tpm = tpm
	return tpm
}

// storageKey is the name of the storage key of the TPM now, which a clear
// changes.
func (t *testTPM) storageKey() string {
	r, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(t.chip)
	if err != nil {
		t.t.Errorf("storage key of the TPM: %v", err)
		return "none"
	}
	tpm2.FlushContext{FlushHandle: r.ObjectHandle}.Execute(t.chip)
	return hex.EncodeToString(r.Name.Buffer)
}

func (t *testTPM) command(name string) error {
	if t.f.cut != "" && strings.HasPrefix(name, t.f.cut) {
		return errors.New("power cut")
	}
	t.f.ran = append(t.f.ran, name)
	return nil
}

func (t *testTPM) Forbidden() (bool, error) { return tpmclear.Forbidden(t.chip) }

func (t *testTPM) LockoutHeld() (bool, error) { return tpmclear.LockoutHeld(t.chip) }

func (t *testTPM) Clear() error {
	if err := t.command("TPM2_Clear"); err != nil {
		return err
	}
	err := tpmclear.Clear(t.chip)
	if err == nil {
		t.clears++
	}
	return err
}

func (t *testTPM) Forbid() error {
	if err := t.command("TPM2_ClearControl"); err != nil {
		return err
	}
	return tpmclear.Forbid(t.chip)
}

// index is where the first command that begins with prefix ran, -1
// without.
func index(ran []string, prefix string) int {
	return slices.IndexFunc(ran, func(r string) bool { return strings.HasPrefix(r, prefix) })
}

// checkCleared: root opens at the next start by one TPM lock of the
// kind wanted, the header copied before the first start opens no more,
// the TPM cleared once and its clear forbidden.
func checkCleared(t *testing.T, tpm *testTPM, f *fakeRoot, copied map[int]rootSlot, signed bool, clears int) {
	t.Helper()
	if !f.tpmOpens(f.slots) || f.tpmOpens(copied) {
		t.Fatalf("opens: %+v", f.slots)
	}
	notes := f.typed(bootchain.ClearedToken)
	if signed && (len(f.signed()) != 1 || len(f.provisional()) != 0 || len(notes) != 0) ||
		!signed && (len(f.signed()) != 0 || len(f.provisional()) != 1 || len(notes) != 1) {
		t.Fatalf("locks: %+v %v", f.slots, f.tokens)
	}
	for _, note := range notes {
		if !strings.Contains(note, `"slot":`+string(rune('0'+f.provisional()[0]))) {
			t.Fatalf("note: %s %v", note, f.provisional())
		}
	}
	if forbidden, err := tpm.Forbidden(); err != nil || !forbidden {
		t.Fatalf("clear not forbidden: %v", err)
	}
	if tpm.clears != clears {
		t.Fatalf("%d clears", tpm.clears)
	}
}

// The first start under the product's keys: the key of root and the key
// of the PCR 11 policy checked, the TPM cleared, root bound to the signed
// UKI by the key of root, the provisional lock wiped, then the clear
// forbidden; a header copied before opens no more. The starts after never
// clear the TPM again.
func TestFirstStartUnderSecureBoot(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	tpm := withSWTPM(t, &s, f)
	copied := maps.Clone(f.slots)
	sealDisks(context.Background(), s)
	checkCleared(t, tpm, f, copied, true, 1)
	check, clear := index(f.ran, "cryptsetup open --test-passphrase --key-file="+s.locks.key), index(f.ran, "TPM2_Clear")
	lock := index(f.ran, "systemd-cryptenroll --unlock-key-file="+s.locks.key+" --tpm2-device=auto --tpm2-pcrs=7 --tpm2-public-key=")
	wipe, forbid := index(f.ran, "systemd-cryptenroll --wipe-slot=0 "), index(f.ran, "TPM2_ClearControl")
	if check < 0 || !(check < clear && clear < lock && lock < wipe && wipe < forbid) {
		t.Fatalf("%q", f.ran)
	}
	if !strings.HasSuffix(f.ran[lock], "--tpm2-public-key-pcrs=11 /dev/vda2") || len(f.typed(bootchain.Token)) != 1 {
		t.Fatalf("%q %v", f.ran, f.tokens)
	}
	for start := 0; start < 2; start++ {
		f.ran = nil
		sealDisks(context.Background(), s)
		if index(f.ran, "TPM2_") >= 0 || index(f.ran, "systemd-cryptenroll") >= 0 {
			t.Fatalf("%q", f.ran)
		}
		checkCleared(t, tpm, f, copied, true, 1)
	}
}

// Without Secure Boot active under the product's keys alone, the TPM is
// cleared all the same, a new provisional lock sealed and noted; turned
// on later, the signed lock takes its place, without a second clear.
func TestFirstStartWithoutSecureBoot(t *testing.T) {
	for _, c := range []struct {
		sb byte
		db string
	}{{0, "db-list"}, {1, "db-list+microsoft"}} {
		s, f := sealFixture(t, c.sb, c.db)
		tpm := withSWTPM(t, &s, f)
		s.mark = filepath.Join(t.TempDir(), "provisional-lock")
		copied := maps.Clone(f.slots)
		sealDisks(context.Background(), s)
		checkCleared(t, tpm, f, copied, false, 1)
		if b, err := os.ReadFile(s.mark); err != nil || len(b) != 0 {
			t.Fatalf("mark: %q %v", b, err)
		}
		note, lock := index(f.ran, "cryptsetup token import --json-file"), index(f.ran, "systemd-cryptenroll --unlock-key-file="+s.locks.key+" --tpm2-device=auto --tpm2-pcrs= --tpm2-public-key= /dev/vda2")
		if !(index(f.ran, "TPM2_Clear") < lock && lock < note && note < index(f.ran, "systemd-cryptenroll --wipe-slot=0 ")) {
			t.Fatalf("%q", f.ran)
		}
		f.ran = nil
		sealDisks(context.Background(), s)
		if index(f.ran, "TPM2_") >= 0 || index(f.ran, "systemd-cryptenroll") >= 0 {
			t.Fatalf("%q", f.ran)
		}
		checkCleared(t, tpm, f, copied, false, 1)
		// Secure Boot on under the product's keys alone.
		setSecureBoot(s, 1)
		os.WriteFile(filepath.Join(s.efivars, "db-"+efiImageDB), append([]byte{0x27, 0, 0, 0}, "db-list"...), 0o644)
		f.ran = nil
		sealDisks(context.Background(), s)
		checkCleared(t, tpm, f, copied, true, 1)
		if index(f.ran, "TPM2_Clear") >= 0 || index(f.ran, "systemd-cryptenroll --unlock-key-file") > index(f.ran, "systemd-cryptenroll --wipe-slot") {
			t.Fatalf("%q", f.ran)
		}
		if _, err := os.Stat(s.mark); !os.IsNotExist(err) {
			t.Fatalf("mark kept: %v", err)
		}
	}
}

// A power cut before each step: the next start ends the work, the TPM
// cleared again only while neither the signed lock nor the note is
// there; between the clear and the new lock, root is lost (the accepted
// risk). osixia-atoll-agent stopped there instead, root still open, does
// the clear and the lock again.
func TestFirstStartPowerCuts(t *testing.T) {
	for _, sb := range []byte{0, 1} {
		cuts := []string{"cryptsetup open --test-passphrase", "TPM2_Clear", "systemd-cryptenroll --unlock-key-file", "systemd-cryptenroll --wipe-slot", "TPM2_ClearControl"}
		if sb == 0 {
			cuts = append(cuts, "cryptsetup token import --token-id", "cryptsetup token import --json-file")
		}
		for _, cut := range cuts {
			for _, powerCut := range []bool{true, false} {
				s, f := sealFixture(t, sb, "db-list")
				tpm := withSWTPM(t, &s, f)
				copied := maps.Clone(f.slots)
				f.cut = cut
				sealDisks(context.Background(), s)
				f.cut = ""
				lost := !f.tpmOpens(f.slots)
				if lost != (cut == "systemd-cryptenroll --unlock-key-file" || cut == "cryptsetup token import --token-id") {
					t.Fatalf("sb %d, %s: root lost %v: %+v", sb, cut, lost, f.slots)
				}
				if lost && powerCut {
					continue
				}
				sealDisks(context.Background(), s)
				clears := 1
				if cut == "systemd-cryptenroll --unlock-key-file" || strings.HasPrefix(cut, "cryptsetup token import") {
					clears = 2
				}
				checkCleared(t, tpm, f, copied, sb == 1, clears)
			}
		}
	}
}

// The TPM not cleared (an authorization of the lockout set since the
// installation), the key of root or the key of the PCR 11 policy not
// read: nothing changes, the provisional lock stays, and the start window
// says the failure.
func TestFirstStartRefused(t *testing.T) {
	for _, c := range []string{"lockout", "root key", "policy key"} {
		s, f := sealFixture(t, 1, "db-list")
		tpm := withSWTPM(t, &s, f)
		s.mark = filepath.Join(t.TempDir(), "provisional-lock")
		switch c {
		case "lockout":
			if _, err := (tpm2.HierarchyChangeAuth{AuthHandle: tpm2.TPMRHLockout, NewAuth: tpm2.TPM2BAuth{Buffer: []byte("set")}}).Execute(tpm.chip); err != nil {
				t.Fatal(err)
			}
		case "root key":
			os.Remove(s.locks.key)
		case "policy key":
			os.WriteFile(filepath.Join(s.enroll, pcrPublicName), []byte("not a key"), 0o644)
		}
		before := maps.Clone(f.slots)
		sealDisks(context.Background(), s)
		if !maps.Equal(f.slots, before) || tpm.clears != 0 || len(f.tokens) != 0 {
			t.Fatalf("%s: %+v %q", c, f.slots, f.ran)
		}
		if forbidden, _ := tpm.Forbidden(); forbidden {
			t.Fatalf("%s: clear forbidden", c)
		}
		call := withProvisionalLock(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true, s.mark)
		if r := call(context.Background(), &agentv1.Request{}); !r.ProvisionalLock || !r.FirstStartFailed {
			t.Fatalf("%s: %+v", c, r)
		}
	}
}

// The provisional lock left for Secure Boot is marked for the start
// window, said in the responses on our ISO; the mark goes once root is
// bound.
func TestProvisionalMark(t *testing.T) {
	s, f := sealFixture(t, 0, "db-list")
	withSWTPM(t, &s, f)
	s.mark = filepath.Join(t.TempDir(), "provisional-lock")
	sealDisks(context.Background(), s)
	call := withProvisionalLock(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true, s.mark)
	if r := call(context.Background(), &agentv1.Request{}); !r.ProvisionalLock || r.FirstStartFailed {
		t.Fatalf("%+v", r)
	}
	bound, g := sealFixture(t, 1, "db-list")
	withSWTPM(t, &bound, g)
	bound.mark = s.mark
	sealDisks(context.Background(), bound)
	if _, err := os.Stat(s.mark); !os.IsNotExist(err) {
		t.Fatalf("mark kept: %v", err)
	}
	if r := call(context.Background(), &agentv1.Request{}); r.ProvisionalLock || r.FirstStartFailed {
		t.Fatal("said once bound")
	}
}

// At a later start, root bound: the token of the keys kept as it is,
// replaced once they changed (a new dbx).
func TestSealDisksKeepsChain(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	keys, _ := bootchain.Read(s.efivars)
	old := keys
	old.DBX = bootchain.Digest([]byte("older dbx"))
	for _, c := range []struct {
		kept bootchain.Keys
		runs int
	}{{keys, 1}, {old, 3}} {
		f.slots = map[int]rootSlot{3: {key: "pub", srk: "tpm"}, 1: {file: "root key"}}
		f.tokens = map[int]string{4: string(bootchain.TokenJSON(c.kept))}
		f.ran = nil
		sealDisks(context.Background(), s)
		if len(f.ran) != c.runs || c.runs == 3 && f.ran[2] != "cryptsetup token remove --token-id 4 /dev/vda2" {
			t.Fatalf("%q", f.ran)
		}
	}
}
