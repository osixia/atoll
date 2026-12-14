package main

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/bootchain"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

const provisionalDump = `{"keyslots":{"0":{},"1":{}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["1"],"tpm2-pcrs":[]}}}`

const sealedDump = `{"keyslots":{"0":{},"2":{}},"tokens":{"1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7]}}}`

// sealFixture: firmware variables, enrollment files, one volume "root"
// over vda2, and the commands run.
func sealFixture(t *testing.T, secureBoot byte, db string) (diskSeal, *[]string) {
	dir := t.TempDir()
	s := diskSeal{efivars: filepath.Join(dir, "efivars"), enroll: filepath.Join(dir, "enroll"),
		mapper: filepath.Join(dir, "mapper"), sysBlock: filepath.Join(dir, "block")}
	for _, d := range []string{s.efivars, s.enroll, s.mapper, filepath.Join(s.sysBlock, "dm-0/slaves/vda2")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(s.sysBlock, "dm-0"), nil, 0o644)
	os.Symlink(filepath.Join(s.sysBlock, "dm-0"), filepath.Join(s.mapper, "root"))
	attrs := []byte{0x27, 0, 0, 0}
	write := func(name, guid string, v []byte) {
		os.WriteFile(filepath.Join(s.efivars, name+"-"+guid), append(attrs, v...), 0o644)
	}
	write("SecureBoot", efiGlobal, []byte{secureBoot})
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
	var ran []string
	dump := provisionalDump
	s.run = func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if stdin != nil {
			line += " < " + string(stdin)
		}
		ran = append(ran, line)
		switch {
		case name == "cryptsetup" && args[0] == "luksDump":
			return []byte(dump), nil
		case strings.HasPrefix(args[0], "--wipe-slot"):
			dump = sealedDump
		}
		return nil, nil
	}
	return s, &ran
}

func TestSealDisksUnderProductKeys(t *testing.T) {
	s, ran := sealFixture(t, 1, "db-list")
	if ok, why := s.productKeysOnly(); !ok {
		t.Fatal(why)
	}
	sealDisks(context.Background(), s)
	dev := "/dev/vda2"
	keys, _ := bootchain.Read(s.efivars)
	want := []string{
		"cryptsetup luksDump --dump-json-metadata " + dev,
		"systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-pcrs=7 " + dev,
		"systemd-cryptenroll --wipe-slot=1 " + dev,
		"cryptsetup luksDump --dump-json-metadata " + dev,
		"cryptsetup token import --json-file - " + dev + " < " + string(bootchain.TokenJSON(keys)),
	}
	if !reflect.DeepEqual(*ran, want) {
		t.Fatalf("%q", *ran)
	}
}

// At a later start, root sealed: the token of the keys kept as it is,
// replaced once they changed (a new dbx).
func TestSealDisksKeepsChain(t *testing.T) {
	s, ran := sealFixture(t, 1, "db-list")
	keys, _ := bootchain.Read(s.efivars)
	old := keys
	old.DBX = bootchain.Digest([]byte("older dbx"))
	for _, c := range []struct {
		kept bootchain.Keys
		runs int
	}{{keys, 1}, {old, 3}} {
		*ran = nil
		dump := `{"tokens":{"1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7]},"4":` + string(bootchain.TokenJSON(c.kept)) + `}}`
		run := s.run
		s.run = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
			if args[0] == "luksDump" {
				*ran = append(*ran, "luksDump")
				return []byte(dump), nil
			}
			return run(ctx, stdin, name, args...)
		}
		sealDisks(context.Background(), s)
		s.run = run
		if len(*ran) != c.runs || c.runs == 3 && (*ran)[2] != "cryptsetup token remove --token-id 4 /dev/vda2" {
			t.Fatalf("%q", *ran)
		}
	}
}

// Secure Boot inactive, or a db with more than the product's key: the
// provisional lock stays.
func TestSealDisksKeepsProvisional(t *testing.T) {
	for _, c := range []struct {
		sb byte
		db string
	}{{0, "db-list"}, {1, "db-list+microsoft"}} {
		s, ran := sealFixture(t, c.sb, c.db)
		if ok, _ := s.productKeysOnly(); ok {
			t.Fatal("product keys only")
		}
		sealDisks(context.Background(), s)
		if len(*ran) != 1 {
			t.Fatalf("%q", *ran)
		}
	}
}

// The provisional lock left is marked for the start window, said in the
// responses on our ISO; the mark goes once the lock is bound.
func TestProvisionalMark(t *testing.T) {
	s, _ := sealFixture(t, 0, "db-list")
	s.mark = filepath.Join(t.TempDir(), "provisional-lock")
	sealDisks(context.Background(), s)
	if _, err := os.Stat(s.mark); err != nil {
		t.Fatalf("no mark: %v", err)
	}
	call := withProvisionalLock(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true, s.mark)
	if !call(context.Background(), &agentv1.Request{}).ProvisionalLock {
		t.Fatal("not said")
	}
	bound, _ := sealFixture(t, 1, "db-list")
	bound.mark = s.mark
	sealDisks(context.Background(), bound)
	if _, err := os.Stat(s.mark); !os.IsNotExist(err) {
		t.Fatalf("mark kept: %v", err)
	}
	if call(context.Background(), &agentv1.Request{}).ProvisionalLock {
		t.Fatal("said once bound")
	}
}
