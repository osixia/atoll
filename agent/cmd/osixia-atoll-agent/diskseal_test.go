package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/bootchain"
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

// fakeLUKS is a LUKS2 header as the commands of the sealing and of the
// renewal change it: its locks by their key slots (1 provisional, 2 bound
// to PCR 7 alone, 3 bound to the signed UKI too), its tokens, its volume
// key, and whether a reencryption goes on.
type fakeLUKS struct {
	slots        map[int]bool
	startKey     string // the digest noted, empty without
	chain        string // the token of the keys, empty without
	key          string // the volume key, by its digest
	reencrypting bool
	// cut: the command that fails, as a power cut before it.
	cut string
	ran []string
}

func newFakeLUKS() *fakeLUKS {
	return &fakeLUKS{slots: map[int]bool{1: true}, key: "installation"}
}

func (f *fakeLUKS) dump() []byte {
	tokens := map[string]any{}
	if f.slots[1] {
		tokens["0"] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{"1"}, "tpm2-pcrs": []int{}}
	}
	if f.slots[2] {
		tokens["1"] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{"2"}, "tpm2-pcrs": []int{7}}
	}
	if f.slots[3] {
		tokens["2"] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{"3"}, "tpm2-pcrs": []int{7}, "tpm2_pubkey_pcrs": []int{11}, "tpm2_pubkey": "cHVi"}
	}
	if f.startKey != "" {
		tokens["3"] = json.RawMessage(f.startKey)
	}
	if f.chain != "" {
		tokens["4"] = json.RawMessage(f.chain)
	}
	digests := map[string]bootchain.KeyDigest{"0": keyDigest(f.key)}
	meta := map[string]any{"tokens": tokens, "digests": digests}
	if f.reencrypting {
		digests["1"] = keyDigest("renewed")
		meta["config"] = map[string]any{"requirements": map[string]any{"mandatory": []string{"online-reencrypt-v2"}}}
	}
	b, _ := json.Marshal(meta)
	return b
}

func keyDigest(key string) bootchain.KeyDigest {
	return bootchain.KeyDigest{Salt: base64.StdEncoding.EncodeToString([]byte("salt")), Digest: base64.StdEncoding.EncodeToString([]byte(key))}
}

func (f *fakeLUKS) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	if f.cut != "" && strings.HasPrefix(line, f.cut) {
		return nil, errors.New("power cut")
	}
	if stdin != nil {
		line += " < " + string(stdin)
	}
	f.ran = append(f.ran, line)
	switch {
	case name == "cryptsetup" && args[0] == "luksDump":
		return f.dump(), nil
	case name == "cryptsetup" && args[0] == "token" && args[1] == "import":
		if strings.Contains(string(stdin), bootchain.StartKeyToken) {
			f.startKey = string(stdin)
		} else {
			f.chain = string(stdin)
		}
	case name == "cryptsetup" && args[0] == "token" && args[1] == "remove":
		if args[3] == "3" {
			f.startKey = ""
		} else {
			f.chain = ""
		}
	case name == "systemd-cryptenroll" && strings.HasPrefix(args[0], "--wipe-slot="):
		var slot int
		fmt.Sscanf(args[0], "--wipe-slot=%d", &slot)
		delete(f.slots, slot)
	case name == "systemd-cryptenroll":
		// The system in its course opens the provisional lock and the one
		// bound to PCR 7 alone, never the one of the signed UKI.
		if !f.slots[1] && !f.slots[2] {
			return nil, errors.New("no TPM lock opens in the system")
		}
		if strings.Contains(line, "--tpm2-public-key-pcrs=11") {
			f.slots[3] = true
		} else {
			f.slots[2] = true
		}
	}
	return nil, nil
}

// follow plays cryptsetup reencrypt: by the lock its token opens alone,
// the others gone with the old key.
func (f *fakeLUKS) follow(_ context.Context, line func([]byte), name string, args ...string) error {
	command := name + " " + strings.Join(args, " ")
	if f.cut != "" && strings.HasPrefix(command, f.cut) {
		f.reencrypting = true
		return errors.New("power cut")
	}
	f.ran = append(f.ran, command)
	if !strings.Contains(command, "--token-only --token-id=1 ") || !f.slots[2] {
		return errors.New("no key slot")
	}
	line([]byte(`{"device":"/dev/vda2","device_bytes":"512","device_size":"1024"}`))
	line([]byte(`{"device":"/dev/vda2","device_bytes":"1024","device_size":"1024"}`))
	f.slots = map[int]bool{2: true}
	f.key, f.reencrypting = "renewed", false
	return nil
}

// sealFixture: firmware variables, enrollment files, one volume "root"
// over vda2, its header.
func sealFixture(t *testing.T, secureBoot byte, db string) (diskSeal, *fakeLUKS) {
	dir := t.TempDir()
	s := diskSeal{efivars: filepath.Join(dir, "efivars"), enroll: filepath.Join(dir, "enroll"),
		mapper: filepath.Join(dir, "mapper"), sysBlock: filepath.Join(dir, "block")}
	for _, d := range []string{s.efivars, s.enroll, s.mapper, filepath.Join(s.sysBlock, "dm-0/slaves/vda2"), filepath.Join(dir, "class/block/vda2")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "class/block/vda2/size"), []byte("2\n"), 0o644)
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
	os.WriteFile(filepath.Join(s.enroll, pcrPublicName), testPCRPublic(t), 0o644)
	f := newFakeLUKS()
	s.run, s.follow = f.run, f.follow
	return s, f
}

// The first start under the product's keys: the key of the installation
// noted, the lock bound to PCR 7 alone added, the provisional lock wiped,
// then the renewal started; the renewal by that lock alone, then root bound
// to the signed UKI and the lock of PCR 7 alone wiped.
func TestSealDisksRenewsTheStartKey(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	if ok, why := s.productKeysOnly(); !ok {
		t.Fatal(why)
	}
	sealDisks(context.Background(), s)
	dev := "/dev/vda2"
	want := []string{
		"cryptsetup luksDump --dump-json-metadata " + dev,
		"cryptsetup token import --json-file - " + dev + " < " + string(bootchain.StartKeyJSON(keyDigest("installation"))),
		"systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-pcrs=7 " + dev,
		"systemd-cryptenroll --wipe-slot=1 " + dev,
		"cryptsetup luksDump --dump-json-metadata " + dev,
	}
	if len(f.ran) != 7 || strings.Join(f.ran[:5], "\n") != strings.Join(want, "\n") ||
		!strings.HasPrefix(f.ran[5], "cryptsetup token import") || f.ran[6] != "systemctl --no-block start "+diskKeyUnit {
		t.Fatalf("%q", f.ran)
	}
	if f.slots[1] || !f.slots[2] || f.startKey == "" {
		t.Fatalf("%v %q", f.slots, f.startKey)
	}
	f.ran = nil
	s.keyDir = filepath.Join(t.TempDir(), "disk-key")
	os.Mkdir(s.keyDir, 0o755)
	renewDiskKeys(context.Background(), s)
	if !strings.HasPrefix(f.ran[1], "cryptsetup reencrypt --batch-mode --token-only --token-id=1 --progress-json") || strings.Contains(f.ran[1], "--resume-only") {
		t.Fatalf("%q", f.ran)
	}
	if f.key != "renewed" || f.startKey != "" || f.slots[1] || f.slots[2] || !f.slots[3] || f.chain == "" {
		t.Fatalf("%v %q %q %q", f.slots, f.key, f.startKey, f.ran)
	}
	if _, err := os.Stat(s.keyDir); !os.IsNotExist(err) {
		t.Fatal("progress left")
	}
}

// A power cut before each step: the next start goes on from there, never
// without a lock, never the provisional lock with the new key.
func TestSealDisksPowerCuts(t *testing.T) {
	for _, cut := range []string{
		"cryptsetup token import",
		"systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-pcrs=7 /dev",
		"systemd-cryptenroll --wipe-slot=1",
		"cryptsetup reencrypt",
		"cryptsetup token remove --token-id 3",
		"systemd-cryptenroll --unlock-tpm2-device=auto --tpm2-device=auto --tpm2-pcrs=7 --tpm2-public-key",
		"systemd-cryptenroll --wipe-slot=2",
	} {
		s, f := sealFixture(t, 1, "db-list")
		f.cut = cut
		for start := 0; start < 2; start++ {
			sealDisks(context.Background(), s)
			renewDiskKeys(context.Background(), s)
			if len(f.slots) == 0 {
				t.Fatalf("%s: no lock left", cut)
			}
			if f.key == "renewed" && f.slots[1] {
				t.Fatalf("%s: the provisional lock with the new key", cut)
			}
			f.cut = ""
		}
		if f.key != "renewed" || f.reencrypting || f.startKey != "" || len(f.slots) != 1 || !f.slots[3] {
			t.Fatalf("%s: %v %q %q", cut, f.slots, f.key, f.ran)
		}
	}
}

// Interrupted, the reencryption resumes, by the same lock.
func TestRenewDiskKeysResumes(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	sealDisks(context.Background(), s)
	f.reencrypting, f.ran = true, nil
	renewDiskKeys(context.Background(), s)
	if !strings.HasSuffix(f.ran[1], "--resume-only /dev/vda2") || f.key != "renewed" {
		t.Fatalf("%q", f.ran)
	}
}

// The provisional lock still there, nothing is reencrypted.
func TestRenewDiskKeysNeverCarriesTheProvisionalLock(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	f.startKey = string(bootchain.StartKeyJSON(keyDigest("installation")))
	f.slots[2] = true
	renewDiskKeys(context.Background(), s)
	for _, r := range f.ran {
		if strings.HasPrefix(r, "cryptsetup reencrypt") {
			t.Fatalf("%q", f.ran)
		}
	}
}

// At a later start, root renewed and bound: the token of the keys kept as
// it is, replaced once they changed (a new dbx).
func TestSealDisksKeepsChain(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	keys, _ := bootchain.Read(s.efivars)
	old := keys
	old.DBX = bootchain.Digest([]byte("older dbx"))
	for _, c := range []struct {
		kept bootchain.Keys
		runs int
	}{{keys, 1}, {old, 3}} {
		f.slots, f.key, f.chain, f.ran = map[int]bool{3: true}, "renewed", string(bootchain.TokenJSON(c.kept)), nil
		sealDisks(context.Background(), s)
		if len(f.ran) != c.runs || c.runs == 3 && f.ran[2] != "cryptsetup token remove --token-id 4 /dev/vda2" {
			t.Fatalf("%q", f.ran)
		}
	}
}

// Secure Boot inactive, or a db with more than the product's key: the
// provisional lock stays, the key is not renewed.
func TestSealDisksKeepsProvisional(t *testing.T) {
	for _, c := range []struct {
		sb byte
		db string
	}{{0, "db-list"}, {1, "db-list+microsoft"}} {
		s, f := sealFixture(t, c.sb, c.db)
		if ok, _ := s.productKeysOnly(); ok {
			t.Fatal("product keys only")
		}
		sealDisks(context.Background(), s)
		if len(f.ran) != 1 || !f.slots[1] {
			t.Fatalf("%q", f.ran)
		}
	}
}

// The provisional lock left is marked for the start window, said in the
// responses on our ISO; the mark goes once the lock is wiped.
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

// Without the public key of the PCR 11 policy in the tree, root renewed
// keeps its lock bound to PCR 7 alone: never a lock no UKI opens.
func TestSealRootWithoutPCRPublicKey(t *testing.T) {
	for _, content := range [][]byte{nil, []byte("not a key")} {
		s, f := sealFixture(t, 1, "db-list")
		path := filepath.Join(s.enroll, pcrPublicName)
		os.Remove(path)
		if content != nil {
			os.WriteFile(path, content, 0o644)
		}
		f.slots, f.key = map[int]bool{2: true}, "renewed"
		if _, err := s.seal(context.Background(), "root", "/dev/vda2", true, ""); err == nil || len(f.slots) != 1 || !f.slots[2] {
			t.Fatalf("%v %v %q", err, f.slots, f.ran)
		}
	}
}

// fakeData is the LUKS2 header of data: its key slots by the key file
// that opens each, no TPM lock; root is the fakeLUKS of sealFixture.
type fakeData struct {
	root         *fakeLUKS
	slots        map[int]string
	startKey     string
	key          string
	reencrypting bool
	cut          string
}

const dataDev = "/dev/vdb2"

func (d *fakeData) dump() []byte {
	tokens := map[string]any{}
	if d.startKey != "" {
		tokens["0"] = json.RawMessage(d.startKey)
	}
	keyslots := map[string]any{}
	for slot := range d.slots {
		keyslots[fmt.Sprint(slot)] = map[string]any{"type": "luks2"}
	}
	digests := map[string]bootchain.KeyDigest{"0": keyDigest(d.key)}
	meta := map[string]any{"tokens": tokens, "digests": digests, "keyslots": keyslots}
	if d.reencrypting {
		digests["1"] = keyDigest("renewed")
		meta["config"] = map[string]any{"requirements": map[string]any{"mandatory": []string{"online-reencrypt-v2"}}}
	}
	b, _ := json.Marshal(meta)
	return b
}

func readKey(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (d *fakeData) opens(file string, slot int) bool {
	key := readKey(file)
	for n, k := range d.slots {
		if k == key && key != "" && (slot < 0 || n == slot) {
			return true
		}
	}
	return false
}

func flagValue(args []string, name string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

func (d *fakeData) run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if len(args) == 0 || args[len(args)-1] != dataDev && !(len(args) > 1 && args[len(args)-2] == dataDev) {
		return d.root.run(ctx, stdin, name, args...)
	}
	line := name + " " + strings.Join(args, " ")
	if d.cut != "" && strings.HasPrefix(line, d.cut) {
		return nil, errors.New("power cut")
	}
	switch {
	case args[0] == "luksDump":
		return d.dump(), nil
	case args[0] == "token" && args[1] == "remove":
		d.startKey = ""
	case args[0] == "luksAddKey":
		if !d.opens(flagValue(args, "--key-file"), -1) {
			return nil, errors.New("no key slot")
		}
		d.slots[len(d.slots)+10] = readKey(args[len(args)-1])
	case args[0] == "open":
		var slot int
		fmt.Sscan(flagValue(args, "--key-slot"), &slot)
		if !d.opens(flagValue(args, "--key-file"), slot) {
			return nil, errors.New("no key slot")
		}
	}
	return nil, nil
}

func (d *fakeData) follow(ctx context.Context, line func([]byte), name string, args ...string) error {
	if args[len(args)-1] != dataDev {
		return d.root.follow(ctx, line, name, args...)
	}
	command := name + " " + strings.Join(args, " ")
	if d.cut != "" && strings.HasPrefix(command, d.cut) {
		d.reencrypting = true
		return errors.New("power cut")
	}
	file := flagValue(args, "--key-file")
	if strings.Contains(command, "--token") || !d.opens(file, -1) {
		return errors.New("no key slot")
	}
	slot := -1
	if v := flagValue(args, "--key-slot"); v != "" {
		fmt.Sscan(v, &slot)
	} else if !d.reencrypting {
		return errors.New("several key slots")
	}
	keep := map[int]string{}
	for n, k := range d.slots {
		if n == slot || slot < 0 && k == readKey(file) {
			keep[n] = k
		}
	}
	d.slots, d.key, d.reencrypting = keep, "renewed", false
	return nil
}

// dataFixture: root as sealFixture has it, renewed or not, and data over
// vdb2, opened by the key file the installation wrote and noted.
func dataFixture(t *testing.T, secureBoot byte) (diskSeal, *fakeLUKS, *fakeData) {
	s, f := sealFixture(t, secureBoot, "db-list")
	os.MkdirAll(filepath.Join(s.sysBlock, "dm-1/slaves/vdb2"), 0o755)
	os.MkdirAll(filepath.Join(s.sysBlock, "../class/block/vdb2"), 0o755)
	os.WriteFile(filepath.Join(s.sysBlock, "../class/block/vdb2/size"), []byte("2\n"), 0o644)
	os.Symlink(filepath.Join(s.sysBlock, "dm-1"), filepath.Join(s.mapper, dataVolume))
	s.dataKey = filepath.Join(t.TempDir(), "osixia-atoll-data.key")
	os.WriteFile(s.dataKey, []byte("installation key file"), 0o400)
	d := &fakeData{root: f, slots: map[int]string{1: "installation key file"}, key: "installation",
		startKey: string(bootchain.StartKeyJSON(keyDigest("installation")))}
	s.run, s.follow = d.run, d.follow
	return s, f, d
}

// data has no TPM lock: once root is renewed, a new key file replaces the
// installation's in root, then data is reencrypted by it alone, the old
// key slot gone with the old key.
func TestRenewData(t *testing.T) {
	s, f, d := dataFixture(t, 1)
	sealDisks(context.Background(), s)
	renewDiskKeys(context.Background(), s)
	key := readKey(s.dataKey)
	if f.key != "renewed" || d.key != "renewed" || d.startKey != "" || d.reencrypting ||
		len(d.slots) != 1 || key == "installation key file" || len(key) != 32 {
		t.Fatalf("%v %q %v %q", d.slots, d.key, d.startKey, f.ran)
	}
	for _, slot := range d.slots {
		if slot != key {
			t.Fatal("key file and key slot differ")
		}
	}
	if st, _ := os.Stat(s.dataKey); st.Mode().Perm() != 0o400 {
		t.Fatal(st.Mode())
	}
	if _, err := os.Stat(s.dataKey + ".new"); !os.IsNotExist(err) {
		t.Fatal("new key file left")
	}
	for _, r := range f.ran {
		if strings.Contains(r, dataDev) && strings.Contains(r, "tpm2") {
			t.Fatalf("TPM lock on data: %q", r)
		}
	}
}

// A power cut before each step: the key file in root always opens data,
// the next start ends the work, the installation's key file never kept.
func TestRenewDataPowerCuts(t *testing.T) {
	for _, cut := range []string{
		"cryptsetup luksAddKey",
		"cryptsetup open --test-passphrase",
		"cryptsetup reencrypt",
		"cryptsetup token remove",
	} {
		s, f, d := dataFixture(t, 1)
		d.cut = cut
		for start := 0; start < 2; start++ {
			sealDisks(context.Background(), s)
			renewDiskKeys(context.Background(), s)
			if !d.opens(s.dataKey, -1) {
				t.Fatalf("%s: data without its key file", cut)
			}
			d.cut = ""
		}
		if f.key != "renewed" || d.key != "renewed" || d.startKey != "" || len(d.slots) != 1 || d.opens(s.dataKey, -1) && readKey(s.dataKey) == "installation key file" {
			t.Fatalf("%s: %v %q %q", cut, d.slots, d.key, d.startKey)
		}
	}
}

// Secure Boot inactive, the provisional lock opens root, which keeps the
// key of data: data is not renewed.
func TestRenewDataWaitsForRoot(t *testing.T) {
	s, _, d := dataFixture(t, 0)
	sealDisks(context.Background(), s)
	renewDiskKeys(context.Background(), s)
	if d.key != "installation" || readKey(s.dataKey) != "installation key file" || len(d.slots) != 1 {
		t.Fatalf("%v %q", d.slots, d.key)
	}
}

// The progress, followed by inotify, said in the responses while the
// directory is there.
func TestDiskKeyFollow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "disk-key")
	os.Mkdir(dir, 0o755)
	s := diskSeal{keyDir: dir}
	d := newDiskKeyRenewal()
	c := newChanges()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { d.follow(ctx, dir, c); close(done) }()
	call := withDiskKey(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true, d)
	waitFor := func(p int) {
		t.Helper()
		for i := 0; i < 200 && d.get() != p; i++ {
			_, changed := c.now()
			select {
			case <-changed:
			case <-ctx.Done():
			}
		}
		if d.get() != p {
			t.Fatalf("%d, not %d", d.get(), p)
		}
	}
	waitFor(0)
	s.writePercent(42)
	waitFor(42)
	if r := call(context.Background(), &agentv1.Request{}); r.DiskKey.GetPercent() != 42 {
		t.Fatalf("%v", r.DiskKey)
	}
	os.RemoveAll(dir)
	<-done
	if d.get() != -1 || call(context.Background(), &agentv1.Request{}).DiskKey != nil {
		t.Fatal("said once ended")
	}
}

func TestReencryptProgress(t *testing.T) {
	for line, want := range map[string]int64{
		`{"device_bytes":"4096","device_size":"8192"}`: 4096,
		`{"device_bytes":2048}`:                        2048,
		`{"device_bytes":"-1"}`:                        -1,
		`not json`:                                     -1,
	} {
		n, ok := reencryptProgress([]byte(line))
		if !ok {
			n = -1
		}
		if n != want {
			t.Fatalf("%s: %d", line, n)
		}
	}
	for _, b := range []string{"", "101", "-1", "1000", "4a"} {
		path := filepath.Join(t.TempDir(), "p")
		os.WriteFile(path, []byte(b), 0o644)
		if _, ok := readPercent(path); ok {
			t.Fatalf("%q read", b)
		}
	}
}
