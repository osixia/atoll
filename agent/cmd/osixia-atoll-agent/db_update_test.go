package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// testSigner is a db key: its certificate, and the entry of db with it.
type testSigner struct {
	key   *rsa.PrivateKey
	cert  *x509.Certificate
	entry []byte
}

func newSigner(name string) testSigner {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return testSigner{key, cert, append(bytes.Repeat([]byte{0x41}, 16), der...)}
}

// The db key replaced, the one that replaces it, and one of nobody we know.
var testSigners = sync.OnceValue(func() [3]testSigner {
	return [3]testSigner{newSigner("Example db 1"), newSigner("Example db 2"), newSigner("Another db")}
})

func dbOf(signers ...testSigner) []byte {
	var b []byte
	for _, s := range signers {
		b = append(b, 0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72)
		b = binary.LittleEndian.AppendUint32(b, uint32(28+len(s.entry)))
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(s.entry)))
		b = append(b, s.entry...)
	}
	return b
}

// authOf is an authenticated write of list, its signature left out.
func authOf(list []byte) []byte {
	b := make([]byte, 16)
	b = binary.LittleEndian.AppendUint32(b, 8+16+3)
	return append(append(b, make([]byte, 8+16+3-4)...), list...)
}

// signedImage is a PE image whose section .pcrpkey holds content, signed as
// systemd-sbsign does.
func signedImage(t *testing.T, content []byte, by testSigner) []byte {
	t.Helper()
	image := efiProgram(string(content))
	section := image[0x58+240:]
	copy(section[:8], ".pcrpkey")
	binary.LittleEndian.PutUint32(section[8:], uint32(len(content)))
	digest, err := bootchain.Authenticode(image)
	if err != nil {
		t.Fatal(err)
	}
	oid := func(v ...int) asn1.ObjectIdentifier { return v }
	indirect := oid(1, 3, 6, 1, 4, 1, 311, 2, 1, 4)
	sha := pkix.AlgorithmIdentifier{Algorithm: oid(2, 16, 840, 1, 101, 3, 4, 2, 1), Parameters: asn1.NullRawValue}
	must := func(v any, params string) []byte {
		b, err := asn1.MarshalWithParams(v, params)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	type data struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	type digestInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		Value     []byte
	}
	seq := must(struct {
		Data   data
		Digest digestInfo
	}{data{oid(1, 3, 6, 1, 4, 1, 311, 2, 1, 15), asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true}}, digestInfo{sha, digest}}, "")
	var inner asn1.RawValue
	if _, err := asn1.Unmarshal(seq, &inner); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(inner.Bytes)
	type attribute struct {
		Type   asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	attrs := must([]attribute{
		{oid(1, 2, 840, 113549, 1, 9, 3), []asn1.RawValue{{FullBytes: must(indirect, "")}}},
		{oid(1, 2, 840, 113549, 1, 9, 4), []asn1.RawValue{{FullBytes: must(sum[:], "")}}},
	}, "set")
	hashed := sha256.Sum256(attrs)
	signature, err := rsa.SignPKCS1v15(rand.Reader, by.key, crypto.SHA256, hashed[:])
	if err != nil {
		t.Fatal(err)
	}
	attrs[0] = 0xa0
	signer := ukiSigner{Version: 1, Digest: sha, Attrs: asn1.RawValue{FullBytes: attrs}, Signature: signature,
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oid(1, 2, 840, 113549, 1, 1, 1), Parameters: asn1.NullRawValue}}
	signer.ID.Issuer.FullBytes = by.cert.RawIssuer
	signer.ID.Serial = by.cert.SerialNumber
	signed := ukiSignedData{Type: oid(1, 2, 840, 113549, 1, 7, 2)}
	signed.Data.Version = 1
	signed.Data.Algorithms = []pkix.AlgorithmIdentifier{sha}
	signed.Data.Content.Type = indirect
	signed.Data.Content.Value = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: seq}
	signed.Data.Certificates = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: by.cert.Raw}
	signed.Data.Signers = []ukiSigner{signer}
	p7 := must(signed, "")
	table := binary.LittleEndian.AppendUint32(nil, uint32(8+len(p7)))
	table = append(append(table, 0, 2, 2, 0), p7...)
	for len(table)%8 != 0 {
		table = append(table, 0)
	}
	binary.LittleEndian.PutUint32(image[0x58+144:], uint32(len(image)))
	binary.LittleEndian.PutUint32(image[0x58+148:], uint32(len(table)))
	return append(image, table...)
}

// The signature of the tests is one the checks of the boot images take,
// for the key that made it alone.
func TestSignerOf(t *testing.T) {
	keys := testSigners()
	image := signedImage(t, []byte("content"), keys[0])
	digest, _ := bootchain.Authenticode(image)
	p7, err := bootchain.Signature(image)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyUKISigner(p7, digest, keys[0].cert); err != nil {
		t.Fatal(err)
	}
	if verifyUKISigner(p7, digest, keys[1].cert) == nil {
		t.Fatal("signed by another key")
	}
	c := newComputer(t, startVersion{"1", 0, 2})
	path := filepath.Join(t.TempDir(), "image.efi")
	for i, want := range []bool{true, true, false} {
		os.WriteFile(path, signedImage(t, []byte("x"), keys[i]), 0o600)
		if got, err := c.s.signerOf(path); (err == nil) != want || want && !bytes.Equal(got, keys[i].entry) {
			t.Fatalf("signer %d: %v", i, err)
		}
	}
	image[0x210] ^= 1
	os.WriteFile(path, image, 0o600)
	if _, err := c.s.signerOf(path); err == nil {
		t.Fatal("an altered image")
	}
	os.WriteFile(path, efiProgram("not signed"), 0o600)
	if _, err := c.s.signerOf(path); err == nil {
		t.Fatal("an image not signed")
	}
}

// startVersion is one of the system: its name, the db key that signs it (0, the
// one replaced, 1) and how many of the lists of db it carries: the old key,
// both, the new one.
type startVersion struct {
	name   string
	signer int
	lists  int
}

func productLists() [][]byte {
	k := testSigners()
	return [][]byte{dbOf(k[0]), dbOf(k[0], k[1]), dbOf(k[1])}
}

var errPowerCut = errors.New("power cut")

// startComputer is one whose root is bound to its start: a firmware that lets
// start what db allows and measures it, an EFI partition, the header of
// root. Each thing it writes is a step, after which every UKI there must
// start and open root; the power can be cut at one.
type startComputer struct {
	t       *testing.T
	s       diskSeal
	u       dbxUpdate
	root    *fakeRoot
	slot    string // the running one
	running map[string]startVersion
	policy  []byte
	steps   int
	cutAt   int // the step not done, 0 none
	writes  []string
	refuse  bool // the firmware refuses the writes of db
	log     func(bootchain.Measured) ([]byte, []byte)
}

func newComputer(t *testing.T, v startVersion) *startComputer {
	s, root := rootFixture(t)
	s.locks.boot = t.TempDir()
	s.locks.loader = filepath.Join(t.TempDir(), "BOOTX64.EFI")
	c := &startComputer{t: t, root: root, slot: "a", running: map[string]startVersion{"a": v}, log: startLogOf}
	s.run = c.run
	c.s = s
	_, c.policy, _ = s.runningPolicyKey()
	c.u = dbxUpdate{seal: s, boot: s.locks.boot, written: filepath.Join(t.TempDir(), "dbx"), writtenDB: filepath.Join(t.TempDir(), "db"),
		loader: filepath.Join(t.TempDir(), "loader.efi"), confirmed: func(context.Context) (bool, error) { return true, nil }}
	c.u.write = func(b []byte) error {
		return c.step("dbx", func() error { l, err := decodeDBX(b); return errors.Join(err, writeDBX(c.s, l)) })
	}
	c.u.writeDB = func(b []byte) error {
		if c.refuse {
			c.writes = append(c.writes, "db refused")
			return errors.New("security violation")
		}
		return c.step("db", func() error { l, err := bootchain.EnrolledList(b); c.setDB(l); return err })
	}
	c.u.replaceLoader = func(path string, image []byte) error {
		return c.step("loader", func() error { return os.WriteFile(path, image, 0o600) })
	}
	_, dbx := dbxPayload("revoked before")
	writeDBX(s, dbx)
	c.setDB(productLists()[v.lists-1])
	c.tree(v)
	b, _ := os.ReadFile(c.u.loader)
	os.WriteFile(s.locks.loader, b, 0o600)
	os.WriteFile(c.uki("a", v)+".efi", c.image(v), 0o600)
	// root bound to this start.
	pcr7 := c.pcr7(c.uki("a", v) + ".efi")
	slot := root.slots[3]
	slot.pcr7 = ":sha256=" + hex.EncodeToString(pcr7)
	root.slots[3] = slot
	c.start()
	return c
}

func (c *startComputer) setDB(list []byte) {
	os.WriteFile(filepath.Join(c.s.efivars, "db-"+efiImageDB), append([]byte{0x27, 0, 0, 0}, list...), 0o644)
}

func (c *startComputer) db() []byte {
	v, err := c.s.efivar("db", efiImageDB)
	if err != nil {
		c.t.Fatal(err)
	}
	return v
}

func (c *startComputer) uki(slot string, v startVersion) string {
	return filepath.Join(c.s.locks.boot, "osixia-atoll-"+v.name+"-"+slot)
}

func (c *startComputer) image(v startVersion) []byte {
	return signedImage(c.t, append(bytes.Clone(c.policy), v.name...)[:len(c.policy)], testSigners()[v.signer])
}

// tree is what the running version carries.
func (c *startComputer) tree(v startVersion) {
	old, _ := filepath.Glob(filepath.Join(c.s.enroll, "db-*.auth"))
	for _, f := range append(old, filepath.Join(c.s.enroll, "db.auth")) {
		os.Remove(f)
	}
	for i, list := range productLists()[:v.lists] {
		name := fmt.Sprintf("db-%d.auth", i+1)
		if i == v.lists-1 {
			name = "db.auth"
		}
		os.WriteFile(filepath.Join(c.s.enroll, name), authOf(list), 0o644)
	}
	os.WriteFile(c.u.loader, signedImage(c.t, []byte("loader "+v.name), testSigners()[v.signer]), 0o600)
}

// cut ends what the power cut stopped, nothing done after it.
func cut(err *error) {
	if r := recover(); r == errPowerCut {
		*err = errPowerCut
	} else if r != nil {
		panic(r)
	}
}

// step does one thing that lasts, unless the power is cut before it.
func (c *startComputer) step(what string, do func() error) error {
	c.steps++
	if c.steps == c.cutAt {
		panic(errPowerCut)
	}
	c.writes = append(c.writes, what)
	err := do()
	c.check(what)
	return err
}

func (c *startComputer) run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	if strings.Contains(line, "luksDump") || strings.Contains(line, "--test-passphrase") {
		return c.root.run(ctx, stdin, name, args...)
	}
	for i, a := range args {
		if a == "--tpm2-pcrs=7" { // its value now
			b, _ := os.ReadFile(c.s.locks.pcr7)
			args[i] += ":sha256=" + strings.ToLower(strings.TrimSpace(string(b)))
		}
	}
	var out []byte
	err := c.step(line, func() (err error) { out, err = c.root.run(ctx, stdin, name, args...); return err })
	return out, err
}

// pcr7 is PCR 7 at a start by the loader there of the UKI at path, nil when
// the firmware refuses one of them.
func (c *startComputer) pcr7(path string) []byte {
	_, pcr7 := c.measured(path)
	return pcr7
}

func (c *startComputer) measured(path string) (events, pcr7 []byte) {
	entries, err := bootchain.DBEntries(c.db())
	if err != nil {
		c.t.Fatal(err)
	}
	var signers [][]byte
	for _, file := range []string{c.s.locks.loader, path} {
		image, err := os.ReadFile(file)
		if err != nil {
			c.t.Fatal(err)
		}
		digest, _ := bootchain.Authenticode(image)
		p7, err := bootchain.Signature(image)
		if err != nil {
			c.t.Fatal(err)
		}
		at := slices.IndexFunc(entries, func(e []byte) bool {
			cert, _ := bootchain.EntryCert(e)
			return verifyUKISigner(p7, digest, cert) == nil
		})
		if at < 0 {
			return nil, nil
		}
		signers = append(signers, entries[at])
	}
	dbx, _ := c.s.liveDBX()
	return c.log(bootchain.Measured{DB: c.db(), DBX: dbx, Authorities: bootchain.Authorities(signers[0], signers[1])})
}

func (c *startComputer) opens(pcr7 []byte) bool {
	for _, l := range c.root.signed() {
		if pcr7 != nil && l.pcr7 == ":sha256="+hex.EncodeToString(pcr7) && l.key == string(c.policy) {
			return true
		}
	}
	return false
}

// check: whatever was just written, every UKI the loader would start does,
// and opens root.
func (c *startComputer) check(after string) {
	c.t.Helper()
	files, _ := filepath.Glob(filepath.Join(c.s.locks.boot, "*.efi"))
	for _, f := range files {
		if !c.opens(c.pcr7(f)) {
			c.t.Fatalf("after %q (cut at %d), %s does not start or does not open root\n%s", after, c.cutAt, filepath.Base(f), strings.Join(c.writes, "\n"))
		}
	}
}

// start starts the version of the running slot: the firmware measures, the
// locks are settled, then, the start confirmed, what the version changes.
func (c *startComputer) start() (err error) {
	c.t.Helper()
	defer cut(&err)
	v := c.running[c.slot]
	path := c.uki(c.slot, v) + ".efi"
	events, pcr7 := c.measured(path)
	if !c.opens(pcr7) {
		c.t.Fatalf("version %s does not start (cut at %d)\n%s", v.name, c.cutAt, strings.Join(c.writes, "\n"))
	}
	os.WriteFile(c.s.locks.log, events, 0o644)
	os.WriteFile(c.s.locks.pcr7, []byte(hex.EncodeToString(pcr7)), 0o644)
	writeVar(c.s, "StubImageIdentifier", loaderGUID, utf16Name(`\EFI\Linux\`+filepath.Base(path)))
	c.tree(v)
	h, err := c.s.header(context.Background(), "/dev/vda2")
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.s.settleRootLocks(context.Background(), "/dev/vda2", h); err != nil {
		return err
	}
	return applyShippedStart(context.Background(), c.u)
}

func other(slot string) string { return map[string]string{"a": "b", "b": "a"}[slot] }

// prepare puts version v in the other slot, as the units of an update do,
// without starting it.
func (c *startComputer) prepare(v startVersion) (err error) {
	defer cut(&err)
	path := filepath.Join(c.t.TempDir(), "prepared.efi")
	os.WriteFile(path, c.image(v), 0o600)
	certs, err := c.s.startableCerts()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(certs, testSigners()[v.signer].cert.Equal) {
		return errSystemUKI
	}
	slot := other(c.slot)
	if before, ok := c.running[slot]; ok {
		if err := c.step("release", func() error { return os.Remove(c.uki(slot, before) + ".efi") }); err != nil {
			return err
		}
		delete(c.running, slot)
	}
	if err := c.s.bindRootToUKI(context.Background(), path); err != nil {
		return err
	}
	if err := c.step("stage", func() error { return os.WriteFile(c.uki(slot, v)+".pending", c.image(v), 0o600) }); err != nil {
		return err
	}
	err = c.step("publish", func() error { return os.Rename(c.uki(slot, v)+".pending", c.uki(slot, v)+".efi") })
	if err == nil {
		c.running[slot] = v
	}
	return err
}

// update installs v and starts it, again after a power cut.
func (c *startComputer) update(v startVersion) {
	c.t.Helper()
	for try := 0; ; try++ {
		err := c.prepare(v)
		if err == nil {
			break
		}
		if !errors.Is(err, errPowerCut) || try > 1 {
			c.t.Fatalf("version %s: %v", v.name, err)
		}
		c.restart()
	}
	c.slot = other(c.slot)
	c.restart()
}

// restart starts again, once more after a power cut.
func (c *startComputer) restart() {
	c.t.Helper()
	if err := c.start(); err != nil {
		if !errors.Is(err, errPowerCut) {
			c.t.Fatal(err)
		}
		if err := c.start(); err != nil {
			c.t.Fatal(err)
		}
	}
}

// startLogOf is the log of a start that measures m, and its PCR 7.
func startLogOf(m bootchain.Measured) ([]byte, []byte) {
	return measuredLogOf(m.DB, m.DBX, m.Authorities)
}

func (c *startComputer) settled(db []byte, signer int) {
	c.t.Helper()
	loader, err := c.s.signerOf(c.s.locks.loader)
	if err != nil || !bytes.Equal(loader, testSigners()[signer].entry) {
		c.t.Fatalf("loader (cut at %d): %v\n%s", c.cutAt, err, strings.Join(c.writes, "\n"))
	}
	if !bytes.Equal(c.db(), db) {
		c.t.Fatalf("db (cut at %d)\n%s", c.cutAt, strings.Join(c.writes, "\n"))
	}
	if len(c.root.signed()) != 1 || len(c.root.tokens) != 0 {
		c.t.Fatalf("locks left (cut at %d): %+v %v\n%s", c.cutAt, c.root.signed(), c.root.tokens, strings.Join(c.writes, "\n"))
	}
}

// replaceDB is the whole replacement: a version with both keys in db, two
// signed by the new one, then one with the new key alone.
func replaceDB(c *startComputer) {
	c.t.Helper()
	lists := productLists()
	c.update(startVersion{"2", 0, 2})
	c.restart()
	if !bytes.Equal(c.db(), lists[1]) {
		c.t.Fatalf("both keys not in db (cut at %d)", c.cutAt)
	}
	c.update(startVersion{"3", 1, 2})
	c.restart()
	if n := len(c.root.signed()); n != 2 {
		c.t.Fatalf("%d locks while UKIs of both keys are there (cut at %d)", n, c.cutAt)
	}
	c.update(startVersion{"4", 1, 2})
	c.restart()
	c.update(startVersion{"5", 1, 3})
	for range 3 {
		c.restart()
	}
	c.settled(lists[2], 1)
}

// The db key replaced from one end to the other, then again with the power
// cut at each thing written: at any time, the loader and every UKI there
// start and open root, and the replacement goes to its end.
func TestReplaceDB(t *testing.T) {
	c := newComputer(t, startVersion{"1", 0, 1})
	replaceDB(c)
	var order []string
	for _, w := range c.writes {
		if w == "db" || w == "loader" {
			order = append(order, w)
		}
	}
	if got := strings.Join(order, " "); got != "db loader db" {
		t.Fatalf("order: %s", got)
	}
	total := c.steps
	if total < 20 {
		t.Fatalf("%d steps", total)
	}
	for cut := 1; cut <= total; cut++ {
		c := newComputer(t, startVersion{"1", 0, 1})
		c.cutAt = cut
		replaceDB(c)
	}
}

// A computer that skipped the version with both keys refuses the one signed
// by the new key before anything is touched, and takes it after the one
// skipped. One that skipped those between takes the last: nothing it still
// needs goes before the version after it.
func TestReplaceDBSkippedVersions(t *testing.T) {
	lists := productLists()
	c := newComputer(t, startVersion{"1", 0, 1})
	before := c.steps
	if err := c.prepare(startVersion{"3", 1, 2}); err == nil || c.steps != before {
		t.Fatalf("a UKI the firmware does not know: %v, %d writes", err, c.steps-before)
	}
	c.update(startVersion{"2", 0, 2})
	// db is written, but starts with the next start: not before.
	if err := c.prepare(startVersion{"5", 1, 3}); err == nil {
		t.Fatal("a version signed by the new key prepared while db waits for a restart")
	}
	c.restart()
	c.update(startVersion{"5", 1, 3})
	c.restart()
	if !bytes.Equal(c.db(), lists[1]) {
		t.Fatal("the old key taken away while the version before needs it")
	}
	c.update(startVersion{"6", 1, 3})
	for range 3 {
		c.restart()
	}
	c.settled(lists[2], 1)
}

// Going back to the version before, signed by the old key, opens root, and
// so does going forward again; a version that never started leaves nothing
// behind once another takes its place.
func TestReplaceDBReturn(t *testing.T) {
	c := newComputer(t, startVersion{"1", 0, 1})
	c.update(startVersion{"2", 0, 2})
	// Back to a version that does not know the new key, db having it: it
	// starts, changes nothing, and takes the version after again.
	c.slot = other(c.slot)
	c.writes = nil
	c.restart()
	if slices.Contains(c.writes, "db") || !bytes.Equal(c.db(), productLists()[1]) {
		t.Fatal(c.writes)
	}
	c.update(startVersion{"2", 0, 2})
	c.restart()
	if err := c.prepare(startVersion{"3", 1, 2}); err != nil {
		t.Fatal(err)
	}
	// 3 tried and failed, or 2 chosen again: its lock and that of 3 stay.
	c.restart()
	c.slot = other(c.slot)
	c.restart()
	c.slot = other(c.slot)
	c.restart()
	if n := len(c.root.signed()); n != 2 {
		t.Fatalf("%d locks", n)
	}
	// Another version by the old key takes the place of 3.
	c.update(startVersion{"4", 0, 2})
	c.restart()
	c.settled(productLists()[1], 0)
	// After the last step, a version that knows both keys but not yet the
	// last list: started still by the product's keys, db left as it is.
	c.update(startVersion{"5", 1, 2})
	c.restart()
	c.update(startVersion{"6", 1, 3})
	for range 3 {
		c.restart()
	}
	c.slot = other(c.slot)
	c.writes = nil
	c.restart()
	if ok, why := c.s.productKeysOnly(); !ok || slices.Contains(c.writes, "db") {
		t.Fatalf("%v %s %v", ok, why, c.writes)
	}
	c.settled(productLists()[2], 1)
}

// The agent started again between a change and the restart keeps the lock
// of the next start, for db as for the loader.
func TestSettleBeforeRestart(t *testing.T) {
	settle := func(c *startComputer) {
		t.Helper()
		h, err := c.s.header(context.Background(), "/dev/vda2")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.s.settleRootLocks(context.Background(), "/dev/vda2", h); err != nil {
			t.Fatal(err)
		}
		c.check("settled before the restart")
	}
	c := newComputer(t, startVersion{"1", 0, 1})
	c.update(startVersion{"2", 0, 2})
	settle(c)
	c.restart()
	c.update(startVersion{"3", 1, 2})
	settle(c)
	c.update(startVersion{"4", 1, 2})
	if !slices.Contains(c.writes, "loader") {
		t.Fatal("loader not replaced")
	}
	settle(c)
	c.restart()
}

// A firmware that refuses the new db: noted, not tried again, the computer
// goes on with the key it has, and refuses the versions of the other.
func TestReplaceDBRefusedByFirmware(t *testing.T) {
	c := newComputer(t, startVersion{"1", 0, 1})
	c.refuse = true
	if err := c.prepare(startVersion{"2", 0, 2}); err != nil {
		t.Fatal(err)
	}
	c.slot = other(c.slot)
	if err := c.start(); err == nil || !strings.Contains(err.Error(), "db refused by the firmware") {
		t.Fatal(err)
	}
	for range 2 {
		if err := c.start(); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, w := range c.writes {
		if w == "db refused" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d writes refused", n)
	}
	c.settled(productLists()[0], 0)
	if err := c.prepare(startVersion{"3", 1, 2}); err == nil {
		t.Fatal("a version the firmware would refuse")
	}
}

// A start whose measures do not tell the next PCR 7: nothing changed, no
// lock added.
func TestReplaceDBNotForeseen(t *testing.T) {
	c := newComputer(t, startVersion{"1", 0, 1})
	if err := c.prepare(startVersion{"2", 0, 2}); err != nil {
		t.Fatal(err)
	}
	c.slot = other(c.slot)
	c.start()
	c.start()
	before := c.steps
	// The firmware measures who allowed the images otherwise from now on.
	os.WriteFile(c.s.locks.log, []byte("not a log"), 0o644)
	if err := c.s.bindRootToUKI(context.Background(), writeImage(t, c.image(startVersion{"3", 1, 2}))); err == nil || c.steps != before {
		t.Fatalf("%v, %d writes", err, c.steps-before)
	}
	c = newComputer(t, startVersion{"1", 0, 1})
	c.tree(startVersion{"2", 0, 2})
	os.WriteFile(c.s.locks.log, []byte("not a log"), 0o644)
	before = c.steps
	if err := applyShippedStart(context.Background(), c.u); err == nil || c.steps != before || !bytes.Equal(c.db(), productLists()[0]) {
		t.Fatalf("%v, %d writes", err, c.steps-before)
	}
}

func writeImage(t *testing.T, b []byte) string {
	path := filepath.Join(t.TempDir(), "image.efi")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Nothing before the start is confirmed; dbx, db and the loader one start
// at a time.
func TestShippedStartOneAtATime(t *testing.T) {
	c := newComputer(t, startVersion{"1", 0, 1})
	c.tree(startVersion{"2", 0, 2})
	c.running["a"] = startVersion{"1", 0, 2}
	confirmed := c.u.confirmed
	c.u.confirmed = func(context.Context) (bool, error) { return false, nil }
	c.writes = nil
	if err := applyShippedStart(context.Background(), c.u); err == nil || len(c.writes) != 0 {
		t.Fatalf("%v %v", err, c.writes)
	}
	c.u.confirmed = confirmed
	payload, list := dbxPayload("revoked UKI")
	os.WriteFile(filepath.Join(c.s.enroll, dbxFile), payload, 0o644)
	if err := applyShippedStart(context.Background(), c.u); err != nil {
		t.Fatal(err)
	}
	if live, _ := c.s.liveDBX(); !bytes.Equal(live, list) || !bytes.Equal(c.db(), productLists()[0]) {
		t.Fatal("dbx and db written in one start")
	}
	// The unit run again before the restart: nothing more.
	if err := applyShippedStart(context.Background(), c.u); err != nil || !bytes.Equal(c.db(), productLists()[0]) {
		t.Fatal(err)
	}
	c.restart()
	if !bytes.Equal(c.db(), productLists()[1]) {
		t.Fatal("db not written at the start after")
	}
}

// While UKIs of both keys are there, dbx waits: written, the version before
// would no longer open root.
func TestDBXWaitsForOneSigner(t *testing.T) {
	c := newComputer(t, startVersion{"1", 0, 1})
	c.update(startVersion{"2", 0, 2})
	c.restart()
	c.update(startVersion{"3", 1, 2})
	payload, list := dbxPayload("revoked UKI")
	os.WriteFile(filepath.Join(c.s.enroll, dbxFile), payload, 0o644)
	c.writes = nil
	if err := c.start(); err == nil || len(c.writes) != 0 {
		t.Fatalf("%v %v", err, c.writes)
	}
	os.Remove(filepath.Join(c.s.enroll, dbxFile))
	c.update(startVersion{"4", 1, 2})
	c.restart()
	os.WriteFile(filepath.Join(c.s.enroll, dbxFile), payload, 0o644)
	c.restart()
	if live, _ := c.s.liveDBX(); !bytes.Equal(live, list) {
		t.Fatal("dbx not written once one key signs all")
	}
}

// The loader is refused when it is not signed as the UKIs, or revoked.
func TestShippedLoaderRefused(t *testing.T) {
	for name, change := range map[string]func(*startComputer){
		"signed by the old key": func(c *startComputer) {
			os.WriteFile(c.u.loader, signedImage(c.t, []byte("l"), testSigners()[0]), 0o600)
		},
		"signed by another": func(c *startComputer) {
			os.WriteFile(c.u.loader, signedImage(c.t, []byte("l"), testSigners()[2]), 0o600)
		},
		"not signed": func(c *startComputer) { os.WriteFile(c.u.loader, efiProgram("l"), 0o600) },
		"missing":    func(c *startComputer) { os.Remove(c.u.loader) },
		"revoked by the version": func(c *startComputer) {
			p, _ := dbxPayloadOf(authenticode(c.t, c.u.loader))
			os.WriteFile(filepath.Join(c.s.enroll, dbxFile), p, 0o644)
		},
	} {
		c := newComputer(t, startVersion{"1", 0, 1})
		c.update(startVersion{"2", 0, 2})
		c.restart()
		c.update(startVersion{"3", 1, 2})
		c.restart()
		if err := c.prepare(startVersion{"4", 1, 2}); err != nil {
			t.Fatal(err)
		}
		c.slot = other(c.slot)
		// The start alone, its changes after.
		apply := c.u.confirmed
		c.u.confirmed = func(context.Context) (bool, error) { return false, nil }
		c.start()
		c.u.confirmed = apply
		change(c)
		before := c.steps
		if err := applyShippedLoader(context.Background(), c.u); err == nil || c.steps != before {
			t.Errorf("%s: %v, %d writes", name, err, c.steps-before)
		}
	}
}

// db is the product's when it holds its certificates alone, whichever of
// its lists; never with another beside.
func TestProductDB(t *testing.T) {
	k := testSigners()
	c := newComputer(t, startVersion{"1", 0, 2})
	for name, w := range map[string]struct {
		db   []byte
		want bool
	}{
		"old list": {dbOf(k[0]), true}, "both": {dbOf(k[0], k[1]), true}, "new key alone": {dbOf(k[1]), true},
		"foreign": {dbOf(k[2]), false}, "foreign beside": {dbOf(k[0], k[1], k[2]), false}, "empty": {nil, false},
		"cut": {dbOf(k[0])[:100], false},
	} {
		c.setDB(w.db)
		if ok, why := c.s.productKeysOnly(); ok != w.want {
			t.Errorf("%s: %v %s", name, ok, why)
		}
	}
	// The certificates of a new version follow what the firmware has.
	c.setDB(dbOf(k[0]))
	certs, err := c.s.startableCerts()
	if err != nil || len(certs) != 1 || !certs[0].Equal(k[0].cert) {
		t.Fatalf("%d %v", len(certs), err)
	}
	c.tree(startVersion{"9", 1, 3})
	if certs, err := c.s.startableCerts(); err == nil {
		t.Fatalf("%d certificates the firmware does not have", len(certs))
	}
	if certs, err := c.s.presentCerts(); err != nil || len(certs) != 1 || !certs[0].Equal(k[0].cert) {
		t.Fatalf("%d %v", len(certs), err)
	}
	if certs, err := c.s.versionCerts(); err != nil || len(certs) != 1 || !certs[0].Equal(k[1].cert) {
		t.Fatalf("%d %v", len(certs), err)
	}
}

// The new loader whole in the place of the old one, nothing left beside;
// what a cut left there is no obstacle.
func TestReplaceLoader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "BOOTX64.EFI")
	os.WriteFile(path, []byte("old"), 0o600)
	os.WriteFile(filepath.Join(dir, loaderAside), []byte("half wri"), 0o600)
	if err := replaceLoader(path, []byte("the new loader")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "the new loader" {
		t.Fatalf("%q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("%d files", len(entries))
	}
	// No loader to exchange with: nothing put there.
	if err := replaceLoader(filepath.Join(t.TempDir(), "BOOTX64.EFI"), []byte("new")); err == nil {
		t.Fatal("put without a loader before")
	}
}
