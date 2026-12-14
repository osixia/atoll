package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
)

func TestExportDiskGuardRejectsSnapshotTable(t *testing.T) {
	dir := t.TempDir()
	tree, err := transferfiles.Open(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	var header [72]byte
	copy(header[:4], "QFI\xfb")
	binary.BigEndian.PutUint32(header[4:8], 3)
	for _, count := range []uint32{0, 1} {
		binary.BigEndian.PutUint32(header[60:64], count)
		if err := os.WriteFile(filepath.Join(dir, "disk.qcow2"), header[:], 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkExportDisk(tree, "disk.qcow2"); (err != nil) != (count != 0) {
			t.Fatalf("snapshot count %d: %v", count, err)
		}
	}
}

func TestRepairPendingImportPreservesCiphertextAndReplacesActivation(t *testing.T) {
	key := fakeKey{}
	tr, store := computer(t, key)
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	const administratorCode = "code de l’atelier"
	recovery := newAdminRecovery(a, filepath.Join(dir, "vaults"))
	if err := recovery.setCode("", administratorCode); err != nil {
		t.Fatal(err)
	}
	tr.pending, err = openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), recovery)
	if err != nil {
		t.Fatal(err)
	}
	tr.admitted, err = openAdmissions(filepath.Join(dir, "admission.json"), tr.person, func() bool { return true }, a.Check)
	if err != nil {
		t.Fatal(err)
	}
	id, err := newPersonID()
	if err != nil {
		t.Fatal(err)
	}
	oldCode, err := secretcode.New()
	if err != nil {
		t.Fatal(err)
	}
	source, err := policybundle.NewSealer("", false)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("un document à récupérer")
	sum := sha256.Sum256(data)
	file := portable.File{Path: "lettre.txt", Size: int64(len(data)), Print: hex.EncodeToString(sum[:])}
	var stream bytes.Buffer
	if err := source.SealStream(file.Print, file.Size, bytes.NewReader(data), &stream); err != nil {
		t.Fatal(err)
	}
	key["export/"+file.Print+".stream"] = stream.Bytes()
	person := policybundle.Person{Key: "source", Name: "Alice", Settings: true, Files: []portable.File{file}}
	if err := tr.pending.Prepare(t.Context(), id, oldCode, person, nil, source, key, "1-2", "export"); err != nil {
		t.Fatal(err)
	}
	if err := tr.pending.ReconcilePeople(tr.people.Known); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(tr.pending.dir, ".orphan-"+id, file.Print+".stream")
	before, err := os.ReadFile(orphan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.pending.orphanOptions(""); err == nil {
		t.Fatal("orphan identity was readable without the administrator code")
	}
	options, err := tr.pending.orphanOptions(administratorCode)
	if err != nil || len(options) != 1 || options[0].Name != "Alice" || options[0].Key != id {
		t.Fatalf("authenticated list: %v %v", options, err)
	}
	if _, err := store.SetComputer(policy.Computer{Import: &policy.Setting[bool]{Value: false, Imposed: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.repairPendingImport(id, administratorCode, ""); err == nil || tr.people.Known(id) {
		t.Fatal("repair bypassed the destination import policy")
	}
	if _, err := store.SetComputer(policy.Computer{}); err != nil {
		t.Fatal(err)
	}
	result, err := tr.repairPendingImport(id, administratorCode, "")
	if err != nil || result.Person != id || result.Code == oldCode || !tr.people.Known(id) || !tr.pending.NeedsCode(id) {
		t.Fatalf("repair did not restore the identity with a new activation: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(tr.pending.dir, id, file.Print+".stream"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("repair changed the encrypted document")
	}
	if err := tr.pending.Unlock(id, oldCode); err == nil {
		t.Fatal("old activation still works")
	}
	if err := tr.pending.Unlock(id, result.Code); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.repairPendingImport(id, administratorCode, ""); err == nil {
		t.Fatal("repair accepted an already published person")
	}
}

func TestOrphanActivationStillOpensAfterRetryWithoutRecoveryKey(t *testing.T) {
	p, err := openPendingImports(t.TempDir(), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := newPersonID()
	if err != nil {
		t.Fatal(err)
	}
	code, err := secretcode.New()
	if err != nil {
		t.Fatal(err)
	}
	content, err := secretcode.New()
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := p.ticket(id, code, content)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := policybundle.NewSealer(content, true)
	if err != nil {
		t.Fatal(err)
	}
	header, err := bundle.Manifest(policybundle.Archive{Purpose: "restore", People: []policybundle.Person{{Key: id, Name: "Alice"}}})
	if err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(p.dir, ".orphan-"+id)
	if err := os.Mkdir(orphan, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphan, "activation.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphan, policybundle.FileName), header, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		person, got, err := p.prepareOrphanWithActivation(code)
		if err != nil || person.Key != id || got != code {
			t.Fatalf("could not recover with the existing activation code: %v", err)
		}
	}
}
