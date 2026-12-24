package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	contract "github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// The folder the MDM prepares for an enrolled computer that does not reach
// it (ARCHITECTURE.md 8.6, « Avec le MDM, hors ligne »).

const folderFile = "sdb1/dossier/" + policybundle.FileName

// deviceKey is the encryption key of the request the MDM approved.
func (c *enrollingComputer) deviceKey() []byte {
	c.t.Helper()
	raw, err := os.ReadFile(filepath.Join(c.agentDir, enrollmentDir, "enrollment.pb"))
	if err != nil {
		c.t.Fatal(err)
	}
	state, err := enrollment.ReadState(raw)
	if err != nil {
		c.t.Fatal(err)
	}
	envelope, request := new(enrollmentv1.SignedEnrollment), new(enrollmentv1.EnrollmentRequest)
	if err := proto.Unmarshal(state.Request, envelope); err != nil {
		c.t.Fatal(err)
	}
	if err := proto.Unmarshal(envelope.Payload, request); err != nil {
		c.t.Fatal(err)
	}
	return request.DeviceEncryptionKey
}

// settings are the documents of a lot at revision for computer, signed by
// org: a background, the export allowed or not, for everyone, and the
// policy of Lucie.
func (c *enrollingComputer) settings(org *orgcatest.Org, computer string, revision uint64, export bool, background []byte) [][]byte {
	c.t.Helper()
	sum := sha256.Sum256(background)
	var out [][]byte
	for _, d := range []struct {
		kind, person string
		locks        map[string]policy.Lock
		document     any
	}{
		{policy.MDMOrganization, "", nil, policy.Organization{Name: "Osixia", Background: policy.FileRef(hex.EncodeToString(sum[:]))}},
		{policy.MDMComputer, "", map[string]policy.Lock{"export": policy.LockAll}, policy.Computer{Export: &policy.Setting[bool]{Value: export}}},
		{policy.MDMPerson, "lucie", nil, policy.Policy{}},
	} {
		data, err := json.Marshal(d.document)
		if err != nil {
			c.t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: computer, Kind: d.kind, Person: d.person, Revision: revision, Locks: d.locks, Document: data}, org.Signer)
		if err != nil {
			c.t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

// folder is the key on which the MDM of org wrote the folder of documents.
func (c *enrollingComputer) folder(org *orgcatest.Org, computer string, device []byte, documents [][]byte, background []byte) fakeKey {
	c.t.Helper()
	sum := sha256.Sum256(background)
	made, err := contract.NewFolder(policy.MDMAnchor{Authorities: org.Authorities(), Computer: computer}, device, documents,
		map[string][]byte{hex.EncodeToString(sum[:]): background}, org.Signer, nil, c.now)
	if err != nil {
		c.t.Fatal(err)
	}
	key := fakeKey{folderFile: made.Manifest}
	for name, data := range made.Files {
		key["sdb1/dossier/"+name] = data
	}
	return key
}

func (c *enrollingComputer) transfer(key keyFiles) *policyTransfer {
	return &policyTransfer{usbNow: func() keyFiles { return key }, store: c.policies, people: c.people, iso: true, person: func() string { return "lucie" },
		now: func() time.Time { return c.now }, readFolder: c.o.ReadFolder}
}

func importRequest(token string) *agentv1.Request {
	r := &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_POLICY, UsbFile: &agentv1.UsbFile{BusId: "1-2", Path: folderFile}}
	if token != "" {
		r.Id, r.Transfer = "import", &agentv1.TransferSelection{Apply: true, OperationId: token}
	}
	return r
}

// importFolder reads the folder of tr, then applies it, by the local API.
func importFolder(t *testing.T, tr *policyTransfer) (preview *agentv1.TransferSelection, answer *agentv1.Response) {
	t.Helper()
	call := withPolicyTransfer(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, tr)
	answer = call(t.Context(), importRequest(""))
	if answer.Error != "" {
		return nil, answer
	}
	return answer.Transfer, call(t.Context(), importRequest(answer.Transfer.OperationId))
}

func TestImportMDMFolder(t *testing.T) {
	c := enrolledComputer(t)
	device, background := c.deviceKey(), bytes.Repeat([]byte("image"), 100<<10)
	first := c.folder(c.mdm, "poste-01", device, c.settings(c.mdm, "poste-01", 2, true, background), background)
	forbids := c.folder(c.mdm, "poste-01", device, c.settings(c.mdm, "poste-01", 3, false, background), background)

	tr, told := c.transfer(first), 0
	tr.changed = func() { told++ }
	preview, answer := importFolder(t, tr)
	if answer.Error != "" || told != 1 || answer.Warning != "Réglages de votre organisation appliqués." {
		t.Fatalf("first folder: %q %q, told %d", answer.Error, answer.Warning, told)
	}
	if !preview.FromMdm || !preview.Organization || !preview.Computer || len(preview.People) != 1 || preview.People[0].Name != "Lucie" {
		t.Fatalf("read: %v", preview)
	}
	if _, answer = importFolder(t, tr); answer.Error != "" || told != 1 || answer.Warning != "Cet ordinateur a déjà ces réglages." {
		t.Fatalf("again: %q %q", answer.Error, answer.Warning)
	}
	if _, answer = importFolder(t, c.transfer(forbids)); answer.Error != "" {
		t.Fatal(answer.Error)
	}

	// Kept past a restart, network or not: the export is refused, said so,
	// and nobody lifts it on the computer.
	c.start()
	tr = c.transfer(fakeKey{})
	export := &agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: &agentv1.TransferSelection{Purpose: "restore", Computer: true}}
	if _, _, err := tr.export(export); err == nil || err.Error() != "L’export est interdit par votre organisation." {
		t.Fatalf("export: %v", err)
	}
	if _, err := c.policies.SetComputer(policy.Computer{Export: &policy.Setting[bool]{Value: true}}); err == nil {
		t.Fatal("lifted on the computer")
	}
	sum := sha256.Sum256(background)
	if data, err := c.policies.File(hex.EncodeToString(sum[:])); err != nil || !bytes.Equal(data, background) {
		t.Fatalf("background: %v", err)
	}
	// The former folder brings nothing back, read nor applied.
	before := c.kept()
	if _, answer = importFolder(t, c.transfer(first)); answer.Error != folderOlder || !reflect.DeepEqual(before, c.kept()) {
		t.Fatalf("older: %q", answer.Error)
	}
	// The network back, the MDM learns what applies and gives what follows.
	if r := c.policies.MDMRevision(policy.MDMComputer, ""); r != 3 {
		t.Fatalf("revision told: %d", r)
	}
	if _, _, err := c.policies.ReceiveMDM(policystore.MDMReceived{Documents: c.settings(c.mdm, "poste-01", 4, true, background), Now: c.now}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.export(export); err != nil {
		t.Fatalf("export allowed again: %v", err)
	}
}

func TestMDMFolderRefused(t *testing.T) {
	c := enrolledComputer(t)
	other := orgcatest.New()
	device, background := c.deviceKey(), []byte("image")
	good := c.folder(c.mdm, "poste-01", device, c.settings(c.mdm, "poste-01", 2, true, background), background)
	another, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	attachment := ""
	for name := range good {
		if strings.HasSuffix(name, policybundle.FileExt) {
			attachment = name
		}
	}
	with := func(name string, data []byte) fakeKey {
		key := maps.Clone(good)
		if key[name] = data; data == nil {
			delete(key, name)
		}
		return key
	}
	const missing, notIt = "Un fichier de cet export manque sur la clé.", "Un fichier de cette politique n’est pas celui qu’elle désigne."
	before := c.kept()
	for name, r := range map[string]struct {
		key  fakeKey
		want string
	}{
		"another computer":     {c.folder(c.mdm, "poste-02", device, c.settings(c.mdm, "poste-02", 2, true, background), background), "Ce dossier a été préparé pour un autre ordinateur."},
		"another key":          {c.folder(c.mdm, "poste-01", another.PublicKey().Bytes(), c.settings(c.mdm, "poste-01", 2, true, background), background), "Ce dossier a été préparé pour un autre ordinateur."},
		"another organization": {c.folder(other, "poste-01", device, c.settings(other, "poste-01", 2, true, background), background), "Ce dossier ne vient pas de votre organisation."},
		"cut":                  {with(folderFile, good[folderFile][:1000]), "Ce fichier n’est pas une politique d’Osixia Atoll."},
		"cut to its head":      {with(folderFile, []byte(`{"format":3,"protection":"mdm"}`)), folderDamaged},
		"huge":                 {with(folderFile, make([]byte, policybundle.MaxFile+1)), "Ce fichier est trop grand."},
		"file cut":             {with(attachment, good[attachment][:10]), notIt},
		"file huge":            {with(attachment, make([]byte, policyFileMax+1)), missing},
		"file missing":         {with(attachment, nil), missing},
	} {
		if _, answer := importFolder(t, c.transfer(r.key)); answer.Error != r.want {
			t.Errorf("%s: %q", name, answer.Error)
		}
		if !reflect.DeepEqual(before, c.kept()) {
			t.Fatalf("%s: something kept", name)
		}
	}

	// Changed since it was read.
	tr := c.transfer(maps.Clone(good))
	_, _, _, preview, err := tr.importArchive(t.Context(), importRequest(""))
	if err != nil {
		t.Fatal(err)
	}
	tr.usbNow = func() keyFiles {
		return c.folder(c.mdm, "poste-01", device, c.settings(c.mdm, "poste-01", 3, true, background), background)
	}
	if _, _, _, _, err := tr.importArchive(t.Context(), importRequest(preview.OperationId)); err == nil || !reflect.DeepEqual(before, c.kept()) {
		t.Fatal("applied though changed since read")
	}

	// A computer no MDM manages, and one whose import is forbidden.
	alone, _ := computer(t, good)
	alone.readFolder = c.o.ReadFolder
	if _, answer := importFolder(t, alone); answer.Error != errFolderUnmanaged.Error() {
		t.Fatalf("no MDM: %q", answer.Error)
	}
	forbidden := policy.Computer{Import: &policy.Setting[bool]{Value: false}}
	if _, err := c.policies.SetComputer(forbidden); err != nil {
		t.Fatal(err)
	}
	if _, answer := importFolder(t, c.transfer(good)); answer.Error != errImportForbidden.Error() {
		t.Fatalf("import forbidden: %q", answer.Error)
	}
}

// cutKey does cut once a file of the folder is read.
type cutKey struct {
	fakeKey
	cut func()
}

func (k cutKey) ReadPart(bus, p string, offset uint64, length uint32) ([]byte, error) {
	if strings.HasSuffix(p, policybundle.FileExt) {
		defer k.cut()
	}
	return k.fakeKey.ReadPart(bus, p, offset, length)
}

// Cut once its files are taken, nothing of a folder applies, after a
// restart either; the same folder then applies whole.
func TestMDMFolderCut(t *testing.T) {
	c := enrolledComputer(t)
	background := []byte("image")
	key := c.folder(c.mdm, "poste-01", c.deviceKey(), c.settings(c.mdm, "poste-01", 2, false, background), background)
	tr := c.transfer(key)
	tr.usbNow = func() keyFiles { return cutKey{key, func() { _ = tr.cancelTransfer("import") }} }
	if _, answer := importFolder(t, tr); answer.Error != "Transfert annulé." {
		t.Fatalf("cut: %q", answer.Error)
	}
	c.start()
	if c.policies.MDMRevision(policy.MDMComputer, "") != 1 || !c.policies.Computer().ExportAllowed() || c.policies.Organization().Name != "" {
		t.Fatal("applied in part")
	}
	if _, answer := importFolder(t, c.transfer(key)); answer.Error != "" || c.policies.MDMRevision(policy.MDMPerson, "lucie") != 2 || c.policies.Computer().ExportAllowed() {
		t.Fatalf("again: %q", answer.Error)
	}
}

// The MDM forbids the export, or the import, while one is under way: no
// export is made, no folder applied.
func TestTransferForbiddenMeanwhile(t *testing.T) {
	c := enrolledComputer(t)
	background := []byte("image")
	receive := func(computer policy.Computer, locks map[string]policy.Lock, revision uint64) {
		data, _ := json.Marshal(computer)
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: revision, Locks: locks, Document: data}, c.mdm.Signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.policies.ReceiveMDM(policystore.MDMReceived{Documents: [][]byte{raw}, Now: c.now}); err != nil {
			t.Fatal(err)
		}
	}
	no := &policy.Setting[bool]{Value: false}
	key := c.folder(c.mdm, "poste-01", c.deviceKey(), c.settings(c.mdm, "poste-01", 9, true, background), background)
	tr := c.transfer(key)
	tr.usbNow = func() keyFiles {
		return cutKey{key, func() { receive(policy.Computer{Import: no}, map[string]policy.Lock{"import": policy.LockAll}, 2) }}
	}
	if _, answer := importFolder(t, tr); answer.Error != "L’import est interdit par votre organisation." || c.policies.MDMRevision(policy.MDMComputer, "") != 2 {
		t.Fatalf("import: %q", answer.Error)
	}

	written := fakeKey{}
	tr = c.transfer(exportHook{written, func() { receive(policy.Computer{Export: no}, map[string]policy.Lock{"export": policy.LockAll}, 3) }})
	if _, _, err := tr.export(&agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: &agentv1.TransferSelection{Purpose: "restore", Computer: true}}); err == nil || err.Error() != "L’export est interdit par votre organisation." || len(written) != 0 {
		t.Fatalf("export: %v, %d files", err, len(written))
	}
}

// exportHook does begun when an export begins.
type exportHook struct {
	fakeKey
	begun func()
}

func (k exportHook) BeginExport(bus, dir string) (exportWriter, error) {
	k.begun()
	return k.fakeKey.BeginExport(bus, dir)
}
