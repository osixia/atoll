package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferstate"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// fakeKey is a key in memory, its partition sdb1.
type fakeKey map[string][]byte

func (k fakeKey) WriteFiles(ctx context.Context, busID, dir string, files []namedFile) (string, error) {
	folder := "sdb1/" + dir
	for i := 2; ; i++ {
		taken := false
		for p := range k {
			taken = taken || strings.HasPrefix(p, folder+"/")
		}
		if !taken {
			break
		}
		folder = "sdb1/" + dir + "-" + string(rune('0'+i))
	}
	for _, f := range files {
		data := f.data
		if f.open != nil {
			r, err := f.open()
			if err != nil {
				return "", err
			}
			data, err = io.ReadAll(r)
			r.Close()
			if err != nil {
				return "", err
			}
		}
		k[folder+"/"+f.name] = bytes.Clone(data)
	}
	return folder, nil
}

func (k fakeKey) ReadPart(_, p string, offset uint64, length uint32) ([]byte, error) {
	data, ok := k[p]
	if !ok {
		return nil, errors.New("no such file")
	}
	end := min(int(offset)+int(length), len(data))
	return data[offset:end], nil
}

func (k fakeKey) ReadFile(_, p string, max uint64) ([]byte, error) {
	return k.ReadPart("", p, 0, uint32(max))
}

func (k fakeKey) Files(extensions []string, _ uint64) ([]*usbvmv1.File, []string, error) {
	var files []*usbvmv1.File
	for p, d := range k {
		for _, e := range extensions {
			if strings.HasSuffix(p, e) {
				files = append(files, &usbvmv1.File{BusId: "1-2", Path: p, Size: uint64(len(d))})
			}
		}
	}
	return files, nil, nil
}

func computer(t *testing.T, key fakeKey) (*policyTransfer, *policystore.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	people, err := openPersons(filepath.Join(dir, "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &policyTransfer{usbNow: func() keyFiles { return key }, store: store, people: people, iso: true, person: people.Current, now: time.Now, journal: filepath.Join(dir, "import-commit.json")}, store
}
func TestExportIndependentSelections(t *testing.T) {
	key := fakeKey{}
	from, _ := computer(t, key)
	for _, selection := range []string{"", "o", "c", "p", "oc", "op", "cp", "ocp"} {
		s := &agentv1.TransferSelection{
			Purpose:      "restore",
			Organization: strings.Contains(selection, "o"),
			Computer:     strings.Contains(selection, "c"),
		}
		if strings.Contains(selection, "p") {
			s.People = []*agentv1.TransferPerson{{Key: from.person(), Policy: true}}
		}
		dir, _, err := from.export(&agentv1.Request{UsbDevice: "1-2", Transfer: s, Enabled: true})
		if selection == "" {
			if err == nil || len(key) != 0 {
				t.Fatal("empty selection exported")
			}
			continue
		}
		if err != nil {
			t.Fatalf("selection %q: %v", selection, err)
		}
		bundle, err := policybundle.Open(key[dir+"/"+policybundle.FileName], "")
		if err != nil {
			t.Fatalf("selection %q: %v", selection, err)
		}
		a := bundle.Archive
		if (a.Organization != nil) != s.Organization || (a.Computer != nil) != s.Computer || len(a.People) != len(s.People) {
			t.Fatalf("selection %q: unexpected contents", selection)
		}
	}
}

func TestSelectiveArchiveAndModel(t *testing.T) {
	key := fakeKey{}
	from, store := computer(t, key)
	_, _ = store.SetOrganization(policy.Organization{Name: "Atelier"})
	_, _ = store.SetComputer(policy.Computer{PublicName: &policy.Setting[string]{Value: "Source"}, InventoryNumber: &policy.Setting[string]{Value: "INV-1"}})
	p, err := policy.Parse([]byte(`{"screenReader":{"value":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Set(from.person(), p)
	selection := &agentv1.TransferSelection{Purpose: "model", Organization: true, Computer: true, BaseState: true, People: []*agentv1.TransferPerson{{Key: from.person(), Name: "Modèle", Policy: true}}}
	computerBefore := store.Computer()
	forbidden := computerBefore
	forbidden.Export = &policy.Setting[bool]{Value: false}
	_, _ = store.SetComputer(forbidden)
	if _, _, err := from.export(&agentv1.Request{UsbDevice: "1-2", Transfer: selection}); !errors.Is(err, errExportForbidden) || len(key) != 0 {
		t.Fatalf("export forbidden: %v, %d files", err, len(key))
	}
	_, _ = store.SetComputer(computerBefore)
	dir, code, err := from.export(&agentv1.Request{UsbDevice: "1-2", Transfer: selection})
	if err != nil || len(code) != recoveryLength {
		t.Fatalf("export: %v", err)
	}
	for _, data := range key {
		if bytes.Contains(data, []byte(code)) {
			t.Fatal("code in export")
		}
	}
	file := &agentv1.UsbFile{BusId: "1-2", Path: dir + "/" + policybundle.FileName}
	to, dest := computer(t, key)
	_, _ = dest.SetComputer(policy.Computer{Import: &policy.Setting[bool]{Value: false}})
	if _, _, _, preview, err := to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code}); !errors.Is(err, errImportForbidden) || preview != nil {
		t.Fatalf("import forbidden: %v", err)
	}
	_, _ = dest.SetComputer(policy.Computer{})
	if _, needs, generated, _, err := to.importArchive(context.Background(), &agentv1.Request{UsbFile: file}); !needs || !generated || err == nil {
		t.Fatal("no code request")
	}
	if _, _, _, _, err = to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: "wrong"}); err == nil {
		t.Fatal("wrong code accepted")
	}
	_, _, _, preview, err := to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code})
	if err != nil {
		t.Fatal(err)
	}
	if len(to.people.List()) != 1 || dest.Organization().Name != "" {
		t.Fatal("preview changed destination")
	}
	if preview.PublicName || preview.InventoryNumber {
		t.Fatal("machine identity included implicitly")
	}
	preview.Apply = true
	preview.People[0].Name = "Bob"
	_, _ = dest.SetComputer(policy.Computer{Import: &policy.Setting[bool]{Value: false}})
	if _, _, _, _, err = to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code, Transfer: preview}); err == nil {
		t.Fatal("model enabled itself")
	}
	if len(to.people.List()) != 1 {
		t.Fatal("rejected model created person")
	}
	_, _ = dest.SetComputer(policy.Computer{PublicName: &policy.Setting[string]{Value: "Destination", Imposed: true}})
	if _, _, _, _, err = to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code, Transfer: preview}); err != nil {
		t.Fatal(err)
	}
	list := to.people.List()
	if len(list) != 2 || list[1].Name != "Bob" || list[1].Id == from.person() {
		t.Fatalf("people: %+v", list)
	}
	if dest.Organization().Name != "Atelier" || dest.Computer().PublicName.Value != "Destination" {
		t.Fatal("wrong documents imported")
	}
	got, _ := dest.Get(list[1].Id)
	if got.ScreenReader == nil || !got.ScreenReader.Value {
		t.Fatal("policy not imported")
	}
}
func TestPortablePolicyReportsOmittedReferences(t *testing.T) {
	kept := policy.IsletRef{Key: "work", Image: "osixia/debian"}
	missing := policy.IsletRef{Key: "other", Image: "osixia/internet"}
	replaced := policy.IsletRef{Key: "work", Image: "osixia/internet"}
	p := policy.Policy{
		Islets: map[string]policy.Islet{"work": {Image: kept.Image}},
		Archipelagos: map[string]policy.Archipelago{
			"work":  {Islets: []policy.IsletRef{kept, missing}},
			"other": {Islets: []policy.IsletRef{missing}},
		},
		DefaultIslet:         &policy.Setting[policy.IsletRef]{Value: replaced},
		HomeEnvironmentOrder: &policy.Setting[policy.HomeEnvironmentOrder]{Value: policy.HomeEnvironmentOrder{"islet-00000001", "other"}},
	}
	var omitted referenceOmissions
	got := portablePolicy(p, map[string]string{"work": "islet-00000001"}, &omitted)
	if got.DefaultIslet != nil || len(got.Archipelagos) != 1 || !slices.Equal(got.Archipelagos["work"].Islets, []policy.IsletRef{kept}) ||
		!slices.Equal(got.HomeEnvironmentOrder.Value, policy.HomeEnvironmentOrder{"work"}) {
		t.Fatal("references were lost, kept or remapped incorrectly")
	}
	if omitted != (referenceOmissions{archipelago: true, startup: true, home: true}) {
		t.Fatalf("omissions: %+v", omitted)
	}
}

func TestSelectionRefusedBeforePublication(t *testing.T) {
	key := fakeKey{}
	to, store := computer(t, key)
	a := policybundle.Archive{Purpose: "restore", People: []policybundle.Person{{Key: "source", Name: "Source"}}}
	s := summary(a)
	s.Apply = true
	s.People[0].Name = "Alice"
	s.People = append(s.People, &agentv1.TransferPerson{Key: "unknown", Name: "Intrus"})
	if err := to.applyArchive(t.Context(), a, s, &referenceOmissions{}); err == nil || len(to.people.List()) != 1 {
		t.Fatal("partial publication")
	}
	_, _ = store.SetOrganization(policy.Organization{Name: "Destination"})
	a.Organization = &policy.Organization{Name: "Autre"}
	s = summary(a)
	s.Apply = true
	if err := to.applyArchive(t.Context(), a, s, &referenceOmissions{}); err == nil || store.Organization().Name != "Destination" {
		t.Fatal("organization replaced")
	}
}

func TestImportPreparesPersonalDataBeforeChangingDocuments(t *testing.T) {
	to, store := computer(t, fakeKey{})
	a := policybundle.Archive{
		Purpose:      "restore",
		Organization: &policy.Organization{Name: "Atelier"},
		Computer:     &policy.Computer{PublicName: &policy.Setting[string]{Value: "Source"}},
		People:       []policybundle.Person{{Key: "source", Name: "Alice"}},
	}
	s := summary(a)
	s.Apply = true
	failure := errors.New("transfer interrupted")
	if err := to.applyArchive(t.Context(), a, s, &referenceOmissions{}, func(context.Context, string, policybundle.Person) error {
		if store.Organization().Name != "" || store.Computer().PublicName != nil {
			t.Fatal("documents changed before personal data was prepared")
		}
		return failure
	}); !errors.Is(err, failure) {
		t.Fatalf("expected preparation failure, got %v", err)
	}
	if len(to.people.List()) != 1 || store.Organization().Name != "" || store.Computer().PublicName != nil {
		t.Fatal("failed personal preparation changed published data")
	}
	if err := to.applyArchive(t.Context(), a, s, &referenceOmissions{}, func(context.Context, string, policybundle.Person) error {
		_, err := store.SetComputer(policy.Computer{Import: &policy.Setting[bool]{Value: false, Imposed: true}})
		return err
	}); err == nil || store.Computer().ImportAllowed() || len(to.people.List()) != 1 {
		t.Fatal("a model restriction changed during preparation was lost")
	}
}

// Imported on a computer that has its own private network, or gets it by
// the same import, a person loses what they gave the computer, their
// networks and islets kept, and it is said; the import does not fail.
func TestImportDropsTheComputerUses(t *testing.T) {
	uses := []*agentv1.Use{{Environment: "_host", Required: true}, {Environment: "islet-00000001", On: true}}
	raw, err := proto.Marshal(&agentv1.StoredState{Version: 2, ComputerMark: "former", Places: []*agentv1.Place{{Id: "0123456789ab", Name: "Bureau", AllowedIps: []string{"10.0.0.0/8"}, OnSite: true, Uses: uses}}})
	if err != nil {
		t.Fatal(err)
	}
	own := policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Imposed: true, Value: policy.ComputerVPN{Name: "Siège", Type: policy.VPNWireGuard,
		Endpoint: "vpn.example.org:51820", ServerKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", AllowedIPs: []string{"0.0.0.0/0"}}}}
	for name, c := range map[string]struct {
		before policy.Computer
		with   *policy.Computer
		mark   string
		drops  bool
	}{
		"none":           {},
		"already there":  {before: own, drops: true},
		"in the import":  {with: &own, drops: true},
		"gone by import": {before: own, with: &policy.Computer{}, mark: "last", drops: true},
		"gone before":    {mark: "last", drops: true},
		"exported since": {mark: "former"},
	} {
		to, store := computer(t, fakeKey{})
		to.computerMark = func() string { return c.mark }
		if _, err := store.SetComputer(c.before); err != nil {
			t.Fatal(err)
		}
		a := policybundle.Archive{Purpose: "restore", Computer: c.with, People: []policybundle.Person{{Key: "source", Name: "Alice", Settings: true,
			Islets: []string{"work"}, SourceIslets: map[string]string{"work": "islet-00000001"}, Policy: policy.Policy{Islets: map[string]policy.Islet{"work": {Image: "osixia/debian"}}},
			Agent: transferstate.State{"network-state.pb": raw}}}}
		s := summary(a)
		s.Apply = true
		s.People[0].Settings, s.People[0].Islets = true, []string{"work"}
		var omitted referenceOmissions
		var got agentv1.StoredState
		stop := errors.New("seen")
		err := to.applyArchive(t.Context(), a, s, &omitted, func(_ context.Context, _ string, p policybundle.Person) error {
			if err := proto.Unmarshal(p.Agent["network-state.pb"], &got); err != nil {
				return err
			}
			return stop
		})
		if !errors.Is(err, stop) || len(got.Places) != 1 {
			t.Fatalf("%s: %v %v", name, err, &got)
		}
		want := 2
		if c.drops {
			want = 1
		}
		if u := got.Places[0].Uses; len(u) != want || u[want-1].Environment != "islet-00000001" || omitted.computer != c.drops || strings.Contains(omitted.message(), "son propre réseau privé") != c.drops {
			t.Fatalf("%s: uses %v, told %q", name, u, omitted.message())
		}
	}
}

// Exported from a space not opened since the computer had its own network,
// the uses of before do not leave: a computer that never had any would take
// them up.
func TestExportLeavesFormerComputerUses(t *testing.T) {
	uses := []*agentv1.Use{{Environment: "_host", Required: true}}
	raw, err := proto.Marshal(&agentv1.StoredState{Version: 2, ComputerMark: "former", Places: []*agentv1.Place{{Id: "0123456789ab", Name: "Bureau", AllowedIps: []string{"10.0.0.0/8"}, OnSite: true, ProbeUrl: "https://10.1.2.3/", ProbeFingerprint: strings.Repeat("ab", 32), Uses: uses}}})
	if err != nil {
		t.Fatal(err)
	}
	space := t.TempDir()
	dir, err := personaldir.Open(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Write("network-state.pb", raw); err != nil {
		t.Fatal(err)
	}
	dir.Close()
	for mark, want := range map[string]int{"": 1, "former": 1, "last": 0} {
		p := policybundle.Person{Settings: true}
		var omitted referenceOmissions
		if err := captureTransferState(space, os.Getuid(), &p, &omitted, mark); err != nil || omitted.computer != (want == 0) {
			t.Fatal(err, omitted)
		}
		var got agentv1.StoredState
		if err := proto.Unmarshal(p.Agent["network-state.pb"], &got); err != nil || len(got.Places) != 1 || len(got.Places[0].Uses) != want {
			t.Fatalf("%q: %v %v", mark, err, &got)
		}
	}
}

type fakeExport struct {
	k   fakeKey
	dir string
}

func (k fakeKey) BeginExport(busID, dir string) (exportWriter, error) {
	folder := "sdb1/" + dir
	for i := 2; ; i++ {
		taken := false
		for name := range k {
			if strings.HasPrefix(name, folder+"/") {
				taken = true
				break
			}
		}
		if !taken {
			break
		}
		folder = "sdb1/" + dir + "-" + strconv.Itoa(i)
	}
	return &fakeExport{k: k, dir: folder}, nil
}
func (w *fakeExport) Dir() string { return w.dir }
func (w *fakeExport) Write(ctx context.Context, name string, r io.Reader, size int64) error {
	data, err := io.ReadAll(contextReader{ctx: ctx, r: io.LimitReader(r, size+1)})
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("wrong file size")
	}
	w.k[w.dir+"/"+name] = data
	return nil
}

// The fixed addresses the MDM gives this computer stay out of an export.
func TestExportWithoutFixedAddresses(t *testing.T) {
	key := fakeKey{}
	from, store := computer(t, key)
	document, err := json.Marshal(policy.Computer{LocalAddresses: &policy.Setting[bool]{},
		FixedAddresses: &policy.Setting[[]policy.FixedAddress]{Value: []policy.FixedAddress{{AnyCard: true, Address: "192.168.1.20", Mask: 24}}}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: 1, Document: document}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}, [][]byte{raw}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	dir, _, err := from.export(&agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: &agentv1.TransferSelection{Purpose: "restore", Computer: true}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := policybundle.Open(key[dir+"/"+policybundle.FileName], "")
	if err != nil || b.Archive.Computer == nil || b.Archive.Computer.FixedAddresses != nil {
		t.Fatalf("exported: %+v %v", b.Archive.Computer, err)
	}
	if store.ShownComputer().FixedAddresses == nil {
		t.Fatal("no longer in force")
	}
}
