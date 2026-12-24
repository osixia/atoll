package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

const closedUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

// closedFixture is alice's vault opened for an export: one islet that ran,
// its disk over a common image, its firmware beside it.
type closedFixture struct {
	t             *testing.T
	tr            *policyTransfer
	source        exportSpace
	id, image     string
	storage       string
	anchor        string
	definition    *vaultv1.ManagedBackup
	open          bool
	convert       func(dir string)
	converted     int
	closed        int
	defineFailure error
}

func newClosedFixture(t *testing.T) *closedFixture {
	t.Helper()
	for _, name := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
	}
	dir := t.TempDir()
	f := &closedFixture{t: t, source: exportSpace{filepath.Join(dir, "space"), uint32(os.Getuid())}}
	seed := filepath.Join(dir, "seed.qcow2")
	f.run("qemu-img", "create", "-f", "qcow2", seed, "1G")
	raw, err := os.ReadFile(seed)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _, image := imageFile(t, string(raw), nil)
	images := filepath.Join(dir, "images")
	f.image, f.anchor = image, filepath.Join(images, image, "reference.qcow2")
	f.write(f.anchor, raw, 0444)
	f.write(filepath.Join(images, image, "manifest.json"), manifest, 0444)

	trusted, err := envlist.Open(filepath.Join(dir, "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := trusted.Add(envlist.Identity{Person: "alice", Image: image}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.id = entry.ID
	if err := trusted.BindDomain(f.id, "alice", closedUUID, isletUIDBase+entry.Index); err != nil {
		t.Fatal(err)
	}
	if err := trusted.SetManagedFresh(f.id, "alice", closedUUID, false); err != nil {
		t.Fatal(err)
	}
	f.storage = filepath.Join(f.source.path, ".osixia-atoll-agent", "islets", f.id)
	f.write(filepath.Join(f.storage, "tpm", closedTPMState[4:]), []byte("guest TPM"), 0600)
	f.write(filepath.Join(f.storage, "tpm", ".lock"), nil, 0600)
	f.write(filepath.Join(f.storage, "uefi-vars.fd"), []byte("guest variables"), 0600)
	f.write(filepath.Join(f.source.path, "islets", f.id, "islet.json"), []byte(`{"image":"`+strings.Repeat("e", 64)+`","name":"Atelier"}`), 0600)
	disk := filepath.Join(f.storage, "disk.qcow2")
	f.run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", f.anchor, disk)
	f.run("qemu-io", "-f", "qcow2", "-c", "write -P 0xb3 0 4k", disk)
	f.run("qemu-img", "snapshot", "-c", "old-state", disk)
	f.run("qemu-io", "-f", "qcow2", "-c", "write -P 0xa5 0 4k", disk)
	f.rebase(filepath.Join(agentipc.Images, image, "reference.qcow2"))

	uid := uint32(os.Getuid())
	in := filepath.Join(agentipc.IsletStorage, "alice", f.id)
	f.definition = &vaultv1.ManagedBackup{Uid: uid, Gid: uint32(os.Getgid()),
		Disk: filepath.Join(in, "disk.qcow2"), Nvram: filepath.Join(in, "uefi-vars.fd"), Tpm: filepath.Join(in, "tpm")}
	f.tr = &policyTransfer{person: func() string { return "bob" }, exportWork: filepath.Join(dir, "work"),
		islets: &islets{images: images, trusted: trusted},
		closedDefinition: func(_ context.Context, e envlist.Entry) (*vaultv1.ManagedBackup, error) {
			if e.ID != f.id || e.DomainUUID != closedUUID {
				t.Fatalf("definition of another islet: %+v", e)
			}
			return f.definition, f.defineFailure
		},
		vaults: &vaults{call: f.call},
	}
	return f
}

func (f *closedFixture) run(name string, args ...string) {
	f.t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		f.t.Fatalf("%s %v: %v %s", name, args, err, out)
	}
}

func (f *closedFixture) write(path string, data []byte, mode os.FileMode) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *closedFixture) rebase(parent string) {
	f.run("qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", parent, filepath.Join(f.storage, "disk.qcow2"))
}

// call is the vault service, its conversion over the common image.
func (f *closedFixture) call(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
	reply := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
	if r.Person != "alice" {
		f.t.Fatalf("vault of %s", r.Person)
	}
	work := filepath.Join(f.tr.exportWork, "alice")
	switch r.Operation {
	case vaultv1.Operation_OPERATION_STATE:
		reply.Exists, reply.Open = true, f.open
	case vaultv1.Operation_OPERATION_OPEN_EXPORT_WORK:
		return reply, os.MkdirAll(work, 0700)
	case vaultv1.Operation_OPERATION_CLOSE_EXPORT:
		f.closed++
	case vaultv1.Operation_OPERATION_CONVERT_EXPORT_DISK:
		f.converted++
		dir := filepath.Join(work, r.WorkIslet)
		input := filepath.Join(dir, vault.ExportDiskInput)
		if f.convert != nil {
			f.convert(dir)
			return reply, nil
		}
		size, err := diskimage.Tools{}.Rebase(ctx, input, f.anchor, 1<<30)
		if err != nil {
			return nil, err
		}
		return reply, diskimage.Tools{}.Convert(ctx, input, filepath.Join(dir, vault.ExportDiskOutput), f.anchor, []string{f.anchor}, size)
	default:
		f.t.Fatalf("unexpected operation %s", r.Operation)
	}
	return reply, nil
}

func (f *closedFixture) capture(ctx context.Context) (*policybundle.Person, *policybundle.Bundle, *fakeExport, error) {
	f.t.Helper()
	p := &policybundle.Person{Key: "alice", Islets: []string{"bureau"}, SourceIslets: map[string]string{"bureau": f.id},
		Policy: policy.Policy{Islets: map[string]policy.Islet{"bureau": {InitialImage: f.image}}}}
	b, err := policybundle.NewSealer("", false)
	if err != nil {
		f.t.Fatal(err)
	}
	w := &fakeExport{k: fakeKey{}, dir: "export"}
	return p, b, w, f.tr.capturePerson(ctx, p, f.source, b, w, map[string]bool{}, false, &referenceOmissions{}, "")
}

func (f *closedFixture) snapshot() map[string]string {
	f.t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(f.source.path, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files[path] = info.Mode().String() + info.ModTime().String()
		if d.Type().IsRegular() {
			raw, err := os.ReadFile(path)
			files[path] += string(raw)
			return err
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return files
}

// The disk, the boot variables and the TPM of an islet of a closed space go
// together, without its backups, up to what the import restores from.
func TestClosedIsletCarriesItsDiskAndFirmware(t *testing.T) {
	f := newClosedFixture(t)
	before := f.snapshot()
	p, b, w, err := f.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if f.closed == 0 {
		t.Fatal("the vault stayed open")
	}
	after := f.snapshot()
	if len(before) != len(after) {
		t.Fatal("the vault changed")
	}
	for path, was := range before {
		if after[path] != was {
			t.Fatalf("%s changed", path)
		}
	}
	islet, ok := portableRestores("package", *p).Islets["bureau"]
	if !ok || islet.Image != f.image || len(islet.Layers) != 0 || len(islet.Firmware) != 2 {
		t.Fatalf("not restorable: %+v", islet)
	}
	contents := map[string][]byte{}
	for _, file := range append(slices.Clone(islet.Firmware), islet.Disk) {
		var out bytes.Buffer
		if err := b.OpenStream(file.Print, file.StoredSize(), bytes.NewReader(w.k["export/"+file.Print+".stream"]), &out); err != nil {
			t.Fatalf("%s: %v", file.Path, err)
		}
		contents[strings.TrimPrefix(file.Path, "islets/"+f.id+"/")] = out.Bytes()
	}
	if string(contents["uefi-vars.fd"]) != "guest variables" || string(contents[closedTPMState]) != "guest TPM" {
		t.Fatalf("firmware lost: %v", contents)
	}
	disk := contents["disk.qcow2"]
	if !bytes.Contains(disk, bytes.Repeat([]byte{0xa5}, 4096)) || bytes.Contains(disk, bytes.Repeat([]byte{0xb3}, 4096)) {
		t.Fatal("not the current state alone")
	}
	for _, file := range p.Files {
		if strings.HasSuffix(file.Path, ".lock") {
			t.Fatal("the lock of the TPM left")
		}
	}
}

func TestClosedIsletRefusals(t *testing.T) {
	remove := func(name string) func(*closedFixture) {
		return func(f *closedFixture) {
			if err := os.Remove(filepath.Join(f.storage, name)); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	link := func(name string) func(*closedFixture) {
		return func(f *closedFixture) {
			target := filepath.Join(f.t.TempDir(), "elsewhere")
			f.write(target, []byte("private"), 0600)
			remove(name)(f)
			if err := os.Symlink(target, filepath.Join(f.storage, name)); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	any := errors.New("any refusal")
	for name, c := range map[string]struct {
		change func(*closedFixture)
		want   error
	}{
		"parent elsewhere": {func(f *closedFixture) { f.rebase("/etc/shadow") }, errClosedMismatch},
		"parent of another image": {func(f *closedFixture) {
			f.rebase(filepath.Join(agentipc.Images, strings.Repeat("d", 64), "reference.qcow2"))
		}, errClosedMismatch},
		"no parent":         {func(f *closedFixture) { f.rebase("") }, errClosedMismatch},
		"disk missing":      {remove("disk.qcow2"), errClosedMismatch},
		"disk link":         {link("disk.qcow2"), errClosedMismatch},
		"variables link":    {link("uefi-vars.fd"), any},
		"TPM link":          {link(closedTPMState), any},
		"variables missing": {remove("uefi-vars.fd"), errClosedPending},
		"TPM missing":       {remove(closedTPMState), errClosedPending},
		"restored without its TPM": {func(f *closedFixture) {
			trusted := f.tr.islets.trusted
			if err := errors.Join(trusted.SetManagedFresh(f.id, "alice", closedUUID, true), trusted.BeginManagedRestore(f.id, "alice", closedUUID)); err != nil {
				f.t.Fatal(err)
			}
			remove(closedTPMState)(f)
		}, errClosedPending},
		"TPM file too large": {func(f *closedFixture) {
			f.write(filepath.Join(f.storage, "tpm/big"), make([]byte, closedMaxTPMFile+1), 0600)
		}, errClosedMismatch},
		"unfinished restoration": {func(f *closedFixture) {
			f.write(filepath.Join(f.storage, ".osixia-atoll-backups/disk.qcow2/restore.json"), []byte("{}"), 0600)
		}, errClosedPending},
		"unfinished change": {func(f *closedFixture) {
			f.write(filepath.Join(f.storage, "version-change.json"), []byte(`{"change":{"id":"`+strings.Repeat("a", 32)+`","kind":"switch"},"phase":"saved","names":["disk.qcow2"]}`), 0600)
		}, errClosedPending},
		"directory open to others": {func(f *closedFixture) {
			if err := os.Chmod(f.storage, 0755); err != nil {
				f.t.Fatal(err)
			}
		}, errClosedMismatch},
		"directory of another account": {func(f *closedFixture) { f.definition.Uid++ }, errClosedMismatch},
		"not confirmed by libvirt":     {func(f *closedFixture) { f.defineFailure = errClosedPending }, errClosedPending},
		"disk of the session": {func(f *closedFixture) {
			f.write(filepath.Join(f.source.path, "islets", f.id, "tpm", "planted"), []byte("planted"), 0600)
		}, errIsletTwice},
		"space opened meanwhile": {func(f *closedFixture) { f.open = true }, errClosedOpened},
		"islet of another person": {func(f *closedFixture) {
			trusted, err := envlist.Open(filepath.Join(f.t.TempDir(), "environments.json"), nil)
			if err != nil {
				f.t.Fatal(err)
			}
			f.tr.islets.trusted = trusted
		}, errClosedMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClosedFixture(t)
			c.change(f)
			_, _, _, err := f.capture(t.Context())
			if err == nil || c.want != any && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if f.closed == 0 {
				t.Fatal("the vault stayed open")
			}
			if name != "space opened meanwhile" && f.converted != 0 {
				t.Fatal("QEMU read a refused disk")
			}
		})
	}
}

// A finished change of version is no obstacle, and a new islet without its
// firmware yet neither.
func TestClosedIsletSettled(t *testing.T) {
	f := newClosedFixture(t)
	f.write(filepath.Join(f.storage, "version-change.json"), []byte(`{"change":{"id":"`+strings.Repeat("a", 32)+`","kind":"switch"},"phase":"done","names":["disk.qcow2"]}`), 0600)
	if err := f.tr.islets.trusted.SetManagedFresh(f.id, "alice", closedUUID, true); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(f.storage, "tpm")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.capture(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestClosedIsletCancelled(t *testing.T) {
	f := newClosedFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := f.capture(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("not cancelled: %v", err)
	}
	f = newClosedFixture(t)
	ctx, cancel = context.WithCancel(t.Context())
	f.convert = func(string) { cancel() }
	if _, _, _, err := f.capture(ctx); err == nil || f.converted != 1 || f.closed == 0 {
		t.Fatalf("cancelled during the conversion: %v, closed %d times", err, f.closed)
	}
}

// The state of base and the settings alone read nothing of the islet.
func TestBaseStateNeedsNoClosedIslet(t *testing.T) {
	f := newClosedFixture(t)
	f.defineFailure = errors.New("libvirt asked")
	p := &policybundle.Person{Key: "alice", Settings: true, SourceIslets: map[string]string{"bureau": f.id},
		Policy: policy.Policy{Islets: map[string]policy.Islet{"bureau": {InitialImage: f.image}}}}
	b, err := policybundle.NewSealer("", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.tr.capturePerson(t.Context(), p, f.source, b, &fakeExport{k: fakeKey{}, dir: "export"}, map[string]bool{}, true, &referenceOmissions{}, ""); err != nil {
		t.Fatal(err)
	}
	for _, file := range p.Files {
		if strings.HasPrefix(file.Path, "islets/") {
			t.Fatalf("%s left in the state of base", file.Path)
		}
	}
}

func TestClosedDefinitionIsTheIsletOfItsPerson(t *testing.T) {
	entry := envlist.Entry{ID: "islet-aaaaaaaa", Index: 3, Islet: true, Person: "alice", DomainUUID: closedUUID, QEMUUser: isletUIDBase + 3}
	define := func(transient bool, change func(*isletdomain.Domain)) []byte {
		t.Helper()
		dir := filepath.Join(agentipc.IsletStorage, "alice", entry.ID)
		d := isletdomain.Domain{ID: entry.ID, UUID: closedUUID, UID: entry.QEMUUser, GID: entry.QEMUUser, TAP: vpn.Tap(entry.Index), MAC: "52:54:00:10:20:30",
			Disk: filepath.Join(dir, "disk.qcow2"), NVRAM: filepath.Join(dir, "uefi-vars.fd"), PrivateDisk: true, Transient: transient,
			GuestAgent: agentipc.ManagedGuestAgentSocket(entry.ID), Files: agentipc.ManagedFilesSocket(entry.ID),
			TPMSocket: agentipc.ManagedTPMSocket(entry.ID), MemoryMiB: 1024, CPUs: 1, Screens: 1}
		if change != nil {
			change(&d)
		}
		raw, err := d.Definition("linux")
		if err != nil {
			t.Fatal(err)
		}
		return []byte(raw)
	}
	if got, err := closedFiles(define(false, nil), entry); err != nil || got.Tpm == "" || got.Nvram == "" {
		t.Fatalf("refused: %v %v", got, err)
	}
	for name, raw := range map[string][]byte{
		"starts afresh":      define(true, nil),
		"disk of bob":        define(false, func(d *isletdomain.Domain) { d.Disk = strings.Replace(d.Disk, "/alice/", "/bob/", 1) }),
		"variables of bob":   define(false, func(d *isletdomain.Domain) { d.NVRAM = strings.Replace(d.NVRAM, "/alice/", "/bob/", 1) }),
		"another account":    define(false, func(d *isletdomain.Domain) { d.UID++ }),
		"not a definition":   []byte("<domain>"),
		"no disk whatsoever": []byte("<domain/>"),
	} {
		if _, err := closedFiles(raw, entry); !errors.Is(err, errClosedMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	var none *managedIslets
	if _, err := none.closedDefinition(t.Context(), entry); !errors.Is(err, errClosedMismatch) {
		t.Fatalf("without libvirt: %v", err)
	}
	m := &managedIslets{domains: map[string]*managedIslet{entry.ID: {uuid: closedUUID, owner: "bob"}}}
	if _, err := m.closedDefinition(t.Context(), entry); !errors.Is(err, errClosedMismatch) {
		t.Fatalf("registered for another person: %v", err)
	}
}

// An islet over a frozen image, itself over an image of the person: both are
// found as the agent keeps them, whatever the record of the session says,
// and a frozen image that changed is refused.
func TestClosedIsletOverImagesOfThePerson(t *testing.T) {
	for _, tampered := range []bool{false, true} {
		f := newClosedFixture(t)
		root, common := f.image, f.tr.islets.images
		own := filepath.Join(f.source.path, "islets", "references", "images")
		manifest, _, image := imageFile(t, "image of alice", func(m map[string]any) {
			m["from"] = map[string]any{"name": "Internet", "version": "1", "sha256": root, "capacity": 1073741824}
		})
		f.write(filepath.Join(own, image, "reference.qcow2"), []byte("image of alice"), 0444)
		f.write(filepath.Join(own, image, "manifest.json"), manifest, 0444)
		if err := os.Symlink(filepath.Join(common, root), filepath.Join(own, root)); err != nil {
			t.Fatal(err)
		}
		layer := filepath.Join(t.TempDir(), "layer.qcow2")
		f.run("qemu-img", "create", "-f", "qcow2", layer, "2G")
		raw, err := os.ReadFile(layer)
		if err != nil {
			t.Fatal(err)
		}
		_, _, frozen := imageFile(t, string(raw), nil)
		if tampered {
			raw = append(raw, 0)
		}
		f.write(filepath.Join(own, frozen, "reference.qcow2"), raw, 0444)
		f.write(filepath.Join(own, frozen, "manifest.json"), manifest, 0444)
		f.write(filepath.Join(own, frozen, "frozen.json"), []byte(`{"parent":"`+image+`","from":"","created":1}`), 0444)

		trusted, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := trusted.Add(envlist.Identity{Person: "alice", Image: image, Parent: root}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(trusted.BindDomain(entry.ID, "alice", closedUUID, isletUIDBase+entry.Index), trusted.SetReference(entry.ID, "alice", frozen)); err != nil {
			t.Fatal(err)
		}
		f.rebase(filepath.Join(agentipc.IsletReferences, "alice", "images", frozen, "reference.qcow2"))
		if err := os.Rename(f.storage, filepath.Join(filepath.Dir(f.storage), entry.ID)); err != nil {
			t.Fatal(err)
		}
		f.tr.islets.trusted, f.id, f.image = trusted, entry.ID, image
		f.convert = func(dir string) {
			job, err := os.ReadFile(filepath.Join(dir, vault.ExportDiskJob))
			if err != nil {
				t.Fatal(err)
			}
			var got vault.ExportJob
			if err := json.Unmarshal(job, &got); err != nil {
				t.Fatal(err)
			}
			if got.Image != image || got.Carried != 1 || !slices.Equal(got.Parents, []string{root}) || !slices.Equal(got.Layers, []string{frozen}) {
				t.Fatalf("job %+v", got)
			}
			if raw, err := os.ReadFile(filepath.Join(dir, vault.ExportLayerName(image))); err != nil || string(raw) != "image of alice" {
				t.Fatalf("image of the person not given: %v", err)
			}
			f.run("qemu-img", "create", "-f", "qcow2", filepath.Join(dir, vault.ExportDiskOutput), "1G")
		}
		p, _, _, err := f.capture(t.Context())
		if tampered {
			if !errors.Is(err, errClosedMismatch) || f.converted != 0 {
				t.Fatalf("a changed frozen image accepted: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if islet := portableRestores("package", *p).Islets["bureau"]; islet.Image != image || len(islet.Layers) != 1 || islet.Layers[0].Print != frozen {
			t.Fatalf("not restorable: %+v", islet)
		}
	}
}

// Libvirt must say the islet off, without a saved state, under its name.
// Only questions are asked: the double refuses any other command.
func TestClosedDefinitionAsksLibvirt(t *testing.T) {
	dir := t.TempDir()
	const id = "islet-aaaaaaaa"
	entry := envlist.Entry{ID: id, Index: 3, Islet: true, Person: "alice", DomainUUID: closedUUID, QEMUUser: isletUIDBase + 3}
	storage := filepath.Join(agentipc.IsletStorage, "alice", id)
	definition, err := (isletdomain.Domain{ID: id, UUID: closedUUID, UID: entry.QEMUUser, GID: entry.QEMUUser, TAP: vpn.Tap(3), MAC: "52:54:00:10:20:30",
		Disk: filepath.Join(storage, "disk.qcow2"), NVRAM: filepath.Join(storage, "uefi-vars.fd"), PrivateDisk: true,
		TPMSocket: agentipc.ManagedTPMSocket(id), MemoryMiB: 1024, CPUs: 1, Screens: 1}).Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/bash
case "$4" in
domname) echo "$NAME" ;;
domstats) echo "state.state=$STATE" ;;
list) echo "$SAVED" ;;
dumpxml) echo "$(<"$XML")" ;;
*) exit 1 ;;
esac
`
	for name, data := range map[string]string{"virsh": script, "domain.xml": definition} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("XML", filepath.Join(dir, "domain.xml"))
	busy := &managedIslet{uuid: closedUUID, owner: "alice"}
	busy.op.Lock()
	for _, c := range []struct {
		why, name, state, saved string
		m                       *managedIslets
		want                    error
	}{
		{"off", agentipc.EnvironmentDomain(id), "5", "", &managedIslets{}, nil},
		{"running", agentipc.EnvironmentDomain(id), "1", "", &managedIslets{}, errClosedPending},
		{"paused", agentipc.EnvironmentDomain(id), "3", "", &managedIslets{}, errClosedPending},
		{"saved", agentipc.EnvironmentDomain(id), "5", closedUUID, &managedIslets{}, errClosedPending},
		{"busy", agentipc.EnvironmentDomain(id), "5", "", &managedIslets{domains: map[string]*managedIslet{id: busy}}, errClosedPending},
		{"changing version", agentipc.EnvironmentDomain(id), "5", "", &managedIslets{prepared: func(string) (isletupdate.Prepared, bool) {
			return isletupdate.Prepared{Started: true}, true
		}}, errClosedPending},
	} {
		t.Setenv("NAME", c.name)
		t.Setenv("STATE", c.state)
		t.Setenv("SAVED", c.saved)
		if _, err := c.m.closedDefinition(t.Context(), entry); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.why, err)
		}
	}
	t.Setenv("NAME", "another")
	t.Setenv("STATE", "5")
	t.Setenv("SAVED", "")
	if _, err := (&managedIslets{}).closedDefinition(t.Context(), entry); err == nil {
		t.Error("the domain of another name accepted")
	}
}

// What the agent keeps of the islet refuses it before its files are opened.
func TestClosedIsletKeptApart(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*envlist.List, string) error
		want   error
	}{
		"starts afresh": {func(l *envlist.List, id string) error {
			return l.Updated(id, "2", true, false, isletfile.Limits{}, strings.Repeat("a", 64), "")
		}, errClosedNoState},
		"withdrawn": {func(l *envlist.List, id string) error {
			_, err := l.Lift("alice", "administrator", []string{id}, nil)
			return err
		}, errIsletWithdrawn},
		"never defined": {nil, errClosedMismatch},
	} {
		trusted, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := trusted.Add(envlist.Identity{Publisher: "osixia", Islet: "internet", Version: "1", Person: "alice", Image: strings.Repeat("a", 64)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.change != nil {
			if err := errors.Join(trusted.BindDomain(entry.ID, "alice", closedUUID, isletUIDBase+entry.Index), c.change(trusted, entry.ID)); err != nil {
				t.Fatal(err)
			}
		}
		tr := &policyTransfer{islets: &islets{trusted: trusted}, closedDefinition: func(context.Context, envlist.Entry) (*vaultv1.ManagedBackup, error) {
			t.Fatalf("%s: its definition was read", name)
			return nil, nil
		}}
		if _, err := tr.openClosedIslet(t.Context(), exportSpace{t.TempDir(), 1}, "alice", entry.ID); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
