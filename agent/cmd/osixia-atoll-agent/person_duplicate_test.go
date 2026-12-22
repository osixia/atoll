package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/policybundle"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"google.golang.org/protobuf/proto"
)

func duplicateComputer(t *testing.T) (*policyTransfer, *agentv1.Request) {
	t.Helper()
	tr, _ := computer(t, nil)
	dir := t.TempDir()
	var err error
	tr.pending, err = openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.admitted, err = openAdmissions(filepath.Join(dir, "admissions.json"), tr.person, func() bool { return false }, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicating must not depend on USB, even when the USB VM is absent.
	tr.usbNow = nil
	return tr, &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_POLICY, Id: "local-copy", PersonId: tr.person(), Transfer: &agentv1.TransferSelection{Purpose: "model", BaseState: true, People: []*agentv1.TransferPerson{{Key: tr.person(), Name: "Alice", Policy: true}}}}
}

func TestDuplicatePersonLocalSelection(t *testing.T) {
	for _, withPolicy := range []bool{false, true} {
		t.Run(map[bool]string{false: "no policy", true: "policy"}[withPolicy], func(t *testing.T) {
			tr, r := duplicateComputer(t)
			source := policy.Policy{ScreenReader: &policy.Setting[bool]{Value: true}}
			if _, err := tr.store.Set(tr.person(), source); err != nil {
				t.Fatal(err)
			}
			organization, computer := tr.store.Organization(), tr.store.Computer()
			r.Transfer.People[0].Policy = withPolicy
			codes, _, err := tr.duplicatePerson(t.Context(), r)
			if err != nil || len(codes) != 1 {
				t.Fatalf("duplicate: %v %v", codes, err)
			}
			code := codes[0]
			if code.Person == tr.person() || code.Name != "Alice" || len(code.Code) != recoveryLength || len(tr.people.List()) != 2 || tr.admitted.isAdmitted(code.Person) {
				t.Fatal("identity or admission reused")
			}
			copied, err := tr.store.Get(code.Person)
			if err != nil || (copied.ScreenReader != nil) != withPolicy {
				t.Fatalf("policy: %v %v", copied, err)
			}
			original, err := tr.store.Get(tr.person())
			if err != nil || original.ScreenReader == nil || !original.ScreenReader.Value {
				t.Fatal("source changed")
			}
			if tr.store.Organization().Name != organization.Name || tr.store.Computer().ImportAllowed() != computer.ImportAllowed() {
				t.Fatal("computer documents changed")
			}
			if _, _, err := tr.duplicatePerson(t.Context(), r); err == nil || len(tr.people.List()) != 2 {
				t.Fatal("replay created another person")
			}
			entries, _ := os.ReadDir(tr.pending.dir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".duplicate-") {
					t.Fatal("spool retained")
				}
			}
		})
	}
}

func TestDuplicatePersonRestrictions(t *testing.T) {
	for _, kind := range []string{"session", "model forbidden", "wrong source", "organization", "computer", "two people", "bad name", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			tr, r := duplicateComputer(t)
			ctx := t.Context()
			switch kind {
			case "session":
				tr.iso = false
			case "model forbidden":
				_, _ = tr.store.SetComputer(policy.Computer{Import: &policy.Setting[bool]{Value: false, Imposed: true}})
			case "wrong source":
				r.PersonId = "not-the-source"
			case "organization":
				r.Transfer.Organization = true
			case "computer":
				r.Transfer.Computer = true
			case "two people":
				r.Transfer.People = append(r.Transfer.People, proto.Clone(r.Transfer.People[0]).(*agentv1.TransferPerson))
			case "bad name":
				r.Transfer.People[0].Name = "\n"
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, _, err := tr.duplicatePerson(ctx, r); err == nil {
				t.Fatal("forbidden duplication accepted")
			}
			if len(tr.people.List()) != 1 {
				t.Fatal("person published despite failure")
			}
			files, _ := os.ReadDir(tr.pending.dir)
			if len(files) != 0 {
				t.Fatal("failed preparation retained")
			}
		})
	}
}

// A forbidden export refuses the duplication as it refuses the export,
// whoever forbids it: the administrator, or the MDM locking it for all.
func TestDuplicatePersonExportForbidden(t *testing.T) {
	for _, by := range []string{policy.SetByAdministrator, policy.SetByOrganization} {
		t.Run(by, func(t *testing.T) {
			tr, r := duplicateComputer(t)
			if by == policy.SetByAdministrator {
				if _, err := tr.store.SetComputer(policy.Computer{Export: &policy.Setting[bool]{Value: false, Imposed: true}}); err != nil {
					t.Fatal(err)
				}
			} else {
				anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
				data, err := json.Marshal(policy.Computer{Export: &policy.Setting[bool]{Value: false}})
				if err != nil {
					t.Fatal(err)
				}
				raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMComputer, Revision: 1, Locks: map[string]policy.Lock{"export": policy.LockAll}, Document: data}, testMDMKey)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tr.store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			if !tr.store.Computer().ImportAllowed() || tr.store.Computer().ExportAllowed() {
				t.Fatal("only the export should be forbidden")
			}
			_, _, err := tr.duplicatePerson(t.Context(), r)
			if !errors.Is(err, errExportForbidden) || err.Error() != "L’export est interdit "+by+"." {
				t.Fatalf("duplication: %v", err)
			}
			if len(tr.people.List()) != 1 {
				t.Fatal("person published despite a forbidden export")
			}
			if files, _ := os.ReadDir(tr.pending.dir); len(files) != 0 {
				t.Fatal("preparation started despite a forbidden export")
			}
		})
	}
}

func TestDuplicatePersonNeedsAdministrator(t *testing.T) {
	tr, r := duplicateComputer(t)
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeCode("", "administrator code", true); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	call := withAdmin(withPolicyTransfer(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, tr), a)
	if response := call(t.Context(), r); response.Error == "" || len(tr.people.List()) != 1 {
		t.Fatal("closed administrator mode bypassed")
	}
}

func TestDuplicatePersonBaseImage(t *testing.T) {
	tr, r := duplicateComputer(t)
	public, private, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	trusted, err := envlist.Open(filepath.Join(dir, "islets.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.islets = &islets{trusted: trusted, images: filepath.Join(dir, "images"), session: os.Getuid(), keys: func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }}
	tr.islets.initialImages = tr.store.WithInitialImages
	manifest, source, print := imageFile(t, "image data", nil)
	signature := isletfile.Sign(manifest, private)
	m, _, err := isletfile.VerifyManifest(manifest, signature, tr.islets.keys())
	if err != nil {
		t.Fatal(err)
	}
	if err := isletimages.Keep(tr.islets.images, m, manifest, signature, source, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	original, err := trusted.Add(envlist.Identity{Publisher: "osixia", Islet: "internet", Image: print, Version: "1", Person: tr.person()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Transfer.People[0].Islets = []string{original.ID}
	codes, _, err := tr.duplicatePerson(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	p, err := tr.store.Get(codes[0].Person)
	if err != nil || len(p.Islets) != 1 {
		t.Fatalf("islets: %v %v", p, err)
	}
	for _, rule := range p.Islets {
		if rule.InitialImage != print {
			t.Fatal("wrong image")
		}
	}
	if len(trusted.Entries()) != 1 || trusted.Entries()[0] != original {
		t.Fatal("source islet changed")
	}
}

func TestLocalModelEncryptedAndBounded(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	spool := &localModel{root: root, dir: dir}
	b, err := policybundle.NewSealer("local generated password", false)
	if err != nil {
		t.Fatal(err)
	}
	// More than one stream chunk; no plaintext or code reaches the scratch disk.
	plaintext := bytes.Repeat([]byte("private document"), 40<<10)
	var sealed bytes.Buffer
	sum := sha256.Sum256(plaintext)
	print := hex.EncodeToString(sum[:])
	if err := b.SealStream(print, int64(len(plaintext)), bytes.NewReader(plaintext), &sealed); err != nil {
		t.Fatal(err)
	}
	name := print + ".stream"
	if err := spool.Write(t.Context(), name, bytes.NewReader(sealed.Bytes()), int64(sealed.Len())); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, name))
	if bytes.Contains(raw, plaintext[:64]) {
		t.Fatal("plaintext in spool")
	}
	reader := &keyReader{usb: spool, bus: "local", file: "local/" + name, remaining: int64(len(raw))}
	actual, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(raw, actual) {
		t.Fatal("chunked spool changed ciphertext")
	}
	for _, p := range []string{"../" + name, "local/../" + name, "other/" + name} {
		if _, err := spool.ReadPart("local", p, 0, 1); err == nil {
			t.Fatal("path escaped")
		}
	}
	if _, err := spool.ReadPart("local", "local/"+name, 0, readPart+1); err == nil {
		t.Fatal("unbounded read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := spool.Write(ctx, "cancelled", bytes.NewReader(plaintext), int64(len(plaintext))); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLocalModelCrashCleanup(t *testing.T) {
	dir := t.TempDir()
	scratch := filepath.Join(dir, ".duplicate-crashed")
	if err := os.Mkdir(scratch, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, "encrypted.stream"), []byte("ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openPendingImports(dir, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(scratch); !os.IsNotExist(err) {
		t.Fatal("abandoned spool retained")
	}
}

// A bounded payload for measuring the local spool -> pending import path.
func BenchmarkLocalDuplicationPrepare(b *testing.B) {
	const size int64 = 64 << 20
	h := sha256.New()
	if _, err := io.CopyN(h, duplicateZeros{}, size); err != nil {
		b.Fatal(err)
	}
	print := hex.EncodeToString(h.Sum(nil))
	b.SetBytes(size)
	b.ResetTimer()
	for range b.N {
		dir := b.TempDir()
		source, err := policybundle.NewSealer("temporary measurement password", false)
		if err != nil {
			b.Fatal(err)
		}
		spoolDir := filepath.Join(dir, "spool")
		if err := os.Mkdir(spoolDir, 0700); err != nil {
			b.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(spoolDir, print+".stream"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			b.Fatal(err)
		}
		if err := source.SealStream(print, size, io.LimitReader(duplicateZeros{}, size), f); err != nil {
			b.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			b.Fatal(err)
		}
		f.Close()
		root, err := os.OpenRoot(spoolDir)
		if err != nil {
			b.Fatal(err)
		}
		spool := &localModel{root: root, dir: spoolDir}
		pending, err := openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
		if err != nil {
			b.Fatal(err)
		}
		id, err := newPersonID()
		if err != nil {
			b.Fatal(err)
		}
		code, err := newRecoveryCode()
		if err != nil {
			b.Fatal(err)
		}
		person := policybundle.Person{Key: "source", Name: "New person", Settings: true, Files: []portable.File{{Path: "Documents/test.bin", Print: print, Size: size}}}
		if err := pending.Prepare(b.Context(), id, code, person, nil, source, spool, "local", "local"); err != nil {
			b.Fatal(err)
		}
		root.Close()
		var bytes int64
		if err := filepath.WalkDir(dir, func(name string, e os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !e.IsDir() {
				info, err := e.Info()
				if err != nil {
					return err
				}
				bytes += info.Size()
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(float64(bytes)/(1<<20), "MiB-temporary")
	}
}

type duplicateZeros struct{}

func (duplicateZeros) Read(data []byte) (int, error) { clear(data); return len(data), nil }
