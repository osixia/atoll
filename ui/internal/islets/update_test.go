package islets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

func signedStore(t *testing.T) (*Store, *machines, func([]byte) []byte) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(nil)
	s, m := newStore(t)
	s.Keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	return s, m, func(raw []byte) []byte { return isletfile.Sign(raw, private) }
}

func version(v string, disk []byte) isletfile.Manifest {
	m := testManifest()
	m.Version, m.Publisher = v, &isletfile.Publisher{ID: "osixia", Islet: "debian"}
	sum := sha256.Sum256(disk)
	m.Disk.Size, m.Disk.SHA256 = int64(len(disk)), hex.EncodeToString(sum[:])
	return m
}

// The islet takes the new version: authorized with the disk downloaded,
// its own disk made again over the new image, its name kept, its VM defined
// afresh, the former image gone; never another islet of the publisher.
func TestUpdate(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rename(r.ID, "Mon Debian"); err != nil {
		t.Fatal(err)
	}
	formerImage := s.imagePath(r.Image)
	newDisk := []byte("a new disk")
	var asked []string
	// Asked once the new image is kept, its disk read by osixia-atoll-agent then:
	// nothing to read again.
	authorize := func(_ context.Context, id string, manifest, _ []byte, disk string) error {
		if disk != "" {
			t.Errorf("disk given again: %q", disk)
		}
		if got, err := os.ReadFile(filepath.Join(s.ImagesDir, version("2", newDisk).Disk.SHA256, referenceFile)); err != nil || !bytes.Equal(got, newDisk) {
			t.Errorf("asked before the image is kept: %v", err)
		}
		asked = append(asked, id)
		return nil
	}
	u, err := s.Update(ctx, r.ID, bytes.NewReader(file(t, version("2", newDisk), newDisk, sign)), nil, authorize, nothing)
	if err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || u.Version != "2" || u.Name != "Mon Debian" || u.ID != r.ID {
		t.Fatalf("updated %+v, asked %v", u, asked)
	}
	got, err := os.ReadFile(s.Paths(r.ID).Reference)
	if err != nil || !bytes.Equal(got, newDisk) {
		t.Fatalf("new reference %q, %v", got, err)
	}
	// Common to the people: osixia-atoll-agent removes the former image.
	if !exists(formerImage) {
		t.Fatal("common image removed here")
	}
	if read, err := readRecord(filepath.Join(s.Dir, r.ID, recordFile), r.ID); err != nil || read.Version != "2" {
		t.Fatalf("record %+v, %v", read, err)
	}
	// Refused by osixia-atoll-agent: nothing changes.
	refused := errors.New("refused")
	if _, err := s.Update(ctx, r.ID, bytes.NewReader(file(t, version("3", []byte("x")), []byte("x"), sign)), nil,
		func(context.Context, string, []byte, []byte, string) error { return refused }, nothing); !errors.Is(err, refused) {
		t.Fatalf("refused: %v", err)
	}
	if got, _ := s.find(r.ID); got.Version != "2" {
		t.Fatal("changed though refused")
	}
	// Another islet of the publisher, or unsigned: never.
	other := version("4", testDisk)
	other.Publisher.Islet = "ubuntu"
	if _, err := s.Update(ctx, r.ID, bytes.NewReader(file(t, other, testDisk, sign)), nil, authorize, nothing); !errors.Is(err, ErrNotUpdatable) {
		t.Fatalf("another islet: %v", err)
	}
	if _, err := s.Update(ctx, r.ID, bytes.NewReader(file(t, version("4", testDisk), testDisk, nil)), nil, authorize, nothing); !errors.Is(err, ErrNotUpdatable) {
		t.Fatalf("unsigned: %v", err)
	}
}

// A switch stopped after osixia-atoll-agent switched the disk is finished at the
// start: the next record takes its place.
func TestUpdateFinishedAtLoad(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.Dir, r.ID)
	b := []byte(`{"id":"` + r.ID + `","name":"Debian","version":"2","system":"linux","verified":true,"capacity":1,"memoryMiB":1,"cpus":1,"screens":1,"graphics3d":false,"backups":true,"ephemeral":false,"image":"` + r.Image + `"}`)
	if err := os.WriteFile(filepath.Join(dir, recordFile+nextSuffix), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.find(r.ID); got.Version != "2" || exists(filepath.Join(dir, recordFile+nextSuffix)) {
		t.Fatalf("not finished: %+v", got)
	}
}

func TestUpdateCommitFailureRecoveredAtLoad(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("lost acknowledgement")
	calls := 0
	s.CommitUpdate = func(context.Context, string, string) error { calls++; return failed }
	newDisk := []byte("new version")
	_, err = s.Update(ctx, r.ID, bytes.NewReader(file(t, version("2", newDisk), newDisk, sign)), nil, func(context.Context, string, []byte, []byte, string) error { return nil }, nothing)
	if !errors.Is(err, failed) || calls != 1 {
		t.Fatal("commit failure not returned", err, calls)
	}
	current, err := readRecord(filepath.Join(s.Dir, r.ID, recordFile), r.ID)
	if err != nil || current.Version != "2" || !current.UpdatePending {
		t.Fatal("disk substitution not journaled", current, err)
	}
	s.CommitUpdate = func(_ context.Context, id, v string) error {
		if id != r.ID || v != "2" {
			t.Fatal(id, v)
		}
		got, err := os.ReadFile(s.Paths(id).Reference)
		if err != nil || !bytes.Equal(got, newDisk) {
			t.Fatal("commit before replacement", err)
		}
		return nil
	}
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	current, err = readRecord(filepath.Join(s.Dir, r.ID, recordFile), r.ID)
	if err != nil || current.UpdatePending {
		t.Fatal("journal not completed", err)
	}
}

func TestUpdateDoesNotCommitWhenDiskPreparationFails(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	commits := 0
	s.CommitUpdate = func(context.Context, string, string) error { commits++; return nil }
	s.SwitchVersion = func(context.Context, string) error { return errors.New("disk full") }
	newDisk := []byte("new version")
	if _, err := s.Update(ctx, r.ID, bytes.NewReader(file(t, version("2", newDisk), newDisk, sign)), nil, func(context.Context, string, []byte, []byte, string) error { return nil }, nothing); err == nil {
		t.Fatal("failure ignored")
	}
	if commits != 0 {
		t.Fatal("failed substitution committed")
	}
	if got, _ := s.find(r.ID); got.Version != "1" || got.UpdatePending {
		t.Fatal("old record changed", got)
	}
}

func TestPendingCommitRetriesWithoutRecreatingDisk(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	s.CommitUpdate = func(context.Context, string, string) error { return errors.New("agent unavailable") }
	disk := []byte("version two")
	if _, err := s.Update(ctx, r.ID, bytes.NewReader(file(t, version("2", disk), disk, sign)), nil, func(context.Context, string, []byte, []byte, string) error { return nil }, nothing); err == nil {
		t.Fatal("missing error")
	}
	// Personal changes made after the substitution must survive retrying its ack.
	overlay := s.Paths(r.ID).Disk
	if err := os.WriteFile(overlay, []byte("personal work"), 0600); err != nil {
		t.Fatal(err)
	}
	s.CommitUpdate = func(context.Context, string, string) error { return nil }
	if err := s.ReconcileUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(overlay); string(got) != "personal work" {
		t.Fatal("retry reset the disk")
	}
}

// A renewal that keeps the former version writes its record aside; going
// back puts it again, its name of now kept; dropping forgets it.
func TestRenewAndRevert(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	allow := func(context.Context, string, []byte, []byte, string) error { return nil }
	if _, err := s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("2", []byte("v2")), []byte("v2"), sign)), nil, allow, nothing, true); err != nil {
		t.Fatal(err)
	}
	if kept, err := readRecord(filepath.Join(s.Dir, r.ID, previousRecordFile), r.ID); err != nil || kept.Version != "1" {
		t.Fatalf("former record %+v, %v", kept, err)
	}
	if _, err := s.Rename(r.ID, "Bureau"); err != nil {
		t.Fatal(err)
	}
	var reverted []string
	back, err := s.Revert(ctx, r.ID, func(_ context.Context, id, version, image string) error { reverted = append(reverted, id); return nil })
	if err != nil || back.Version != "1" || back.Name != "Bureau" || len(reverted) != 1 {
		t.Fatalf("%+v %v %v", back, err, reverted)
	}
	if got, _ := s.find(r.ID); got.Version != "1" {
		t.Fatal("record not back")
	}
	if _, err := s.Revert(ctx, r.ID, func(context.Context, string, string, string) error { return nil }); err == nil {
		t.Fatal("went back twice")
	}
	// Renewed without keeping: nothing aside.
	if _, err := s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("3", []byte("v3")), []byte("v3"), sign)), nil, allow, nothing, false); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(s.Dir, r.ID, previousRecordFile)) {
		t.Fatal("former kept though not asked")
	}
}

// A lost worker reply retains the durable intent. Reconciliation may call the
// worker again, but its receipt must spare work made after the first switch.
func TestSwitchReplyLostBeforeRecord(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	switched := false
	calls := 0
	s.SwitchVersion = func(context.Context, string) error {
		calls++
		if !switched {
			switched = true
			return errors.New("reply lost after disk substitution")
		}
		return nil
	}
	s.CommitUpdate = func(context.Context, string, string) error { return nil }
	allow := func(context.Context, string, []byte, []byte, string) error { return nil }
	if _, err = s.Update(ctx, r.ID, bytes.NewReader(file(t, version("2", []byte("new disk")), []byte("new disk"), sign)), nil, allow, nothing); err == nil {
		t.Fatal("reply loss not returned")
	}
	if !exists(filepath.Join(s.Dir, r.ID, versionIntentFile)) {
		t.Fatal("no durable intent before worker call")
	}
	if err = s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	current, ok := s.find(r.ID)
	if !ok || current.Version != "2" || current.UpdatePending || calls != 2 {
		t.Fatalf("not reconciled: %+v, calls %d", current, calls)
	}
	if exists(filepath.Join(s.Dir, r.ID, versionIntentFile)) {
		t.Fatal("completed intent remains")
	}
}

func TestRevertReplyLostBeforeRecord(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := context.Background()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	allow := func(context.Context, string, []byte, []byte, string) error { return nil }
	if _, err = s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("2", []byte("new disk")), []byte("new disk"), sign)), nil, allow, nothing, true); err != nil {
		t.Fatal(err)
	}
	reverted := false
	calls := 0
	revert := func(_ context.Context, id, version, image string) error {
		calls++
		if id != r.ID || version != "1" || image != r.Image {
			t.Fatal("wrong revert target")
		}
		if !reverted {
			reverted = true
			return errors.New("reply lost after return")
		}
		return nil
	}
	if _, err = s.Revert(ctx, r.ID, revert); err == nil {
		t.Fatal("reply loss not returned")
	}
	if !exists(filepath.Join(s.Dir, r.ID, versionIntentFile)) {
		t.Fatal("no durable revert intent")
	}
	if err = s.ReconcileUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	current, ok := s.find(r.ID)
	if !ok || current.Version != "1" || calls != 2 {
		t.Fatalf("not reconciled: %+v", current)
	}
	if exists(filepath.Join(s.Dir, r.ID, previousRecordFile)) {
		t.Fatal("restored version still listed as previous")
	}
}

// A return osixia-atoll-agent refuses for good, never begun, is forgotten
// here rather than replayed forever; a passing failure (agent unreachable,
// islet busy) keeps the intent, replayed later (ARCHITECTURE.md 12.9).
func TestRevertIntentForgottenOnlyWhenRefusedForGood(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		forget bool
	}{
		{"refused for good", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_REVERT_REFUSED, "L’ancienne version de cet îlot n’est plus gardée : elle ne peut plus être reprise."), true},
		{"agent unreachable", errors.New("Service Osixia Atoll indisponible."), false},
		{"islet busy", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Le changement de version doit se terminer avant d’ouvrir ou de modifier cet îlot. Réessayez la mise à jour."), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _, sign := signedStore(t)
			ctx := context.Background()
			r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
			if err != nil {
				t.Fatal(err)
			}
			allow := func(context.Context, string, []byte, []byte, string) error { return nil }
			if _, err = s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("2", []byte("new disk")), []byte("new disk"), sign)), nil, allow, nothing, true); err != nil {
				t.Fatal(err)
			}
			calls := 0
			refuse := func(context.Context, string, string, string) error { calls++; return c.err }
			if _, err = s.Revert(ctx, r.ID, refuse); err == nil || err.Error() != c.err.Error() {
				t.Fatalf("refusal not returned: %v", err)
			}
			intent := filepath.Join(s.Dir, r.ID, versionIntentFile)
			if exists(intent) == c.forget {
				t.Fatalf("intent kept %v, want %v", exists(intent), !c.forget)
			}
			if current, _ := s.find(r.ID); current.Version != "2" {
				t.Fatalf("record changed: %+v", current)
			}
			// Reconciled later: replayed only when kept.
			_ = s.ReconcileUpdates(ctx)
			if want := 1; c.forget && calls != want || !c.forget && calls != 2 {
				t.Fatalf("calls %d", calls)
			}
		})
	}
}

// A new version osixia-atoll-agent refuses without having begun it is
// forgotten here, never replayed over what the person did since; a lost
// reply keeps the intent (ARCHITECTURE.md 12.9).
func TestSwitchIntentForgottenOnlyWhenNeverBegun(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		forget bool
	}{
		{"never begun", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_SWITCH_REFUSED, "Cet îlot n’a pas pu prendre sa nouvelle version. Réessayez."), true},
		{"no room", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, "Il manque 1 Go sur cet ordinateur."), true},
		{"reply lost", errors.New("Service Osixia Atoll indisponible."), false},
		{"begun", agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED, "Cet îlot n’a pas pu prendre sa nouvelle version. Réessayez."), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _, sign := signedStore(t)
			ctx := t.Context()
			r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
			if err != nil {
				t.Fatal(err)
			}
			allow := func(context.Context, string, []byte, []byte, string) error { return nil }
			if _, err = s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("2", []byte("v2")), []byte("v2"), sign)), nil, allow, nothing, true); err != nil {
				t.Fatal(err)
			}
			calls := 0
			work := s.SwitchVersion
			s.SwitchVersion = func(context.Context, string) error { calls++; return c.err }
			_, err = s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("3", []byte("v3")), []byte("v3"), sign)), nil, allow, nothing, false)
			if err == nil || err.Error() != c.err.Error() || agentipc.ErrorCodeOf(err) != agentipc.ErrorCodeOf(c.err) {
				t.Fatalf("refusal not returned: %v", err)
			}
			if exists(filepath.Join(s.Dir, r.ID, versionIntentFile)) == c.forget {
				t.Fatalf("intent forgotten: %v, want %v", !c.forget, c.forget)
			}
			// The islet stays as it was, the version it kept too.
			if current, _ := s.find(r.ID); current.Version != "2" {
				t.Fatalf("record changed: %+v", current)
			}
			if kept, err := readRecord(filepath.Join(s.Dir, r.ID, previousRecordFile), r.ID); err != nil || kept.Version != "1" {
				t.Fatalf("former version lost: %+v, %v", kept, err)
			}
			if err := s.ReconcileUpdates(ctx); (err == nil) != c.forget {
				t.Fatalf("reconciled: %v", err)
			}
			if replayed := calls == 2; replayed == c.forget {
				t.Fatalf("calls %d", calls)
			}
			if c.forget {
				return
			}
			// Finished later: the choice made then still holds.
			s.SwitchVersion = work
			if err := s.Load(ctx); err != nil {
				t.Fatal(err)
			}
			if current, _ := s.find(r.ID); current.Version != "3" || exists(filepath.Join(s.Dir, r.ID, previousRecordFile)) {
				t.Fatalf("not finished: %+v", current)
			}
		})
	}
}

// An intent left by an earlier run and refused since stops neither the
// islets from being read nor the other changes.
func TestSwitchIntentRefusedAtLoad(t *testing.T) {
	s, _, sign := signedStore(t)
	ctx := t.Context()
	r, err := s.Import(ctx, bytes.NewReader(file(t, version("1", testDisk), testDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	allow := func(context.Context, string, []byte, []byte, string) error { return nil }
	s.SwitchVersion = func(context.Context, string) error { return errors.New("reply lost") }
	if _, err = s.Renew(ctx, r.ID, bytes.NewReader(file(t, version("2", []byte("v2")), []byte("v2"), sign)), nil, allow, nothing, true); err == nil {
		t.Fatal("no error")
	}
	s.SwitchVersion = func(context.Context, string) error {
		return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_SWITCH_REFUSED, "Cet îlot n’a pas pu prendre sa nouvelle version. Réessayez.")
	}
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if current, ok := s.find(r.ID); !ok || current.Version != "1" || exists(filepath.Join(s.Dir, r.ID, versionIntentFile)) {
		t.Fatalf("%+v, %v", current, ok)
	}
}
