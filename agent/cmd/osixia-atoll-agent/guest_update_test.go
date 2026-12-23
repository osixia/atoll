package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
	"google.golang.org/protobuf/proto"
)

func updateCatalog(t *testing.T) (*guestUpdates, *agentv1.GuestUpdate, []byte) {
	t.Helper()
	files, _ := testSends(t)
	dir := t.TempDir()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	body := []byte("native signed guest executable")
	sum := sha256.Sum256(body)
	h, e := guestpackage.Sign(&updatev1.Manifest{Product: guestpackage.Product, System: "linux", Architecture: "amd64", Sequence: 2, Version: "test", Size: uint64(len(body)), Sha256: sum[:], UpdaterProtocol: guestpackage.Protocol}, key)
	if e != nil {
		t.Fatal(e)
	}
	var pkg bytes.Buffer
	_ = frame.Write(&pkg, h, guestpackage.MaxHeader)
	pkg.Write(body)
	if e := os.WriteFile(filepath.Join(dir, "update-key.pub"), pub, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "linux-amd64.atupd"), pkg.Bytes(), 0644); e != nil {
		t.Fatal(e)
	}
	u := &guestUpdates{directory: dir, files: files, staged: map[string]*preparedGuestUpdate{}, open: os.Open,
		owned: func(id string) bool { return id == "internet" }}
	t.Cleanup(func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		for _, p := range u.staged {
			p.close()
		}
	})
	r := &agentv1.GuestUpdate{Destination: "internet", Capability: &updatev1.Capability{System: "linux", Architecture: "amd64", Sequence: 1, Sha256: make([]byte, 32), UpdaterProtocol: guestpackage.Protocol}}
	return u, r, sum[:]
}
func TestGuestUpdateTicketBindingExpiryAndExclusivePort(t *testing.T) {
	u, r, _ := updateCatalog(t)
	ticket, _, e := u.prepare(context.Background(), r)
	if e != nil || len(ticket) != 32 {
		t.Fatal(e)
	}
	r.Ticket = ticket
	if _, _, e := u.files.reserveURL(context.Background(), r.Destination); agentipc.ErrorCodeOf(e) != agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatal("update did not reserve files port", e)
	}
	// The interface waits on a busy update by its code, not its words.
	again := proto.Clone(r).(*agentv1.GuestUpdate)
	again.Ticket = nil
	if _, _, e := u.prepare(context.Background(), again); agentipc.ErrorCodeOf(e) != agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatal("a second update is not said busy", e)
	}
	bad := proto.Clone(r).(*agentv1.GuestUpdate)
	bad.Destination = "travail"
	u.mu.Lock()
	p := u.take(bad)
	u.mu.Unlock()
	if p != nil {
		t.Fatal("ticket changed destination")
	}
	bad = proto.Clone(r).(*agentv1.GuestUpdate)
	bad.Capability.System = "windows"
	u.mu.Lock()
	p = u.take(bad)
	u.mu.Unlock()
	if p != nil {
		t.Fatal("ticket changed platform")
	}
	u.mu.Lock()
	u.staged[r.Destination].expires = time.Now().Add(-time.Second)
	p = u.take(r)
	u.mu.Unlock()
	if p != nil || u.busy || len(u.staged) != 0 {
		t.Fatal("expired update survived")
	}
	c, release, e := u.files.reserveURL(context.Background(), r.Destination)
	if e != nil {
		t.Fatal("expired update retained port", e)
	}
	c.Close()
	release()
}
func TestGuestUpdateRejectsForgeryAndUnknownDestinationBeforeOpening(t *testing.T) {
	u, r, _ := updateCatalog(t)
	u.open = func(string) (*os.File, error) { t.Fatal("opened artifact for unknown guest"); return nil, nil }
	r.Destination = "unknown"
	if _, _, e := u.prepare(context.Background(), r); e == nil {
		t.Fatal("unknown guest accepted")
	}
	r.Destination = "internet"
	u.open = os.Open
	path := filepath.Join(u.directory, "linux-amd64.atupd")
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	b[len(b)-1] ^= 1
	_ = os.WriteFile(path, b, 0644)
	if _, _, e := u.prepare(context.Background(), r); e == nil {
		t.Fatal("altered executable accepted")
	}
	if u.busy || len(u.staged) != 0 {
		t.Fatal("failed verification kept reservation")
	}
}
func TestGuestUpdateAlreadyCurrentDoesNotOpenGuest(t *testing.T) {
	u, r, digest := updateCatalog(t)
	r.Capability.Sha256 = digest
	ticket, version, e := u.prepare(context.Background(), r)
	if e != nil || len(ticket) != 0 || u.busy || len(u.files.urlBusy) != 0 {
		t.Fatal("current guest prompted an update", e)
	}
	if version != "test" {
		t.Fatalf("version of the current guest: %q", version)
	}
	// A newer guest than the package: no update, and no version told.
	r.Capability.Sha256 = make([]byte, 32)
	r.Capability.Sequence = 3
	if ticket, version, e := u.prepare(context.Background(), r); e != nil || len(ticket) != 0 || version != "" {
		t.Fatal("newer guest", e, version)
	}
}
func TestGuestUpdateUsesCommonConfinementWithAbsoluteDeadline(t *testing.T) {
	base := relayProperties("test-relay", []string{"/osixia-atoll-file-relay", "--offer", "1"}, nil)
	update := relayProperties("test-relay", []string{"/osixia-atoll-file-relay", "--guest-update", "--update-key", "public-key"}, nil)
	props := map[string]string{}
	for _, p := range update {
		props[p.Name] = p.Value.String()
	}
	for _, p := range base {
		if p.Name != "ExecStart" && props[p.Name] != p.Value.String() {
			t.Fatalf("weaker update protection: %s", p.Name)
		}
	}
	if props["RuntimeMaxUSec"] == "" {
		t.Fatal("unbounded update relay")
	}
}
func TestUpdateCatalogRequiresRootOwnership(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("non-root ownership check")
	}
	path := filepath.Join(t.TempDir(), "package")
	if e := os.WriteFile(path, []byte("not root owned"), 0644); e != nil {
		t.Fatal(e)
	}
	if f, e := openTrustedUpdate(path); e == nil {
		f.Close()
		t.Fatal("accepted user-owned artifact")
	}
}

func TestGuestUpdateWithoutCatalogueSaysItsCode(t *testing.T) {
	u, r, _ := updateCatalog(t)
	if e := os.Remove(filepath.Join(u.directory, "update-key.pub")); e != nil {
		t.Fatal(e)
	}
	res := withGuestUpdates(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, u)(context.Background(),
		&agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_GUEST_UPDATE, GuestUpdate: r})
	if res.Error == "" || res.ErrorCode != agentv1.ErrorCode_ERROR_CODE_CATALOGUE_MISSING {
		t.Fatalf("missing catalogue: %q, %v", res.Error, res.ErrorCode)
	}
}

// An islet of another person is neither prepared nor run: the interface of
// one, even compromised, cannot name it.
func TestGuestUpdateOnlyForIsletOfPersonOpen(t *testing.T) {
	u, r, _ := updateCatalog(t)
	ticket, _, e := u.prepare(context.Background(), r)
	if e != nil || len(ticket) != 32 {
		t.Fatal(e)
	}
	r.Ticket = ticket
	u.owned = func(string) bool { return false }
	if e := u.run(context.Background(), r); e == nil || e.Error() != "Îlot inconnu." {
		t.Fatal("ran an update for an islet of another person", e)
	}
	if len(u.staged) != 1 {
		t.Fatal("refused run consumed the ticket")
	}
	u.open = func(string) (*os.File, error) { t.Fatal("opened artifact for another person"); return nil, nil }
	again := proto.Clone(r).(*agentv1.GuestUpdate)
	again.Ticket = nil
	if _, _, e := u.prepare(context.Background(), again); e == nil {
		t.Fatal("prepared an update for an islet of another person")
	}
}

// An islet that changes what it announces gets one update every
// guestUpdateRetry at most; telling its version stays free, and the package
// is hashed again only when its file changes.
func TestGuestUpdateBoundedPerIslet(t *testing.T) {
	u, r, digest := updateCatalog(t)
	ticket, _, e := u.prepare(context.Background(), r)
	if e != nil || len(ticket) != 32 {
		t.Fatal(e)
	}
	u.mu.Lock()
	p := u.take(&agentv1.GuestUpdate{Destination: r.Destination, Capability: r.Capability, Ticket: ticket})
	u.busy = false
	u.mu.Unlock()
	p.close()
	// Another fingerprint, at once: refused before the files port.
	other := proto.Clone(r).(*agentv1.GuestUpdate)
	other.Capability.Sha256 = bytes.Repeat([]byte{1}, 32)
	if ticket, _, e := u.prepare(context.Background(), other); e == nil || len(ticket) != 0 || agentipc.ErrorCodeOf(e) == agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatal("second update within the bound", e)
	}
	if u.busy || len(u.staged) != 0 || len(u.files.urlBusy) != 0 {
		t.Fatal("refused update kept a reservation")
	}
	// Its version is still told, from the cached digest.
	current := proto.Clone(r).(*agentv1.GuestUpdate)
	current.Capability.Sha256 = digest
	if _, version, e := u.prepare(context.Background(), current); e != nil || version != "test" {
		t.Fatal("version refused within the bound", e, version)
	}
	// A try that only waited for a sending gives one more at once, when the
	// islet says it is free again (ARCHITECTURE.md 13.1); a second wait is
	// said as such until the bound, counted from the first, ends.
	first := time.Now()
	u.mu.Lock()
	u.tried[r.Destination] = guestUpdateTry{at: first, busy: true}
	u.mu.Unlock()
	ticket, _, e = u.prepare(context.Background(), other)
	if e != nil || len(ticket) != 32 {
		t.Fatal("the try after a sending refused", e)
	}
	u.mu.Lock()
	p = u.take(&agentv1.GuestUpdate{Destination: r.Destination, Capability: other.Capability, Ticket: ticket})
	u.busy = false
	u.mu.Unlock()
	p.close()
	u.triedBusy(r.Destination, agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "busy"))
	if last := u.tried[r.Destination]; !last.at.Equal(first) || !last.busy || !last.again {
		t.Fatalf("the bound moved: %+v", last)
	}
	if _, _, e := u.prepare(context.Background(), other); agentipc.ErrorCodeOf(e) != agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatal("wait for a sending not told", e)
	}
	if len(u.staged) != 0 {
		t.Fatal("a third try within the bound")
	}
	// After a try that did not wait, none at once.
	u.mu.Lock()
	u.tried[r.Destination] = guestUpdateTry{at: time.Now(), again: true}
	u.mu.Unlock()
	if _, _, e := u.prepare(context.Background(), other); e == nil || agentipc.ErrorCodeOf(e) == agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatal("a try that did not wait gave another", e)
	}
	u.mu.Lock()
	u.tried[r.Destination] = guestUpdateTry{at: time.Now().Add(-guestUpdateRetry)}
	u.mu.Unlock()
	if ticket, _, e := u.prepare(context.Background(), other); e != nil || len(ticket) != 32 {
		t.Fatal("update refused after the bound", e)
	}
}

func TestGuestUpdatePackageHashedAgainWhenItChanges(t *testing.T) {
	u, r, digest := updateCatalog(t)
	r.Capability.Sha256 = digest
	if _, version, e := u.prepare(context.Background(), r); e != nil || version != "test" {
		t.Fatal(e)
	}
	if len(u.verified) != 1 {
		t.Fatal("digest not kept")
	}
	path := filepath.Join(u.directory, "linux-amd64.atupd")
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	b[len(b)-1] ^= 1
	// Same size, the file changed: its date and inode tell it.
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, b, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e := u.prepare(context.Background(), r); e == nil {
		t.Fatal("altered package accepted from the cache")
	}
}

// An islet whose update mechanism is of another version keeps its service:
// nothing is reserved nor sent, and no try counts (ARCHITECTURE.md 13.1).
func TestGuestUpdateOfAnotherMechanism(t *testing.T) {
	u, r, digest := updateCatalog(t)
	path := filepath.Join(u.directory, "linux-amd64.atupd")
	refused := func(name string, protocol uint32, sequence uint64) string {
		t.Helper()
		other := proto.Clone(r).(*agentv1.GuestUpdate)
		other.Capability.UpdaterProtocol, other.Capability.Sequence = protocol, sequence
		for range 3 {
			res := withGuestUpdates(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, u)(context.Background(),
				&agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_GUEST_UPDATE, GuestUpdate: other})
			if res.ErrorCode != agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE || len(res.GuestUpdateTicket) != 0 {
				t.Fatal(name, res.Error, res.ErrorCode)
			}
			if u.busy || len(u.staged) != 0 || len(u.tried) != 0 || len(u.files.urlBusy) != 0 {
				t.Fatal(name, "reserved or counted")
			}
			other.Capability.Sha256[0]++
			if res.Error == "" {
				t.Fatal(name, "no message")
			}
		}
		_, _, e := u.prepare(context.Background(), other)
		return e.Error()
	}
	// Version 1 is the lowest: an older islet is only compared here.
	older := sameMechanism(1, 2)
	if agentipc.ErrorCodeOf(older) != agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE || sameMechanism(2, 2) != nil {
		t.Fatal("older mechanism", older)
	}
	newer := refused("newer", 2, 1)
	if newer == older.Error() {
		t.Fatal("older and newer islets told the same")
	}
	if newer != refused("newer, ahead of the package", 2, 9) {
		t.Fatal("two messages for a newer islet")
	}
	// Out of bounds: refused before any file is opened, not as another version.
	open := u.open
	u.open = func(string) (*os.File, error) { t.Fatal("opened for an invalid announcement"); return nil, nil }
	for _, protocol := range []uint32{0, 256} {
		bad := proto.Clone(r).(*agentv1.GuestUpdate)
		bad.Capability.UpdaterProtocol = protocol
		if _, _, e := u.prepare(context.Background(), bad); e == nil || agentipc.ErrorCodeOf(e) != agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED {
			t.Fatal("mechanism", protocol, e)
		}
	}
	u.open = open
	// The same service is no update, whatever the mechanism.
	same := proto.Clone(r).(*agentv1.GuestUpdate)
	same.Capability.Sha256, same.Capability.UpdaterProtocol = digest, 2
	if ticket, version, e := u.prepare(context.Background(), same); e != nil || len(ticket) != 0 || version != "test" {
		t.Fatal("same service", e, version)
	}
	// Refused early only once the package itself is verified.
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	altered := bytes.Clone(b)
	altered[len(altered)-1] ^= 1
	_ = os.WriteFile(path, altered, 0644)
	same.Capability.Sha256 = make([]byte, 32)
	if _, _, e := u.prepare(context.Background(), same); e == nil || agentipc.ErrorCodeOf(e) == agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE {
		t.Fatal("version told from an altered package", e)
	}
	_ = os.WriteFile(path, b, 0644)
	// Nothing was counted: the right mechanism is updated at once.
	if ticket, _, e := u.prepare(context.Background(), r); e != nil || len(ticket) != 32 {
		t.Fatal("same mechanism", e)
	}
}
