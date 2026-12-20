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
	u := &guestUpdates{directory: dir, files: files, staged: map[string]*preparedGuestUpdate{}, open: os.Open}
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
