package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/secretcode"
)

// The data waiting says which key of the administrator it is sealed for,
// for a former key to be kept while it waits (ARCHITECTURE.md 12.10); one
// that does not say keeps them all.
func TestTicketRecoveryPrints(t *testing.T) {
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
	if err := k.setCode("", "le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	p, err := openPendingImports(filepath.Join(dir, "imports"), 1000, k)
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
	ticket, err := p.ticket("p1", code, content)
	if err != nil || ticket.RecoveryKey != recoverykey.Print(k.Public()) {
		t.Fatalf("ticket %q %v", ticket.RecoveryKey, err)
	}
	write := func(name string, ticket pendingTicket) {
		t.Helper()
		raw, _ := json.Marshal(ticket)
		if err := os.MkdirAll(filepath.Join(p.dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p.dir, name, "activation.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("p1", ticket)
	prints, known := p.RecoveryPrints()
	if !known || len(prints) != 1 || !prints[recoverykey.Print(k.Public())] {
		t.Fatalf("prints %v %v", prints, known)
	}
	// One sealed without saying for which key.
	ticket.RecoveryKey = ""
	write(".orphan-p2", ticket)
	if _, known := p.RecoveryPrints(); known {
		t.Fatal("a ticket of an unknown key known")
	}
	// A print without anything sealed is refused.
	ticket.Recovery, ticket.RecoveryKey = nil, recoverykey.Print(k.Public())
	write(".orphan-p2", ticket)
	if _, err := readPendingImport(filepath.Join(p.dir, ".orphan-p2")); err == nil {
		t.Fatal("accepted")
	}
}
