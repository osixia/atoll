package admin

import (
	"bytes"
	"log"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
)

// Each wrong administrator code is written, the tries refused by the wait
// grouped, imputed to the person of the session; never the code typed.
func TestRefusedCodeAudit(t *testing.T) {
	a, err := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode("une phrase assez longue"); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	a.Imputed(func() string { return "p1" })
	mdmjournal.FlushRepeated()
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	defer func() { log.SetOutput(writer); log.SetFlags(flags) }()
	for range freeTries {
		a.Unlock("faux faux faux")
	}
	for range 3 {
		a.Unlock("une phrase assez longue")
	}
	mdmjournal.FlushRepeated()
	want := strings.Repeat("admin-code-refused session=p1 reason=wrong\n", freeTries) +
		"admin-code-refused session=p1 reason=wait\nadmin-code-refused session=p1 reason=wait repeated=2\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
}
