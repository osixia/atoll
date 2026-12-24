package mdmjournal

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/files"
	"google.golang.org/protobuf/proto"
)

const exe = "/usr/libexec/osixia-atoll/osixia-atoll-agent"

// entry is an entry of journalctl --output json, with fields over those of
// a line of osixia-atoll-agent.
func entry(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	e := map[string]any{"__CURSOR": "s=abc;i=1f;b=def;m=10;t=20;x=30", "__REALTIME_TIMESTAMP": "1800000000000000",
		"_SYSTEMD_UNIT": AgentUnit, "_EXE": exe, "_TRANSPORT": "stdout"}
	maps.Copy(e, fields)
	for k, v := range e {
		if v == nil {
			delete(e, k)
		}
	}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Texts that must never leave: contents, a Wi-Fi network, the path of a
// link, a path of folders.
var never = []string{"Wifi Maison", "/chemin", "Documents/Impots", "MotDePasse", "Contenu"}

func checkNever(t *testing.T, r Record) {
	t.Helper()
	data, _ := json.Marshal(r)
	for _, n := range never {
		if strings.Contains(string(data), n) {
			t.Fatalf("%q left in %s", n, data)
		}
	}
}

func TestSelectAudit(t *testing.T) {
	for _, c := range []struct {
		message string
		kind    string
		fields  map[string]string
	}{
		{`2026/12/22 10:00:00 clipboard-send source="islet-ab12cd34" destination="internet" kind=text bytes=12 sha256=` + strings.Repeat("ab", 32) + ` outcome=SENT`,
			"clipboard-send", map[string]string{"source": "islet-ab12cd34", "destination": "internet", "kind": "text", "bytes": "12", "sha256": strings.Repeat("ab", 32), "outcome": "SENT"}},
		// The host name of a link goes, alone.
		{`clipboard-send source="travail" destination="internet" kind=link host="example.org" outcome=REFUSED reason=rules`,
			"clipboard-send", map[string]string{"source": "travail", "destination": "internet", "kind": "link", "host": "example.org", "outcome": "REFUSED", "reason": "rules"}},
		{`clipboard-send source="travail" destination="internet" kind=link host=invalid outcome=NOT_STARTED reason=invalid-content`,
			"clipboard-send", map[string]string{"source": "travail", "destination": "internet", "kind": "link", "host": "invalid", "outcome": "NOT_STARTED", "reason": "invalid-content"}},
		// Anything more than a host name is left out.
		{`clipboard-send source="travail" destination="internet" kind=link host="example.org/chemin" outcome=SENT`,
			"clipboard-send", map[string]string{"source": "travail", "destination": "internet", "kind": "link", "outcome": "SENT"}},
		// The last name of a path alone.
		{`file-send-file source="travail" destination="internet" offer=3 bytes=10 sha256=` + strings.Repeat("0f", 32) + ` path="Documents/Impots/avis 2026.pdf"`,
			"file-send-file", map[string]string{"source": "travail", "destination": "internet", "offer": "3", "bytes": "10", "name": "avis 2026.pdf"}},
		{`file-send source="travail" destination="internet" offer=3 items=1 files=1 folders=0 total_bytes=10 reported_bytes=10 outcome=OUTCOME_SENT`,
			"file-send", map[string]string{"source": "travail", "destination": "internet", "offer": "3", "items": "1", "files": "1", "folders": "0", "total_bytes": "10", "reported_bytes": "10", "outcome": "OUTCOME_SENT"}},
		// A value out of its pattern is left out, the rest kept.
		{`file-send source="Wifi Maison" destination="internet" offer=x outcome=OUTCOME_SENT`,
			"file-send", map[string]string{"destination": "internet", "outcome": "OUTCOME_SENT"}},
		{`system-vm vm=usbvm state=down`, "system-vm", map[string]string{"vm": "usbvm", "state": "down"}},
		{`policy-computer-changed session=p1`, "policy-computer-changed", map[string]string{"session": "p1"}},
		// The person changed is left out, a session out of its pattern too.
		{`policy-person-changed for=p2 session="Lucie Martin"`, "policy-person-changed", nil},
		{`admin-mode-opened session=p1`, "admin-mode-opened", map[string]string{"session": "p1"}},
		{`admin-recovery-authorized`, "admin-recovery-authorized", nil},
		{`admin-code-drawn`, "admin-code-drawn", nil},
	} {
		r, cursor, ok := Select(entry(t, map[string]any{"MESSAGE": c.message}), exe)
		if !ok || cursor == "" || r.Kind != c.kind || !maps.Equal(r.Fields, c.fields) || r.Time != 1800000000000000 {
			t.Errorf("%s: %v %+v", c.message, ok, r)
		}
		checkNever(t, r)
	}
}

func TestSelectLeftOut(t *testing.T) {
	for name, fields := range map[string]map[string]any{
		"free text":          {"MESSAGE": "wifi: joined Wifi Maison"},
		"error of a kind":    {"MESSAGE": "policy: copy of the rules of the MDM for p1 refused: Contenu"},
		"another program":    {"MESSAGE": "policy-computer-changed", "_EXE": "/usr/bin/journalctl"},
		"another unit":       {"MESSAGE": "policy-computer-changed", "_SYSTEMD_UNIT": "evil.service"},
		"broken quote":       {"MESSAGE": `file-send source="travail destination=x`},
		"no cursor":          {"MESSAGE": "system-vm vm=usbvm state=down", "__CURSOR": nil},
		"cursor not valid":   {"MESSAGE": "system-vm vm=usbvm state=down", "__CURSOR": "a b"},
		"message not string": {"MESSAGE": []int{1, 2}},
		"forged failure":     {"MESSAGE_ID": messageUnitFailed, "_PID": "1234", "_UID": "1000", "_SYSTEMD_UNIT": "user@1000.service", "UNIT": "x.service"},
		"kernel notice":      {"_TRANSPORT": "kernel", "PRIORITY": "5", "_SYSTEMD_UNIT": nil, "MESSAGE": "Wifi Maison"},
	} {
		if r, _, ok := Select(entry(t, fields), exe); ok {
			t.Errorf("%s: kept %+v", name, r)
		}
	}
}

func TestSelectFailures(t *testing.T) {
	r, _, ok := Select(entry(t, map[string]any{"_SYSTEMD_UNIT": "init.scope", "_EXE": "/usr/lib/systemd/systemd", "_TRANSPORT": "journal",
		"_PID": "1", "_UID": "0", "MESSAGE_ID": messageUnitFailed, "UNIT": "osixia-atoll-vault@work.service", "MESSAGE": "Contenu"}), exe)
	if !ok || r.Kind != "service-failed" || r.Fields["unit"] != "osixia-atoll-vault@work.service" {
		t.Fatalf("%v %+v", ok, r)
	}
	// A unit outside the list, that may carry a path, is « other ».
	r, _, ok = Select(entry(t, map[string]any{"_SYSTEMD_UNIT": "init.scope", "_TRANSPORT": "journal", "_PID": "1", "_UID": "0",
		"MESSAGE_ID": messageUnitFailed, "UNIT": "run-media-Documents-Impots.mount"}), exe)
	if !ok || r.Fields["unit"] != "other" {
		t.Fatalf("%v %+v", ok, r)
	}
	r, _, ok = Select(entry(t, map[string]any{"_SYSTEMD_UNIT": "systemd-coredump@0-1-2.service", "_TRANSPORT": "journal", "_UID": "0",
		"MESSAGE_ID": messageCoredump, "COREDUMP_UNIT": "osixia-atoll-agent.service", "MESSAGE": "Contenu"}), exe)
	if !ok || r.Kind != "program-crashed" || r.Fields["unit"] != AgentUnit {
		t.Fatalf("%v %+v", ok, r)
	}
	r, _, ok = Select(entry(t, map[string]any{"_SYSTEMD_UNIT": nil, "_EXE": nil, "_TRANSPORT": "kernel", "PRIORITY": "3",
		"_KERNEL_SUBSYSTEM": "pci", "MESSAGE": "iwlwifi: Wifi Maison"}), exe)
	if !ok || r.Kind != "kernel-error" || !maps.Equal(r.Fields, map[string]string{"priority": "3", "subsystem": "pci"}) {
		t.Fatalf("%v %+v", ok, r)
	}
	checkNever(t, r)
}

// The queue keeps MaxRecords at most, counts those dropped, and is read
// back as written; the MDM taking them empties it.
func TestQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	q, err := OpenQueue(path)
	if err != nil || q.Cursor() != "" {
		t.Fatal(err)
	}
	q.max = 3
	for i := range 5 {
		q.Read(&Record{Time: int64(i + 1), Kind: "system-vm"}, "s=a;i="+string(rune('1'+i)))
	}
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	again, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	records, dropped := again.Waiting()
	if len(records) != 3 || records[0].Time != 3 || dropped != 2 || again.Cursor() != "s=a;i=5" {
		t.Fatalf("%+v %d %q", records, dropped, again.Cursor())
	}
	if records[0].Number != 3 || records[2].Number != 5 {
		t.Fatalf("numbers: %+v", records)
	}
	const id = `"id":"AAAAAAAAAAAAAAAAAAAAAA=="`
	if err := os.WriteFile(path, []byte(`{"version":2,`+id+`,"last":2,"records":[{"number":1,"time":1,"kind":"x"},{"number":2,"time":1,"kind":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenQueue(path); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"unknown field": `{"version":2,` + id + `,"more":1}`,
		"version":       `{"version":1,` + id + `}`,
		"no id":         `{"version":2}`,
		"cursor":        `{"version":2,` + id + `,"cursor":"a b"}`,
		"two values":    `{"version":2,` + id + `}{}`,
		"number twice":  `{"version":2,` + id + `,"last":2,"records":[{"number":1,"time":1,"kind":"x"},{"number":1,"time":1,"kind":"x"}]}`,
		"past the last": `{"version":2,` + id + `,"last":1,"records":[{"number":2,"time":1,"kind":"x"}]}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenQueue(path); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenQueue(link); err == nil {
		t.Error("read through a link")
	}
}

// A legal file name can consist entirely of ampersands. The whole queue
// must still fit on disk, including the numbers given before a restart.
func TestFullQueueWithLongNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	q := NewQueue(path, 0)
	name := strings.Repeat("&", files.MaxNameBytes)
	r, cursor, ok := Select(entry(t, map[string]any{"MESSAGE": `file-send-file source="travail" destination="internet" offer=3 bytes=1 path="` + name + `"`}), exe)
	if !ok || r.Fields["name"] != name {
		t.Fatal("name not selected")
	}
	for range MaxRecords {
		q.Read(&r, cursor)
	}
	batch, err := q.Give()
	if err != nil {
		t.Fatal(err)
	}
	again, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	records, lost := again.Waiting()
	if len(records) != MaxRecords || lost != 0 || again.Cursor() != cursor {
		t.Fatalf("kept %d, lost %d, cursor %q", len(records), lost, again.Cursor())
	}
	for i, r := range records {
		if r.Number != uint64(i+1) || r.Fields["name"] != name {
			t.Fatalf("record %d changed", i)
		}
	}
	if next, err := again.Give(); err != nil || !proto.Equal(batch, next) {
		t.Fatalf("batch changed after restart: %v", err)
	}
}

func TestOversizedQueueKeepsLastFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	q := NewQueue(path, 0)
	q.Read(&Record{Kind: "admin-mode-opened"}, "s=1")
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	q.Read(&Record{Kind: "invalid", Fields: map[string]string{"large": strings.Repeat("x", maxFileBytes)}}, "s=2")
	if batch, err := q.Give(); err == nil || batch != nil {
		t.Fatal("oversized queue given")
	}
	if again, err := OpenQueue(path); err != nil || again.Cursor() != "s=1" {
		t.Fatalf("last queue lost: %v", err)
	}
}

// The entries read from journalctl are kept, an entry too long skipped
// whole, and the queue written once at the end.
func TestReadEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	q, _ := OpenQueue(path)
	var input strings.Builder
	input.Write(entry(t, map[string]any{"MESSAGE": "system-vm vm=netvm state=down"}))
	input.WriteString("\n")
	input.WriteString(`{"MESSAGE":"` + strings.Repeat("x", maxEntryBytes) + `"}` + "\n")
	input.Write(entry(t, map[string]any{"MESSAGE": "wifi: joined Wifi Maison", "__CURSOR": "s=abc;i=20"}))
	input.WriteString("\n")
	input.Write(entry(t, map[string]any{"MESSAGE": "system-vm vm=netvm state=up", "__CURSOR": "s=abc;i=21"}))
	input.WriteString("\n")
	if err := readEntries(context.Background(), strings.NewReader(input.String()), q, exe); err != nil {
		t.Fatal(err)
	}
	records, _ := q.Waiting()
	if len(records) != 2 || records[1].Fields["state"] != "up" || q.Cursor() != "s=abc;i=21" {
		t.Fatalf("%+v %q", records, q.Cursor())
	}
}
