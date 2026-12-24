package envlist

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/osixia/atoll/contracts/strictjson"
)

func TestRestore(t *testing.T) {
	islet := func(id string, index int, version string, fresh bool) Entry {
		return Entry{ID: id, Index: index, Islet: true, Publisher: "osixia", PublisherIslet: "debian", Instance: id, Person: "p1", Version: version, Fresh: fresh}
	}
	marshal := func(f file) []byte {
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := marshal(file{Version: version, Entries: []Entry{islet("islet-aaaaaaaa", 0, "1", true), islet("islet-bbbbbbbb", 1, "1", true)}})
	used := islet("islet-aaaaaaaa", 0, "2", false)
	used.Withdraw = ByOrganization
	left := bytes.Replace(marshal(file{Version: version, Entries: []Entry{used, islet("islet-cccccccc", 2, "1", true)}}), []byte(`{`), []byte(`{"future":1,`), 1)
	read := func(data []byte) []Entry {
		t.Helper()
		var f file
		if err := strictjson.Unmarshal(data, &f); err != nil || check(f.Entries) != nil {
			t.Fatal(err)
		}
		return f.Entries
	}
	data, sure, err := Restore(before, left)
	if err != nil || !sure {
		t.Fatal(sure, err)
	}
	// The one removed since does not come back, the one added is not taken,
	// the one kept is as its disk is now, still to withdraw.
	if got := read(data); len(got) != 1 || got[0] != used {
		t.Fatalf("%+v", got)
	}
	if data, sure, err = Restore(before, []byte("{")); err != nil || sure {
		t.Fatal(sure, err)
	}
	for _, e := range read(data) {
		if e.InBaseState() {
			t.Fatal("islet that may have been worked in taken as never used")
		}
	}
}
