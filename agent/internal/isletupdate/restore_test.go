package isletupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The date of the oldest version missing, given to the MDM, stays once that
// version is prepared, when its trial fails and when a newer one comes; it
// goes once an update starts well, or nothing is missing.
func TestMissingVersionDate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	commit := strings.Repeat("a", 64)
	s := OpenState(path)
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	want := func(when time.Time) {
		t.Helper()
		if got := OpenState(path).Ages().Outdated; !got.Equal(when) {
			t.Fatalf("missing since %v, want %v", got, when)
		}
	}
	step(s.Installed(day0))
	first := day0.Add(day)
	step(s.SetSystem(first, "2"))
	want(first)
	step(s.Ready("2", commit, "b"))
	step(s.SetSystem(first.Add(time.Hour), ""))
	want(first)
	step(s.BootResult(first.Add(day), commit, false))
	step(s.SetSystem(first.Add(day), ""))
	want(first)
	step(s.SetSystem(first.Add(2*day), "3"))
	want(first)
	step(s.Ready("3", commit, "b"))
	step(s.SetSystem(first.Add(2*day), "4"))
	step(s.BootResult(first.Add(3*day), commit, true))
	want(first.Add(2 * day))
	step(s.SetSystem(first.Add(4*day), ""))
	want(time.Time{})
}

func future(t *testing.T, data []byte, change func(map[string]any)) []byte {
	t.Helper()
	fields := map[string]any{}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	fields["future"] = true
	if change != nil {
		change(fields)
	}
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	commit := strings.Repeat("a", 64)
	s := OpenState(path)
	for _, err := range []error{s.Installed(day0), s.Ready("2", commit, "b"), s.Prepare("islet-1", Prepared{From: "1", Version: "2"})} {
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A later version started, took the replacement and dates its start.
	left := future(t, before, func(f map[string]any) {
		f["boot"] = map[string]any{"since": day0.Add(day).Unix(), "new": 1}
		delete(f, "pending")
	})
	if _, err := decodeState(left); err == nil {
		t.Fatal("history of a later version read")
	}
	data, sure, err := Restore(before, left, nil)
	if err != nil || !sure {
		t.Fatal(sure, err)
	}
	f, err := decodeState(data)
	if err != nil || len(f.Pending) != 0 || !f.Boot.Trial() || f.Boot.Version != "2" {
		t.Fatalf("%+v %v", f, err)
	}
	// Asked for: the start of the version before is confirmed as a trial.
	data, sure, err = Restore(before, left, ReturnedTo(day0.Add(2*day), "1", commit, "a", "2"))
	if err != nil || !sure {
		t.Fatal(sure, err)
	}
	if f, err = decodeState(data); err != nil || !f.Boot.Returning() || f.Boot.Version != "1" || f.Boot.From != "2" || f.Boot.Since != day0.Add(day).Unix() {
		t.Fatalf("%+v %v", f, err)
	}
	if _, sure, err := Restore(before, []byte("{"), nil); err != nil || sure {
		t.Fatal("unreadable history taken as read", err)
	}
	if _, _, err := Restore([]byte("{"), left, nil); err == nil {
		t.Fatal("invalid copy taken")
	}
}
