package vminit

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSetClock(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var set []int64
	take := func(ts unix.Timespec) error { set = append(set, ts.Nano()); return nil }
	for _, c := range []struct {
		name  string
		given time.Time
		moved time.Duration
	}{
		{"right already", now.Add(300 * time.Millisecond), 0},
		{"resumed", now.Add(3 * time.Hour), 3 * time.Hour},
		{"went back", now.Add(-time.Minute), -time.Minute},
		{"date lost", time.Unix(0, 0), 0},
		{"too far", now.AddDate(100, 0, 0), 0},
	} {
		set = nil
		if moved := setClock(c.given.UnixNano(), now.UnixNano(), take); moved != c.moved {
			t.Errorf("%s: moved %v", c.name, moved)
		}
		if want := c.moved != 0; (len(set) == 1 && set[0] == c.given.UnixNano()) != want || !want && len(set) != 0 {
			t.Errorf("%s: set %v", c.name, set)
		}
	}
	if moved := setClock(now.Add(time.Hour).UnixNano(), now.UnixNano(), func(unix.Timespec) error { return errors.New("refused") }); moved != 0 {
		t.Errorf("not set, but moved by %v", moved)
	}
}

func TestDateLines(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC) }
	var out bytes.Buffer
	dateLines(strings.NewReader("one\ntwo\n"+strings.Repeat("x", maxLine+10)+"\nend"), &out, now)
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines", len(lines))
	}
	for i, want := range []string{"one", "two", strings.Repeat("x", maxLine), strings.Repeat("x", 10), "end"} {
		if lines[i] != "2026/12/23 10:00:00 "+want {
			t.Errorf("line %d: %.60q", i, lines[i])
		}
	}
}
