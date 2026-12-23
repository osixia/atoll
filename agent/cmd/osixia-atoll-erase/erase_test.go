package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/diskerase"
)

func TestArm(t *testing.T) {
	dir, exit, program := t.TempDir(), filepath.Join(t.TempDir(), "initramfs"), filepath.Join(t.TempDir(), "self")
	if err := os.WriteFile(program, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := arm(dir, exit, program); err == nil {
		t.Fatal("armed without a plan")
	}
	if err := os.WriteFile(filepath.Join(dir, planName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := arm(dir, exit, program); err == nil {
		t.Fatal("armed on an invalid plan")
	}
	if _, err := os.Stat(filepath.Join(exit, "shutdown")); err == nil {
		t.Fatal("the program put without a plan")
	}
	id := func(c string) string { return strings.Repeat(c, 32) }
	b, err := diskerase.Plan{Version: 1, Disk: id("a"), Path: "/sys/x", Size: 100, Parts: []diskerase.Part{
		{ID: id("1"), Role: diskerase.RoleRoot, Offset: 10, Size: 10}, {ID: id("2"), Role: diskerase.RoleData, Offset: 20, Size: 10}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, planName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	// dracut's program is there already.
	if err := os.MkdirAll(exit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exit, "shutdown"), []byte("dracut"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := arm(dir, exit, program); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(exit, "shutdown"))
	if got, _ := os.ReadFile(filepath.Join(exit, "shutdown")); err != nil || string(got) != "program" || st.Mode().Perm() != 0o755 {
		t.Fatalf("%q, %v, %v", got, st, err)
	}
	if got, err := os.ReadFile(filepath.Join(exit, exitPlan)); err != nil || string(got) != string(b) {
		t.Fatalf("%q, %v", got, err)
	}
}

// Nothing is planned where the disk is not found.
func TestPrepareRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "erase")
	if err := prepare(diskerase.System{Sys: "/nonexistent", Dev: "/nonexistent", Mountinfo: "/nonexistent"}, dir); err == nil {
		t.Fatal("prepared")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("something left")
	}
}

// A failure never says erased, and stays on the screen; a request to the
// firmware never says the TPM cleared.
func TestOutcome(t *testing.T) {
	bad := errors.New("x")
	for _, c := range []struct {
		r    result
		text string
		most time.Duration
	}{
		{result{cleared: true}, textDone, shownFor},
		{result{}, textDone, shownFor},
		{result{chip: bad}, textChip, 0},
		{result{disk: bad}, textFailed, 0},
		{result{disk: bad, chip: bad}, textFailed, 0},
		{result{asked: &diskerase.Asked{Restart: true, Confirm: true}}, textAsked + textAskedRestart, 0},
		{result{asked: &diskerase.Asked{Restart: true}}, textAsked + textAskedRestart, shownFor},
		{result{asked: &diskerase.Asked{Confirm: true}}, textAsked + textAskedOff, shownFor},
		{result{chip: bad, asked: &diskerase.Asked{Restart: true, Confirm: true}}, textAsked + textAskedRestart, 0},
	} {
		if text, most := c.r.outcome(); text != c.text || most != c.most {
			t.Errorf("%+v: %q, %v", c.r, text, most)
		}
	}
	if strings.Contains(textFailed, "est effacé") {
		t.Error("a failure says erased")
	}
	if strings.Contains(textAsked, "Cet ordinateur est effacé") || !strings.Contains(textAsked, "Si vous refusez") {
		t.Error("a request says the TPM cleared")
	}
}

// The firmware is asked only once the whole disk is erased, and only for
// what the system could not clear; refused, all is said as without it.
func TestAskFirmware(t *testing.T) {
	bad := errors.New("x")
	for name, c := range map[string]struct {
		r          result
		operations string
		asked      bool
	}{
		"left in the TPM": {result{}, "5 3: User required\n", true},
		"TPM failed":      {result{chip: bad}, "5 3: User required\n", true},
		"disk failed":     {result{disk: bad}, "5 3: User required\n", false},
		"both failed":     {result{disk: bad, chip: bad}, "5 3: User required\n", false},
		"TPM cleared":     {result{cleared: true}, "5 3: User required\n", false},
		"blocked":         {result{}, "5 2: Blocked for OS by system firmware\n", false},
	} {
		dir := t.TempDir()
		for file, content := range map[string]string{"tcg_operations": c.operations, "transition_action": "2: Reboot\n", "request": "0\n"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		before, _ := c.r.outcome()
		err := c.r.askFirmware(dir)
		want := "0\n"
		if c.asked {
			want = "5\n"
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "request")); string(b) != want || (c.r.asked != nil) != c.asked {
			t.Errorf("%s: request %q, %+v, %v", name, b, c.r.asked, err)
		}
		if after, _ := c.r.outcome(); !c.asked && after != before {
			t.Errorf("%s: %q", name, after)
		}
	}
}

// The console has only the characters of code page 437.
func TestTextsShowOnTheConsole(t *testing.T) {
	for _, text := range []string{textStart, textDone, textChip, textFailed, textAsked, textAskedRestart, textAskedOff} {
		for _, r := range text {
			if r > 126 && !strings.ContainsRune("éèêëàâäùûüîïôöçÉ", r) {
				t.Errorf("%q not in the font", r)
			}
		}
		for line := range strings.Lines(text) {
			if len([]rune(line)) > 80 {
				t.Errorf("too long: %q", line)
			}
		}
	}
}

func TestPace(t *testing.T) {
	now := time.Unix(0, 0)
	if _, ok := newPace(false, func() time.Time { return now }).step(1, 2); ok {
		t.Error("a progress for some seconds")
	}
	p := newPace(true, func() time.Time { return now })
	if text, ok := p.step(0, 100); !ok || !strings.Contains(text, " 0 %") || strings.Contains(text, "Encore") {
		t.Errorf("%v %q", ok, text)
	}
	if _, ok := p.step(1, 100); ok {
		t.Error("drawn again at once")
	}
	now = now.Add(time.Hour)
	if text, _ := p.step(50, 100); !strings.Contains(text, " 50 %") || !strings.Contains(text, "Encore 1 h 00 environ.") {
		t.Errorf("%q", text)
	}
	now = now.Add(time.Hour)
	if text, _ := p.step(100, 100); !strings.Contains(text, " 99 %") {
		t.Errorf("said done before the end: %q", text)
	}
	for d, want := range map[time.Duration]string{time.Second: "une minute", 90 * time.Second: "2 minutes", 61 * time.Minute: "1 h 01", 121 * time.Minute: "3 heures"} {
		if got := left(d); !strings.Contains(got, want) {
			t.Errorf("%v: %q", d, got)
		}
	}
}

func TestMountsUnder(t *testing.T) {
	got := mountsUnder("1 0 0:1 / / rw\n2 1 0:2 / /oldroot rw\n3 2 0:3 / /oldroot/a\\040b rw\n4 1 0:4 / /oldrooted rw\n", "/oldroot")
	if !slices.Equal(got, []string{"/oldroot/a b", "/oldroot"}) {
		t.Errorf("%q", got)
	}
}
