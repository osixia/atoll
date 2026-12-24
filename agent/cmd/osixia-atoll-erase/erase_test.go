package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/diskerase"
)

func TestArm(t *testing.T) {
	plan, exit, program := filepath.Join(t.TempDir(), "plan.json"), filepath.Join(t.TempDir(), "initramfs"), filepath.Join(t.TempDir(), "self")
	if err := os.WriteFile(program, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := arm(plan, exit, program); err == nil {
		t.Fatal("armed without a plan")
	}
	if err := os.WriteFile(plan, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := arm(plan, exit, program); err == nil {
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
	if err := os.WriteFile(plan, b, 0o600); err != nil {
		t.Fatal(err)
	}
	// dracut's program is there already.
	if err := os.MkdirAll(exit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exit, "shutdown"), []byte("dracut"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := arm(plan, exit, program); err != nil {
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
	if err := prepare(diskerase.System{Sys: "/nonexistent", Dev: "/nonexistent", Mountinfo: "/nonexistent"}, filepath.Join(dir, "plan.json")); err == nil {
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

// bench is a computer of files, each of its watchdogs a pipe, so that every
// feeding is seen; nothing of this one is opened.
type bench struct {
	t *testing.T
	watchdogs
	mu     sync.Mutex
	logged []error
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, watchdogs: watchdogs{sys: t.TempDir(), dev: t.TempDir()}}
	b.log = func(err error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.logged = append(b.logged, err)
	}
	return b
}

func (b *bench) logs() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.logged)
}

// sysfs describes a watchdog, a file left out when empty.
func (b *bench) sysfs(name, state, timeout string) {
	b.t.Helper()
	dir := filepath.Join(b.sys, "class/watchdog", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		b.t.Fatal(err)
	}
	for file, content := range map[string]string{"state": state, "timeout": timeout} {
		if content == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content+"\n"), 0o600); err != nil {
			b.t.Fatal(err)
		}
	}
}

// device gives what is written to a watchdog.
func (b *bench) device(name string) *os.File {
	b.t.Helper()
	path := filepath.Join(b.dev, name)
	if err := unix.Mkfifo(path, 0o600); err != nil {
		b.t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { f.Close() })
	return f
}

// fed waits for a watchdog to be fed n times within d.
func fed(f *os.File, n int, d time.Duration) bool {
	_ = f.SetReadDeadline(time.Now().Add(d))
	b := make([]byte, 1)
	for range n {
		if _, err := f.Read(b); err != nil || b[0] == 'V' {
			return false
		}
	}
	return true
}

func TestWatchdogsFed(t *testing.T) {
	b := newBench(t)
	b.sysfs("watchdog0", "active", "1")
	b.sysfs("watchdog1", "inactive", "1")
	b.sysfs("watchdog2", "", "") // does not tell
	b.sysfs("watchdog3", "active", "1")
	first, rest, silent := b.device("watchdog0"), b.device("watchdog1"), b.device("watchdog2")
	old := b.device("watchdog") // the first again, by its old name
	refused := filepath.Join(b.dev, "watchdog3")
	if err := os.Mkdir(refused, 0o700); err != nil {
		t.Fatal(err)
	}
	b.feed()
	if !fed(first, 4, 3*time.Second) || !fed(silent, 2, 5*time.Second) {
		t.Fatal("not fed")
	}
	if fed(rest, 1, 300*time.Millisecond) || fed(old, 1, 10*time.Millisecond) {
		t.Fatal("one at rest armed, or one fed twice")
	}
	// Refused at first, it is taken as soon as it can be, said once.
	time.Sleep(600 * time.Millisecond)
	if b.logs() != 1 {
		t.Fatalf("said %d times", b.logs())
	}
	if err := os.Remove(refused); err != nil {
		t.Fatal(err)
	}
	if !fed(b.device("watchdog3"), 2, 3*time.Second) {
		t.Fatal("given up once refused")
	}
}

// An old driver has no place in sysfs; most computers have no watchdog.
func TestWatchdogsOfOldAndNone(t *testing.T) {
	b := newBench(t)
	b.feed()
	time.Sleep(50 * time.Millisecond)
	if left, _ := os.ReadDir(b.dev); len(left) != 0 || b.logs() != 0 {
		t.Fatalf("%v, %v", left, b.logged)
	}
	old := b.device("watchdog")
	b.feed()
	if !fed(old, 2, 5*time.Second) {
		t.Fatal("not fed")
	}
}

// A feeding that fails is tried again, and said once.
func TestWatchdogWriteFails(t *testing.T) {
	b := newBench(t)
	b.sysfs("watchdog0", "active", "1")
	f := b.device("watchdog0")
	b.feed()
	if !fed(f, 1, 3*time.Second) {
		t.Fatal("not fed")
	}
	f.Close() // nobody reads: each feeding is refused
	time.Sleep(700 * time.Millisecond)
	if b.logs() != 1 {
		t.Fatalf("said %d times", b.logs())
	}
	f, err := os.OpenFile(filepath.Join(b.dev, "watchdog0"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !fed(f, 2, 3*time.Second) {
		t.Fatal("not fed again")
	}
}

func TestFeedingTime(t *testing.T) {
	for content, want := range map[string]time.Duration{"1\n": 250 * time.Millisecond, "30\n": 7500 * time.Millisecond, "120\n": feedMost,
		"0\n": feedUnknown, "": feedUnknown, "-3\n": feedUnknown, "x": feedUnknown, "99999999999\n": feedUnknown} {
		path := filepath.Join(t.TempDir(), "timeout")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := every(path); got != want {
			t.Errorf("%q: %v", content, got)
		}
	}
	if got := every("/nonexistent"); got != feedUnknown {
		t.Errorf("%v", got)
	}
}

// The watchdog is fed from before the screen until the computer is off:
// while a disk no longer answers, and while a failure waits for someone.
func TestFedUntilOff(t *testing.T) {
	b := newBench(t)
	b.sysfs("watchdog0", "active", "1")
	dog := b.device("watchdog0")
	keys, tty, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { keys.Close(); tty.Close() })
	opened, answered, off := make(chan struct{}), make(chan struct{}), make(chan int)
	go ending{watchdogs: b.watchdogs, firmware: t.TempDir(), log: b.log,
		screen: func() *screen { <-opened; return &screen{tty: keys} },
		erase:  func(*screen) result { <-answered; return result{disk: errors.New("x")} },
		reboot: func(cmd int) { off <- cmd; runtime.Goexit() },
	}.run()
	if !fed(dog, 3, 3*time.Second) {
		t.Fatal("not fed before the screen")
	}
	close(opened)
	if !fed(dog, 6, 3*time.Second) {
		t.Fatal("not fed while the disk does not answer")
	}
	close(answered)
	if !fed(dog, 6, 3*time.Second) {
		t.Fatal("not fed while the screen waits")
	}
	select {
	case <-off:
		t.Fatal("a failure did not wait for Enter")
	default:
	}
	// The screen empties what was typed before it.
	if _, err := tty.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case cmd := <-off:
		if cmd != unix.LINUX_REBOOT_CMD_POWER_OFF {
			t.Fatalf("%x", cmd)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still on")
	}
	if !fed(dog, 2, 3*time.Second) {
		t.Fatal("no longer fed while the computer turns off")
	}
}
