package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// objectTPM seals each secret in its own object, unlike testTPM, so that
// the state of before and the next one each open by their own code.
type objectTPM struct{}

func (objectTPM) Seal(data, auth []byte) ([]byte, []byte, error) {
	return bytes.Clone(data), bytes.Clone(auth), nil
}
func (objectTPM) Unseal(public, private, auth []byte) ([]byte, error) {
	if !bytes.Equal(private, auth) {
		return nil, tpmseal.ErrAuth
	}
	return bytes.Clone(public), nil
}

// disk is what a cut leaves: the files, and the counter of the TPM.
type disk struct {
	step  string
	files map[string]string
	n     uint64
}

func (d disk) with(step string, files map[string]string) disk {
	d.step += ", " + step
	d.files = maps.Clone(d.files)
	maps.Copy(d.files, files)
	return d
}

func (d disk) write(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range d.files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "admin.json")
}

func readDisk(t *testing.T, path, step string, n uint64) disk {
	t.Helper()
	d := disk{step: step, files: map[string]string{}, n: n}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(path), e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		d.files[e.Name()] = string(b)
	}
	return d
}

// recorder is a counter that notes what a cut would leave around each of
// its increments: the next state being written, written, then counted.
type recorder struct {
	t    *testing.T
	path string
	n    uint64
	// left is the next state already there, until another takes its place.
	left string
	cuts []disk
}

func (r *recorder) Read() (uint64, error) { return r.n, nil }
func (r *recorder) Increment() (uint64, error) {
	d := readDisk(r.t, r.path, "before the counter", r.n)
	if next, ok := d.files["admin.json.next"]; ok {
		undone := disk{step: "next state", files: maps.Clone(d.files), n: r.n}
		if r.left != "" && r.left != d.files["admin.json"] {
			undone.files["admin.json.next"] = r.left
		} else {
			delete(undone.files, "admin.json.next")
		}
		r.left = ""
		r.cuts = append(r.cuts, undone.with("not written", nil),
			undone.with("half written aside", map[string]string{".admin-1": next[:len(next)/2]}),
			undone.with("written aside", map[string]string{".admin-1": next}))
	}
	r.cuts = append(r.cuts, d)
	if r.n == 0 {
		r.n = 27
	}
	r.n++
	d.n, d.step = r.n, "after the counter"
	r.cuts = append(r.cuts, d)
	return r.n, nil
}

// meaning is the state without what only counts its writings.
func meaning(t *testing.T, data string) string {
	t.Helper()
	var f file
	if err := json.Unmarshal([]byte(data), &f); err != nil {
		t.Fatal(err)
	}
	f.Generation, f.Discarded = 0, false
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// recovers opens what a cut left, the opening itself cut again at each of
// its steps, and checks it always comes to want, leaving nothing behind.
func recovers(t *testing.T, d disk, want string, again int) {
	t.Helper()
	path := d.write(t)
	r := &recorder{t: t, path: path, n: d.n, left: d.files["admin.json.next"]}
	a, err := OpenCounted(path, r, objectTPM{})
	if err != nil {
		t.Fatalf("%s: %v", d.step, err)
	}
	end := readDisk(t, path, d.step+", opened", r.n)
	if got := meaning(t, end.files["admin.json"]); got != want {
		t.Fatalf("%s: %s, want %s", d.step, got, want)
	}
	if a.f.Generation != r.n || a.f.Discarded || len(end.files) != 2 {
		t.Fatalf("%s: left %v", d.step, end.files)
	}
	if again == 0 {
		return
	}
	for _, cut := range r.cuts {
		cut.step = d.step + ", then " + cut.step
		recovers(t, cut, want, again-1)
	}
}

func TestCutAtEveryStep(t *testing.T) {
	const code, next = "premier code", "nouveau code"
	mdm, _ := testMDMKey(t)
	set := func(t *testing.T, a *Admin) {
		if err := a.SetCode(code); err != nil {
			t.Fatal(err)
		}
	}
	rotated := func(t *testing.T, a *Admin) {
		set(t, a)
		if done, err := a.PrepareRotation(code, mdm, nil); !done || err != nil {
			t.Fatal(done, err)
		}
	}
	nothing := func(*testing.T, *Admin) {}
	for name, tc := range map[string]struct {
		before func(*testing.T, *Admin)
		do     func(*Admin) error
	}{
		"initial code": {nothing, func(a *Admin) error { return a.SetInitial(make([]byte, initialSize)) }},
		"code set":     {nothing, func(a *Admin) error { return a.SetCode(code) }},
		"wrong code": {set, func(a *Admin) error {
			if err := a.Unlock("faux code"); err != ErrWrong {
				return errors.New("wrong code not refused")
			}
			return nil
		}},
		"right code":       {set, func(a *Admin) error { return a.Unlock(code) }},
		"code changed":     {set, func(a *Admin) error { return a.ChangeCode(code, next, true) }},
		"code removed":     {set, func(a *Admin) error { return a.ChangeCode(code, "", false) }},
		"key forgotten":    {func(t *testing.T, a *Admin) { set(t, a); must(t, a.ChangeCode(code, next, true)) }, func(a *Admin) error { return a.Forget(func(string) bool { return false }) }},
		"change drawn":     {set, func(a *Admin) error { _, err := a.PrepareRotation(code, mdm, nil); return err }},
		"change confirmed": {rotated, func(a *Admin) error { r, _ := a.Rotation(); _, err := a.ConfirmRotation(r.ID); return err }},
		"change dropped":   {rotated, func(a *Admin) error { return a.DropRotation() }},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "admin.json")
			r := &recorder{t: t, path: path}
			a, err := OpenCounted(path, r, objectTPM{})
			if err != nil {
				t.Fatal(err)
			}
			tc.before(t, a)
			r.cuts = nil
			if err := tc.do(a); err != nil {
				t.Fatal(err)
			}
			if len(r.cuts) == 0 {
				t.Fatal("nothing counted")
			}
			end := readDisk(t, path, "published", r.n)
			for _, cut := range append(r.cuts, end) {
				// The state of before holds until the counter goes up, the
				// next one alone after.
				holds := cut.files["admin.json"]
				if cut.step == "after the counter" {
					holds = cut.files["admin.json.next"]
				}
				recovers(t, cut, meaning(t, holds), 2)
			}
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The first start: a cut is ended, but between the base of the counter and
// the first state written, where nothing tells it from files lost.
func TestCutAtFirstStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	r := &recorder{t: t, path: path}
	if _, err := OpenCounted(path, r, objectTPM{}); err != nil {
		t.Fatal(err)
	}
	want := meaning(t, readDisk(t, path, "", 0).files["admin.json"])
	closed := 0
	for _, cut := range r.cuts {
		if _, written := cut.files["admin.json.next"]; !written && cut.n != 0 {
			closed++
			if a, err := OpenCounted(cut.write(t), &testCounter{n: cut.n}, objectTPM{}); !errors.Is(err, ErrRollback) || a.Allowed() {
				t.Fatalf("%s: %v", cut.step, err)
			}
			continue
		}
		again := 2
		if cut.n == 0 {
			// The same first start again, with the same limit.
			again = 0
		}
		recovers(t, cut, want, again)
	}
	if closed == 0 || closed == len(r.cuts) {
		t.Fatalf("%d closed of %d", closed, len(r.cuts))
	}
}

// Copies of the disk taken at each cut never open once the state changed
// after the cut: no number of the counter serves two states.
func TestCopiesOfACutRefused(t *testing.T) {
	const code = "premier code"
	path := filepath.Join(t.TempDir(), "admin.json")
	r := &recorder{t: t, path: path}
	a, err := OpenCounted(path, r, objectTPM{})
	must(t, err)
	must(t, a.SetCode(code))
	r.cuts = nil
	// The removal of the code, given up by the cut, is what an older copy
	// could give back.
	must(t, a.ChangeCode(code, "", false))
	for _, cut := range r.cuts {
		path := cut.write(t)
		c := &testCounter{n: cut.n}
		for range 4 {
			// A single write, then a second one: each number after the cut.
			a, err := OpenCounted(path, c, objectTPM{})
			must(t, err)
			if a.f.Key != nil {
				if err := a.Unlock("faux code"); err != ErrWrong {
					t.Fatal(err)
				}
			} else {
				must(t, a.SetCode("autre code"))
			}
			if old, err := OpenCounted(cut.write(t), &testCounter{n: c.n}, objectTPM{}); !errors.Is(err, ErrRollback) || old.Allowed() {
				t.Fatalf("copy %q accepted at %d: %v", cut.step, c.n, err)
			}
		}
	}
}

// The TPM failing at each step: before it counts, after, and when it no
// longer answers either.
func TestCounterFailsAtEveryStep(t *testing.T) {
	const code, next = "premier code", "nouveau code"
	for step := 1; step <= 3; step++ {
		for _, tc := range []struct {
			name          string
			counted, mute bool
		}{{"not counted", false, false}, {"answer lost", true, false}, {"not counted, mute", false, true}, {"counted, mute", true, true}} {
			path := filepath.Join(t.TempDir(), "admin.json")
			c := &testCounter{}
			a, err := OpenCounted(path, c, objectTPM{})
			must(t, err)
			must(t, a.SetCode(code))
			calls := 0
			c.step = func() (uint64, error) {
				calls++
				if calls != step {
					c.n++
					return c.n, nil
				}
				if tc.counted {
					c.n++
				}
				if tc.mute {
					c.readErr = os.ErrDeadlineExceeded
				}
				return 0, os.ErrDeadlineExceeded
			}
			err = a.ChangeCode(code, next, true)
			went := tc.counted && !tc.mute
			if (err == nil) != went || !went && a.Allowed() {
				t.Fatalf("%s at %d: %v", tc.name, step, err)
			}
			c.step = nil
			if tc.mute {
				if a, err := OpenCounted(path, c, objectTPM{}); err == nil || a.Allowed() {
					t.Fatalf("%s at %d: opened without the counter", tc.name, step)
				}
			}
			c.readErr = nil
			a, err = OpenCounted(path, c, objectTPM{})
			if err != nil {
				t.Fatalf("%s at %d: %v", tc.name, step, err)
			}
			good, bad := code, next
			if went || step == 3 && tc.counted {
				good, bad = next, code
			}
			if a.Unlock(bad) != ErrWrong || a.Unlock(good) != nil {
				t.Fatalf("%s at %d: not the code expected", tc.name, step)
			}
		}
	}
}

func TestNextStateNotTrusted(t *testing.T) {
	const code = "premier code"
	path := filepath.Join(t.TempDir(), "admin.json")
	c := &testCounter{}
	a, err := OpenCounted(path, c, objectTPM{})
	must(t, err)
	must(t, a.SetCode(code))
	now := readDisk(t, path, "", c.n)
	free := func(n uint64) string {
		b, err := json.Marshal(file{Version: version, Generation: n})
		must(t, err)
		return string(b)
	}
	want := meaning(t, now.files["admin.json"])
	next := func(data string) map[string]string { return map[string]string{"admin.json.next": data} }
	// The state of now stays, whatever is beside it.
	for name, data := range map[string]string{
		"empty": "", "cut": free(c.n + 1)[:10], "garbage": "{]", "tail": free(c.n+1) + "{}",
		"unknown field": `{"version":2,"other":1}`, "too large": free(c.n+1) + string(bytes.Repeat([]byte(" "), maxFile)),
		"without number": free(0), "behind": free(c.n - 1), "same number": free(c.n), "after": free(c.n + 1), "ahead": free(c.n + 5),
	} {
		recovers(t, now.with(name, next(data)), want, 1)
	}
	// An older copy stays refused, alone or with a next state at any
	// number but the one right after it and of the counter; and nothing of
	// it is changed.
	for name, tc := range map[string]struct {
		data string
		n    uint64
	}{
		"alone": {"", c.n + 1}, "old next": {free(c.n + 1), c.n + 2}, "next of now": {free(c.n + 2), c.n + 2},
		"next ahead": {free(c.n + 3), c.n + 1}, "damaged": {"{]", c.n + 1}, "too large": {free(c.n+1) + string(bytes.Repeat([]byte(" "), maxFile)), c.n + 1},
	} {
		old := now
		if tc.data != "" {
			old = now.with(name, next(tc.data))
		}
		path := old.write(t)
		a, err := OpenCounted(path, &testCounter{n: tc.n}, objectTPM{})
		if !errors.Is(err, ErrRollback) || a.Allowed() || a.Unlock(code) != ErrUnavailable {
			t.Fatalf("%s: %v", name, err)
		}
		if left := readDisk(t, path, "", 0); !maps.Equal(left.files, old.files) {
			t.Fatalf("%s: files changed", name)
		}
	}
	// Nor does a next state stand for a state lost, or damaged.
	for name, main := range map[string]string{"lost": "", "damaged": "{]"} {
		d := now.with(name, next(free(c.n)))
		if delete(d.files, "admin.json"); main != "" {
			d.files["admin.json"] = main
		}
		if a, err := OpenCounted(d.write(t), &testCounter{n: c.n}, objectTPM{}); err == nil || a.Allowed() {
			t.Fatalf("%s: replaced", name)
		}
	}
	// A link is not followed.
	path = now.write(t)
	target := filepath.Join(t.TempDir(), "target")
	must(t, os.WriteFile(target, []byte(free(c.n+1)), 0o600))
	must(t, os.Symlink(target, nextPath(path)))
	if a, err := OpenCounted(path, &testCounter{n: c.n + 1}, objectTPM{}); !errors.Is(err, ErrRollback) || a.Allowed() {
		t.Fatalf("link followed: %v", err)
	}
}

// Without the counter, no next state is written nor read; with it, it is
// for root alone.
func TestNextStateFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	must(t, err)
	must(t, os.WriteFile(nextPath(path), []byte("{}"), 0o600))
	must(t, a.SetInitial(make([]byte, initialSize)))
	if a, err = Open(path); err != nil || len(a.f.Initial) == 0 {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(nextPath(path)); err != nil || string(b) != "{}" {
		t.Fatalf("next state used without the counter: %q, %v", b, err)
	}
	path = filepath.Join(t.TempDir(), "admin.json")
	c := &testCounter{}
	a, err = OpenCounted(path, c, nil)
	must(t, err)
	seen := false
	c.step = func() (uint64, error) {
		st, err := os.Stat(nextPath(path))
		seen = err == nil && st.Mode().Perm() == 0o600
		c.n++
		return c.n, nil
	}
	must(t, a.SetInitial(make([]byte, initialSize)))
	if _, err := os.Lstat(nextPath(path)); !seen || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("next state seen %v, left %v", seen, err)
	}
}
