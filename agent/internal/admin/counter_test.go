package admin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type testCounter struct {
	n       uint64
	readErr error
	step    func() (uint64, error)
}

func (c *testCounter) Read() (uint64, error) { return c.n, c.readErr }
func (c *testCounter) Increment() (uint64, error) {
	if c.step != nil {
		return c.step()
	}
	if c.n == 0 {
		c.n = 27
	}
	c.n++
	return c.n, nil
}

func TestAdminRollbackAfterEveryChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	c, s := &testCounter{}, &testTPM{}
	open := func() *Admin {
		t.Helper()
		a, err := OpenCounted(path, c, s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := open()
	if !a.Allowed() || c.n < 28 {
		t.Fatal("fresh installation")
	}
	read := func() []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	replace := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	rejected := func(a *Admin, err error) {
		t.Helper()
		if !errors.Is(err, ErrRollback) || a.Allowed() || a.Unlock("premier code") != ErrUnavailable {
			t.Fatalf("rollback allowed: %v", err)
		}
	}
	previous := read()
	const code = "premier code"
	if err := a.SetCode(code); err != nil {
		t.Fatal(err)
	}
	protected := read()
	replace(previous)
	rejected(OpenCounted(path, c, s))
	replace(protected)
	rejected(Open(path, s))
	a = open()
	if err := a.Unlock("faux"); err != ErrWrong {
		t.Fatal(err)
	}
	charged := read()
	replace(protected)
	rejected(OpenCounted(path, c, s))
	replace(charged)
	a = open()
	if a.f.Refused != 1 {
		t.Fatal("charge lost")
	}
	if err := a.Unlock(code); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeCode(code, "nouveau code", false); err != nil {
		t.Fatal(err)
	}
	if open().Allowed() {
		t.Fatal("open after restart")
	}
	replace(protected)
	rejected(OpenCounted(path, c, s))
	for _, name := range []string{path, path + ".initialized"} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	rejected(OpenCounted(path, c, s))
}

func TestAdminCounterInterrupted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta uint64
	}{
		{"before increment", 0}, {"lost response", 1}, {"unexpected value", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "admin.json")
			c := &testCounter{}
			a, err := OpenCounted(path, c, nil)
			if err != nil {
				t.Fatal(err)
			}
			old := c.n
			c.step = func() (uint64, error) {
				c.n += tc.delta
				if tc.delta == 2 {
					return c.n, nil
				}
				return 0, os.ErrClosed
			}
			// The answer lost, the counter read again tells it went up.
			if err := a.SetInitial(make([]byte, initialSize)); (err == nil) != (tc.delta == 1) || a.Allowed() {
				t.Fatalf("after error: %v", err)
			}
			c.step = nil
			a, err = OpenCounted(path, c, nil)
			if tc.delta == 1 {
				if err != nil || len(a.f.Initial) == 0 || a.f.Generation != old+1 {
					t.Fatalf("counted state lost: %v", err)
				}
			} else if tc.delta == 0 {
				if err != nil || !a.Allowed() || c.n != old+2 {
					t.Fatalf("previous state lost: %v", err)
				}
			} else if !errors.Is(err, ErrRollback) || a.Allowed() {
				t.Fatalf("old file accepted: %v", err)
			}
		})
	}
}

func TestAdminCounterUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	for _, c := range []Counter{nil, &testCounter{readErr: os.ErrClosed}} {
		a, err := OpenCounted(path, c, nil)
		if err == nil || a.Allowed() {
			t.Fatal("opened without counter")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("created state")
		}
	}
	if _, err := Open(path); err != nil {
		t.Fatal(err)
	}
	a, err := OpenCounted(path, &testCounter{}, nil)
	if !errors.Is(err, ErrRollback) || a.Allowed() {
		t.Fatal("accepted unbound state")
	}
}

// A temporary file carrying the generation of the counter is never an
// authority: only the next state at its own name is.
func TestAdminCounterLostPublication(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.json")
	c := &testCounter{}
	a, err := OpenCounted(path, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.step = func() (uint64, error) {
		if err := os.Rename(nextPath(path), filepath.Join(dir, ".admin-leftover")); err != nil {
			t.Fatal(err)
		}
		c.n++
		return c.n, nil
	}
	if a.SetInitial(make([]byte, initialSize)) == nil || a.Allowed() {
		t.Fatal("failed publication left administration open")
	}
	c.step = nil
	a, err = OpenCounted(path, c, nil)
	if !errors.Is(err, ErrRollback) || a.Allowed() {
		t.Fatalf("recovered a stale or unpublished state: %v", err)
	}
}

// The floors live through every other write of the file, a cut one
// included, and those too many are left out rather than close the computer.
func TestFloorsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	c := &testCounter{}
	open := func(revision uint64, lasting bool) (*Admin, error) {
		t.Helper()
		a, err := OpenCounted(path, c, &testTPM{})
		if err != nil {
			t.Fatal(err)
		}
		return a, a.Protect("policies", map[string]uint64{"computer": revision}, lasting)
	}
	a, err := open(7, false)
	if err != nil || len(a.floors) != 0 {
		t.Fatal("raised to what may be lost", err)
	}
	if a, err = open(7, true); err != nil {
		t.Fatal(err)
	}
	const code = "premier code"
	if err := errors.Join(a.SetCode(code), a.Check(code), a.ChangeCode(code, "nouveau code", false)); err != nil {
		t.Fatal(err)
	}
	c.step = func() (uint64, error) { return 0, os.ErrClosed }
	if a.Check("nouveau code") == nil {
		t.Fatal("not counted, accepted")
	}
	c.step = nil
	if _, err = open(6, true); !errors.Is(err, ErrOlder) {
		t.Fatalf("floor lost: %v", err)
	}
	if a, err = open(7, true); err != nil {
		t.Fatal(err)
	}
	many := map[string]uint64{}
	for i := range maxFloors + 1 {
		many[fmt.Sprint(i)] = 1
	}
	a.Raise("people", many)
	a.Raise("people", map[string]uint64{"NOT VALID": 1})
	if _, err = open(7, true); err != nil {
		t.Fatal("closed by too many floors", err)
	}
}

// Held back, the floors follow what goes down as well.
func TestFloorsHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	c := &testCounter{}
	a, err := OpenCounted(path, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := c.n
	a.HoldFloors()
	a.Raise("policies", map[string]uint64{"computer": 9, "gone": 1})
	if err := a.Lower("policies", map[string]uint64{"computer": 9, "gone": 1}, map[string]uint64{"computer": 2}); err != nil || c.n != n {
		t.Fatal("written while held", err)
	}
	a.ReleaseFloors()
	if len(a.floors) != 1 || a.floors["policies/computer"] != 2 {
		t.Fatal(a.floors)
	}
}
