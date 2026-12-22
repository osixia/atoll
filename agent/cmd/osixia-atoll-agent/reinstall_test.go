package main

import (
	"context"
	"path/filepath"
	"testing"
)

func TestMissingTriesIsNotReinstallation(t *testing.T) {
	c := &fakeCounter{value: 6}
	s := openTries(filepath.Join(t.TempDir(), "tries.json"), c)
	if got := s.Refused("aaaa"); got != 6 {
		t.Fatalf("lost tries after file deletion: %d", got)
	}
}

func TestForeignLockoutAfterReinstallation(t *testing.T) {
	chip := &fakeLockout{}
	first, _ := lockoutAdmin(t, t.TempDir(), chip, &lockoutSealer{})
	if err := first.setCode("", "first test code"); err != nil {
		t.Fatal(err)
	}
	oldCalls := chip.calls
	next, _ := lockoutAdmin(t, t.TempDir(), chip, &lockoutSealer{})
	if err := next.setCode("", "second test code"); err != nil {
		t.Fatal(err)
	}
	next.administrator.Lock()
	if err := next.administrator.Unlock("second test code"); err != nil {
		t.Fatal(err)
	}
	if err := next.endWait(context.Background(), "second test code", "", nil); err != errLockoutNotReset {
		t.Fatalf("foreign authorization used: %v", err)
	}
	if chip.calls != oldCalls || chip.wrong != 0 {
		t.Fatal("changed the inherited lockout")
	}
}
