package personal

import (
	"path/filepath"
	"testing"
)

// The space settled by the interface reaches the windows it starts, through
// their environment; a malformed one is never taken as a path.
func TestSettleAndInherit(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(Redirect(dir))
	t.Setenv(envPerson, "")
	t.Setenv(envSpace, "")
	Open("0123456789abcdef", nil)
	Settle()
	restore := Redirect(dir)
	if Settled() {
		t.Fatal("settled before inheriting")
	}
	Inherit()
	if !Settled() || Space() != filepath.Join(dir, "spaces", "0123456789abcdef") {
		t.Fatalf("inherited: %v, %s", Settled(), Space())
	}
	restore()
	for _, bad := range [][2]string{{"../x", "clear"}, {"", "vault"}, {"abc", "elsewhere"}, {"abc", "clear"}, {"ABC", "clear"}} {
		cleanup := Redirect(dir)
		t.Setenv(envPerson, bad[0])
		t.Setenv(envSpace, bad[1])
		Inherit()
		if Settled() {
			t.Fatalf("accepted %q", bad)
		}
		cleanup()
	}
}

func TestDevelopmentSpaceOnlyWithoutAgent(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(Redirect(dir))
	t.Setenv(envPerson, "")
	t.Setenv(envSpace, "")
	Settle()
	if Space() != filepath.Join(Dir(), noAgent) {
		t.Fatalf("development path: %s", Space())
	}
	restore := Redirect(dir)
	Inherit()
	if !Settled() || Space() != filepath.Join(Dir(), noAgent) {
		t.Fatalf("development window: %s", Space())
	}
	restore()
	// Even a person named like the development directory uses a vault.
	Open(noAgent, nil)
	if Space() != VaultSpace() {
		t.Fatalf("unprotected personal path: %s", Space())
	}
}
