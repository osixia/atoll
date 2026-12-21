package speech

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The text spoken goes by the standard input, never the arguments, which
// other accounts read in /proc.
func TestPocketTextNotInArguments(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > args\ncat > input\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "pocket-tts"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	const text = "Code de déverrouillage incorrect"
	if _, err := (pocket{dir, 100}).say(context.Background(), text); err == nil {
		t.Fatal("failure not reported")
	}
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(args), "verrouillage") || !strings.Contains(string(args), "--text=-\n") {
		t.Fatalf("arguments %q", args)
	}
	input, err := os.ReadFile(filepath.Join(dir, "input"))
	if err != nil {
		t.Fatal(err)
	}
	if string(input) != numberWords(text) {
		t.Fatalf("input %q", input)
	}
}
