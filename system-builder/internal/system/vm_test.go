package system

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A test skipped or gone from the program ends without an error too.
func TestCheckTestPassed(t *testing.T) {
	if err := checkTestPassed("=== RUN   TestSecondSystemDeployment\n--- PASS: TestSecondSystemDeployment (4.60s)\nPASS\n"); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{
		"",
		"testing: warning: no tests to run\nPASS\n",
		"=== RUN   TestSecondSystemDeployment\n--- SKIP: TestSecondSystemDeployment (0.00s)\nPASS\n",
		"    --- PASS: TestSecondSystemDeployment/complete_key (0.56s)\n",
	} {
		if checkTestPassed(out) == nil {
			t.Errorf("accepted: %q", out)
		}
	}
}

// The machine of the test receives the command, the job and nothing else.
func TestMachineInputs(t *testing.T) {
	in := filepath.Join(t.TempDir(), "in")
	if err := prepareMachine(in); err != nil {
		t.Fatal(err)
	}
	if err := writeJob(in, guestJob{Test: true}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(in)
	if err != nil || len(entries) != 2 {
		t.Fatal(entries, err)
	}
	if st, err := os.Stat(in); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatal(st, err)
	}
	var job guestJob
	b, err := os.ReadFile(filepath.Join(in, "job.json"))
	if err != nil || json.Unmarshal(b, &job) != nil || !job.Test {
		t.Fatal(string(b), err)
	}
}
