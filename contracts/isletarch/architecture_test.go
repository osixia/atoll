package isletarch

import "testing"

func TestExecutionScope(t *testing.T) {
	for _, c := range []struct {
		host, system, guest string
		want                bool
	}{
		{"amd64", "linux", "amd64", true}, {"amd64", "windows", "amd64", true},
		{"amd64", "linux", "arm64", true}, {"amd64", "windows", "arm64", false},
		{"arm64", "linux", "amd64", false}, {"amd64", "linux", "", false},
		{"amd64", "linux", "riscv64", false},
	} {
		if got := Runnable(c.host, c.system, c.guest); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
