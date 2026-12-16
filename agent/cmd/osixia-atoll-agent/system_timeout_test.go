package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

func TestTrialBootTimeout(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "etc/systemd/system/osixia-atoll-boot-timeout.timer.d/90-osixia-atoll.conf")
	for _, n := range []int{5, 2, 12, 15} {
		var c policy.Computer
		if n != 5 {
			c.UpdateBootMinutes = &policy.Setting[int]{Value: n, Imposed: true}
		}
		if err := writeBootTimeout(dir, c); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(file); err != nil || string(data) != fmt.Sprintf("[Timer]\nOnBootSec=\nOnBootSec=%dmin\n", n) {
			t.Fatalf("bad timer %q %v", data, err)
		}
	}
	if err := writeBootTimeout(dir, policy.Computer{UpdateBootMinutes: &policy.Setting[int]{Value: 0}}); err == nil {
		t.Fatal("disabled timeout")
	}
	other := t.TempDir()
	if err := os.Symlink(dir+"/etc", other+"/etc"); err != nil {
		t.Fatal(err)
	}
	if err := writeBootTimeout(other, policy.Computer{}); err == nil {
		t.Fatal("followed link to another deployment")
	}
}
