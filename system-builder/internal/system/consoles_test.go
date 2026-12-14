package system

import "testing"

// Outside development, every console getty and the debug shell are masked,
// and arguments of the kernel refused (ARCHITECTURE.md 2.1).
func TestNoConsolesOutsideDevelopment(t *testing.T) {
	masked := map[string]bool{}
	for _, f := range noConsoles() {
		if f.Link == "/dev/null" {
			masked[f.Path] = true
		}
	}
	for _, unit := range []string{"serial-getty@.service", "console-getty.service", "container-getty@.service", "debug-shell.service"} {
		if !masked["etc/systemd/system/"+unit] {
			t.Errorf("%s not masked", unit)
		}
	}
	o := BuildOptions{Version: "2026.12.0", KernelArgs: "systemd.debug_shell=/dev/tty9"}
	if o.check() == nil {
		t.Fatal("arguments of the kernel taken outside development")
	}
	o.Development = true
	if err := o.check(); err != nil {
		t.Fatal(err)
	}
	if (BuildOptions{Version: "2026.12.0"}).check() != nil {
		t.Fatal("a published version refused")
	}
}
