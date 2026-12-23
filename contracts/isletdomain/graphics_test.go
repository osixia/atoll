package isletdomain

import (
	"bytes"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
)

func TestWithGraphics3D(t *testing.T) {
	const node = "/dev/dri/renderD128"
	d := Domain{ID: "islet-1", UID: 64991, GID: 64991, Disk: "/data/disk.qcow2", NVRAM: "/data/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 2, TAP: "tap1", MAC: "52:54:00:00:00:01"}
	base, err := d.Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{base, strings.Replace(base, "></model>", "/>", 1)} {
		on, changed, err := WithGraphics3D([]byte(src), node)
		if err != nil || !changed || !bytes.Contains(on, []byte("heads='2'")) || !bytes.Contains(on, []byte("accel3d='yes'")) || !bytes.Contains(on, []byte(node)) {
			t.Fatalf("enable: %v %s", err, on)
		}
		validateDomain(t, string(on))
		if _, changed, err = WithGraphics3D(on, node); err != nil || changed {
			t.Fatalf("enabled: %v", err)
		}
		off, changed, err := WithGraphics3D(on, "")
		if err != nil || !changed || bytes.Contains(off, []byte("accel3d")) || bytes.Contains(off, []byte("rendernode")) {
			t.Fatalf("disable: %v %s", err, off)
		}
		validateDomain(t, string(off))
		if _, changed, err = WithGraphics3D(off, ""); err != nil || changed {
			t.Fatalf("disabled: %v", err)
		}
	}
	windows, err := d.Definition("windows")
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, err := WithGraphics3D([]byte(windows), ""); err != nil || changed {
		t.Fatalf("Windows: %v", err)
	}
	for _, bad := range []string{windows, "<domain/>", strings.Replace(base, "</graphics>", "<gl/><gl/></graphics>", 1)} {
		if _, _, err := WithGraphics3D([]byte(bad), node); err == nil {
			t.Fatal("unexpected model accepted")
		}
	}
}
