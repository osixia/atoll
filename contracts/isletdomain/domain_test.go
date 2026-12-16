package isletdomain

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The models of the islets, as osixia-atoll-agent defines them: the name escaped,
// no nested virtualization, no HPET, the file transfer of SPICE off; an
// unknown system refused.
func TestModels(t *testing.T) {
	for _, system := range []string{"linux", "windows"} {
		t.Run(system, func(t *testing.T) {
			d := Domain{ID: "islet-1", Name: `</title><devices><hostdev mode='subsystem'/></devices><title>`, UID: 64991, GID: 109,
				Disk: "/data/islet-1/disk.qcow2", NVRAM: "/data/islet-1/uefi-vars.fd", Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 2}
			raw, err := d.Definition(system)
			if err != nil {
				t.Fatal(err)
			}
			checkUSBController(t, raw)
			if strings.Contains(raw, "<hostdev") {
				t.Fatalf("name not escaped:\n%s", raw)
			}
			for _, want := range []string{"osixia-atoll-islet-1", "name='vmx'", "name='svm'", "<timer name='hpet' present='no'/>", "<filetransfer enable='no'/>"} {
				if !strings.Contains(raw, want) {
					t.Errorf("no %q in\n%s", want, raw)
				}
			}
		})
	}
	if _, err := (Domain{ID: "islet-1", CPUs: 1, MemoryMiB: 1024, Screens: 1}).Definition("plan9"); err == nil {
		t.Fatal("unknown system accepted")
	}
}

// checkUSBController wants the USB 3 controller of 15 ports, then the USB 2
// controller that only webcams use (ARCHITECTURE.md 11.6.1).
func checkUSBController(t *testing.T, raw string) {
	t.Helper()
	var def struct {
		XMLName     xml.Name `xml:"domain"`
		Controllers []struct {
			Type  string `xml:"type,attr"`
			Index string `xml:"index,attr"`
			Model string `xml:"model,attr"`
			Ports int    `xml:"ports,attr"`
		} `xml:"devices>controller"`
	}
	if err := xml.Unmarshal([]byte(raw), &def); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range def.Controllers {
		if c.Type == "usb" {
			got = append(got, fmt.Sprintf("%s/%s/%d", c.Index, c.Model, c.Ports))
		}
	}
	if want := []string{"/qemu-xhci/15", "1/ehci/0"}; !slices.Equal(got, want) {
		t.Errorf("USB controllers %v, want %v", got, want)
	}
}

func TestDedicatedWindowsExternalTPM(t *testing.T) {
	d := Domain{ID: "islet-1", UID: 64991, GID: 109, Disk: "/data/disk.qcow2", NVRAM: "/data/uefi-vars.fd", TPMSocket: "/run/osixia-atoll/managed-islets/islet-1/tpm/ctrl.sock", Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 1}
	raw, err := d.Definition("windows")
	if err != nil {
		t.Fatal(err)
	}
	var def struct {
		TPM []struct {
			Model   string `xml:"model,attr"`
			Backend struct {
				Type   string `xml:"type,attr"`
				Source struct {
					Path string `xml:"path,attr"`
					Mode string `xml:"mode,attr"`
					Type string `xml:"type,attr"`
				} `xml:"source"`
			} `xml:"backend"`
		} `xml:"devices>tpm"`
		NVRAM string `xml:"os>nvram"`
	}
	if err := xml.Unmarshal([]byte(raw), &def); err != nil {
		t.Fatal(err)
	}
	if def.NVRAM != d.NVRAM || len(def.TPM) != 1 || def.TPM[0].Model != "tpm-crb" {
		t.Fatalf("unexpected firmware or TPM: %+v", def)
	}
	b := def.TPM[0].Backend
	if b.Type != "external" || b.Source.Type != "unix" || b.Source.Mode != "connect" || b.Source.Path != d.TPMSocket {
		t.Fatalf("unexpected TPM backend: %+v", b)
	}
	if tool, err := exec.LookPath("virt-xml-validate"); err == nil {
		path := filepath.Join(t.TempDir(), "domain.xml")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(tool, path, "domain")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("libvirt domain schema: %v: %s", err, out)
		}
	}
}

// The virtualization of the processor follows the choice, on a definition as
// libvirt gives it back; anything but the processor written is refused.
func TestWithVirtualization(t *testing.T) {
	libvirt := "<domain>\n  <cpu mode='host-passthrough' check='none' migratable='on'>\n    <topology sockets='1' dies='1' cores='2' threads='1'/>\n    <feature policy='disable' name='vmx'/>\n    <feature policy='disable' name='svm'/>\n  </cpu>\n</domain>"
	if _, changed, err := WithVirtualization([]byte(libvirt), false); err != nil || changed {
		t.Fatalf("cut again: %v %v", changed, err)
	}
	on, changed, err := WithVirtualization([]byte(libvirt), true)
	if err != nil || !changed || bytes.Contains(on, []byte("vmx")) || !bytes.Contains(on, []byte("<topology")) {
		t.Fatalf("on: %s %v %v", on, changed, err)
	}
	if _, changed, _ := WithVirtualization(on, true); changed {
		t.Fatal("on again changed")
	}
	off, changed, err := WithVirtualization(on, false)
	if err != nil || !changed || len(virtualizationCut.FindAll(off, -1)) != 2 {
		t.Fatalf("off: %s %v %v", off, changed, err)
	}
	if _, _, err := WithVirtualization([]byte("<domain><cpu mode='host-model'/></domain>"), true); err == nil {
		t.Fatal("other processor accepted")
	}
	d := Domain{ID: "islet-1", Name: "a", UID: 64991, GID: 109, Disk: "/data/islet-1/disk.qcow2", NVRAM: "/data/islet-1/uefi-vars.fd", Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 1, Virtualization: true}
	if def, err := d.Definition("linux"); err != nil || strings.Contains(def, "vmx") {
		t.Fatalf("definition with virtualization: %v", err)
	}
}

// The fallback keeps the same isolated devices and private identities. Neither
// a requested accelerator nor nested virtualization may escape that model.
func TestARMFallbackModel(t *testing.T) {
	d := Domain{Architecture: "arm64", ID: "islet-1", UID: 64991, GID: 109,
		Disk: "/data/disk.qcow2", NVRAM: "/data/uefi-vars.fd", Runtime: "/run/osixia-atoll/managed-islets/islet-1/audio",
		TAP: "atoll-test", MAC: "52:54:00:00:00:02", GuestAgent: "/run/test/guest.sock", Files: "/run/test/files.sock",
		Cache: "none", CPUs: 2, MemoryMiB: 1024, Screens: 1, PrivateDisk: true}
	raw, err := d.Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	checkUSBController(t, raw)
	for _, want := range []string{"type='qemu'", "arch='aarch64' machine='virt'", "cortex-a72", "<link state='down'/>", "managed='no'", "<label>+64991:+109</label>", "relabel='no'", "net.osixia.atoll.files", "net.osixia.atoll.guest-agent", "type='pipewire' runtimeDir='/run/osixia-atoll/managed-islets/islet-1/audio'", "<filetransfer enable='no'/>", "<hard_limit"} {
		if !strings.Contains(raw, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"host-passthrough", "type='user'", "name='vmx'", "accel3d='yes'", "<gl "} {
		if strings.Contains(raw, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	if _, changed, err := WithVirtualization([]byte(raw), false); err != nil || changed {
		t.Fatalf("disabled: %v %v", changed, err)
	}
	if _, _, err := WithVirtualization([]byte(raw), true); err == nil {
		t.Fatal("nested virtualization accepted")
	}
	for _, change := range []func(*Domain){func(d *Domain) { d.Render3D = true }, func(d *Domain) { d.Virtualization = true }} {
		other := d
		change(&other)
		if _, err := other.Definition("linux"); err == nil {
			t.Fatal("unsupported acceleration accepted")
		}
	}
	if _, err := d.Definition("windows"); err == nil {
		t.Fatal("Windows ARM accepted")
	}
	if tool, err := exec.LookPath("virt-xml-validate"); err == nil {
		p := filepath.Join(t.TempDir(), "arm.xml")
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(tool, p, "domain").CombinedOutput(); err != nil {
			t.Fatalf("schema: %v: %s", err, out)
		}
	}
}
