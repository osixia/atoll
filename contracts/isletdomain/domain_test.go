package isletdomain

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
)

// The models of the islets, as osixia-atoll-agent defines them: the name escaped,
// no nested virtualization, no HPET, the file transfer of SPICE off; an
// unknown system refused.
func TestModels(t *testing.T) {
	for _, system := range []string{"linux", "windows"} {
		t.Run(system, func(t *testing.T) {
			d := Domain{ID: "islet-1", Name: `</title><devices><hostdev mode='subsystem'/></devices><title>`, UID: 64991, GID: 109,
				Disk: "/data/islet-1/disk.qcow2", NVRAM: "/data/islet-1/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 2}
			raw, err := d.Definition(system)
			if err != nil {
				t.Fatal(err)
			}
			checkUSBController(t, raw)
			if strings.Contains(raw, "<hostdev") {
				t.Fatalf("name not escaped:\n%s", raw)
			}
			for _, want := range []string{"osixia-atoll-islet-1", "name='vmx'", "name='svm'", "<timer name='hpet' present='no'/>", "<filetransfer enable='no'/>", "<tpm model='tpm-crb'>"} {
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

// Every islet with its own identity, Linux as Windows, has its virtual TPM,
// the swtpm osixia-atoll-agent starts on its private socket (ARCHITECTURE.md
// 11.1, 11.2.2): CRB on a PC, TIS on the virt machine of the ARM fallback,
// which has no CRB. None without its identity, none on another socket.
func TestDedicatedExternalTPM(t *testing.T) {
	for _, c := range []struct{ system, architecture, model string }{
		{"windows", "", "tpm-crb"}, {"linux", "", "tpm-crb"}, {"linux", "arm64", "tpm-tis"},
	} {
		t.Run(c.system+c.architecture, func(t *testing.T) {
			d := Domain{Architecture: c.architecture, ID: "islet-1", UID: 64991, GID: 109, Disk: "/data/disk.qcow2", NVRAM: "/data/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 1}
			raw, err := d.Definition(c.system)
			if err != nil {
				t.Fatal(err)
			}
			def := parseTPM(t, raw)
			if def.NVRAM != d.NVRAM || len(def.TPM) != 1 || def.TPM[0].Model != c.model {
				t.Fatalf("unexpected firmware or TPM: %+v", def)
			}
			b := def.TPM[0].Backend
			if b.Type != "external" || b.Source.Type != "unix" || b.Source.Mode != "connect" || b.Source.Path != d.TPMSocket {
				t.Fatalf("unexpected TPM backend: %+v", b)
			}
			validateDomain(t, raw)
			for _, change := range []func(*Domain){
				func(d *Domain) { d.TPMSocket = "" },
				func(d *Domain) { d.TPMSocket = agentipc.ManagedTPMSocket("islet-2") },
				func(d *Domain) { d.TPMSocket = "/run/user/1000/tpm.sock" },
				func(d *Domain) { d.UID, d.GID = 0, 0 },
			} {
				other := d
				change(&other)
				if _, err := other.Definition(c.system); err == nil {
					t.Fatalf("TPM of another accepted: %+v", other)
				}
			}
		})
	}
}

type tpmDefinition struct {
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

func parseTPM(t *testing.T, raw string) tpmDefinition {
	t.Helper()
	var def tpmDefinition
	if err := xml.Unmarshal([]byte(raw), &def); err != nil {
		t.Fatal(err)
	}
	return def
}

// validateDomain checks raw against the schema of libvirt, when its tool is
// there.
func validateDomain(t *testing.T, raw string) {
	t.Helper()
	tool, err := exec.LookPath("virt-xml-validate")
	if err != nil {
		return
	}
	path := filepath.Join(t.TempDir(), "domain.xml")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tool, path, "domain").CombinedOutput(); err != nil {
		t.Fatalf("libvirt domain schema: %v: %s", err, out)
	}
}

// An islet defined before every islet had its TPM gets the one Definition
// writes, empty, the next time it is stopped and prepared; once there, or
// one of its own, it is left as it is. Any other definition is refused.
func TestWithManagedTPM(t *testing.T) {
	for _, c := range []struct{ architecture, model string }{{"", "tpm-crb"}, {"arm64", "tpm-tis"}} {
		d := Domain{Architecture: c.architecture, ID: "islet-1", UID: 64991, GID: 109, Disk: "/data/disk.qcow2", NVRAM: "/data/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 1024, Screens: 1}
		current, err := d.Definition("linux")
		if err != nil {
			t.Fatal(err)
		}
		// As the agent wrote a Linux islet before.
		legacy := regexp.MustCompile(`(?s)    <tpm .*?</tpm>\n`).ReplaceAllString(current, "")
		if strings.Contains(legacy, "<tpm") {
			t.Fatal("fixture still has its TPM")
		}
		raw, changed, err := WithManagedTPM([]byte(legacy), "islet-1")
		if err != nil || !changed {
			t.Fatalf("%s: %v %v", c.model, changed, err)
		}
		def := parseTPM(t, string(raw))
		if len(def.TPM) != 1 || def.TPM[0].Model != c.model || def.TPM[0].Backend.Type != "external" || def.TPM[0].Backend.Source.Path != d.TPMSocket || def.TPM[0].Backend.Source.Mode != "connect" {
			t.Fatalf("%s: %+v", c.model, def)
		}
		validateDomain(t, string(raw))
		for _, same := range [][]byte{raw, []byte(current)} {
			if again, changed, err := WithManagedTPM(same, "islet-1"); err != nil || changed || !bytes.Equal(again, same) {
				t.Fatalf("%s: TPM added twice: %v %v", c.model, changed, err)
			}
		}
	}
	for _, invalid := range []string{
		"<domain><os><type arch='x86_64'>hvm</type></os><devices></devices><devices></devices></domain>",
		"<domain><os><type arch='x86_64'>hvm</type></os></domain>",
		"<domain><os><type arch='ppc64'>hvm</type></os><devices></devices></domain>",
		"<domain><os><type arch='x86_64'>hvm</type></os><devices><!--<tpm--></devices></domain>",
		"not XML",
	} {
		if _, _, err := WithManagedTPM([]byte(invalid), "islet-1"); err == nil {
			t.Errorf("accepted: %s", invalid)
		}
	}
	// The socket is escaped, whatever the identifier.
	raw, _, err := WithManagedTPM([]byte("<domain><os><type arch='x86_64'>hvm</type></os><devices></devices></domain>"), "a'/><x")
	if err != nil || strings.Contains(string(raw), "<x") {
		t.Fatalf("identifier not escaped: %s %v", raw, err)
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
	d := Domain{ID: "islet-1", Name: "a", UID: 64991, GID: 109, Disk: "/data/islet-1/disk.qcow2", NVRAM: "/data/islet-1/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 1, Virtualization: true}
	if def, err := d.Definition("linux"); err != nil || strings.Contains(def, "vmx") {
		t.Fatalf("definition with virtualization: %v", err)
	}
}

// Secure Boot of a Linux islet follows the choice, on a definition as
// libvirt gives it back: its code and the template of its variables left
// for libvirt to choose again, SMM with it; Windows keeps its own, the
// ARM64 fallback mode has it without SMM.
func TestWithSecureBoot(t *testing.T) {
	libvirt := `<domain type='kvm'>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-10.2'>hvm</type>
    <firmware>
      <feature enabled='no' name='enrolled-keys'/>
      <feature enabled='no' name='secure-boot'/>
    </firmware>
    <loader readonly='yes' type='pflash' format='raw'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader>
    <nvram template='/usr/share/OVMF/OVMF_VARS_4M.fd' templateFormat='raw' format='raw'>/data/islet-1/uefi-vars.fd</nvram>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
</domain>`
	if _, changed, err := WithSecureBoot([]byte(libvirt), false); err != nil || changed {
		t.Fatalf("off again: %v %v", changed, err)
	}
	on, changed, err := WithSecureBoot([]byte(libvirt), true)
	if err != nil || !changed {
		t.Fatalf("on: %v %v", changed, err)
	}
	for _, want := range []string{"<feature enabled='yes' name='enrolled-keys'/>", "<feature enabled='yes' name='secure-boot'/>", "<smm state='on'/>", "<nvram>/data/islet-1/uefi-vars.fd</nvram>", "<boot dev='hd'/>"} {
		if !bytes.Contains(on, []byte(want)) {
			t.Errorf("on: no %q in\n%s", want, on)
		}
	}
	if bytes.Contains(on, []byte("<loader")) || bytes.Contains(on, []byte("OVMF_VARS")) {
		t.Errorf("on keeps the former firmware:\n%s", on)
	}
	// As libvirt gives it back once it chose the firmware again.
	resolved := bytes.Replace(on, []byte("<nvram>"), []byte("<loader readonly='yes' secure='yes' type='pflash' format='raw'>/usr/share/OVMF/OVMF_CODE_4M.ms.fd</loader>\n    <nvram template='/usr/share/OVMF/OVMF_VARS_4M.ms.fd' templateFormat='raw' format='raw'>"), 1)
	if _, changed, err := WithSecureBoot(resolved, true); err != nil || changed {
		t.Fatalf("on again: %v %v", changed, err)
	}
	off, changed, err := WithSecureBoot(resolved, false)
	if err != nil || !changed || bytes.Contains(off, []byte("<smm")) || bytes.Contains(off, []byte("<loader")) || bytes.Contains(off, []byte("enabled='yes'")) {
		t.Fatalf("off: %s %v %v", off, changed, err)
	}
	// Without its keys, or without SMM, it is not on.
	for _, half := range []string{
		strings.Replace(string(resolved), "<feature enabled='yes' name='enrolled-keys'/>", "<feature enabled='no' name='enrolled-keys'/>", 1),
		strings.Replace(string(resolved), "<smm state='on'/>", "", 1),
	} {
		if _, changed, err := WithSecureBoot([]byte(half), true); err != nil || !changed {
			t.Fatalf("half on: %v %v", changed, err)
		}
	}
	d := Domain{ID: "islet-1", Name: "a", UID: 64991, GID: 109, Disk: "/data/islet-1/disk.qcow2", NVRAM: "/data/islet-1/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 1}
	windows, err := d.Definition("windows")
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		if _, changed, err := WithSecureBoot([]byte(windows), on); err != nil || changed {
			t.Fatalf("Windows %v: %v %v", on, changed, err)
		}
	}
	linux, err := d.Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, err := WithSecureBoot([]byte(linux), true); err != nil || !changed {
		t.Fatalf("Linux model: %v %v", changed, err)
	}
	for _, bad := range []string{"<domain><os><type arch='x86_64'/></os></domain>", strings.Replace(libvirt, "<features>", "<features></features><features>", 1)} {
		if _, _, err := WithSecureBoot([]byte(bad), true); err == nil {
			t.Fatalf("unexpected firmware accepted: %s", bad)
		}
	}
	d.Architecture = "arm64"
	arm, err := d.Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	if _, changed, err := WithSecureBoot([]byte(arm), false); err != nil || changed {
		t.Fatalf("fallback off: %v %v", changed, err)
	}
	armOn, changed, err := WithSecureBoot([]byte(arm), true)
	if err != nil || !changed || bytes.Contains(armOn, []byte("<smm")) || !bytes.Contains(armOn, []byte("<feature enabled='yes' name='enrolled-keys'/><feature enabled='yes' name='secure-boot'/>")) {
		t.Fatalf("fallback on: %s %v %v", armOn, changed, err)
	}
	// As libvirt gives it back with the ARM64 firmware it chose, no SMM.
	armResolved := bytes.Replace(armOn, []byte("<nvram>"), []byte("<loader readonly='yes' type='pflash' format='raw'>/usr/share/AAVMF/AAVMF_CODE.ms.fd</loader>\n    <nvram template='/usr/share/AAVMF/AAVMF_VARS.ms.fd' templateFormat='raw' format='raw'>"), 1)
	if _, changed, err := WithSecureBoot(armResolved, true); err != nil || changed {
		t.Fatalf("fallback on again: %v %v", changed, err)
	}
	armOff, changed, err := WithSecureBoot(armResolved, false)
	if err != nil || !changed || bytes.Contains(armOff, []byte("<loader")) || bytes.Contains(armOff, []byte("enabled='yes'")) {
		t.Fatalf("fallback off again: %s %v %v", armOff, changed, err)
	}
}

// The fallback keeps the same isolated devices and private identities. Neither
// a requested accelerator nor nested virtualization may escape that model.
func TestARMFallbackModel(t *testing.T) {
	d := Domain{Architecture: "arm64", ID: "islet-1", UID: 64991, GID: 109,
		Disk: "/data/disk.qcow2", NVRAM: "/data/uefi-vars.fd", Runtime: "/run/osixia-atoll/managed-islets/islet-1/audio",
		TAP: "atoll-test", MAC: "52:54:00:00:00:02", GuestAgent: "/run/test/guest.sock", Files: "/run/test/files.sock",
		TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 1024, Screens: 1, PrivateDisk: true}
	raw, err := d.Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	checkUSBController(t, raw)
	for _, want := range []string{"type='qemu'", "arch='aarch64' machine='virt'", "cortex-a72", "<link state='down'/>", "managed='no'", "<label>+64991:+109</label>", "relabel='no'", "net.osixia.atoll.files", "net.osixia.atoll.guest-agent", "type='pipewire' runtimeDir='/run/osixia-atoll/managed-islets/islet-1/audio'", "<filetransfer enable='no'/>", "<hard_limit", "<tpm model='tpm-tis'>"} {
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

// A restart the guest asks stops every islet, osixia-atoll-agent starting
// it again (ARCHITECTURE.md 11.1); one defined before is changed once.
func TestWithRebootStop(t *testing.T) {
	d := Domain{ID: "islet-1", Name: "a", UID: 64991, GID: 109, Disk: "/data/islet-1/disk.qcow2", NVRAM: "/data/islet-1/uefi-vars.fd", TPMSocket: agentipc.ManagedTPMSocket("islet-1"), Cache: "none", CPUs: 2, MemoryMiB: 4096, Screens: 1}
	for _, system := range []string{"linux", "windows"} {
		raw, err := d.Definition(system)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(raw, "<on_reboot>destroy</on_reboot>") || strings.Contains(raw, "restart") {
			t.Fatalf("%s: a restart of the guest does not stop it", system)
		}
		if _, changed, err := WithRebootStop([]byte(raw)); err != nil || changed {
			t.Fatalf("%s: %v %v", system, changed, err)
		}
		before := strings.Replace(raw, "<on_reboot>destroy</on_reboot>", "<on_reboot>restart</on_reboot>", 1)
		after, changed, err := WithRebootStop([]byte(before))
		if err != nil || !changed || string(after) != raw {
			t.Fatalf("%s: former definition: %v %v", system, changed, err)
		}
	}
	for _, bad := range []string{
		"<domain><on_reboot>preserve</on_reboot></domain>",
		"<domain></domain>",
		"<domain><on_reboot>restart</on_reboot><on_reboot>restart</on_reboot></domain>",
	} {
		if _, _, err := WithRebootStop([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Only a Linux islet has the port of presence, which reaches nothing on the
// computer; Windows answers by the channel of its service.
func TestPresenceChannel(t *testing.T) {
	for system, want := range map[string]int{"linux": 1, "windows": 0} {
		d := Domain{ID: "islet-00000001", UID: 64001, GID: 64001, PrivateDisk: true, Disk: "/d", NVRAM: "/n", TAP: "at-env4", MAC: "52:54:00:10:20:30",
			TPMSocket: agentipc.ManagedTPMSocket("islet-00000001"), GuestAgent: agentipc.ManagedGuestAgentSocket("islet-00000001"), MemoryMiB: 1024, CPUs: 1, Screens: 1}
		raw, err := d.Definition(system)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(raw, "<channel type='null'>\n      <target type='virtio' name='"+PresenceChannel+"'/>"); got != want {
			t.Errorf("%s: %d ports of presence", system, got)
		}
	}
}
