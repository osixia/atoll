// Package isletdomain renders Atoll's fixed libvirt models from typed settings.
// Authorization and the choice of file and socket paths belong to the caller.
package isletdomain

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"text/template"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletarch"
)

type Domain struct {
	Architecture                                                                   string
	ID, Name, Disk, NVRAM, TPM, GuestAgent, Files, Display, Runtime, Cache, Render string
	Network, TAP, MAC, Console                                                     string
	UUID                                                                           string
	TPMSocket                                                                      string
	MemoryMiB, CPUs, Screens                                                       int
	UID, GID                                                                       int
	Render3D, Transient                                                            bool
	// Virtualization lets the islet start its own VMs (ARCHITECTURE.md 8.5,
	// 11.1): the processor keeps vmx and svm; off, they are cut.
	Virtualization bool
	// PrivateDisk: the disk already belongs to UID. Libvirt must change the
	// owner of neither it nor its backing chain, whose common references
	// stay root's (ARCHITECTURE.md 2.1).
	PrivateDisk bool
}

// Definition renders the XML; it never accepts caller-supplied XML fragments.
func (d Domain) Definition(system string) (string, error) {
	if d.UID < 0 || d.GID < 0 || (d.UID == 0) != (d.GID == 0) {
		return "", fmt.Errorf("invalid QEMU credentials")
	}
	if d.PrivateDisk && d.UID == 0 {
		return "", fmt.Errorf("a private disk requires dedicated QEMU credentials")
	}
	// Every islet with its own identity has its virtual TPM, served by the
	// swtpm osixia-atoll-agent starts under that identity (ARCHITECTURE.md
	// 11.1, 11.2.2), never one libvirt would start itself.
	if d.UID != 0 && d.TPMSocket != agentipc.ManagedTPMSocket(d.ID) || d.UID == 0 && d.TPMSocket != "" {
		return "", fmt.Errorf("a dedicated islet requires its managed TPM")
	}
	if d.TAP != "" && (d.UID == 0 || d.Network != "" || d.MAC == "") {
		return "", fmt.Errorf("a filtered TAP requires dedicated QEMU credentials and a MAC address")
	}
	if d.UID != 0 && d.Runtime != "" && d.Runtime != agentipc.ManagedAudioRuntime(d.ID) {
		return "", fmt.Errorf("dedicated QEMU cannot use the session audio server")
	}
	if d.MemoryMiB < 256 || d.CPUs < 1 || d.Screens < 1 || d.Screens > 16 {
		return "", fmt.Errorf("invalid islet resources")
	}
	architecture := isletarch.Effective(d.Architecture)
	if !isletarch.Runnable(runtime.GOARCH, system, architecture) {
		return "", fmt.Errorf("unsupported islet architecture")
	}
	emulated := isletarch.Emulated(runtime.GOARCH, architecture)
	if emulated && (d.Virtualization || d.Render3D) {
		return "", fmt.Errorf("virtualization and 3D are unavailable in fallback mode")
	}
	model := linuxModel
	switch system {
	case "linux":
	case "windows":
		model = windowsModel
	default:
		return "", fmt.Errorf("system %q", system)
	}
	if emulated {
		model = armLinuxModel
	}
	// A dedicated QEMU is in a scope of machine.slice that libvirt makes:
	// the limits of ARCHITECTURE.md 11.1.1 are written in its definition,
	// libvirt mapping soft_limit to memory.high, hard_limit to memory.max
	// and shares to cpu.weight.
	data := struct {
		Domain
		DomainType, TPMModel string
		Extra                []int
		HighMiB, MaxMiB      int
		Presence             string
	}{Domain: d, DomainType: "kvm", TPMModel: "tpm-crb", HighMiB: d.MemoryMiB + GraphicsHighMiB, MaxMiB: d.MemoryMiB + GraphicsMaxMiB}
	if system == "linux" && d.UID != 0 && d.GuestAgent != "" {
		data.Presence = PresenceChannel
	}
	if emulated {
		// The virt machine has no CRB interface: libvirt gives it the TIS
		// one on its system bus (tpm-tis-device).
		data.DomainType, data.TPMModel = "qemu", "tpm-tis"
	}
	for screen := 1; screen < d.Screens; screen++ {
		data.Extra = append(data.Extra, screen)
	}
	var out bytes.Buffer
	if err := model.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

// The margins over its memory a VM's QEMU and 3D may take on the host,
// slowed beyond the first, killed beyond the second, and its CPU weight,
// half the session's (ARCHITECTURE.md 11.1.1).
const (
	GraphicsHighMiB = 1536
	GraphicsMaxMiB  = 3072
	VMCPUWeight     = 50
)

// CPUWeight is the cpu.weight of a dedicated QEMU.
func (Domain) CPUWeight() int { return VMCPUWeight }

// PresenceChannel is the port the system of a Linux islet holds open from
// its start (ARCHITECTURE.md 11.1): nothing on the computer reads it nor
// writes to it, only whether it is open counts. Windows answers by the
// channel of its service, which starts with it.
const PresenceChannel = "net.osixia.atoll.presence"

func Escape(s string) string {
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return ""
	}
	return b.String()
}

var models = template.New("").Funcs(template.FuncMap{"x": Escape})

// The state of its firmware and of its virtual TPM stays beside its disk, in
// the space of the person (ARCHITECTURE.md 2.1), not with libvirt.
// The models follow those of scripts/vm.sh. An islet has no need of VMs of its
// own, which would open it more of the KVM of the host: this is turned off. Its
// card is not on any network yet (Define). A restart the guest asks stops
// it (on_reboot destroy): osixia-atoll-agent starts it again itself, after
// checking its boot settings, without network nor USB devices until its
// system answers (ARCHITECTURE.md 11.1, « Réglages de démarrage
// vérifiés à chaque démarrage »).
const commonStart = `<domain type='{{.DomainType}}'>
  <name>osixia-atoll-{{x .ID}}</name>
  {{if .UUID}}<uuid>{{x .UUID}}</uuid>{{end}}
  <title>Osixia Atoll · {{x .Name}}</title>
  <memory unit='MiB'>{{.MemoryMiB}}</memory>
  <vcpu>{{.CPUs}}</vcpu>
  <iothreads>1</iothreads>
  {{if .UID}}<memtune><soft_limit unit='MiB'>{{.HighMiB}}</soft_limit><hard_limit unit='MiB'>{{.MaxMiB}}</hard_limit></memtune>
  <cputune><shares>{{.CPUWeight}}</shares></cputune>
  <seclabel type='static' model='dac' relabel='yes'><label>+{{.UID}}:+{{.GID}}</label></seclabel>{{end}}
`

const commonDevices = `    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='{{x .Cache}}'{{if eq .Cache "none"}} io='native'{{end}} discard='unmap' iothread='1'/>
      <source file='{{x .Disk}}'>{{if .PrivateDisk}}<seclabel model='dac' relabel='no'/>{{end}}</source>
      <target dev='vda' bus='virtio'/>
      {{if .Transient}}<transient/>{{end}}
    </disk>
    <controller type='usb' model='qemu-xhci' ports='15'/>
    <controller type='usb' index='1' model='ehci'/>
    {{if .TAP}}<interface type='ethernet'>
      <mac address='{{x .MAC}}'/>
      <target dev='{{x .TAP}}' managed='no'/>
      <model type='virtio'/>
      <link state='down'/>
    </interface>{{else if .Network}}<interface type='network'>
      {{if .MAC}}<mac address='{{x .MAC}}'/>{{end}}
      <source network='{{x .Network}}'/>
      <model type='virtio'/>
      <link state='down'/>
    </interface>{{else if not .UID}}<interface type='user'>
      <model type='virtio'/>
      <link state='down'/>
    </interface>{{end}}
    {{if .GuestAgent}}<channel type='unix'>
      <source mode='bind' path='{{x .GuestAgent}}'/>
      <target type='virtio' name='net.osixia.atoll.guest-agent'/>
    </channel>{{end}}
    {{if .Presence}}<channel type='null'>
      <target type='virtio' name='{{.Presence}}'/>
    </channel>{{end}}
    {{if .Files}}<channel type='unix'>
      <source mode='bind' path='{{x .Files}}'/>
      <target type='virtio' name='net.osixia.atoll.files'/>
    </channel>{{end}}
    <channel type='spicevmc'>
      <target type='virtio' name='com.redhat.spice.0'/>
    </channel>
    {{if .Runtime}}<sound model='ich9'>
      <audio id='1'/>
    </sound>
    <audio id='1' type='pipewire' runtimeDir='{{x .Runtime}}'>
      <input name='osixia-atoll-microphone-{{x .ID}}' streamName='osixia-atoll-vm-microphone-{{x .ID}}'/>
      <output name='osixia-atoll-speaker-{{x .ID}}' streamName='osixia-atoll-vm-speaker-{{x .ID}}'/>
    </audio>{{else if .UID}}<audio id='1' type='none'/>{{end}}
    {{if .Console}}<serial type='file'><source path='{{x .Console}}'/><target port='0'/></serial>{{end}}
    <input type='tablet' bus='usb'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <memballoon model='none'/>
`

// The virtual TPM of every islet (ARCHITECTURE.md 11.1, 11.2.2): the swtpm
// osixia-atoll-agent starts under the islet's identity, its state beside the
// disk; libvirt's own emulator only for a definition without that identity.
var _ = template.Must(models.New("tpm").Parse(`{{if .TPMSocket}}    <tpm model='{{.TPMModel}}'>
      <backend type='external'><source type='unix' mode='connect' path='{{x .TPMSocket}}'/></backend>
    </tpm>
{{else if .TPM}}    <tpm model='{{.TPMModel}}'>
      <backend type='emulator' version='2.0'><source type='dir' path='{{x .TPM}}'/></backend>
    </tpm>
{{end}}`))

var linuxModel = template.Must(models.New("linux").Parse(commonStart + `  <os firmware='efi'>
    <type arch='x86_64' machine='q35'>hvm</type>
    <firmware><feature enabled='no' name='secure-boot'/></firmware>
    <nvram>{{x .NVRAM}}</nvram>
  </os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'><topology sockets='1' dies='1' cores='{{.CPUs}}' threads='1'/>{{if not .Virtualization}}<feature policy='disable' name='vmx'/><feature policy='disable' name='svm'/>{{end}}</cpu>
  <clock offset='utc'>
    <timer name='hpet' present='no'/>
  </clock>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <devices>
` + commonDevices + `    <input type='keyboard' bus='virtio'/>
{{template "tpm" .}}    <graphics type='spice'>
      <listen type='socket'{{if .Display}} socket='{{x .Display}}'{{end}}/>
      <image compression='off'/>
      <streaming mode='off'/>
      <clipboard copypaste='yes'/>
      <filetransfer enable='no'/>
      {{if .Render3D}}<gl enable='yes' rendernode='{{x .Render}}'/>{{end}}
    </graphics>
    <video>
      <model type='virtio' heads='{{.Screens}}' primary='yes'>{{if .Render3D}}<acceleration accel3d='yes'/>{{end}}</model>
    </video>
  </devices>
</domain>
`))

var armLinuxModel = template.Must(models.New("linux-arm64").Parse(commonStart + `  <os firmware='efi'>
    <type arch='aarch64' machine='virt'>hvm</type>
    <firmware><feature enabled='no' name='secure-boot'/></firmware>
    <nvram>{{x .NVRAM}}</nvram>
  </os>
  <features><acpi/><gic version='2'/></features>
  <cpu mode='custom' match='exact' check='none'>
    <model fallback='forbid'>cortex-a72</model>
    <topology sockets='1' dies='1' cores='{{.CPUs}}' threads='1'/>
  </cpu>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff><on_reboot>destroy</on_reboot>
  <devices>
` + commonDevices + `    <input type='keyboard' bus='virtio'/>
{{template "tpm" .}}    <graphics type='spice'>
      <listen type='socket'{{if .Display}} socket='{{x .Display}}'{{end}}/>
      <image compression='off'/><streaming mode='off'/>
      <clipboard copypaste='yes'/><filetransfer enable='no'/>
    </graphics>
    <video><model type='virtio' heads='{{.Screens}}' primary='yes'/></video>
  </devices>
</domain>
`))

var windowsModel = template.Must(models.New("windows").Parse(commonStart + `  <os firmware='efi'>
    <type arch='x86_64' machine='q35'>hvm</type>
    <firmware>
      <feature enabled='yes' name='secure-boot'/>
      <feature enabled='yes' name='enrolled-keys'/>
    </firmware>
    <boot dev='hd'/>
    <nvram>{{x .NVRAM}}</nvram>
  </os>
  <features>
    <acpi/><apic/><smm state='on'/>
    <hyperv mode='custom'>
      <relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/>
      <vpindex state='on'/><runtime state='on'/><synic state='on'/>
      <stimer state='on'><direct state='on'/></stimer>
      <frequencies state='on'/><tlbflush state='on'/><ipi state='on'/><xmm_input state='on'/>
    </hyperv>
  </features>
  <cpu mode='host-passthrough'><topology sockets='1' dies='1' cores='{{.CPUs}}' threads='1'/>{{if not .Virtualization}}<feature policy='disable' name='vmx'/><feature policy='disable' name='svm'/>{{end}}</cpu>
  <clock offset='localtime'>
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/>
    <timer name='hypervclock' present='yes'/>
  </clock>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <devices>
` + commonDevices + `    <input type='keyboard' bus='usb'/>
{{template "tpm" .}}    <graphics type='spice'>
      <listen type='socket'{{if .Display}} socket='{{x .Display}}'{{end}}/>
      <image compression='off'/>
      <streaming mode='off'/>
      <clipboard copypaste='yes'/>
      <filetransfer enable='no'/>
    </graphics>
    <video>
      <model type='qxl' ram='65536' vram='65536' vgamem='16384' heads='1' primary='yes'/>
    </video>{{range .Extra}}
    <video>
      <model type='qxl' ram='65536' vram='65536' heads='1'/>
    </video>{{end}}
  </devices>
</domain>
`))

// virtualizationCut are the features that cut the virtualization of the
// processor of an islet, as libvirt writes them back.
var virtualizationCut = regexp.MustCompile(`\s*<feature policy='disable' name='(?:vmx|svm)'/>`)

// WithVirtualization gives the definition raw of a stopped islet, as libvirt
// gives it, the virtualization of its processor on or cut, and tells
// whether it changed; refused when its processor is not the one Definition
// writes.
func WithVirtualization(raw []byte, on bool) ([]byte, bool, error) {
	var osType struct {
		Type string `xml:"type,attr"`
		OS   struct {
			Type struct {
				Arch string `xml:"arch,attr"`
			} `xml:"type"`
		} `xml:"os"`
	}
	if err := xml.Unmarshal(raw, &osType); err != nil {
		return nil, false, err
	}
	if osType.Type == "qemu" && osType.OS.Type.Arch == "aarch64" {
		if on {
			return nil, false, errors.New("La virtualisation n’est pas disponible en mode de dépannage.")
		}
		return raw, false, nil
	}

	if bytes.Count(raw, []byte("<cpu mode='host-passthrough'")) != 1 || bytes.Count(raw, []byte("</cpu>")) != 1 {
		return nil, false, errors.New("unexpected processor in the islet definition")
	}
	cut := len(virtualizationCut.FindAll(raw, -1))
	switch {
	case on && cut == 0, !on && cut == 2:
		return raw, false, nil
	}
	raw = virtualizationCut.ReplaceAll(raw, nil)
	if !on {
		raw = bytes.Replace(raw, []byte("</cpu>"), []byte("<feature policy='disable' name='vmx'/><feature policy='disable' name='svm'/></cpu>"), 1)
	}
	return raw, true, nil
}

// The parts of the firmware of an islet as libvirt writes them back, the
// firmware it chose at definition from its features: Secure Boot and its
// keys, the code and the template of its variables, SMM.
var (
	firmwareFeatures = regexp.MustCompile(`(?s)<firmware>.*?</firmware>`)
	firmwareLoader   = regexp.MustCompile(`(?s)\s*<loader\b[^>]*?(?:/>|>[^<]*</loader>)`)
	firmwareNVRAM    = regexp.MustCompile(`<nvram\b[^>]*>`)
	firmwareSMM      = regexp.MustCompile(`(?s)\s*<smm\b[^>]*?(?:/>|>.*?</smm>)`)
)

// WithSecureBoot gives the definition raw of a stopped Linux islet, as
// libvirt gives it, Secure Boot on, with the Microsoft keys of the
// distribution's variables model and SMM, as Windows, or off
// (ARCHITECTURE.md 11.1, « Démarrage vérifié des îlots Linux »), and tells
// whether it changed. Its code and the template of its variables are left
// for libvirt to choose again from these features; the variables already
// made stay, for the caller to renew from the new template. A Windows
// islet keeps its Secure Boot, unchanged. An ARM64 islet in fallback mode
// has it the same way, with the Microsoft keys of the distribution's ARM64
// variables model and without SMM, which its machine does not have.
func WithSecureBoot(raw []byte, on bool) ([]byte, bool, error) {
	var def struct {
		Type string `xml:"type,attr"`
		OS   struct {
			Firmware string `xml:"firmware,attr"`
			Type     struct {
				Arch string `xml:"arch,attr"`
			} `xml:"type"`
			Features []struct {
				Enabled string `xml:"enabled,attr"`
				Name    string `xml:"name,attr"`
			} `xml:"firmware>feature"`
			NVRAM []string `xml:"nvram"`
		} `xml:"os"`
		HyperV []struct{} `xml:"features>hyperv"`
		SMM    []struct {
			State string `xml:"state,attr"`
		} `xml:"features>smm"`
	}
	if err := xml.Unmarshal(raw, &def); err != nil {
		return nil, false, err
	}
	arm := def.OS.Type.Arch == "aarch64"
	if def.OS.Firmware != "efi" || (def.OS.Type.Arch != "x86_64" && !arm) || len(def.OS.NVRAM) != 1 {
		return nil, false, errors.New("unexpected firmware in the islet definition")
	}
	if len(def.HyperV) != 0 {
		return raw, false, nil
	}
	keys, secure := false, false
	for _, f := range def.OS.Features {
		switch f.Name {
		case "secure-boot":
			secure = f.Enabled == "yes"
		case "enrolled-keys":
			keys = f.Enabled == "yes"
		}
	}
	smm := len(def.SMM) == 1 && def.SMM[0].State == "on"
	if secure == on && keys == on && (smm || arm || !on) {
		return raw, false, nil
	}
	if len(firmwareFeatures.FindAll(raw, -1)) != 1 || len(firmwareNVRAM.FindAll(raw, -1)) != 1 ||
		len(firmwareLoader.FindAll(raw, -1)) > 1 || bytes.Count(raw, []byte("<features>")) != 1 {
		return nil, false, errors.New("unexpected firmware in the islet definition")
	}
	enabled := map[bool]string{true: "yes", false: "no"}[on]
	raw = firmwareFeatures.ReplaceAll(raw, []byte("<firmware><feature enabled='"+enabled+"' name='enrolled-keys'/><feature enabled='"+enabled+"' name='secure-boot'/></firmware>"))
	raw = firmwareLoader.ReplaceAll(raw, nil)
	raw = firmwareNVRAM.ReplaceAll(raw, []byte("<nvram>"))
	raw = firmwareSMM.ReplaceAll(raw, nil)
	if on && !arm {
		raw = bytes.Replace(raw, []byte("<features>"), []byte("<features><smm state='on'/>"), 1)
	}
	return raw, true, nil
}

// rebootRestart is the restart in place libvirt writes back for an islet
// defined before its restarts stopped it.
var rebootRestart = regexp.MustCompile(`<on_reboot>\s*restart\s*</on_reboot>`)

// WithRebootStop gives the definition raw of a stopped islet, as libvirt
// gives it, a restart asked by its guest stopping it, as Definition writes
// it, and tells whether it changed: an islet defined before restarts in
// place no more (ARCHITECTURE.md 11.1). Refused when the definition says
// neither.
func WithRebootStop(raw []byte) ([]byte, bool, error) {
	var def struct {
		OnReboot []string `xml:"on_reboot"`
	}
	if err := xml.Unmarshal(raw, &def); err != nil {
		return nil, false, err
	}
	if len(def.OnReboot) != 1 {
		return nil, false, errors.New("unexpected restart in the islet definition")
	}
	switch strings.TrimSpace(def.OnReboot[0]) {
	case "destroy":
		return raw, false, nil
	case "restart":
		if len(rebootRestart.FindAll(raw, -1)) != 1 {
			return nil, false, errors.New("unexpected restart in the islet definition")
		}
		return rebootRestart.ReplaceAll(raw, []byte("<on_reboot>destroy</on_reboot>")), true, nil
	}
	return nil, false, errors.New("unexpected restart in the islet definition")
}

// WithManagedTPM gives the definition raw of a stopped islet id, as libvirt
// gives it, the virtual TPM Definition writes, when it has none: an islet
// defined before every islet had its TPM starts with a new, empty one
// (ARCHITECTURE.md 11.2.2). It tells whether it changed; a definition with
// its TPM is left as it is, checked by whoever reads its state.
func WithManagedTPM(raw []byte, id string) ([]byte, bool, error) {
	var def struct {
		OS struct {
			Type struct {
				Arch string `xml:"arch,attr"`
			} `xml:"type"`
		} `xml:"os"`
		TPMs []struct{} `xml:"devices>tpm"`
	}
	if err := xml.Unmarshal(raw, &def); err != nil {
		return nil, false, err
	}
	if len(def.TPMs) != 0 {
		return raw, false, nil
	}
	if bytes.Count(raw, []byte("</devices>")) != 1 || bytes.Contains(raw, []byte("<tpm")) {
		return nil, false, errors.New("unexpected devices in the islet definition")
	}
	model := "tpm-crb"
	switch def.OS.Type.Arch {
	case "x86_64":
	case "aarch64":
		model = "tpm-tis"
	default:
		return nil, false, errors.New("unexpected architecture in the islet definition")
	}
	device := "<tpm model='" + model + "'><backend type='external'><source type='unix' mode='connect' path='" +
		Escape(agentipc.ManagedTPMSocket(id)) + "'/></backend></tpm>\n  </devices>"
	return bytes.Replace(raw, []byte("</devices>"), []byte(device), 1), true, nil
}
