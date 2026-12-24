package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/policy"
)

type memorySizeXML struct {
	Unit  string `xml:"unit,attr"`
	Value uint64 `xml:",chardata"`
}

type managedDefinition struct {
	ID            string         `xml:"id,attr"`
	Memory        memorySizeXML  `xml:"memory"`
	CurrentMemory *memorySizeXML `xml:"currentMemory"`
	HardLimit     *memorySizeXML `xml:"memtune>hard_limit"`
	SoftLimit     *memorySizeXML `xml:"memtune>soft_limit"`
	VCPU          struct {
		Current uint32 `xml:"current,attr"`
		Value   uint32 `xml:",chardata"`
	} `xml:"vcpu"`
	Disks []struct {
		Type   string `xml:"type,attr"`
		Device string `xml:"device,attr"`
		Source struct {
			File string `xml:"file,attr"`
		} `xml:"source"`
	} `xml:"devices>disk"`
	Channels []struct {
		Target struct {
			Name  string `xml:"name,attr"`
			State string `xml:"state,attr"`
		} `xml:"target"`
	} `xml:"devices>channel"`
}

func (def managedDefinition) memoryMiB() uint32 {
	return def.Memory.miB()
}

// A previous attempt may have stopped after setmaxmem or setmem.
func (def managedDefinition) memoryMatches(memory, hard, soft uint32) bool {
	return def.memoryMiB() == memory &&
		(def.CurrentMemory == nil || def.CurrentMemory.miB() == memory) &&
		def.HardLimit != nil && def.HardLimit.miB() == hard &&
		def.SoftLimit != nil && def.SoftLimit.miB() == soft
}

func (m memorySizeXML) miB() uint32 {
	kib := m.Value
	switch m.Unit {
	case "", "KiB", "k":
	case "MiB", "M":
		kib *= 1024
	case "GiB", "G":
		kib *= 1024 * 1024
	default:
		return 0
	}
	return uint32(kib / 1024)
}

func (def managedDefinition) cpus() uint32 {
	if def.VCPU.Current > 0 {
		return def.VCPU.Current
	}
	return def.VCPU.Value
}

// resources tells what the islet uses, as the interface measures the islets
// of its session (ARCHITECTURE.md 11.1.1, mesures de consommation): read
// only while the person looks at them.
func (d *managedIslet) resources(ctx context.Context, id string) (*agentv1.ManagedIsletResources, error) {
	if _, err := managedDomain(ctx, id, d.uuid); err != nil {
		return nil, err
	}
	raw, err := sysvm.Virsh(ctx, nil, "dumpxml", d.uuid)
	if err != nil {
		return nil, err
	}
	var def managedDefinition
	if err := xml.Unmarshal(raw, &def); err != nil {
		return nil, err
	}
	r := &agentv1.ManagedIsletResources{MemoryMib: def.memoryMiB(), Cpus: def.cpus(), Run: def.ID}
	for _, c := range def.Channels {
		if c.Target.Name == "net.osixia.atoll.guest-agent" {
			r.GuestAgentOpen = c.Target.State == "connected"
		}
	}
	var total uint64
	known := false
	for _, disk := range def.Disks {
		if disk.Device != "disk" {
			continue
		}
		var st syscall.Stat_t
		if disk.Type != "file" || !strings.HasPrefix(disk.Source.File, agentipc.IsletStorage+"/") || syscall.Lstat(disk.Source.File, &st) != nil ||
			st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			known = false
			total = 0
			break
		}
		total += uint64(st.Blocks) * 512
		known = true
	}
	r.DiskKnown, r.DiskBytes = known, total
	stats, err := sysvm.Virsh(ctx, nil, "domstats", d.uuid, "--raw", "--state", "--cpu-total", "--balloon")
	if err != nil {
		return r, nil
	}
	values := map[string]uint64{}
	for line := range strings.SplitSeq(string(stats), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if n, err := strconv.ParseUint(value, 10, 64); ok && err == nil {
			values[key] = n
		}
	}
	if state := values["state.state"]; state == 5 || state == 6 {
		r.Off, r.MemoryKnown, r.CpuKnown = true, true, true
		return r, nil
	}
	if rss, ok := values["balloon.rss"]; ok {
		r.MemoryKnown, r.MemoryBytes = true, rss*1024
	} else if rss, err := d.qemuRSS(id); err == nil {
		r.MemoryKnown, r.MemoryBytes = true, rss
	}
	if t, ok := values["cpu.time"]; ok {
		r.CpuKnown, r.CpuTime = true, t
	}
	return r, nil
}

// qemuRSS reads the resident memory of the islet's QEMU, its own account's.
func (d *managedIslet) qemuRSS(id string) (uint64, error) {
	raw, err := readSmall(filepath.Join("/run/libvirt/qemu", agentipc.EnvironmentDomain(id)+".pid"), 32)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return 0, errors.New("invalid QEMU process")
	}
	status, err := readSmall(fmt.Sprintf("/proc/%d/status", pid), 16<<10)
	if err != nil {
		return 0, err
	}
	uid := ""
	var rss uint64
	for line := range strings.SplitSeq(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 5 && fields[0] == "Uid:" {
			uid = fields[1]
		}
		if len(fields) == 3 && fields[0] == "VmRSS:" && fields[2] == "kB" {
			rss, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if uid != strconv.FormatUint(uint64(d.display.hypervisorUID), 10) || rss == 0 {
		return 0, errors.New("the process is not this islet's QEMU")
	}
	return rss * 1024, nil
}

var (
	vcpuElement     = regexp.MustCompile(`<vcpu( placement='static')?>[0-9]+</vcpu>`)
	topologyElement = regexp.MustCompile(`<topology sockets='1' dies='1'( clusters='1')? cores='[0-9]+' threads='1'/>`)
)

// withCPUs is the inactive definition raw of an islet with cpus processors,
// as one socket of cpus cores: only the definitions isletdomain writes, each
// element found once, and no count of processors online apart.
func withCPUs(raw []byte, cpus uint32) ([]byte, error) {
	n := strconv.FormatUint(uint64(cpus), 10)
	if len(vcpuElement.FindAll(raw, -1)) != 1 || len(topologyElement.FindAll(raw, -1)) != 1 {
		return nil, errors.New("unexpected processors in the islet definition")
	}
	raw = vcpuElement.ReplaceAll(raw, []byte("<vcpu placement='static'>"+n+"</vcpu>"))
	return topologyElement.ReplaceAll(raw, []byte("<topology sockets='1' dies='1' cores='"+n+"' threads='1'/>")), nil
}

// isletUnprepared is what the person reads when the islet they open cannot
// be made ready.
const isletUnprepared = "Impossible de préparer cet îlot pour le démarrage. Réessayez."

func unprepared(err error) error {
	return agentipc.Explain("managed islet: definition", isletUnprepared, err)
}

// applyAllotment gives the stopped islet the memory and processors asked,
// bounded to what the computer can give, and their limits (ARCHITECTURE.md
// 11.1.1); nothing changes when they are already there. 0 keeps a value.
func (d *managedIslet) applyAllotment(ctx context.Context, memoryMiB, cpus uint32, reserveMiB int) error {
	if memoryMiB == 0 && cpus == 0 {
		return nil
	}
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	var def managedDefinition
	if err := xml.Unmarshal(raw, &def); err != nil {
		return unprepared(err)
	}
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err != nil {
		return unprepared(err)
	}
	// The memory kept for the computer stays free (ARCHITECTURE.md 11.1.1).
	maxMemory := uint32(max(int64(uint64(info.Totalram)*uint64(info.Unit)>>20)-int64(reserveMiB), 256))
	if memoryMiB == 0 {
		memoryMiB = def.memoryMiB()
	}
	memoryMiB = min(max(memoryMiB, 256), maxMemory)
	if cpus == 0 {
		cpus = def.cpus()
	}
	cpus = min(max(cpus, 1), uint32(runtime.NumCPU()))
	// define writes back the whole original XML. Do it before changing
	// memory, or it would undo both the allotment and its limits.
	if cpus != def.cpus() && strings.Contains(string(raw), "<topology ") {
		// One socket of cpus cores (isletdomain): libvirt refuses setvcpus
		// against a topology, so both change together.
		definition, err := withCPUs(raw, cpus)
		if err != nil {
			return unprepared(err)
		}
		if _, err := isletVirsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
			return err
		}
	} else if cpus != def.cpus() {
		n := strconv.FormatUint(uint64(cpus), 10)
		for _, args := range [][]string{
			{"setvcpus", d.uuid, n, "--config", "--maximum"},
			{"setvcpus", d.uuid, n, "--config"},
		} {
			if _, err := isletVirsh(ctx, nil, args...); err != nil {
				return err
			}
		}
	}
	hard, soft := memoryMiB+isletdomain.GraphicsMaxMiB, memoryMiB+isletdomain.GraphicsHighMiB
	if !def.memoryMatches(memoryMiB, hard, soft) {
		kib := strconv.FormatUint(uint64(memoryMiB)*1024, 10)
		for _, args := range [][]string{
			{"setmaxmem", d.uuid, kib, "--config"},
			{"setmem", d.uuid, kib, "--config"},
			{"memtune", d.uuid, "--config",
				"--hard-limit", strconv.FormatUint(uint64(hard)*1024, 10),
				"--soft-limit", strconv.FormatUint(uint64(soft)*1024, 10)},
		} {
			if _, err := isletVirsh(ctx, nil, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// virtualization tells whether the islet id may start its own VMs
// (ARCHITECTURE.md 8.5, 11.1): what its policy imposes, else the choice of
// the person the interface gives, else what it proposes, else no.
func (m *managedIslets) virtualization(id string, owners *envlist.List, p policy.Policy, on, chosen bool) bool {
	named := policy.Named{Key: id}
	for _, e := range owners.Entries() {
		if e.ID == id {
			named = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
			break
		}
	}
	allowed, _ := p.VirtualizationOf(named, on, chosen)
	return allowed
}

// applyVirtualization gives the stopped islet the virtualization of its
// processor, on or cut, when it is not already so.
func (d *managedIslet) applyVirtualization(ctx context.Context, on bool) error {
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	definition, changed, err := isletdomain.WithVirtualization(raw, on)
	if err != nil || !changed {
		return unprepared(err)
	}
	if _, err := isletVirsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
		return err
	}
	log.Printf("managed islet %s: its own VMs %s", d.uuid, map[bool]string{true: "allowed", false: "cut"}[on])
	return nil
}

// secureBoot tells whether the Linux islet id starts under Secure Boot
// (ARCHITECTURE.md 8.5, 11.1): what its policy imposes, for it or for every
// islet, else the choice of the person the interface gives, else what it
// proposes, else no; never what its image says.
func (m *managedIslets) secureBoot(id string, owners *envlist.List, p policy.Policy, on, chosen bool) bool {
	named := policy.Named{Key: id}
	for _, e := range owners.Entries() {
		if e.ID == id {
			named = policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
			break
		}
	}
	sb, _ := p.SecureBootOf(named, on, chosen)
	return sb
}

// applySecureBoot gives the stopped islet id Secure Boot on or off, when it
// is not already so (ARCHITECTURE.md 11.1, « Démarrage vérifié des îlots
// Linux »). Its boot variables go first, under its own account: libvirt
// makes them again from the template of the firmware it chooses, with the
// keys or without, at its start; a definition under its new firmware never
// keeps the former ones, and an interruption between the two is resumed at
// the next start, the definition still the former one.
func (d *managedIslet) applySecureBoot(ctx context.Context, id string, on bool) error {
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	if _, changed, err := isletdomain.WithSecureBoot(raw, on); err != nil || !changed {
		return unprepared(err)
	}
	if _, err := d.backup(ctx, id, "renew-nvram", "", 0); err != nil {
		return err
	}
	// Read again: making its storage ready may have changed it (withTPM).
	if raw, err = isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive"); err != nil {
		return err
	}
	definition, changed, err := isletdomain.WithSecureBoot(raw, on)
	if err != nil || !changed {
		return unprepared(err)
	}
	if _, err := isletVirsh(ctx, definition, "define", "--validate", "/dev/stdin"); err != nil {
		return err
	}
	log.Printf("managed islet %s: Secure Boot %s, boot variables renewed", d.uuid, map[bool]string{true: "on", false: "off"}[on])
	return nil
}

// forgetSecureBoot takes Secure Boot off the definition of the stopped
// islet before boot variables of another time come back (the former
// version its renewal kept): its next start under Secure Boot makes them
// again from the template with the keys (applySecureBoot), never starting
// on variables without them.
func (d *managedIslet) forgetSecureBoot(ctx context.Context) error {
	raw, err := isletVirsh(ctx, nil, "dumpxml", d.uuid, "--inactive")
	if err != nil {
		return err
	}
	definition, changed, err := isletdomain.WithSecureBoot(raw, false)
	if err != nil || !changed {
		return err
	}
	_, err = isletVirsh(ctx, definition, "define", "--validate", "/dev/stdin")
	return err
}

// managedRenderNodeFor resolves the request against the registered system,
// architecture and current policy. No caller supplies a device path.
func managedRenderNodeFor(entries []envlist.Entry, request *agentv1.Request, p policy.Policy, present bool) string {
	if !present {
		return ""
	}
	for _, e := range entries {
		if e.ID != request.Environment {
			continue
		}
		if e.System != "linux" || e.Arch() != "amd64" {
			return ""
		}
		n := policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, e.Islet)
		if on, _ := p.Graphics3DOf(n, request.GetGraphics_3D(), request.Graphics_3D != nil); on {
			return managedRenderNode
		}
		break
	}
	return ""
}
