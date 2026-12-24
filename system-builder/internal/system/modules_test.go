package system

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// kernelModules writes the modules.dep and modules.builtin of a kernel
// with modules and builtin, as depmod does.
func kernelModules(t *testing.T, modules, builtin []string) string {
	t.Helper()
	dir := t.TempDir()
	var dep strings.Builder
	for _, m := range modules {
		dep.WriteString(m + ":\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "modules.dep"), []byte(dep.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modules.builtin"), []byte(strings.Join(builtin, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// treeModules are the paths of bootModules and processorModules in a kernel, with dashes as
// some files have them, the first part of the kernel.
func treeModules() (modules, builtin []string) {
	for i, m := range bootModules {
		p := "kernel/x/" + strings.ReplaceAll(m, "_", "-") + ".ko"
		if i == 0 {
			builtin = append(builtin, p)
			continue
		}
		modules = append(modules, p)
	}
	for _, m := range processorModules {
		modules = append(modules, "kernel/arch/x86/kvm/"+strings.ReplaceAll(m.Module, "_", "-")+".ko")
	}
	return modules, builtin
}

// moduleLines are the lines of a list of modules.
func moduleLines(content string) map[string]bool {
	lines := map[string]bool{}
	for l := range strings.Lines(content) {
		lines[strings.TrimSpace(l)] = true
	}
	return lines
}

func TestBootModulesListsEachModuleAndTheCodecs(t *testing.T) {
	modules, builtin := treeModules()
	modules = append(modules, "kernel/sound/hda/codecs/realtek/snd-hda-codec-alc269.ko", "kernel/sound/hda/codecs/snd-hda-codec-generic.ko", "kernel/sound/core/snd-seq.ko")
	files, err := bootModulesFiles(kernelModules(t, modules, builtin))
	if err != nil {
		t.Fatal(err)
	}
	f, needed := files[0], files[1]
	if f.Path != "etc/modules-load.d/osixia-atoll-iso.conf" {
		t.Fatalf("path %q: systemd-modules-load reads it, dracut leaves it out of the initramfs", f.Path)
	}
	if needed.Path != "usr/lib/osixia-atoll/needed-modules.conf" {
		t.Fatalf("path %q: osixia-atoll-agent and the interface read it", needed.Path)
	}
	lines, kept := moduleLines(f.Content), moduleLines(needed.Content)
	for l := range lines {
		if !kept[l] {
			t.Errorf("%s loaded before the lock, but may be forbidden", l)
		}
	}
	for _, m := range processorModules {
		if lines[m.Module] {
			t.Errorf("%s loaded on every processor: systemd-modules-load fails on the others", m.Module)
		}
		if !kept[m.Module] {
			t.Errorf("%s may be forbidden", m.Module)
		}
	}
	for _, m := range append(append([]string{}, bootModules...), "snd_hda_codec_alc269", "snd_hda_codec_generic") {
		if !lines[m] {
			t.Errorf("%s not loaded", m)
		}
	}
	if lines["snd_seq"] {
		t.Error("a module outside the list loaded")
	}
}

func TestBootModulesStopTheBuildWhenOneIsMissing(t *testing.T) {
	modules, builtin := treeModules()
	codec := "kernel/sound/hda/codecs/snd-hda-codec-generic.ko"
	if _, err := bootModulesFiles(kernelModules(t, append(modules[1:], codec), builtin)); err == nil || !strings.Contains(err.Error(), bootModules[1]) {
		t.Fatalf("missing module accepted: %v", err)
	}
	if _, err := bootModulesFiles(kernelModules(t, modules, builtin)); err == nil || !strings.Contains(err.Error(), bootModuleDirs[0]) {
		t.Fatalf("codecs missing accepted: %v", err)
	}
}

func TestBothProcessorModulesInTheTree(t *testing.T) {
	modules, builtin := treeModules()
	modules = append(modules, "kernel/sound/hda/codecs/snd-hda-codec-generic.ko")
	for _, m := range processorModules {
		var without []string
		for _, p := range modules {
			if moduleName(p) != m.Module {
				without = append(without, p)
			}
		}
		if _, err := bootModulesFiles(kernelModules(t, without, builtin)); err == nil || !strings.Contains(err.Error(), m.Module) {
			t.Errorf("%s missing accepted: %v", m.Module, err)
		}
	}
}

// The KVM of the processor alone loads, before the lock, its failure said:
// the condition of each unit, run on the /proc/cpuinfo of a processor.
func TestTheKVMOfTheProcessorLoadsBeforeTheLock(t *testing.T) {
	files := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		files[f.Path] = f
	}
	loaded := map[string]string{} // the condition, by module
	for _, name := range []string{"osixia-atoll-kvm-intel.service", "osixia-atoll-kvm-amd.service"} {
		unit := files["usr/lib/systemd/system/"+name].Content
		for _, want := range []string{"DefaultDependencies=no\n", "Before=sysinit.target " + modulesLockUnit + " shutdown.target\n"} {
			if !strings.Contains(unit, want) {
				t.Errorf("%s without %q: %q", name, want, unit)
			}
		}
		if strings.Contains(unit, InstallFlag) {
			t.Errorf("%s not on the system of the installation, which checks the virtualization", name)
		}
		if files["usr/lib/systemd/system/sysinit.target.wants/"+name].Link != "../"+name {
			t.Errorf("%s not started", name)
		}
		_, condition, _ := strings.Cut(unit, "\nExecCondition=")
		condition, _, _ = strings.Cut(condition, "\n")
		// Neither « - », which would hide a failure, nor without « -b »,
		// which would pass over a blacklist.
		_, module, ok := strings.Cut(unit, "\nExecStart=/usr/sbin/modprobe -b ")
		if module, _, _ = strings.Cut(module, "\n"); !ok || condition == "" {
			t.Fatalf("%s: %q", name, unit)
		}
		loaded[module] = condition
	}
	for _, c := range []struct{ name, cpuinfo, want string }{
		{"Intel", "vendor_id\t: GenuineIntel\nflags\t\t: fpu monitor ds_cpl vmx smx est\nvmx flags\t: vnmi ept\n", "kvm_intel"},
		{"AMD", "vendor_id\t: AuthenticAMD\nflags\t\t: fpu cmp_legacy svm extapic npt svm_lock nrip_save\n", "kvm_amd"},
		{"virtualization absent or off", "vendor_id\t: AuthenticAMD\nflags\t\t: fpu cmp_legacy extapic\n", ""},
		{"ARM64", "Features\t: fp asimd aes\n", ""},
	} {
		path := filepath.Join(t.TempDir(), "cpuinfo")
		if err := os.WriteFile(path, []byte(c.cpuinfo), 0o644); err != nil {
			t.Fatal(err)
		}
		for module, condition := range loaded {
			args := strings.Fields(strings.ReplaceAll(condition, "/proc/cpuinfo", path))
			err := exec.Command(args[0], args[1:]...).Run()
			var exit *exec.ExitError
			if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
				t.Fatal(err)
			}
			if (err == nil) != (module == c.want) {
				t.Errorf("%s: %s loaded: %v", c.name, module, err == nil)
			}
		}
	}
}

func TestBootModulesLeaveTheUSBDriversToHoldUSB(t *testing.T) {
	if err := checkBootModules(); err != nil {
		t.Fatal(err)
	}
	saved := bootModules
	defer func() { bootModules = saved }()
	for _, m := range append([]string{"xhci-pci", "hci_vhci", "vhci-hcd"}, HostUSBDrivers...) {
		bootModules = append(append([]string{}, saved...), m)
		if checkBootModules() == nil {
			t.Errorf("%s loaded before the lock", m)
		}
	}
}

func TestModulesLockedBeforeTheAgentAfterTheUSBDrivers(t *testing.T) {
	files := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		files[f.Path] = f
	}
	lock := files["usr/lib/systemd/system/"+modulesLockUnit].Content
	for _, want := range []string{
		"After=systemd-modules-load.service systemd-udev-trigger.service " + holdUSBUnit + "\n",
		"Before=osixia-atoll-agent.service libvirtd.service virtqemud.service systemd-user-sessions.service\n",
		"ConditionKernelCommandLine=!" + InstallFlag + "\n",
		"TimeoutStartSec=3min\n",
		"AppArmorProfile=-osixia-atoll-modules-lock\n",
		"ExecStartPre=-/usr/bin/udevadm settle --timeout=60\nExecStartPre=-/usr/libexec/osixia-atoll/osixia-atoll-agent --wait-sound --installation=iso\nExecStart=",
		"ExecStart=/usr/lib/systemd/systemd-sysctl " + modulesLockConf + "\n",
	} {
		if !strings.Contains(lock, want) {
			t.Errorf("lock unit without %q: %q", want, lock)
		}
	}
	if files[modulesLockConf[1:]].Content != "kernel.modules_disabled = 1\n" || strings.Contains(modulesLockConf, "sysctl.d") {
		t.Fatalf("lock setting %q at %s", files[modulesLockConf[1:]].Content, modulesLockConf)
	}
	hold := files["usr/lib/systemd/system/"+holdUSBUnit].Content
	if !strings.Contains(hold, "Before="+modulesLockUnit+" osixia-atoll-agent.service\n") || !strings.Contains(hold, "--hold-usb --installation=iso\n") || !strings.Contains(hold, "AppArmorProfile=-osixia-atoll-hold-usb\n") {
		t.Fatalf("USB drivers not loaded before the lock: %q", hold)
	}
	for _, unit := range []string{holdUSBUnit, modulesLockUnit} {
		if files["usr/lib/systemd/system/multi-user.target.wants/"+unit].Link != "../"+unit {
			t.Errorf("%s not started", unit)
		}
	}
	if agent := files["usr/lib/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-iso.conf"].Content; strings.Contains(agent, "--hold-usb") {
		t.Fatalf("USB drivers loaded by the agent, after the lock: %q", agent)
	}
}
