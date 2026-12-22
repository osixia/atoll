package system

import (
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/systemaudit"
)

// The audit of the secure journal costs nothing with the option off: the
// kernel never turned on by its command line nor by journald, Debian's
// units masked, ours started by the marker of osixia-atoll-agent alone;
// its records reach journald by its audit socket (ARCHITECTURE.md 13.2).
func TestAuditOnlyWithTheSecureJournal(t *testing.T) {
	if !slices.Contains(basePackages, "auditd") {
		t.Fatal("auditd not installed")
	}
	if line := KernelCommandLine("a", ""); strings.Contains(line, "audit=") {
		t.Fatalf("audit on the command line: %s", line)
	}
	if !strings.Contains(journaldConf.Content, "\nAudit=keep\n") {
		t.Fatalf("journald may turn the audit on: %q", journaldConf.Content)
	}
	files := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		files[f.Path] = f
	}
	for _, masked := range []string{"etc/systemd/system/auditd.service", "etc/systemd/system/audit-rules.service"} {
		if files[masked].Link != "/dev/null" {
			t.Fatalf("%s not masked", masked)
		}
	}
	if files["usr/lib/systemd/system/systemd-journald.service.wants/systemd-journald-audit.socket"].Link != "../systemd-journald-audit.socket" {
		t.Fatal("journald without its audit socket")
	}
	unit := files["usr/lib/systemd/system/"+systemaudit.Unit].Content
	for _, want := range []string{"\nConditionPathExists=" + systemaudit.Marker + "\n", "\nBefore=sysinit.target shutdown.target\n",
		"\nExecStart=/usr/sbin/auditd -n\n", "\nExecStartPost=/usr/sbin/auditctl -R " + systemaudit.RulesPath + "\n",
		"\nConditionKernelCommandLine=!" + InstallFlag + "\n"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("%s without %q:\n%s", systemaudit.Unit, want, unit)
		}
	}
	if files["usr/lib/systemd/system/sysinit.target.wants/"+systemaudit.Unit].Link != "../"+systemaudit.Unit {
		t.Fatal("auditd not started with the computer")
	}
	off := files["usr/lib/systemd/system/"+systemaudit.OffUnit].Content
	if !strings.Contains(off, "\nConflicts="+systemaudit.Unit+"\n") || !strings.Contains(off, "\nExecStart=/usr/sbin/auditctl -R "+systemaudit.OffRulesPath+"\n") {
		t.Fatalf("%s:\n%s", systemaudit.OffUnit, off)
	}
	if files[systemaudit.RulesPath[1:]].Content != systemaudit.Rules || files[systemaudit.OffRulesPath[1:]].Content != systemaudit.OffRules {
		t.Fatal("rules not installed")
	}
}
