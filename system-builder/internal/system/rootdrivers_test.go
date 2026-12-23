package system

import (
	"strings"
	"testing"
)

// The initramfs that lacks what an authenticated root needs stops the
// build, whether the kernel has it as a module or built in.
func TestCheckRootDrivers(t *testing.T) {
	const list = "usr/lib/modules/7/kernel/drivers/md/dm-integrity.ko\nusr/lib/modules/7/kernel/drivers/md/dm-crypt.ko.xz\nusr/lib/modules/7/kernel/crypto/authenc.ko\n"
	if err := checkRootDrivers(list, nil); err != nil {
		t.Fatal(err)
	}
	without := strings.Replace(list, "dm-integrity", "dm-other", 1)
	if err := checkRootDrivers(without, nil); err == nil {
		t.Fatal("initramfs without dm-integrity accepted")
	}
	if err := checkRootDrivers(without, []byte("kernel/drivers/md/dm-integrity.ko\n")); err != nil {
		t.Fatal(err)
	}
}

// The check of an authenticated disk runs before data is mounted, only
// where its mount requires it: nothing else starts it.
func TestDisksCheckedBeforeData(t *testing.T) {
	var unit string
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		if f.Path == "usr/lib/systemd/system/"+checkDisksUnit {
			unit = f.Content
		} else if strings.Contains(f.Path+f.Content+f.Link, checkDisksUnit) {
			t.Errorf("%s starts the check on every computer", f.Path)
		}
	}
	for _, want := range []string{
		"\nDefaultDependencies=no\n", "\nAfter=systemd-cryptsetup@osixia\\x2datoll\\x2ddata.service\n", "\nBefore=local-fs.target shutdown.target\n",
		"\nExecStart=/usr/libexec/osixia-atoll/osixia-atoll-agent --check-disks --installation=iso\n", "\nType=oneshot\n", "\nRemainAfterExit=yes\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("without %q: %s", want, unit)
		}
	}
	// PrivateTmp= would wait for /tmp, mounted after it.
	for _, refused := range []string{"PrivateTmp", "ExecStart=-", "WantedBy"} {
		if strings.Contains(unit, refused) {
			t.Errorf("with %s: %s", refused, unit)
		}
	}
}
