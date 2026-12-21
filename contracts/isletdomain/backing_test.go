package isletdomain

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
)

const (
	testDisk   = "/run/osixia-atoll/islet-storage/lucie/islet-00000001/disk.qcow2"
	testCommon = "/var/lib/osixia-atoll/images/"
	testOwn    = "/run/osixia-atoll/islet-references/lucie/images/"
)

func testLayer(root, print string) string {
	return root + strings.Repeat(print, 64) + "/reference.qcow2"
}

func testDefinition(t *testing.T, transient bool) []byte {
	t.Helper()
	raw, err := (Domain{
		ID: "islet-00000001", UID: 64001, GID: 64001, TAP: "at-env4", MAC: "52:54:00:10:20:30",
		Disk: testDisk, PrivateDisk: true, Transient: transient, MemoryMiB: 1024, CPUs: 1, Screens: 1,
		TPMSocket: agentipc.ManagedTPMSocket("islet-00000001"),
	}).Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	return []byte(raw)
}

// Each file under the disk is written in the definition, nearest first, the
// last ending the chain: libvirt reads no parent from the disk of the islet.
func TestWithBackingChainWritesTheWholeChain(t *testing.T) {
	for name, chain := range map[string][]string{
		"one image":                {testLayer(testCommon, "a")},
		"layer over its base":      {testLayer(testCommon, "b"), testLayer(testCommon, "a")},
		"three layers":             {testLayer(testCommon, "c"), testLayer(testCommon, "b"), testLayer(testCommon, "a")},
		"frozen over signed":       {testLayer(testOwn, "f"), testLayer(testCommon, "a")},
		"frozen twice over layers": {testLayer(testOwn, "e"), testLayer(testOwn, "f"), testLayer(testOwn, "b"), testLayer(testCommon, "a")},
	} {
		for _, transient := range []bool{false, true} {
			raw := testDefinition(t, transient)
			if _, err := BackingChain(raw); err == nil {
				t.Fatalf("%s: a definition without chain taken as pinned", name)
			}
			out, changed, err := WithBackingChain(raw, chain)
			if err != nil || !changed {
				t.Fatalf("%s: %v, changed %v", name, err, changed)
			}
			got, err := BackingChain(out)
			if err != nil || !slices.Equal(got, chain) {
				t.Fatalf("%s: chain %v, %v\n%s", name, got, err, out)
			}
			want := "<source file='" + testDisk + "'><seclabel model='dac' relabel='no'/></source><backingStore type='file'><format type='qcow2'/><source file='" + chain[0] + "'><seclabel model='dac' relabel='no'/></source>"
			if !bytes.Contains(out, []byte(want)) || bytes.Count(out, []byte("<backingStore/>")) != 1 ||
				bytes.Count(out, []byte("<backingStore type='file'>")) != len(chain) || bytes.Count(out, []byte("</backingStore>")) != len(chain) ||
				bytes.Count(out, []byte("relabel='no'")) != len(chain)+1 {
				t.Fatalf("%s: unexpected definition\n%s", name, out)
			}
			if transient != bytes.Contains(out, []byte("<transient/>")) {
				t.Fatalf("%s: transient changed", name)
			}
			// Written already: nothing to change.
			again, changed, err := WithBackingChain(out, chain)
			if err != nil || changed || !bytes.Equal(again, out) {
				t.Fatalf("%s: rewritten: %v, %v", name, changed, err)
			}
		}
	}
}

// Another version, a revert or a freeze change the chain: it is replaced
// whole, also as libvirt writes it back, indented.
func TestWithBackingChainReplacesTheFormerChain(t *testing.T) {
	before := []string{testLayer(testCommon, "b"), testLayer(testCommon, "a")}
	after := []string{testLayer(testOwn, "f"), testLayer(testCommon, "c"), testLayer(testCommon, "a")}
	raw, _, err := WithBackingChain(testDefinition(t, false), before)
	if err != nil {
		t.Fatal(err)
	}
	indented := bytes.ReplaceAll(raw, []byte("><"), []byte(">\n        <"))
	for _, raw := range [][]byte{raw, indented} {
		out, changed, err := WithBackingChain(raw, after)
		if err != nil || !changed {
			t.Fatalf("%v, changed %v", err, changed)
		}
		if got, err := BackingChain(out); err != nil || !slices.Equal(got, after) {
			t.Fatalf("chain %v, %v", got, err)
		}
		if bytes.Contains(out, []byte(before[0])) {
			t.Fatalf("former chain kept\n%s", out)
		}
	}
	// A chain libvirt was left to read is replaced too.
	open := bytes.Replace(testDefinition(t, false), []byte("</source>"), []byte("</source><backingStore/>"), 1)
	if _, err := BackingChain(open); err == nil {
		t.Fatal("an empty chain taken as pinned")
	}
	if out, changed, err := WithBackingChain(open, after); err != nil || !changed || bytes.Count(out, []byte("<backingStore/>")) != 1 {
		t.Fatalf("%v, changed %v\n%s", err, changed, out)
	}
}

func TestBackingChainRefusesWhatLibvirtWouldFollowOrRelabel(t *testing.T) {
	chain := []string{testLayer(testOwn, "f"), testLayer(testCommon, "a")}
	raw, _, err := WithBackingChain(testDefinition(t, false), chain)
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string][]byte{
		"left open":      bytes.Replace(raw, []byte("<backingStore/>"), nil, 1),
		"relabelled":     bytes.Replace(raw, []byte("relabel='no'/></source><backingStore/>"), []byte("relabel='yes'/></source><backingStore/>"), 1),
		"raw parent":     bytes.Replace(raw, []byte("<format type='qcow2'/>"), []byte("<format type='raw'/>"), 1),
		"network parent": bytes.Replace(raw, []byte("<backingStore type='file'>"), []byte("<backingStore type='network'>"), 1),
		"relative":       bytes.Replace(raw, []byte(chain[1]), []byte("../images/a/reference.qcow2"), 1),
	} {
		if got, err := BackingChain(input); err == nil {
			t.Fatalf("%s: accepted %v", name, got)
		}
	}
	for name, chain := range map[string][]string{
		"empty":    nil,
		"relative": {"images/a/reference.qcow2"},
		"quoted":   {"/var/lib/osixia-atoll/images/a'/reference.qcow2"},
		"protocol": {`json:{"driver":"nbd"}`},
		"dotted":   {"/var/lib/osixia-atoll/images/../../../etc/shadow"},
		"too long": slices.Repeat([]string{testLayer(testCommon, "a")}, MaxBackingChain+1),
	} {
		if _, _, err := WithBackingChain(testDefinition(t, false), chain); err == nil {
			t.Fatalf("%s: chain written", name)
		}
	}
	// Two disks: not a definition of an islet.
	two := bytes.Replace(testDefinition(t, false), []byte("<controller "), []byte("<disk type='file' device='cdrom'></disk><controller "), 1)
	if _, _, err := WithBackingChain(two, chain); err == nil {
		t.Fatal("a second disk accepted")
	}
}
