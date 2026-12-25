package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/isletfile"
)

// The files under the disk of an islet come from what the agent keeps: its
// reference, the frozen images under it, then the signed chain; the header of
// the disk only has to name the reference.
func TestIsletDiskChain(t *testing.T) {
	dir := t.TempDir()
	common, own := filepath.Join(dir, "images"), filepath.Join(dir, "references", "images")
	layer := func(root, print string) string { return filepath.Join(root, print, "reference.qcow2") }
	over := func(name, print string) func(map[string]any) {
		return func(m map[string]any) {
			m["format"] = isletfile.Format
			m["from"] = map[string]any{"name": name, "version": "1", "sha256": print, "capacity": 1073741824}
		}
	}
	frozen := func(root, content, parent string, manifest []byte) string {
		_, _, print := imageFile(t, content, nil)
		putImage(t, root, manifest, print, false)
		if err := os.WriteFile(filepath.Join(root, print, "frozen.json"), []byte(`{"parent":"`+parent+`","from":"","created":1}`), 0o444); err != nil {
			t.Fatal(err)
		}
		return print
	}
	rootManifest, _, root := imageFile(t, "root", nil)
	middleManifest, _, middle := imageFile(t, "middle", over("Root", root))
	topManifest, _, top := imageFile(t, "top", over("Middle", middle))
	putImage(t, common, rootManifest, root, false)
	putImage(t, common, middleManifest, middle, false)
	putImage(t, common, topManifest, top, false)
	once := frozen(own, "frozen once", top, topManifest)
	twice := frozen(own, "frozen twice", once, topManifest)
	// A personal image over a common one, which it links to.
	personalManifest, _, personal := imageFile(t, "personal", over("Root", root))
	putImage(t, own, personalManifest, personal, false)
	if err := os.Symlink(filepath.Join(common, root), filepath.Join(own, root)); err != nil {
		t.Fatal(err)
	}
	aloneManifest, _, alone := imageFile(t, "alone", nil)
	putImage(t, own, aloneManifest, alone, false)

	for name, c := range map[string]struct {
		reference, parent string
		chain             []string
	}{
		"one image":            {root, layer(common, root), []string{layer(common, root)}},
		"layer over its base":  {middle, layer(common, middle), []string{layer(common, middle), layer(common, root)}},
		"three layers":         {top, layer(common, top), []string{layer(common, top), layer(common, middle), layer(common, root)}},
		"frozen image":         {once, layer(own, once), []string{layer(own, once), layer(common, top), layer(common, middle), layer(common, root)}},
		"frozen twice":         {twice, layer(own, twice), []string{layer(own, twice), layer(own, once), layer(common, top), layer(common, middle), layer(common, root)}},
		"personal over common": {personal, layer(own, personal), []string{layer(own, personal), layer(common, root)}},
		"personal unsigned":    {alone, layer(own, alone), []string{layer(own, alone)}},
	} {
		chain, err := isletDiskChain(common, own, c.reference, c.parent)
		if err != nil || !slices.Equal(chain, c.chain) {
			t.Fatalf("%s: %v, %v", name, chain, err)
		}
	}

	// What the islet could have written in its header, or a disk made for
	// another image: refused, never followed.
	for name, c := range map[string]struct{ reference, parent string }{
		"no parent":          {top, ""},
		"network":            {top, `json:{"driver":"qcow2","file":{"driver":"nbd","server":{"type":"inet","host":"203.0.113.1","port":"10809"}}}`},
		"another file":       {top, "/etc/shadow"},
		"relative":           {top, top + "/reference.qcow2"},
		"the image under it": {top, layer(common, middle)},
		"another image":      {top, layer(common, root)},
		"not kept there":     {once, layer(common, once)},
		"frozen skipped":     {twice, layer(own, once)},
	} {
		if chain, err := isletDiskChain(common, own, c.reference, c.parent); !errors.Is(err, errDiskParent) {
			t.Fatalf("%s: %v, %v", name, chain, err)
		}
	}
	// A reference absent from this computer: refused, but the disk is not
	// said damaged.
	for name, c := range map[string]struct{ reference, parent string }{
		"unknown reference": {"", layer(common, "")},
		"reference gone":    {"0000000000000000000000000000000000000000000000000000000000000000", layer(common, "0000000000000000000000000000000000000000000000000000000000000000")},
	} {
		if chain, err := isletDiskChain(common, own, c.reference, c.parent); !errors.Is(err, errDiskReference) || errors.Is(err, errDiskParent) {
			t.Fatalf("%s: %v, %v", name, chain, err)
		}
	}

	// An image under it missing: no chain.
	lost := frozen(own, "frozen over a lost image", "0000000000000000000000000000000000000000000000000000000000000000", topManifest)
	if chain, err := isletDiskChain(common, own, lost, layer(own, lost)); err == nil {
		t.Fatalf("missing image: %v", chain)
	}
	if err := os.RemoveAll(filepath.Join(common, middle)); err != nil {
		t.Fatal(err)
	}
	if chain, err := isletDiskChain(common, own, top, layer(common, top)); err == nil {
		t.Fatalf("missing base: %v", chain)
	}
}

// The chain written in the definition keeps the checks of the identity of
// the islet: its disk keeps its owner, in the definition as when it runs,
// libvirt then putting its disposable overlay above an ephemeral one.
func TestManagedIdentityAcceptsThePinnedChain(t *testing.T) {
	const id = "islet-00000001"
	path := filepath.Join(agentipc.IsletStorage, "test", id, "disk.qcow2")
	chain := []string{
		"/run/osixia-atoll/islet-references/test/images/" + strings.Repeat("f", 64) + "/reference.qcow2",
		"/var/lib/osixia-atoll/images/" + strings.Repeat("a", 64) + "/reference.qcow2",
	}
	for _, transient := range []bool{false, true} {
		def, err := (isletdomain.Domain{
			ID: id, UID: 64001, GID: 64001, TAP: "at-env4", MAC: "52:54:00:10:20:30",
			Disk: path, PrivateDisk: true, Transient: transient, MemoryMiB: 1024, CPUs: 1, Screens: 1,
			TPMSocket: agentipc.ManagedTPMSocket(id),
		}).Definition("linux")
		if err != nil {
			t.Fatal(err)
		}
		pinned, _, err := isletdomain.WithBackingChain([]byte(def), chain)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := managedXMLIdentity(pinned, id, "at-env4", "test", true); err != nil {
			t.Fatalf("transient %v: %v", transient, err)
		}
		if !transient {
			continue
		}
		source := "<source file='" + path + "'><seclabel model='dac' relabel='no'/></source>"
		at := strings.Index(string(pinned), source)
		end := strings.LastIndex(string(pinned), "</backingStore>") + len("</backingStore>")
		overlay := "<source file='" + path + ".TRANSIENT-" + agentipc.EnvironmentDomain(id) + "'/>"
		live := string(pinned[:at]) + overlay + "<backingStore type='file'><format type='qcow2'/>" + string(pinned[at:end]) + "</backingStore>" + string(pinned[end:])
		if _, _, err := managedXMLIdentity([]byte(live), id, "at-env4", "test", false); err != nil {
			t.Fatalf("live: %v\n%s", err, live)
		}
	}
}

// Only a header that names another parent than the reference kept says the
// disk is damaged; anything else, a reference absent from this computer
// included, keeps the message that asks for a retry.
func TestDiskChainRefusal(t *testing.T) {
	damaged := "Le disque de cet îlot est abîmé : il ne peut plus démarrer. Vous pouvez le réinitialiser."
	retry := "Impossible de préparer le disque de cet îlot pour le démarrage. Réessayez."
	for err, want := range map[error]string{
		fmt.Errorf("%w: %.300q", errDiskParent, "/etc/shadow"): damaged,
		fmt.Errorf("%w: %.300q", errDiskChain, ""):             retry,
		fmt.Errorf("%w: %.300q", errDiskReference, ""):         retry,
		errors.New("disk header: no answer"):                   retry,
		context.DeadlineExceeded:                               retry,
	} {
		if got := diskChainRefusal(err, func() bool { return true }); got != want {
			t.Errorf("%v: %q", err, got)
		}
	}
	// Never advised to who may not.
	if got := diskChainRefusal(errDiskParent, func() bool { return false }); strings.Contains(got, "réinitialiser") {
		t.Errorf("reset forbidden: %q", got)
	}
}

// A reset starts from the image kept, wherever it is, without the disk.
func TestResetCopy(t *testing.T) {
	dir := t.TempDir()
	common, own := filepath.Join(dir, "images"), filepath.Join(dir, "references", "images")
	manifest, _, both := imageFile(t, "both", nil)
	putImage(t, common, manifest, both, false)
	putImage(t, own, manifest, both, false)
	manifest, _, alone := imageFile(t, "alone", nil)
	putImage(t, own, manifest, alone, false)
	for reference, want := range map[string]struct {
		personal bool
		err      error
	}{both: {false, nil}, alone: {true, nil}, strings.Repeat("0", 64): {false, errDiskReference}, "": {false, errDiskReference}} {
		if personal, err := resetCopy(common, own, reference); personal != want.personal || !errors.Is(err, want.err) {
			t.Errorf("%q: %v, %v", reference, personal, err)
		}
	}
}

// An image kept for everyone and for the person is one image in two files:
// whichever came first, the disk of an islet says which one it is over, and
// only one of these two is believed.
func TestDiskReferenceDir(t *testing.T) {
	dir := t.TempDir()
	common, own := filepath.Join(dir, "images"), filepath.Join(dir, "references", "images")
	manifest, _, both := imageFile(t, "both", nil)
	putImage(t, common, manifest, both, false)
	putImage(t, own, manifest, both, false)
	manifest, _, shared := imageFile(t, "shared", nil)
	putImage(t, common, manifest, shared, false)
	layer := func(root, print string) string { return filepath.Join(root, print, "reference.qcow2") }
	for name, c := range map[string]struct {
		reference, parent, dir string
		err                    error
	}{
		"both, over the common one":   {both, layer(common, both), common, nil},
		"both, over the personal one": {both, layer(own, both), own, nil},
		"common only":                 {shared, layer(common, shared), common, nil},
		"not kept there":              {shared, layer(own, shared), "", errDiskParent},
		"another image":               {both, layer(common, shared), "", errDiskParent},
		"another file":                {both, "/etc/shadow", "", errDiskParent},
		"through another path":        {both, common + "/../images/" + both + "/reference.qcow2", "", errDiskParent},
		"none":                        {both, "", "", errDiskParent},
		"gone":                        {strings.Repeat("0", 64), layer(common, strings.Repeat("0", 64)), "", errDiskReference},
	} {
		if got, err := diskReferenceDir(common, own, c.reference, c.parent); got != c.dir || !errors.Is(err, c.err) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}
