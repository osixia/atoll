package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
)

func restoreFile(path string) portable.File {
	return portable.File{Path: path, Print: strings.Repeat("ab", 32), Size: 4}
}

// The import seals, for each islet whose current disk it carries, the files
// of that disk and its firmware, never the other files of the person.
func TestPortableRestoresListsOnlyRestorableIslets(t *testing.T) {
	image := strings.Repeat("c", 64)
	layer := strings.Repeat("d", 64)
	person := policybundle.Person{
		SourceIslets: map[string]string{"travail": "islet-1", "perso": "islet-2", "sans-image": "islet-3", "sans-couche": "islet-4"},
		SourceLayers: map[string][]string{"travail": {layer}, "sans-couche": {strings.Repeat("e", 64)}},
		Policy: policy.Policy{Islets: map[string]policy.Islet{"travail": {InitialImage: image}, "perso": {InitialImage: image},
			"sans-couche": {InitialImage: image}}},
		Files: []portable.File{
			restoreFile("islets/islet-1/disk.qcow2"), restoreFile("islets/islet-1/uefi-vars.fd"), restoreFile("islets/islet-1/tpm/tpm2-00.permall"),
			restoreFile("islets/islet-1/islet.json"), restoreFile("islets/images/" + layer + "/reference.qcow2"),
			restoreFile("islets/islet-3/disk.qcow2"), restoreFile("islets/islet-4/disk.qcow2"), restoreFile("preferences.json"),
		},
	}
	r := portableRestores("package", person)
	if len(r.Islets) != 1 {
		t.Fatalf("restorable islets: %v", r.Islets)
	}
	islet := r.Islets["travail"]
	if islet.Image != image || islet.Disk.Path != "islets/islet-1/disk.qcow2" || len(islet.Layers) != 1 || len(islet.Firmware) != 2 {
		t.Fatalf("islet: %+v", islet)
	}
	for _, f := range islet.Firmware {
		if f.Path == "islets/islet-1/islet.json" {
			t.Fatal("a file that is not firmware is restored with the disk")
		}
	}
}

// A restore takes only an islet of the sealed list, by its name of instance
// and its image, once; a list changed by the session is refused.
func TestPortableRestoreTakenOnce(t *testing.T) {
	dir := t.TempDir()
	sealer, err := personaldir.OpenSealer(filepath.Join(dir, "seal.key"), filepath.Join(dir, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	files := pathFiles{filepath.Join(dir, "space")}
	sealed := sealer.Seal(files, "p1")
	image := strings.Repeat("c", 64)
	if _, _, err := takePortableRestore(sealed, "travail", image, "islet-a", false); err == nil {
		t.Fatal("restored without an import")
	}
	list := portableRestore{Package: "package", Islets: map[string]portableIslet{"travail": {Image: image, Disk: restoreFile("islets/islet-1/disk.qcow2")}}}
	if err := writePortableRestore(sealed, list); err != nil {
		t.Fatal(err)
	}
	if _, _, err := takePortableRestore(sealed, "autre", image, "islet-a", false); err == nil {
		t.Fatal("restored an islet that is not in the import")
	}
	if _, _, err := takePortableRestore(sealed, "travail", strings.Repeat("f", 64), "islet-a", false); err == nil {
		t.Fatal("restored over another image")
	}
	// Another person's seal does not open it.
	if _, _, err := takePortableRestore(sealer.Seal(files, "p2"), "travail", image, "islet-a", false); !errors.Is(err, personaldir.ErrSealBroken) {
		t.Fatalf("list of another person accepted: %v", err)
	}
	plan, done, err := takePortableRestore(sealed, "travail", image, "islet-a", false)
	if err != nil || done || plan.Disk.Path != "islets/islet-1/disk.qcow2" {
		t.Fatalf("plan: %+v %v %v", plan, done, err)
	}
	if err := consumePortableRestore(sealed, "travail", "islet-a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := takePortableRestore(sealed, "travail", image, "islet-b", false); err == nil {
		t.Fatal("the files of an islet restored twice")
	}
	if _, done, err := takePortableRestore(sealed, "travail", image, "islet-a", true); err != nil || !done {
		t.Fatal("a repeated request for the islet restored is not recognized")
	}
	if _, _, err := takePortableRestore(sealed, "travail", image, "islet-a", false); err == nil {
		t.Fatal("an islet started since took the files again")
	}
	// The session writes its own list, unsealed.
	if err := files.Write(portableRestoreFile, []byte(`{"package":"package","islets":{"autre":{"image":"`+image+`"}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := takePortableRestore(sealed, "autre", image, "islet-c", false); !errors.Is(err, personaldir.ErrSealBroken) {
		t.Fatalf("an unsealed list accepted: %v", err)
	}
	if err := writePortableRestore(sealed, list); err != nil {
		t.Fatal(err)
	}
	if err := clearPortableRestores(sealed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := takePortableRestore(sealed, "travail", image, "islet-a", false); err == nil {
		t.Fatal("restored after the import was complete")
	}
}
