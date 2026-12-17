package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/contracts/strictjson"
)

// portableRestoreFile keeps, sealed in the space of the person, the prints
// of the disk and firmware files of each islet of the import, taken when the
// agent applied it (ARCHITECTURE.md 8.6): only these files restore an islet,
// once. The session can change the package after; never these prints.
const portableRestoreFile = "portable-islets.json"

// maxPortableRestore bounds the sealed list: the extents of the files of a
// person are bounded together (portable.Validate).
const maxPortableRestore = 2 << 20

// portableRestoreMu serializes the reading and rewriting of the sealed list
// by the restores of two islets.
var portableRestoreMu sync.Mutex

type portableRestore struct {
	Package string                   `json:"package"`
	Islets  map[string]portableIslet `json:"islets"`
}

// portableIslet is an islet of the import, by its name of instance: the
// signed image it stands on, its layers in the order of the export (the
// first over the disk, the last over the image), its disk and firmware; Done,
// once restored, the islet that took them.
type portableIslet struct {
	Image    string          `json:"image"`
	Layers   []portable.File `json:"layers,omitempty"`
	Disk     portable.File   `json:"disk"`
	Firmware []portable.File `json:"firmware,omitempty"`
	Done     string          `json:"done,omitempty"`
}

// restorePlan is what the service of the vault reads of an islet of the
// package (osixia-atoll-vault, managed_restore.go): the same names.
type restorePlan struct {
	Layers   []portable.File `json:"layers,omitempty"`
	Disk     portable.File   `json:"disk"`
	Firmware []portable.File `json:"firmware,omitempty"`
}

// portableRestores lists the islets of person whose current disk the import
// carries, with the prints the agent verified while decrypting them. An
// islet without its disk, its image or one of its layers is left out: it
// cannot be restored.
func portableRestores(packageID string, person policybundle.Person) portableRestore {
	files := map[string]portable.File{}
	for _, f := range person.Files {
		files[f.Path] = f
	}
	r := portableRestore{Package: packageID, Islets: map[string]portableIslet{}}
next:
	for key, source := range person.SourceIslets {
		disk, ok := files["islets/"+source+"/disk.qcow2"]
		image := person.Policy.Islets[key].InitialImage
		if !ok || image == "" {
			continue
		}
		islet := portableIslet{Image: image, Disk: disk}
		for _, layer := range person.SourceLayers[key] {
			f, ok := files["islets/images/"+layer+"/reference.qcow2"]
			if !ok {
				continue next
			}
			islet.Layers = append(islet.Layers, f)
		}
		prefix := "islets/" + source + "/"
		for _, f := range person.Files {
			if relative, ok := strings.CutPrefix(f.Path, prefix); ok && (relative == "uefi-vars.fd" || strings.HasPrefix(relative, "tpm/")) {
				islet.Firmware = append(islet.Firmware, f)
			}
		}
		r.Islets[key] = islet
	}
	return r
}

func readPortableRestore(sealed personaldir.Files) (portableRestore, error) {
	var r portableRestore
	raw, err := sealed.Read(portableRestoreFile, maxPortableRestore)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if err := strictjson.Unmarshal(raw, &r); err != nil {
		return r, err
	}
	return r, nil
}

func writePortableRestore(sealed personaldir.Files, r portableRestore) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(raw) > maxPortableRestore {
		return errors.New("too many files to restore")
	}
	return sealed.Write(portableRestoreFile, raw)
}

// takePortableRestore gives the files of the islet id, of the instance and
// image given, from the sealed list. done tells it took them already and is
// still never started: nothing to do again.
func takePortableRestore(sealed personaldir.Files, instance, image, id string, restored bool) (plan restorePlan, done bool, err error) {
	r, err := readPortableRestore(sealed)
	if err != nil {
		return plan, false, err
	}
	islet, ok := r.Islets[instance]
	if instance == "" || !ok {
		return plan, false, errors.New("this islet is not in the current import")
	}
	if islet.Done != "" {
		if islet.Done == id && restored {
			return plan, true, nil
		}
		return plan, false, errors.New("the import of this islet was already used")
	}
	if islet.Image == "" || islet.Image != image {
		return plan, false, errors.New("this islet does not stand on the image of the import")
	}
	return restorePlan{Layers: islet.Layers, Disk: islet.Disk, Firmware: islet.Firmware}, false, nil
}

// consumePortableRestore records that the islet id took the files of
// instance, which no other islet takes after.
func consumePortableRestore(sealed personaldir.Files, instance, id string) error {
	r, err := readPortableRestore(sealed)
	if err != nil {
		return err
	}
	islet, ok := r.Islets[instance]
	if !ok {
		return errors.New("this islet is not in the current import")
	}
	r.Islets[instance] = portableIslet{Image: islet.Image, Done: id}
	return writePortableRestore(sealed, r)
}

// clearPortableRestores empties the sealed list once the import is complete:
// what was not restored then never is.
func clearPortableRestores(sealed personaldir.Files) error {
	r, err := readPortableRestore(sealed)
	if err != nil || len(r.Islets) == 0 {
		return err
	}
	return writePortableRestore(sealed, portableRestore{Package: r.Package, Islets: map[string]portableIslet{}})
}
