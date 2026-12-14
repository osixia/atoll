package portable

import "strings"

// RestoreCopies reports the package size and the largest known extra copy
// while it is installed. The package stays in the vault during conversion.
// A new QCOW2 image adds its own allocation; it is not determined by the
// physical size of the incoming layers.
func (p Package) RestoreCopies() (packageBytes, extraBytes int64) {
	stored := make(map[string]int64, len(p.Files))
	firmware := map[string]int64{}
	var documents int64
	for _, f := range p.Files {
		size := f.StoredSize()
		packageBytes += size
		stored[f.Path] = size
		relative, islet := strings.CutPrefix(f.Path, "islets/")
		if !islet {
			if f.Path != "preferences.json" {
				documents += size
			}
			continue
		}
		id, name, ok := strings.Cut(relative, "/")
		if ok && (name == "uefi-vars.fd" || strings.HasPrefix(name, "tpm/")) {
			firmware[id] += size
		}
	}
	extraBytes = documents
	for key, id := range p.SourceIslets {
		disk := stored["islets/"+id+"/disk.qcow2"]
		if disk == 0 {
			continue
		}
		needed := disk + firmware[id]
		for _, layer := range p.SourceLayers[key] {
			needed += stored["islets/images/"+layer+"/reference.qcow2"]
		}
		extraBytes = max(extraBytes, needed)
	}
	return packageBytes, extraBytes
}
