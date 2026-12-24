package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/agent/internal/vault"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"golang.org/x/sys/unix"
)

// exportPeople keeps only the manifest and the set of streams already
// written across people. Even the private reference disks are read before
// closing their owner's space. A failed close stops the whole export.
func (t *policyTransfer) exportPeople(ctx context.Context, a *policybundle.Archive, openSource func(string) (exportSpace, func() error, error), b *policybundle.Bundle, w exportWriter, omitted *referenceOmissions, transfer string, withCodes bool) ([]*agentv1.TransferActivation, error) {
	written := map[string]bool{}
	var activations []*agentv1.TransferActivation
	capture := func(i int) (err error) {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := &a.People[i]
		var source exportSpace
		if p.Settings || personalSecret(p.RequestedSecrets) || !a.BaseState && len(p.SourceIslets) > 0 ||
			t.vaults != nil && (p.RequestedCatalogs || len(p.SourceIslets) > 0) {
			var closeSource func() error
			source, closeSource, err = openSource(p.Key)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, closeSource()) }()
		}
		start := len(a.Images)
		for _, k := range p.Islets {
			rule := p.Policy.Islets[k]
			if err := t.appendImage(a, rule.InitialImage, rule.Image == "", source.path); err != nil {
				return err
			}
		}
		if len(a.Images) > start {
			// Check the image bounds and references before reading disks.
			partial := *a
			partial.People = a.People[i : i+1]
			if err := partial.Validate(); err != nil {
				return err
			}
		}
		if withCodes {
			activation, err := t.captureSealedPerson(ctx, a, i, source, w, omitted, transfer)
			if err != nil {
				return err
			}
			activations = append(activations, activation)
		} else if err := t.capturePerson(ctx, p, source, b, w, written, a.BaseState, omitted, transfer); err != nil {
			return err
		}
		return t.writeImages(ctx, source.path, a.Images[start:], b, w, written)
	}
	for i := range a.People {
		if err := capture(i); err != nil {
			return nil, err
		}
	}
	return activations, nil
}

func (t *policyTransfer) capturePerson(ctx context.Context, p *policybundle.Person, source exportSpace, b *policybundle.Bundle, w exportWriter, written map[string]bool, base bool, omitted *referenceOmissions, transfer string) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	payload := p.Settings || personalSecret(p.RequestedSecrets) || !base && len(p.SourceIslets) > 0
	baseNames := base && len(p.SourceIslets) > 0 && t.vaults != nil
	if source.path == "" {
		return nil
	}
	if p.RequestedCatalogs {
		if p.Catalogs, err = t.sourceCatalogs(source, p.Key); err != nil {
			return err
		}
	}
	if payload {
		if err := captureTransferState(source.path, int(source.uid), p, omitted, t.mark()); err != nil {
			return err
		}
	}
	if !payload && !baseNames {
		return nil
	}
	tree, err := transferfiles.Open(source.path, int(source.uid))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer tree.Close()
	if baseNames {
		if err := captureBaseNames(tree, p); err != nil || !payload {
			return err
		}
	}
	allowed := map[string]bool{}
	prepared := map[string]string{}
	staged := map[string]string{}
	// The files of an islet piloted by osixia-atoll-agent are its account's, in its
	// own directory, and its frozen images the agent's personal references:
	// read there, each tree checking its own owner, under the names the
	// package has always had.
	type extraSource struct {
		tree *transferfiles.Tree
		path string
	}
	extra := map[string]extraSource{}
	var extraFiles []transferfiles.File
	var extraTrees []*transferfiles.Tree
	defer func() {
		for _, t := range extraTrees {
			t.Close()
		}
	}()
	var references *transferfiles.Tree
	referencesTree := func() (*transferfiles.Tree, error) {
		if references == nil {
			opened, err := transferfiles.Open(filepath.Join(source.path, "islets", "references", "images"), os.Geteuid())
			if err != nil {
				return nil, err
			}
			references = opened
			extraTrees = append(extraTrees, opened)
		}
		return references, nil
	}
	addExtra := func(from *transferfiles.Tree, prefix, packagePrefix string) error {
		found, err := from.Scan(ctx, func(name string, _ bool) bool { return name == prefix || strings.HasPrefix(name, prefix+"/") })
		if err != nil {
			return err
		}
		for _, f := range found {
			name := packagePrefix + strings.TrimPrefix(f.Path, prefix+"/")
			extra[name] = extraSource{from, f.Path}
			f.Path = name
			extraFiles = append(extraFiles, f)
		}
		return nil
	}
	// The islets whose disk and firmware come from their own directory: none
	// of these may also be in the folders the session writes.
	own := map[string]bool{}
	stage := portable.ExportStage(transfer)
	prepareCurrent := !base && len(p.SourceIslets) != 0 && t.person != nil && p.Key == t.person()
	prepareClosed := !base && len(p.SourceIslets) != 0 && !prepareCurrent
	if prepareClosed && source.path != vault.ExportSpace(vault.Images, p.Key) {
		defer func() { err = errors.Join(err, t.closeExportSpace(ctx, p.Key, source.uid)) }()
	}
	if prepareCurrent && stage == "" {
		return errors.New("Ce transfert n’a pas de disque préparé. Relancez l’export depuis l’interface à jour.")
	}
	if !base {
		for key, id := range p.SourceIslets {
			if t.islets.updates != nil && t.islets.updates.isRunning(id) {
				return errors.New("Fermez d’abord les îlots à exporter dans leur état actuel.")
			}
			allowed["islets/"+id] = true
			var managedIslet *managedIslet
			if t.islets != nil {
				managedIslet = t.islets.managed.lookup(id)
			}
			var closed *closedIslet
			if prepareClosed {
				if closed, err = t.openClosedIslet(ctx, source, p.Key, id); err != nil {
					return err
				}
				extraTrees = append(extraTrees, closed.tree)
				found, err := closed.files(ctx)
				if err != nil {
					return err
				}
				for _, f := range found {
					name := "islets/" + id + "/" + f.Path
					extra[name] = extraSource{closed.tree, f.Path}
					f.Path = name
					extraFiles = append(extraFiles, f)
				}
				own[id] = true
			} else if managedIslet != nil {
				own[id] = true
				storage, err := transferfiles.Open(filepath.Join(agentipc.IsletStorage, managedIslet.owner, id), int(managedIslet.display.hypervisorUID))
				if err != nil {
					return err
				}
				extraTrees = append(extraTrees, storage)
				if err := checkExportDisk(storage, stage+"/disk.qcow2"); err != nil {
					return err
				}
				if err := addExtra(storage, stage, "islets/"+id+"/"); err != nil {
					return err
				}
			} else if prepareCurrent {
				disk := "islets/" + id + "/disk.qcow2"
				copy := "islets/" + id + "/" + stage + "/disk.qcow2"
				if err := checkExportDisk(tree, copy); err != nil {
					return err
				}
				prepared[disk], staged[copy] = copy, disk
			}
			var record struct {
				Image string `json:"image"`
			}
			if closed != nil {
				// What the agent keeps, never the record of the session.
				record.Image = closed.reference
			} else {
				input, err := tree.Read("islets/" + id + "/islet.json")
				if err != nil {
					return err
				}
				data, err := io.ReadAll(io.LimitReader(input, 32<<10))
				input.Close()
				if err != nil {
					return err
				}
				if json.Unmarshal(data, &record) != nil {
					record.Image = ""
				}
			}
			if !policy.ValidFilePrint(record.Image) {
				return errors.New("L’image de cet îlot n’est pas reconnue.")
			}
			// Both kept by the agent, apart from the folders of the session.
			kept := managedIslet != nil || closed != nil
			seen := map[string]bool{}
			// Frozen layers are private; only ancestors of a selected islet go.
			for image := record.Image; image != ""; {
				if seen[image] || len(seen) >= 32 {
					return errors.New("Les images de cet îlot ne peuvent pas être exportées.")
				}
				seen[image] = true
				layers, layerPath := tree, "islets/images/"+image
				if kept {
					layers, err = referencesTree()
					if closed != nil && errors.Is(err, os.ErrNotExist) {
						// This person has no image of their own.
						if image != p.Policy.Islets[key].InitialImage {
							return errClosedMismatch
						}
						break
					}
					if err != nil {
						return err
					}
					layerPath = image
				}
				file, err := layers.Read(layerPath + "/frozen.json")
				// A link to a common image, never followed: not a frozen one.
				if errors.Is(err, os.ErrNotExist) || kept && errors.Is(err, unix.ELOOP) {
					if (prepareCurrent || prepareClosed) && image != p.Policy.Islets[key].InitialImage {
						return transferfiles.ErrInvalid
					}
					break
				}
				if err != nil {
					return err
				}
				raw, err := io.ReadAll(io.LimitReader(file, 4097))
				file.Close()
				if err != nil || len(raw) > 4096 {
					return transferfiles.ErrInvalid
				}
				var layer struct {
					Parent string `json:"parent"`
				}
				if json.Unmarshal(raw, &layer) != nil || !policy.ValidFilePrint(layer.Parent) {
					return transferfiles.ErrInvalid
				}
				if prepareCurrent || prepareClosed {
					if err := checkExportDisk(layers, layerPath+"/reference.qcow2"); err != nil {
						return err
					}
				}
				if kept {
					if _, done := extra["islets/images/"+image+"/reference.qcow2"]; !done {
						if err := addExtra(layers, layerPath, "islets/images/"+image+"/"); err != nil {
							return err
						}
						if !slices.ContainsFunc(extraFiles, func(f transferfiles.File) bool {
							return f.Path == "islets/images/"+image+"/reference.qcow2" && f.Print == image
						}) {
							return errClosedMismatch
						}
					}
				} else {
					allowed["islets/images/"+image] = true
				}
				if p.SourceLayers == nil {
					p.SourceLayers = map[string][]string{}
				}
				p.SourceLayers[key] = append(p.SourceLayers[key], image)
				image = layer.Parent
			}
		}
	}
	include := func(name string, dir bool) bool {
		if _, ok := staged[name]; ok {
			return !dir
		}
		if _, ok := prepared[name]; ok {
			return false
		}
		if strings.HasSuffix(name, "/.lock") || strings.HasSuffix(name, ".sock") || strings.Contains(name, "/backups/") || strings.Contains(name, "/.backups/") || strings.HasSuffix(name, "/backups") || strings.HasSuffix(name, "/.backups") {
			return false
		}
		if name == "catalogs/tokens.json" || isDownload(name) {
			return false
		}
		if name == ".osixia-atoll-agent" || name == ".atoll-import" || strings.HasPrefix(name, ".transfer-") {
			return false
		}
		if name == "islets" || strings.HasPrefix(name, "islets/") {
			if strings.HasPrefix(path.Base(name), portable.ExportStagePrefix) {
				return dir && path.Base(name) == stage && staged[name+"/disk.qcow2"] != ""
			}
			if strings.HasPrefix(path.Base(name), ".firmware-") {
				return false
			}
			for prefix := range allowed {
				if name == prefix || strings.HasPrefix(name, prefix+"/") || dir && strings.HasPrefix(prefix, name+"/") {
					return true
				}
			}
			return false
		}
		// Everything else of the space is the settings of the person, kept by
		// the interface (preferences, background, screens, copies of private
		// catalogues), distinct from the selected islet disks. The agent's
		// sealed network/device state is handled separately, never copied blindly.
		return p.Settings
	}
	files, err := tree.Scan(ctx, include)
	if err != nil {
		return err
	}
	for _, f := range files {
		// Written by the session: never taken for the state of the islet.
		if id, name, ok := strings.Cut(strings.TrimPrefix(f.Path, "islets/"), "/"); ok && own[id] && strings.HasPrefix(f.Path, "islets/") && isletState(name) {
			return errIsletTwice
		}
	}
	for _, f := range extraFiles {
		if slices.ContainsFunc(files, func(other transferfiles.File) bool { return other.Path == f.Path }) {
			return errIsletTwice
		}
	}
	files = append(files, extraFiles...)
	read := func(name string) (*os.File, error) {
		if from, ok := extra[name]; ok {
			return from.tree.Read(from.path)
		}
		return tree.Read(name)
	}
	var workspace *transferfiles.Tree
	var converted map[string]transferfiles.File
	if prepareClosed {
		root := vault.ExportWorkRoot
		if t.exportWork != "" {
			root = t.exportWork
		}
		workspace, converted, err = t.prepareClosedDisks(ctx, p, source.uid, source.path, read, filepath.Join(root, p.Key), files)
		if err != nil {
			return err
		}
		defer workspace.Close()
	}
	for i, file := range files {
		if convertedFile, ok := converted[file.Path]; ok {
			files[i] = convertedFile
			files[i].Path = file.Path
		} else if disk := staged[file.Path]; disk != "" {
			files[i].Path = disk
		}
	}
	if err := portable.ValidateAssets(files); err != nil {
		return err
	}
	p.Files = files
	// Duplicating a person writes it here twice: this copy, then that of
	// the data waiting for the new one.
	if copy, ok := w.(*localModel); ok && copy.hold == nil {
		held, hold, err := computerRoom.take(ctx, computerRoom.common(2*streamsRoom(files))...)
		if err != nil {
			return err
		}
		ctx, copy.hold = held, hold
	}
	for _, file := range files {
		if written[file.Print] {
			continue
		}
		source := file.Path
		treeForFile := tree
		if convertedFile, ok := converted[source]; ok {
			source, treeForFile = convertedFile.Path, workspace
		} else if from, ok := extra[source]; ok {
			source, treeForFile = from.path, from.tree
		}
		if copy := prepared[source]; copy != "" {
			source = copy
		}
		input, err := treeForFile.Read(source)
		if err != nil {
			return err
		}
		if err := writeExportStream(ctx, b, w, file.Print, file.StoredSize(), file.Reader(input), input); err != nil {
			return err
		}
		written[file.Print] = true
	}
	if prepareClosed {
		return t.stillClosed(ctx, p.Key, source.uid)
	}
	return nil
}

// A writer can return after reading exactly size bytes, before SealStream
// checks the final digest. Wait for that check and the input close, even
// on cancellation, so no reader can hold the vault open during unmount.
func writeExportStream(ctx context.Context, b *policybundle.Bundle, w exportWriter, print string, size int64, src io.Reader, input io.Closer) error {
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := b.SealStream(print, size, contextReader{ctx: ctx, r: src}, writer)
		err = errors.Join(err, input.Close())
		writer.CloseWithError(err)
		done <- err
	}()
	err := w.Write(ctx, print+".stream", reader, streamSize(b, size))
	reader.Close()
	return errors.Join(err, <-done)
}

func checkExportDisk(tree *transferfiles.Tree, path string) error {
	file, err := tree.Read(path)
	if err != nil {
		return errors.New("Le disque préparé pour l’export est introuvable.")
	}
	defer file.Close()
	var header [72]byte
	if _, err := io.ReadFull(file, header[:]); err != nil {
		return transferfiles.ErrInvalid
	}
	version := binary.BigEndian.Uint32(header[4:8])
	if string(header[:4]) != "QFI\xfb" || version != 2 && version != 3 ||
		binary.BigEndian.Uint32(header[60:64]) != 0 || binary.BigEndian.Uint64(header[64:72]) != 0 {
		return errors.New("Le disque préparé pour l’export contient encore des points de restauration.")
	}
	return nil
}

func captureBaseNames(tree *transferfiles.Tree, person *policybundle.Person) error {
	const maxRecordSize = 32 << 10
	for key, id := range person.SourceIslets {
		input, err := tree.Read("islets/" + id + "/islet.json")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(input, maxRecordSize+1))
		input.Close()
		if err != nil {
			return err
		}
		var record struct {
			Name string `json:"name"`
		}
		if len(raw) > maxRecordSize || json.Unmarshal(raw, &record) != nil || !policy.ValidInitialName(record.Name) {
			continue
		}
		rule := person.Policy.Islets[key]
		rule.InitialName = record.Name
		person.Policy.Islets[key] = rule
	}
	return nil
}
func streamSize(b *policybundle.Bundle, size int64) int64 { return b.StreamSize(size) }

// isDownload tells a download in progress of the interface, never exported:
// it is fetched again on the computer that needs it.
func isDownload(name string) bool {
	return name == "downloads" || strings.HasPrefix(name, "downloads/")
}

func portableSelected(file transferfiles.File, p policybundle.Person, selectionSettings bool, islets []string) bool {
	if isDownload(file.Path) {
		return false
	}
	if strings.HasPrefix(file.Path, "islets/") {
		if strings.HasPrefix(file.Path, "islets/images/") {
			parts := strings.Split(file.Path, "/")
			if len(parts) < 4 {
				return false
			}
			for _, key := range islets {
				for _, image := range p.SourceLayers[key] {
					if parts[2] == image {
						return true
					}
				}
			}
			return false
		}
		for _, key := range islets {
			if source := p.SourceIslets[key]; source != "" && (file.Path == "islets/"+source || strings.HasPrefix(file.Path, "islets/"+source+"/")) {
				return true
			}
		}
		return false
	}
	return selectionSettings && path.Clean(file.Path) == file.Path
}
