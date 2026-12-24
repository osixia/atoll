package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/portable"
)

type exportDiskInput struct {
	id     string
	job    vault.ExportJob
	disk   transferfiles.File
	layers []transferfiles.File
	// carried are the images of the person the disk descends from, read in
	// their directory private: not among the files of the export, which
	// takes them apart (writeImages).
	private string
	carried []transferfiles.File
}

// prepareClosedDisks copies only the selected disks into the encrypted
// workspace. Conversion runs in the vault service under its dedicated UID.
// Paths returned here are relative to the workspace descriptor. read opens a
// file of files; space is the vault opened for the export, where the images
// of the person are.
func (t *policyTransfer) prepareClosedDisks(ctx context.Context, person *policybundle.Person, uid uint32, space string, read func(string) (*os.File, error), workspace string, files []transferfiles.File) (_ *transferfiles.Tree, _ map[string]transferfiles.File, err error) {
	byPath := make(map[string]transferfiles.File, len(files))
	for _, file := range files {
		byPath[file.Path] = file
	}
	jobs := make([]exportDiskInput, 0, len(person.SourceIslets))
	var largestInput, outputs uint64
	for key, id := range person.SourceIslets {
		disk, present := byPath["islets/"+id+"/disk.qcow2"]
		if !present {
			return nil, nil, errors.New("Le disque de cet îlot manque.")
		}
		print := person.Policy.Islets[key].InitialImage
		images := t.imageDirectory(space, print)
		raw, err := isletimages.ReadMetadata(images, print, "manifest.json", 64<<10)
		if err != nil {
			return nil, nil, err
		}
		manifest, err := isletfile.ParseManifest(raw)
		if err != nil || manifest.Disk.SHA256 != print {
			return nil, nil, transferfiles.ErrInvalid
		}
		job := exportDiskInput{id: id, disk: disk, job: vault.ExportJob{
			Image: print, Capacity: manifest.Disk.Capacity, Layers: person.SourceLayers[key],
		}}
		if manifest.From != nil {
			if job.job.Parents, err = isletimages.Chain(images, t.islets.images, print); err != nil {
				return nil, nil, err
			}
		}
		inputBytes := uint64(disk.StoredSize())
		outputs += inputBytes
		if job.private = images; images != t.islets.images {
			for _, carried := range append([]string{print}, job.job.Parents...) {
				if !isletimages.Has(images, carried) {
					break // A link to the common images, as all under it.
				}
				file, err := carriedImage(images, carried)
				if err != nil {
					return nil, nil, err
				}
				job.carried = append(job.carried, file)
				inputBytes += uint64(file.StoredSize())
			}
			job.job.Carried = len(job.carried)
		}
		for _, layer := range job.job.Layers {
			file, present := byPath["islets/images/"+layer+"/reference.qcow2"]
			if !present {
				return nil, nil, transferfiles.ErrInvalid
			}
			job.layers = append(job.layers, file)
			inputBytes += uint64(file.StoredSize())
		}
		largestInput = max(largestInput, inputBytes)
		jobs = append(jobs, job)
	}
	// Only the copies for one conversion coexist with all the outputs.
	// Filesystem metadata and the new images may need more allocations.
	workBytes := largestInput + outputs + (128 << 20)
	workBytes += workBytes / 16
	if workBytes > uint64(portable.MaxBytes) {
		return nil, nil, errors.New("Les disques sélectionnés demandent trop de place pour cet export.")
	}
	// Held until its files are all written in the workspace.
	ctx, hold, err := computerRoom.take(ctx, computerRoom.common(workBytes)...)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = hold.end(err) }()
	reply, err := t.vaults.call(ctx, &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_OPEN_EXPORT_WORK, Uid: uid, Person: person.Key, WorkBytes: workBytes,
	})
	if err != nil {
		return nil, nil, err
	}
	if reply.Outcome == vaultv1.Outcome_OUTCOME_NO_ROOM {
		return nil, nil, errors.New("Il manque de la place pour préparer les disques de cet export.")
	}
	if reply.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return nil, nil, errors.New("Impossible de préparer l’espace chiffré pour cet export.")
	}
	converted := map[string]string{}
	for _, input := range jobs {
		dir := filepath.Join(workspace, input.id)
		if err := os.Mkdir(dir, 0750); err != nil {
			return nil, nil, err
		}
		if err := os.Chmod(dir, 0750|os.ModeSetgid); err != nil {
			return nil, nil, err
		}
		if err := copyExportLayer(ctx, read, input.disk, filepath.Join(dir, vault.ExportDiskInput)); err != nil {
			return nil, nil, err
		}
		for i, layer := range input.layers {
			if err := copyExportLayer(ctx, read, layer, filepath.Join(dir, vault.ExportLayerName(input.job.Layers[i]))); err != nil {
				return nil, nil, err
			}
		}
		copied := append([]string{vault.ExportDiskInput}, exportLayerNames(input.job.Layers)...)
		for _, image := range input.carried {
			reference := func(print string) (*os.File, error) { return isletimages.OpenReference(input.private, print) }
			name := vault.ExportLayerName(image.Print)
			if err := copyExportLayer(ctx, reference, image, filepath.Join(dir, name)); err != nil {
				return nil, nil, err
			}
			copied = append(copied, name)
		}
		raw, err := json.Marshal(input.job)
		if err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, vault.ExportDiskJob), raw, 0600); err != nil {
			return nil, nil, err
		}
		reply, err := t.vaults.call(ctx, &vaultv1.Request{
			Operation: vaultv1.Operation_OPERATION_CONVERT_EXPORT_DISK, Uid: uid, Person: person.Key, WorkIslet: input.id,
		})
		if err != nil {
			return nil, nil, err
		}
		if reply.Outcome == vaultv1.Outcome_OUTCOME_NO_ROOM {
			return nil, nil, errors.New("Il manque de la place pour convertir le disque. Libérez de la place, puis relancez l’export.")
		}
		if reply.Outcome != vaultv1.Outcome_OUTCOME_DONE {
			return nil, nil, errors.New("Le disque n’a pas pu être préparé sans ses points de restauration. Vérifiez la place disponible sur cet ordinateur.")
		}
		converted[input.id+"/"+vault.ExportDiskOutput] = input.disk.Path
		for _, name := range copied {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return nil, nil, err
			}
		}
	}
	work, err := transferfiles.Open(workspace, os.Geteuid())
	if err != nil {
		return nil, nil, err
	}
	descriptions, err := work.Scan(ctx, func(path string, dir bool) bool { return dir || converted[path] != "" })
	if err != nil {
		work.Close()
		return nil, nil, err
	}
	result := make(map[string]transferfiles.File, len(descriptions))
	for _, file := range descriptions {
		if err := checkExportDisk(work, file.Path); err != nil {
			work.Close()
			return nil, nil, err
		}
		result[converted[file.Path]] = file
	}
	if len(result) != len(jobs) {
		work.Close()
		return nil, nil, transferfiles.ErrInvalid
	}
	return work, result, nil
}

func exportLayerNames(layers []string) []string {
	names := make([]string, 0, len(layers))
	for _, layer := range layers {
		names = append(names, vault.ExportLayerName(layer))
	}
	return names
}

// carriedImage describes the image print of the person, of the size its
// manifest gives: its copy is checked against its print (copyExportLayer).
func carriedImage(images, print string) (transferfiles.File, error) {
	raw, err := isletimages.ReadMetadata(images, print, "manifest.json", 64<<10)
	if err != nil {
		return transferfiles.File{}, err
	}
	m, err := isletfile.ParseManifest(raw)
	if err != nil || m.Disk.SHA256 != print || m.Disk.Size <= 0 {
		return transferfiles.File{}, transferfiles.ErrInvalid
	}
	return transferfiles.File{Path: print, Size: m.Disk.Size, Print: print}, nil
}

// copyExportLayer retains sparse extents and checks the exact bytes already
// described by the export scan before QEMU can see the copy.
func copyExportLayer(ctx context.Context, read func(string) (*os.File, error), file transferfiles.File, path string) error {
	input, err := read(file.Path)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer output.Close()
	if err := output.Chmod(0660); err != nil {
		return err
	}
	h := sha256.New()
	writer := portable.NewWriter(output, file)
	n, err := io.Copy(io.MultiWriter(h, writer), contextReader{ctx: ctx, r: file.Reader(input)})
	if err != nil {
		return err
	}
	if n != file.StoredSize() || hex.EncodeToString(h.Sum(nil)) != file.Print {
		return transferfiles.ErrInvalid
	}
	return writer.Finish()
}
