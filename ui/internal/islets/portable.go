package islets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/ui/internal/portableimport"
	"golang.org/x/sys/unix"
)

// RestorePortable builds new local VM identities from the destination
// policy's exact signed images, never from an incoming VM definition.
// The caller keeps the workspace unavailable until this succeeds.
func (s *Store) RestorePortable(ctx context.Context, p *portableimport.Package, rules policy.Policy) (map[string]string, error) {
	mapping := map[string]string{}
	keys := make([]string, 0, len(p.Metadata.SourceIslets))
	for key := range p.Metadata.SourceIslets {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		sourceID := p.Metadata.SourceIslets[key]
		rule, ok := rules.Islets[key]
		if !ok || rule.InitialImage == "" {
			return nil, ErrRefused
		}
		publisher, name, ok := strings.Cut(rule.Image, "/")
		if !ok && rule.Image != "" {
			return nil, ErrRefused
		}
		var made Record
		for _, r := range s.List() {
			if r.Instance == key {
				made = r
				break
			}
		}
		if made.ID == "" {
			rule := rules.IsletOf(policy.Named{Key: key, Image: rule.Image})
			as := As{Instance: key, Name: rule.FirstName()}
			if rule.Name == nil || !rule.Name.Imposed {
				name, err := portableIsletName(p, sourceID)
				if err != nil {
					return nil, err
				}
				if name != "" {
					as.Name = name
				}
			}
			var err error
			made, err = s.InstanceOfHash(ctx, rule.InitialImage, publisher, name, as)
			if err != nil {
				return nil, err
			}
		}
		if made.Image != rule.InitialImage {
			return nil, ErrRefused
		}
		mapping[sourceID] = made.ID
		marker := filepath.Join(s.Dir, made.ID, ".portable-"+p.Metadata.PackageID)
		if _, err := os.Lstat(marker); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		var disk *portable.File
		prefix := "islets/" + sourceID + "/"
		for _, file := range p.Metadata.Files {
			if file.Path == prefix+diskFile {
				copy := file
				disk = &copy
				break
			}
		}
		if disk != nil {
			if err := s.restorePortableDisk(ctx, p, key, made, *disk); err != nil {
				return nil, err
			}
		}
		if err := os.WriteFile(marker, []byte("1\n"), 0600); err != nil {
			return nil, err
		}
		f, err := os.Open(marker)
		if err != nil {
			return nil, err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return nil, err
		}
		dir, err := os.Open(filepath.Dir(marker))
		if err != nil {
			return nil, err
		}
		err = dir.Sync()
		dir.Close()
		if err != nil {
			return nil, err
		}
	}
	return mapping, nil
}

// portableIsletName reads only the display name from the old record. The
// destination still takes its identity and configuration from its signed image.
func portableIsletName(p *portableimport.Package, id string) (string, error) {
	const maxRecordSize = 32 << 10
	for _, file := range p.Metadata.Files {
		if file.Path != "islets/"+id+"/"+recordFile {
			continue
		}
		if file.Size > maxRecordSize || file.Sparse {
			return "", portable.ErrInvalid
		}
		input, err := p.Read(file)
		if err != nil {
			return "", err
		}
		defer input.Close()
		raw, err := io.ReadAll(io.LimitReader(input, file.Size+1))
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(raw)
		if int64(len(raw)) != file.Size || hex.EncodeToString(sum[:]) != file.Print {
			return "", portable.ErrInvalid
		}
		var record struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &record); err != nil {
			return "", portable.ErrInvalid
		}
		if ValidName(record.Name) {
			return record.Name, nil
		}
		return "", nil
	}
	return "", nil
}

func (s *Store) restorePortableDisk(ctx context.Context, p *portableimport.Package, key string, made Record, disk portable.File) (err error) {
	defer func() {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			err = errors.New("Il manque de la place pour préparer le disque. Libérez de la place, puis reprenez l’import.")
		}
	}()
	layers := p.Metadata.SourceLayers[key]
	files := make([]portable.File, len(layers))
	needed := disk.StoredSize()
	for i, layer := range layers {
		name := "islets/images/" + layer + "/" + referenceFile
		index := slices.IndexFunc(p.Metadata.Files, func(file portable.File) bool { return file.Path == name })
		if index < 0 {
			return ErrRefused
		}
		files[i] = p.Metadata.Files[index]
		needed += files[i].StoredSize()
	}
	if err := checkPortableWorkspace(s.Dir, needed); err != nil {
		return err
	}
	work, err := os.MkdirTemp(s.Dir, ".portable-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	parent := s.Paths(made.ID).Reference
	parents := []string{parent}
	if made.Parent != "" {
		chain, err := s.chain(made.Parent)
		if err != nil {
			return err
		}
		for _, print := range append([]string{made.Parent}, chain...) {
			parents = append(parents, s.ParentPath(print))
		}
	}
	for i := len(layers) - 1; i >= 0; i-- {
		target := filepath.Join(work, layers[i]+".qcow2")
		if err := p.Copy(ctx, files[i], target); err != nil {
			return err
		}
		if _, err := rebasePortable(ctx, target, parent, made.Capacity); err != nil {
			return err
		}
		parent = target
		parents = append(parents, target)
	}
	source := filepath.Join(work, "source.qcow2")
	if err := p.Copy(ctx, disk, source); err != nil {
		return err
	}
	capacity, err := rebasePortable(ctx, source, parent, made.Capacity)
	if err != nil {
		return err
	}
	output := filepath.Join(work, "current.qcow2")
	if err := convertPortable(ctx, source, output, s.Paths(made.ID).Reference, parents, capacity); err != nil {
		return err
	}
	// Conversion has closed its inputs and verified that the output only
	// refers to the local reference. Release the copies before restoring firmware.
	if err := os.Remove(source); err != nil {
		return err
	}
	for _, layer := range layers {
		if err := os.Remove(filepath.Join(work, layer+".qcow2")); err != nil {
			return err
		}
	}
	prefix := "islets/" + p.Metadata.SourceIslets[key] + "/"
	tpmFiles := 0
	for _, file := range p.Metadata.Files {
		if !strings.HasPrefix(file.Path, prefix) {
			continue
		}
		relative := strings.TrimPrefix(file.Path, prefix)
		if relative != "uefi-vars.fd" && !strings.HasPrefix(relative, "tpm/") {
			continue
		}
		if strings.HasPrefix(relative, "tpm/") {
			tpmFiles++
			if tpmFiles > 16 {
				return ErrRefused
			}
		}
		if file.Size > 64<<20 {
			return ErrRefused
		}
		temporary := filepath.Join(work, "firmware", relative)
		if err := os.MkdirAll(filepath.Dir(temporary), 0700); err != nil {
			return err
		}
		if err := p.Copy(ctx, file, temporary); err != nil {
			return err
		}
	}
	// Its account takes the disk and the firmware left here, set over its
	// own reference (ARCHITECTURE.md 11.1).
	if s.Restore == nil {
		return ErrRefused
	}
	return s.Restore(ctx, made.ID, filepath.Base(work))
}

// checkPortableWorkspace accounts for bytes copied before conversion.
// Sparse holes need no space, and the new disk adds to the eventual peak.
func checkPortableWorkspace(dir string, needed int64) error {
	var space unix.Statfs_t
	if err := unix.Statfs(dir, &space); err != nil {
		return err
	}
	block := int64(space.Frsize)
	if block <= 0 {
		block = int64(space.Bsize)
	}
	if block <= 0 {
		return ErrRefused
	}
	if needed > 0 && uint64((needed-1)/block+1) > space.Bavail {
		return unix.ENOSPC
	}
	return nil
}
