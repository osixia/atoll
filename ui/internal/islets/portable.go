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
		// osixia-atoll-agent gives it the disk and firmware of the import,
		// read and checked on the side of the vault: the interface does not
		// touch them (ARCHITECTURE.md 8.6).
		if slices.ContainsFunc(p.Metadata.Files, func(file portable.File) bool { return file.Path == "islets/"+sourceID+"/"+diskFile }) {
			if s.Restore == nil {
				return nil, ErrRefused
			}
			if err := s.Restore(ctx, made.ID); err != nil {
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
