package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/portableimport"
	"github.com/osixia/atoll/ui/internal/preferences"
)

func portableWaiting() bool {
	_, err := os.Lstat(filepath.Join(personal.VaultSpace(), portable.PackageName))
	return err == nil
}

// Restoration finishes behind the first-start progress screen, before the
// desktop reads preferences or can start a copied guest session.
//
// It passes by the door on the space of the person, waited for by the lock.
func restorePortableSpace(ctx context.Context, omitted *bool, beforeCommit func() error) error {
	leave, err := personal.Use()
	if err != nil {
		return err
	}
	defer leave()
	p, err := portableimport.Open(personal.VaultSpace())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer p.Close()
	response, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
	if failure != "" {
		return errors.New(failure)
	}
	rules, err := policy.ParseShown(response.Policy)
	if err != nil {
		return err
	}
	organization, err := policy.ParseOrganization(response.Organization)
	if err != nil {
		return err
	}
	keys := catalogs.PreinstalledKeys()
	if response.Catalogs != nil {
		keys = nil
		for _, catalog := range response.Catalogs {
			if len(catalog.Key) == ed25519.PublicKeySize {
				keys = append(keys, isletfile.Key{Publisher: catalog.Publisher, Public: ed25519.PublicKey(catalog.Key)})
			}
		}
	}
	keys = isletfile.Trusted(keys, organization.RevokedKeys)
	client := &agentclient.Client{}
	store := &islets.Store{Dir: filepath.Join(personal.VaultSpace(), "islets"), ImagesDir: agentipc.Images,
		Keys: func() []isletfile.Key { return keys }, Machines: &environments.Libvirt{}, Reserve: client.AddIslet, Release: client.RemoveIslet,
		Restore: client.RestoreIslet}
	if err := store.Load(ctx); err != nil {
		return err
	}
	mapping, err := store.RestorePortable(ctx, p, rules)
	if err != nil {
		return err
	}
	if err := p.RestoreFiles(ctx); err != nil {
		return err
	}
	if err := p.RestorePreferences(ctx, func(raw []byte) ([]byte, error) {
		data, skipped, err := preferences.Portable(raw, mapping)
		*omitted = skipped
		return data, err
	}); err != nil {
		return err
	}
	if err := beforeCommit(); err != nil {
		return err
	}
	if _, failure := agentCall(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_COMPLETE_PERSON_IMPORT}); failure != "" {
		return errors.New(failure)
	}
	// Only a completed handoff is removed. On any earlier error all incoming
	// files stay in this vault and the progress screen offers a retry.
	completed := filepath.Join(personal.VaultSpace(), ".transfer-complete-"+p.Metadata.PackageID)
	if err := os.Rename(filepath.Join(personal.VaultSpace(), portable.PackageName), completed); err != nil {
		return err
	}
	directory, err := os.Open(personal.VaultSpace())
	if err != nil {
		return err
	}
	err = directory.Sync()
	directory.Close()
	if err != nil {
		return err
	}
	return os.RemoveAll(completed)
}
