package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/safedelete"
	"github.com/osixia/atoll/contracts/agentipc"
)

// carryReferences moves the references of the person from her space in
// clear to her vault, or, finish, removes the copy left in clear. The copy is
// long: it holds carrying, not mu, for the vault to keep answering, the
// unlock included, while it cannot close nor go (vaults.carrying).
func (v *vaults) carryReferences(ctx context.Context, finish bool) error {
	v.carrying.Lock()
	defer v.carrying.Unlock()
	v.mu.Lock()
	v.refresh(ctx)
	person := v.person()
	open := v.state != nil && v.state.Open && person != ""
	v.mu.Unlock()
	if !open {
		return errVaultLocked
	}
	clear := filepath.Join(agentipc.People, strconv.Itoa(int(v.uid)), person)
	if !finish {
		if v.carryIslets != nil {
			if err := v.carryIslets(ctx, person, "to-vault"); err != nil {
				return err
			}
		}
		return isletimages.Carry(ctx, clear, filepath.Join(agentipc.Spaces, person), int(v.uid), agentipc.Images)
	}
	if v.carryIslets != nil {
		if err := v.carryIslets(ctx, person, "finish"); err != nil {
			return err
		}
	}
	if err := safedelete.Remove(ctx, filepath.Join(clear, "islets"), "references"); err != nil {
		return err
	}
	// The settings of osixia-atoll-agent left in clear, and the directories of
	// its islets emptied above (ARCHITECTURE.md 2.1).
	if vault, err := personaldir.OpenReadOnly(filepath.Join(agentipc.Spaces, person), int(v.uid)); err == nil {
		err = personaldir.Retire(clear, int(v.uid), vault)
		vault.Close()
		if err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(clear, "islets")); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Other files may still be waiting for the session's next move.
		if entries, e := os.ReadDir(filepath.Join(clear, "islets")); e == nil && len(entries) > 0 {
			return nil
		}
		return err
	}
	return nil
}
