package desktop

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/spacemove"
)

// RemoveSecret runs only after both the current access and the disclosure
// warning were confirmed. All copying is done as the session account.
func (p *API) RemoveSecret(verified string) error {
	a := p.app
	if a.Agent == nil {
		return errNoAgent
	}
	engine, ok := a.Environments.Engine.(*environments.Libvirt)
	if !ok {
		return errors.New("Le retrait du code de déverrouillage n’est pas disponible ici.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	defer cancel()
	// Through the door on the space of the person: refused while the
	// computer is locked; the copy, which leaves the space as it was, stops
	// at the lock, what follows it is waited for.
	copying, leave, err := personal.Enter(ctx)
	if err != nil {
		return err
	}
	defer leave()
	ticket, err := a.Agent.PrepareVaultRemoval(ctx, verified)
	if err != nil {
		return err
	}
	defer a.Agent.CancelVaultChange(context.WithoutCancel(ctx), ticket)
	ids, _, err := engine.Using(ctx, personal.VaultSpace())
	if err != nil {
		return err
	}
	var copyOut func(int) error
	copyOut = func(index int) error {
		if index < len(ids) {
			return a.Environments.StopThenChange(ctx, ids[index], environments.OperationCopying, func() error { return copyOut(index + 1) })
		}
		stage, err := os.MkdirTemp(filepath.Dir(personal.ClearSpace()), ".without-code-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if err := spacemove.CopyOut(copying, personal.VaultSpace(), stage, personal.ClearSpace(), func(done, total int64) {
			a.emit("vault-removal-progress", map[string]int64{"done": done, "total": total})
		}); err != nil {
			return err
		}
		// From this point, restart even if the commit response is lost. Startup
		// either uses the complete clear copy, or moves it back into the source.
		backup, publishErr := spacemove.PublishOut(stage, personal.ClearSpace())
		if backup == "" {
			return publishErr
		}
		defer func() { a.restarting.Store(true); go a.Quit() }()
		if publishErr != nil {
			return publishErr
		}
		a.emit("vault-removal-progress", map[string]int64{"done": 0, "total": 0})
		if err := a.Agent.RemoveVault(ctx, ticket); err != nil {
			log.Printf("remove vault: %v; restarting to reconcile the complete copy", err)
			return err
		}
		if err := personal.SaveChoice(personal.Choice{Welcomed: true, Declined: true}); err != nil {
			return err
		}
		a.readDocumentsAgain(ctx)
		return nil
	}
	return copyOut(0)
}
