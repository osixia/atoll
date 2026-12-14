package desktop

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/ui/internal/environments"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

type desktopTransfer struct {
	mu      sync.Mutex
	id      string
	cancel  context.CancelFunc
	sending bool
}

func (t *desktopTransfer) begin() (context.Context, string, func(), error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.id != "" {
		return nil, "", nil, errors.New("Un transfert est déjà en cours.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	t.id, t.cancel = rand.Text(), cancel
	return ctx, t.id, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		cancel()
		t.id, t.cancel, t.sending = "", nil, false
	}, nil
}

func (t *desktopTransfer) send(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	t.sending = true
	return nil
}

func (p *API) CancelPolicyTransfer() error {
	t := &p.app.policyTransfer
	t.mu.Lock()
	id, sending := t.id, t.sending
	if id != "" && !sending {
		t.cancel()
	}
	t.mu.Unlock()
	if id == "" {
		return errors.New("Ce transfert n’est plus en cours.")
	}
	if !sending {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return p.app.Agent.CancelPolicyTransfer(ctx, id)
}

// The settings of this computer, its policy, carried on a key to another
// (ARCHITECTURE.md 8): osixia-atoll-agent writes and reads the key itself, through
// the USB VM, seals with a generated export code or a chosen password of
// the file, and checks every file; the interface chooses the key or the
// file, in the administrator mode, which osixia-atoll-agent checks.

// ExportPolicy writes the settings of this computer on the key device (its
// identifier in the list of the devices), sealed by password, or in clear
// when it is empty and unprotected, the person told of the danger; it gives
// the folder written.
func (p *API) ExportPolicy(device, password string, unprotected bool, selection *agentv1.TransferSelection, administratorCode string, closeIslets bool) (agentclient.PolicyExport, error) {
	if p.app.Agent == nil {
		return agentclient.PolicyExport{}, errors.New("Le service Osixia Atoll ne répond pas.")
	}
	busID, ok := keyBusID(device)
	if !ok || busID == "" {
		return agentclient.PolicyExport{}, errors.New("Choisissez une clé USB.")
	}
	// File and disk streams share one bounded operation deadline.
	ctx, transferID, finish, err := p.app.policyTransfer.begin()
	if err != nil {
		return agentclient.PolicyExport{}, err
	}
	defer finish()
	return p.preparePersonTransfer(ctx, transferID, selection, closeIslets, func() (agentclient.PolicyExport, error) {
		return p.app.Agent.ExportPolicy(ctx, busID, password, unprotected, selection, administratorCode, transferID)
	})
}

// DuplicatePerson prepares the same selected model locally, without a USB key.
func (p *API) DuplicatePerson(source string, selection *agentv1.TransferSelection, administratorCode string, closeIslets bool) (agentclient.PolicyImport, error) {
	if p.app.Agent == nil {
		return agentclient.PolicyImport{}, errNoAgent
	}
	ctx, id, finish, err := p.app.policyTransfer.begin()
	if err != nil {
		return agentclient.PolicyImport{}, err
	}
	defer finish()
	var result agentclient.PolicyImport
	_, err = p.preparePersonTransfer(ctx, id, selection, closeIslets, func() (agentclient.PolicyExport, error) {
		var failure error
		result, failure = p.app.Agent.DuplicatePerson(ctx, source, selection, administratorCode, id)
		return agentclient.PolicyExport{}, failure
	})
	if err == nil {
		p.app.readDocumentsAgain(ctx)
		p.app.publishAll()
	}
	return result, err
}

// Hold the selected live islets closed and prepare their snapshot-free disks
// for both export and duplication, including cancellation and cleanup.
func (p *API) preparePersonTransfer(ctx context.Context, transferID string, selection *agentv1.TransferSelection, closeIslets bool, send func() (agentclient.PolicyExport, error)) (agentclient.PolicyExport, error) {
	var ids []string
	if selection != nil && !selection.BaseState {
		for _, person := range selection.People {
			for _, local := range p.app.Agent.Persons() {
				if local.Open && person.Key == local.ID {
					ids = append(ids, person.Islets...)
				}
			}
		}
	}
	var result agentclient.PolicyExport
	var export func(int) error
	export = func(index int) error {
		if index == len(ids) {
			p.app.tellRunning()
			if err := p.app.policyTransfer.send(ctx); err != nil {
				return err
			}
			var err error
			result, err = send()
			return err
		}
		id := ids[index]
		e, ok := environments.Find(id)
		if !ok {
			return errors.New("Un îlot à exporter n’est plus disponible.")
		}
		if !closeIslets {
			return errors.New("Confirmez la fermeture des îlots avant de copier leur état actuel.")
		}
		return p.app.Environments.StopThenChange(ctx, id, environments.OperationCopying, func() error {
			// The account of the islet puts its firmware beside the disk.
			if _, ok := p.app.Environments.Engine.(*environments.Libvirt); ok && e.Imported && p.app.Islets != nil {
				clean, err := p.app.Islets.PrepareExportDisk(ctx, id, transferID)
				if err != nil {
					log.Printf("export disk %s: %v", id, err)
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
						return errors.New("Il manque de la place pour préparer le disque. Libérez de la place, puis relancez l’export.")
					}
					return errors.New("Le disque de cet îlot n’a pas pu être préparé pour l’export.")
				}
				defer clean()
			}
			return export(index + 1)
		})
	}
	ids = slices.Compact(ids)
	err := export(0)
	if errors.Is(err, context.Canceled) {
		err = errors.New("Transfert annulé.")
	}
	return result, err
}

// ImportPolicy replaces the settings of this computer with the export
// file, opened with password; without the one it needs, it tells which.
func (p *API) ImportPolicy(file agentclient.USBFile, password string, selection *agentv1.TransferSelection) (agentclient.PolicyImport, error) {
	if p.app.Agent == nil {
		return agentclient.PolicyImport{}, errors.New("Le service Osixia Atoll ne répond pas.")
	}
	ctx := context.Background()
	transferID := ""
	if selection.GetApply() {
		var finish func()
		var err error
		ctx, transferID, finish, err = p.app.policyTransfer.begin()
		if err != nil {
			return agentclient.PolicyImport{}, err
		}
		defer finish()
		if err := p.app.policyTransfer.send(ctx); err != nil {
			return agentclient.PolicyImport{}, errors.New("Transfert annulé.")
		}
	}
	result, err := p.app.Agent.ImportPolicy(ctx, file, password, selection, transferID)
	if err == nil && selection != nil && selection.Apply && !result.NeedsPassword {
		p.app.readDocumentsAgain(ctx)
		p.app.publishAll()
	}
	return result, err
}

func (p *API) ReadPendingImportRepairs(code string) ([]*agentv1.TransferPerson, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return p.app.Agent.ReadPendingImportRepairs(ctx, code)
}

func (p *API) RepairPendingImport(id, code, originalActivation string) (agentclient.TransferActivation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	activation, err := p.app.Agent.RepairPendingImport(ctx, id, code, originalActivation)
	if err == nil {
		p.app.publishAll()
	}
	return activation, err
}

// TransferSettings are read from the destination, never from an archive.
type TransferSettings struct {
	ExportAllowed    bool   `json:"exportAllowed"`
	ExportImposed    bool   `json:"exportImposed"`
	ImportAllowed    bool   `json:"importAllowed"`
	ImportImposed    bool   `json:"importImposed"`
	InventoryNumber  string `json:"inventoryNumber"`
	InventoryImposed bool   `json:"inventoryImposed"`
}

func (a *App) transferSettings() TransferSettings {
	c := a.computer()
	s := TransferSettings{ExportAllowed: c.ExportAllowed(), ExportImposed: policy.Imposed(c.Export, c.Imposed),
		ImportAllowed: c.ImportAllowed(), ImportImposed: policy.Imposed(c.Import, c.Imposed), InventoryImposed: policy.Imposed(c.InventoryNumber, c.Imposed)}
	if c.InventoryNumber != nil {
		s.InventoryNumber = c.InventoryNumber.Value
	}
	return s
}

// SetTransferRule allows or forbids the export ("export") or the import
// ("import") on this computer, in the administrator mode; osixia-atoll-agent decides.
func (p *API) SetTransferRule(rule string, allowed bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		var setting **policy.Setting[bool]
		switch rule {
		case "export":
			setting = &c.Export
		case "import":
			setting = &c.Import
		default:
			return errors.New("Règle inconnue.")
		}
		if policy.Imposed(*setting, c.Imposed) {
			return errors.New("Ce choix est fixé par l’administrateur.")
		}
		*setting = &policy.Setting[bool]{Value: allowed}
		return nil
	})
}
func (p *API) SetInventoryNumber(number string) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		if policy.Imposed(c.InventoryNumber, c.Imposed) {
			return errors.New("Ce numéro est fixé par l’administrateur.")
		}
		if number == "" {
			c.InventoryNumber = nil
		} else {
			c.InventoryNumber = &policy.Setting[string]{Value: number}
		}
		return c.Validate()
	})
}

func (p *API) ReadExportOptions(administratorCode string, people []string) (*agentv1.TransferSelection, error) {
	if p.app.Agent == nil {
		return nil, errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return p.app.Agent.ReadExportOptions(ctx, administratorCode, people)
}
