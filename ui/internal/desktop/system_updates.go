package desktop

import (
	"context"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/hostsettings"
	"github.com/osixia/atoll/ui/internal/personal"
)

type SystemUpdate struct {
	agentclient.SystemProgress
	agentclient.SystemRestart
	Prepared       string `json:"prepared,omitempty"`
	Failed         string `json:"failed,omitempty"`
	CheckedAt      int64  `json:"checkedAt"`
	Checking       bool   `json:"checking,omitempty"`
	Downloading    bool   `json:"downloading,omitempty"`
	Writing        bool   `json:"writing,omitempty"`
	USB            bool   `json:"usb,omitempty"`
	Version        string `json:"version,omitempty"`
	Ready          bool   `json:"ready,omitempty"`
	Error          string `json:"error,omitempty"`
	PrepareAllowed bool   `json:"prepareAllowed"`
	// Previous is the version to go back to, Returning the one the next
	// start goes back to, Left the one a return left; ReturnFailed tells
	// that Failed is a return.
	Previous      string `json:"previous,omitempty"`
	Returning     string `json:"returning,omitempty"`
	Left          string `json:"left,omitempty"`
	ReturnFailed  bool   `json:"returnFailed,omitempty"`
	ReturnAllowed bool   `json:"returnAllowed"`
	// Source is the server the organisation chose for them, empty for the
	// one of the installed system.
	Source string `json:"source,omitempty"`
}

var errNoSystem = errors.New("Les mises à jour d’Osixia Atoll ne sont pas disponibles ici.")
var errSystemBusy = errors.New("Une mise à jour est déjà en cours.")

func (a *App) systemUpdateShown() *SystemUpdate {
	if !a.onISO() {
		return nil
	}
	u := &a.isletUpdates
	u.mu.Lock()
	out, plan := u.system, u.shown.Plan
	u.mu.Unlock()
	if (out.Downloading || out.Writing) && a.Agent != nil {
		out.SystemProgress = a.Agent.SystemProgress()
	}
	out.Prepared, out.Failed = plan.SystemPrepared, plan.SystemFailed
	out.Previous, out.Returning, out.Left = plan.SystemPrevious, plan.SystemReturn, plan.SystemLeft
	out.ReturnFailed, out.ReturnAllowed = plan.SystemReturnFailed, a.computer().ReturnAllowed()
	out.Version = plan.SystemOffer
	if out.Version == "" && plan.SystemPrepared != "" {
		out.Ready = true
		out.Version = plan.SystemPrepared
	}
	if a.Agent != nil {
		out.SystemRestart = a.Agent.SystemRestart()
	}
	out.PrepareAllowed = a.policy().SystemKeyAllowed()
	out.Source = a.computer().SystemSource().Host()
	return &out
}

func (a *App) systemOperation(check, write, usb bool, action func() error) error {
	if !a.onISO() {
		return errNoSystem
	}
	u := &a.isletUpdates
	u.mu.Lock()
	if u.system.Checking || u.system.Writing || u.system.Downloading {
		u.mu.Unlock()
		return errSystemBusy
	}
	u.system.Checking, u.system.Writing, u.system.Downloading, u.system.USB = check, write, !check && !write, usb
	if !write {
		u.system.Error = ""
	}
	u.mu.Unlock()
	a.publishUpdates()
	err := action()
	u.mu.Lock()
	u.system.Checking, u.system.Writing, u.system.Downloading, u.system.USB = false, false, false, false
	if !write && !usb {
		if err != nil {
			u.system.Error = err.Error()
		} else if check {
			u.system.CheckedAt = time.Now().UnixMilli()
		}
	}
	u.mu.Unlock()
	a.publishUpdates()
	return err
}

func (a *App) checkSystem(ctx context.Context) bool {
	return a.systemOperation(true, false, false, func() error {
		_, err := a.Agent.CheckSystemUpdate(ctx)
		return systemMessage(err, "Impossible de rechercher les mises à jour d’Osixia Atoll.")
	}) == nil
}

func systemMessage(err error, fallback string) error {
	var reply *agentipc.Error
	if err == nil || errors.As(err, &reply) {
		return err
	}
	return errors.New(fallback)
}

func (a *App) prepareOnlineSystem(ctx context.Context, version string) error {
	return a.systemOperation(false, false, false, func() error {
		if a.Settings != nil {
			switch a.Settings.Snapshot().Internet {
			case "limited", "portal", "none", "ipv6Only":
				return errors.New("La mise à jour attend une connexion Internet disponible.")
			}
		}
		_, err := a.Agent.PrepareSystemUpdate(ctx, nil, version)
		if err == nil {
			a.readIsletPlan(ctx)
		}
		return systemMessage(err, "Impossible de préparer la mise à jour d’Osixia Atoll.")
	})
}

func (a *App) withUpdateKey(write bool, action func(context.Context) error) error {
	return a.systemOperation(false, write, true, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
		defer cancel()
		ctx, leave, err := personal.Enter(ctx)
		if err != nil {
			return err
		}
		defer leave()
		if host, ok := a.Settings.(*hostsettings.Host); ok {
			host.HoldStorage(agentipc.TransferRequestTime)
			defer host.HoldStorage(holdStorage)
		}
		return action(ctx)
	})
}

func (p *API) PrepareSystemUpdateKey(device string) error {
	a := p.app
	if !a.policy().SystemKeyAllowed() {
		return errImposed
	}
	bus, ok := keyBusID(device)
	if !ok || !strings.HasPrefix(device, "usbvm-") {
		return errors.New("Choisissez une clé USB disponible.")
	}
	return a.withUpdateKey(true, func(ctx context.Context) error {
		_, err := a.Agent.WriteSystemUpdateKey(ctx, bus)
		return systemMessage(err, "Impossible de préparer la clé de mise à jour.")
	})
}

func (p *API) UseSystemUpdateKey(f USBFile) error {
	a := p.app
	return a.withUpdateKey(false, func(ctx context.Context) error {
		file := agentclient.USBFile{BusID: f.BusID, Path: f.Path, Size: f.Size}
		version, err := a.Agent.CheckUSBSystemUpdate(ctx, file)
		if err != nil {
			return systemMessage(err, "Impossible de vérifier cette mise à jour.")
		}
		_, err = a.Agent.PrepareSystemUpdate(ctx, &file, version)
		if err != nil {
			return systemMessage(err, "Impossible de préparer la mise à jour depuis la clé.")
		}
		a.readIsletPlan(ctx)
		return nil
	})
}

// UseKeyCatalog retains a source only after verification with already trusted keys.
func (p *API) UseKeyCatalog(f USBFile) error {
	a := p.app
	if a.Agent == nil || a.Catalogs == nil || a.Islets == nil || f.BusID == "" || f.BusID == installmedia.KeptCatalogsBus || path.Base(f.Path) != catalog.File || path.Clean(f.Path) != f.Path || path.IsAbs(f.Path) || strings.HasPrefix(f.Path, "../") || path.Dir(f.Path) == "." {
		return errors.New("Choisissez un catalogue sur la clé.")
	}
	parent, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	defer cancel()
	ctx, leave, err := personal.Enter(parent)
	if err != nil {
		return err
	}
	defer leave()
	dir := &catalogs.KeyDir{BusID: f.BusID, Dir: path.Dir(f.Path)}
	read, stop := context.WithTimeout(ctx, readCatalogWithin)
	_, err = a.Catalogs.ReadForUpdate(read, catalogs.Source{Key: dir, Keys: a.trustedKeys()})
	stop()
	if err != nil {
		return err
	}
	a.keyCatalog.Store(dir)
	// Do not return a borrowed key until the offline scan and any
	// immediately permitted copies have finished.
	if a.lookForIsletUpdates(ctx, keySearch) == isletUpdatesRetry {
		return errors.New("La recherche ou la copie n’a pas pu se terminer. Fermez les îlots concernés et réessayez.")
	}
	return nil
}
