package desktop

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/creation"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/settings"
)

const (
	// isletPart is what a read of a file on a key asks at once, what the agent
	// accepts at most.
	isletPart = 128 << 10
	// isletPartWithin bounds a read of a part: a key taken out ends the import.
	isletPartWithin  = 30 * time.Second
	removeWithin     = 2 * time.Minute
	loadIsletsWithin = 20 * time.Second
)

// IsletFile is an islet file the person can choose: on a key, through the USB
// system VM and the agent, or on this computer (Local), in the folder where
// files wait to be added. It names its source; nothing else of it is trusted.
type IsletFile struct {
	Local  bool   `json:"local"`
	BusID  string `json:"busId"`
	Path   string `json:"path"`
	Size   uint64 `json:"size"`
	Name   string `json:"name"`
	Device string `json:"device"`
	// ParentOnly keeps the islet for one over it, adding none: the tool
	// of creation sends it so (ARCHITECTURE.md 12.9).
	ParentOnly bool `json:"-"`
}

// IsletFiles is what a search found. Available is false where no islet can be
// added, without libvirt.
type IsletFiles struct {
	Available  bool        `json:"available"`
	Files      []IsletFile `json:"files"`
	Unreadable []string    `json:"unreadable"`
}

// IsletPreview is the description of an islet file, for the person to decide.
type IsletPreview struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Version     string `json:"version"`
	System      string `json:"system"`
	Emulated    bool   `json:"emulated"`
	Verified    bool   `json:"verified"`
	Publisher   string `json:"publisher"`
	// PublisherName is the name of its catalog trusted, else its identifier.
	PublisherName string `json:"publisherName"`
	Size          int64  `json:"size"`
	Capacity      int64  `json:"capacity"`
	// Limits are what the person will not be able to do once it is added.
	isletfile.Limits
}

// isletImport is the import under way, to stop it.
type isletImport struct {
	sync.Mutex
	cancel context.CancelFunc
	// key tells that it reads a USB key, which a change of who holds the USB
	// cuts for good (ARCHITECTURE.md 11.6.5); a download goes on where it was.
	key bool
}

// loadIslets makes the islets of this computer known to the environments.
// Without libvirt, none can be added.
func (a *App) loadIslets(engine environments.Engine) {
	machines, ok := engine.(*environments.Libvirt)
	if !ok {
		return
	}
	a.libvirt = machines
	ctx, cancel := context.WithTimeout(context.Background(), loadIsletsWithin)
	defer cancel()
	// The files of Osixia and of the catalogs trusted are verified by their
	// keys, asked at each file. A revoked signature cannot be treated as
	// an unknown one, even when unverified files are allowed.
	a.Islets = &islets.Store{Dir: islets.DefaultDir(), ImagesDir: agentipc.Images, Machines: machines, Keys: a.trustedKeys, CommonKeys: a.commonCatalogKeys,
		Unverified:  func() bool { return a.policy().UnverifiedAccepted(a.organizationNow()) },
		RevokedKeys: func() []string { return a.organizationNow().RevokedKeys },
		// Its signing key revoked, an installed islet is no longer verified.
		Revoked:   a.revokedIslet,
		CleanName: func(name string) string { return settings.DisplayName(name, "Îlot") },
		NameTaken: func(name string) bool {
			return slices.ContainsFunc(environments.List(), func(e environments.Environment) bool { return strings.EqualFold(e.Name, name) })
		}}
	// With osixia-atoll-agent, it chooses the identifier and the link of an islet
	// added, without fixed slots (ARCHITECTURE.md 12.10).
	a.Catalogs = &catalogs.Catalogs{State: personal.Dir(), Tokens: personal.Space()}
	if a.Agent != nil {
		a.Catalogs.Hold, a.Islets.Hold = a.Agent.HoldRoom, a.Agent.HoldRoom
		a.Catalogs.ReadKey = func(ctx context.Context, busID, path string, offset uint64, length uint32) ([]byte, error) {
			return a.Agent.USBRead(ctx, agentclient.USBFile{BusID: busID, Path: path}, offset, length)
		}
		a.Islets.Reserve = a.Agent.AddIslet
		a.Islets.Release = a.Agent.RemoveIslet
		a.Islets.Freeze = a.Agent.FreezeIslet
		a.Islets.DiscardFrozen = a.Agent.DiscardFrozenImage
		a.Islets.SwitchVersion = a.Agent.SwitchIsletVersion
		a.Islets.RevertVersion = a.Agent.RevertIslet
		a.Islets.ExportStage = a.Agent.ExportIsletStage
		a.Islets.Restore = a.Agent.RestoreIslet
		a.Islets.CommitUpdate = a.Agent.CommitIsletUpdate
		a.Islets.Keep = a.Agent.KeepIsletImage
		a.Islets.KeepSource = a.Agent.KeepIsletImageFromCatalog
		a.Islets.ReserveSource = a.Agent.AddIsletFromCatalog
	}
	if err := a.Islets.Load(ctx); err != nil {
		log.Printf("islets: %v", err)
	}
	environments.SetImported(a.Islets.List())
	// Those erased while the interface was not there.
	a.isletsWithdrawn()
	// The islets the policy requires, once the policy is known too.
	a.installRequired()
}

// incomingDir is where files wait to be added on this computer.
func incomingDir() string {
	return creation.Incoming()
}

// IsletSources is where an islet can come from. Catalog names who proposes islets:
// Osixia, or the organisation that manages this computer.
type IsletSources struct {
	Catalog       string `json:"catalog"`
	Managed       bool   `json:"managed"`
	FilesDisabled bool   `json:"filesDisabled"`
}

var errIsletFilesDisabled = errors.New("La création d’un îlot est désactivée sur cet ordinateur : il n’accepte que les îlots vérifiés.")

// IsletSources says where an islet can come from.
func (p *API) IsletSources() IsletSources {
	// The name of the one catalog trusted, or of them all.
	name := "vos catalogues"
	// A publisher without a catalog has nothing to choose from.
	trusted := slices.DeleteFunc(p.app.trustedCatalogs(), func(t agentclient.TrustedCatalog) bool { return t.URL == "" })
	if len(trusted) == 1 {
		name = settings.DisplayName(trusted[0].Name, trusted[0].Publisher)
	} else if len(trusted) == 0 {
		name = "un catalogue"
	}
	org := p.app.organizationNow()
	sources := IsletSources{Catalog: name, Managed: !org.CatalogsAddable(), FilesDisabled: !p.app.policy().UnverifiedAccepted(org)}
	if sources.Managed {
		sources.Catalog = "vos catalogues"
		if len(org.PublicCatalogs) == 1 && len(trusted) <= 1 && (len(trusted) == 0 || !trusted[0].Given) {
			sources.Catalog = org.Name
		}
	}
	return sources
}

// IsletFiles lists the islet files on the keys no islet holds and on this
// computer.
func (p *API) IsletFiles() (IsletFiles, error) {
	if p.app.Islets == nil {
		return IsletFiles{Files: []IsletFile{}, Unreadable: []string{}}, nil
	}
	found := IsletFiles{Available: true, Files: []IsletFile{}, Unreadable: []string{}}
	entries, err := os.ReadDir(incomingDir())
	if err == nil {
		for _, entry := range entries {
			// Temporary exports for direct import are owned and removed by the
			// creator; never offer a half-written file in the manual chooser.
			if strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			info, err := entry.Info()
			if err == nil && info.Mode().IsRegular() && strings.HasSuffix(strings.ToLower(entry.Name()), isletfile.Extension) {
				found.Files = append(found.Files, IsletFile{Local: true, Path: entry.Name(), Name: settings.DisplayName(entry.Name(), "?"), Size: uint64(info.Size()), Device: "cet ordinateur"})
			}
		}
	}
	if p.app.Agent == nil {
		return found, nil
	}
	// A computer without USB system VM still shows the files it holds.
	keys, err := p.USBFiles("islet")
	if err != nil {
		log.Printf("islets: files of the keys: %v", err)
		return found, nil
	}
	for _, f := range keys.Files {
		found.Files = append(found.Files, IsletFile{BusID: f.BusID, Path: f.Path, Size: f.Size, Name: f.Name, Device: f.Device})
	}
	found.Unreadable = keys.Unreadable
	return found, nil
}

// open opens the source of an islet file.
func (p *API) openIslet(ctx context.Context, f IsletFile) (io.ReadCloser, error) {
	if f.Local {
		if f.Path != path.Base(f.Path) || f.Path == "." || f.Path == ".." || !strings.HasSuffix(strings.ToLower(f.Path), isletfile.Extension) {
			return nil, errors.New("Ce fichier ne peut pas être lu.")
		}
		file, err := os.OpenFile(filepath.Join(incomingDir(), f.Path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, errors.New("Ce fichier n’est plus disponible.")
		}
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, errors.New("Ce fichier ne peut pas être lu.")
		}
		return file, nil
	}
	if p.app.Agent == nil {
		return nil, errors.New("Ce fichier n’est plus disponible.")
	}
	return &usbIslet{ctx: ctx, agent: p.app.Agent, file: agentclient.USBFile{BusID: f.BusID, Path: f.Path}}, nil
}

// usbIslet reads a file on a key by parts.
type usbIslet struct {
	ctx    context.Context
	agent  *agentclient.Client
	file   agentclient.USBFile
	offset uint64
}

func (u *usbIslet) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(u.ctx, isletPartWithin)
	defer cancel()
	data, err := u.agent.USBRead(ctx, u.file, u.offset, uint32(min(len(b), isletPart)))
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, io.EOF
	}
	if len(data) > len(b) {
		return 0, errors.New("too many bytes")
	}
	u.offset += uint64(len(data))
	return copy(b, data), nil
}

func (u *usbIslet) Close() error { return nil }

// PreviewIslet reads the description of an islet file, without keeping
// anything of it.
func (p *API) PreviewIslet(f IsletFile) (IsletPreview, error) {
	if p.app.Islets == nil {
		return IsletPreview{}, errors.New("L’ajout d’un îlot n’est pas disponible ici.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), usbFilesWithin)
	defer cancel()
	src, err := p.openIslet(ctx, f)
	if err != nil {
		return IsletPreview{}, err
	}
	defer src.Close()
	m, verified, err := p.app.Islets.Preview(src)
	if err != nil {
		return IsletPreview{}, err
	}
	preview := IsletPreview{Name: settings.DisplayName(m.Name, "Îlot"), Description: settings.DisplayName(m.Description, ""), Version: m.Version,
		System: m.System, Emulated: m.Architecture != "amd64", Verified: verified, Size: m.Disk.Size, Capacity: m.Disk.Capacity, Limits: m.Wishes.Told()}
	if verified {
		preview.Publisher = m.Publisher.ID
		preview.PublisherName = p.app.publisherName(m.Publisher.ID)
	}
	return preview, nil
}

// AddIslet adds the islet of a file to the archipelago group (placeAdded) and
// returns its identifier; its progress goes out as the event
// "islets:progress". A stop leaves nothing.
func (p *API) AddIslet(f IsletFile, group string) (string, error) {
	id, err := p.addIslet(context.Background(), f, func(progress islets.Progress) { p.app.emit("islets:progress", progress) })
	if err == nil {
		p.app.placeAdded(id, group)
	}
	return id, err
}

// placeAdded puts the islet id, just added, in the archipelago group its
// addition was asked from. Empty, gone meanwhile or refused by the policy, the
// islet stays where it is, in the first one: its addition succeeded.
func (a *App) placeAdded(id, group string) {
	if id == "" || group == "" || a.environmentGroup(id) == group || !slices.Contains(a.knownGroups(), group) {
		return
	}
	if err := a.setEnvironmentGroup(id, group); err != nil {
		log.Printf("islets: place %s: %v", id, err)
	}
}

func (p *API) addIslet(parent context.Context, f IsletFile, report func(islets.Progress)) (_ string, err error) {
	defer func() { err = isletFailed("add", "Cet îlot n’a pas pu être ajouté. Réessayez.", err) }()
	if p.app.Islets == nil {
		return "", errors.New("L’ajout d’un îlot n’est pas disponible ici.")
	}
	ctx, release, err := p.app.holdImportFrom(parent, !f.Local && f.BusID != installmedia.KeptCatalogsBus)
	if err != nil {
		return "", err
	}
	defer release()
	src, err := p.openIslet(ctx, f)
	if err != nil {
		return "", err
	}
	// The file open at the end, reopened after what it is over.
	defer func() { src.Close() }()
	as := islets.As{ParentOnly: f.ParentOnly}
	r, err := p.app.Islets.ImportAs(ctx, src, nil, as, report)
	// What it is over missing, from the catalog beside it when there is
	// one: then the file again.
	var noParent islets.ErrNoParent
	if errors.As(err, &noParent) && f.Local {
		if parentErr := p.parentBeside(ctx, noParent.Parent); parentErr != nil {
			if errors.Is(parentErr, isletfile.ErrRevoked) {
				return "", parentErr
			}
			return "", err
		}
		src.Close()
		if src, err = p.openIslet(ctx, f); err != nil {
			return "", err
		}
		r, err = p.app.Islets.ImportAs(ctx, src, nil, as, report)
	}
	// Kept for the islets over it: no islet.
	if errors.Is(err, islets.ErrParentKept) {
		return "", nil
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return "", errors.New("L’ajout a été annulé.")
		}
		log.Printf("islets: add: %v", err)
		return "", err
	}
	p.app.isletAdded()
	return r.ID, nil
}

// holdImport makes ctx the import under way, which CancelAddIslet stops:
// one at a time.
//
// It passes by the door on the space of the person: refused while the
// computer is locked, cancelled at the lock as CancelAddIslet would, the lock
// waiting for its end.
func (a *App) holdImport(parent context.Context) (context.Context, func(), error) {
	inside, leave, err := personal.Enter(parent)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(inside)
	a.isletImport.Lock()
	defer a.isletImport.Unlock()
	if a.isletImport.cancel != nil {
		cancel()
		leave()
		return nil, nil, islets.ErrBusy
	}
	a.isletImport.cancel = cancel
	return ctx, func() {
		cancel()
		a.isletImport.Lock()
		a.isletImport.cancel = nil
		a.isletImport.Unlock()
		leave()
	}, nil
}

// holdImportFrom is holdImport, of an import that reads a USB key when key:
// the interface then knows it, from its start to its end.
func (a *App) holdImportFrom(parent context.Context, key bool) (context.Context, func(), error) {
	ctx, release, err := a.holdImport(parent)
	if err != nil || !key {
		return ctx, release, err
	}
	a.setKeyCopy(true)
	return ctx, func() {
		// Before the release: another import may start right after it.
		a.setKeyCopy(false)
		release()
	}, nil
}

func (a *App) setKeyCopy(on bool) {
	a.isletImport.Lock()
	a.isletImport.key = on
	a.isletImport.Unlock()
	a.emit("environments:changed", nil)
}

// keyCopy tells whether an islet is being copied from a USB key.
func (a *App) keyCopy() bool {
	a.isletImport.Lock()
	defer a.isletImport.Unlock()
	return a.isletImport.key
}

// onKey tells whether the catalog of src is on a USB key.
func onKey(src catalogs.Source) bool { return src.Key != nil && !src.Key.Computer() }

// isletAdded makes an islet added known everywhere.
func (a *App) isletAdded() {
	environments.SetImported(a.Islets.List())
	a.applyIsletAppearance()
	a.Environments.Refresh(context.Background())
	a.emit("environments:changed", nil)
	a.publishAll()
}

// isletFailed is why what could not be done with an islet: message for the
// person unless err already tells her, the technical error in the log.
func isletFailed(what, message string, err error) error {
	return agentipc.Tell("islets: "+what, message, err)
}

// RenameIslet gives the islet added id the name name: its shown name only,
// never its identifier nor its instance name, by which osixia-atoll-agent and the
// policy know it; refused when the policy imposes its name.
func (p *API) RenameIslet(id, name string) error {
	e, ok := environments.Find(id)
	if !ok || !e.Imported || p.app.Islets == nil {
		return errors.New("Cet îlot ne peut pas être renommé.")
	}
	if given := p.app.policy().IsletOf(p.app.isletKey(id)).Name; given != nil && given.Imposed {
		return errImposed
	}
	if _, err := p.app.Islets.Rename(id, strings.TrimSpace(name)); err != nil {
		return isletFailed("rename "+id, agentipc.NotSaved, err)
	}
	p.app.isletAdded()
	return nil
}

// CancelAddIslet stops the import under way.
func (p *API) CancelAddIslet() {
	p.app.isletImport.Lock()
	defer p.app.isletImport.Unlock()
	if p.app.isletImport.cancel != nil {
		p.app.isletImport.cancel()
	}
}

// AddInstance makes one islet more of the image of the islet id, without
// downloading anything: its own disk, empty, its own name, its own
// settings (ARCHITECTURE.md 12.11). It gives its identifier.
func (p *API) AddInstance(id string) (string, error) {
	if p.app.Islets == nil {
		return "", errors.New("L’ajout d’un îlot n’est pas disponible ici.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r, err := p.app.Islets.NewInstance(ctx, id)
	if err != nil {
		log.Printf("islets: instance of %s: %v", id, err)
		return "", isletFailed("instance of "+id, "Cet îlot n’a pas pu être ajouté. Réessayez.", err)
	}
	p.app.isletAdded()
	return r.ID, nil
}

// CopyIslet makes an islet from id as it is now (ARCHITECTURE.md 12.11):
// id closes first, its state is frozen as an image, its backups left out,
// and the new islet starts from it with its startup variables and its TPM,
// a disk its guest locks opening as before. A copy that could not get them
// goes: better none than one that does not open.
func (p *API) CopyIslet(id string) (string, error) {
	e, ok := environments.Find(id)
	if !ok || !e.Imported || p.app.Islets == nil {
		return "", errors.New("Cet îlot ne peut pas être copié.")
	}
	if slices.Contains(p.app.copyRefused(), id) {
		return "", errors.New("La copie de cet îlot n’est pas permise sur cet ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	var made islets.Record
	err := p.app.Environments.StopThenChange(ctx, id, environments.OperationCopying, func() error {
		r, err := p.app.Islets.Copy(ctx, id, func(islets.Progress) {})
		if err != nil {
			return err
		}
		if engine, ok := p.app.Environments.Engine.(*environments.Libvirt); ok {
			if err := engine.CopyFirmware(ctx, id, r.ID); err != nil {
				log.Printf("islets: copy of %s: firmware: %v", id, err)
				if err := p.app.Islets.Remove(context.WithoutCancel(ctx), r.ID); err != nil {
					log.Printf("islets: copy of %s: %v", id, err)
				}
				return errors.New("Cet îlot n’a pas pu être copié. Réessayez.")
			}
		}
		made = r
		return nil
	})
	p.app.isletAdded()
	if err != nil {
		log.Printf("islets: copy of %s: %v", id, err)
		return "", isletFailed("copy of "+id, "Cet îlot n’a pas pu être copié. Réessayez.", err)
	}
	return made.ID, nil
}

// ResetIslet uses the verified copy kept at installation, even if the original
// file came from a USB device. It never changes station permissions or identity.
func (p *API) ResetIslet(id string) error {
	e, ok := environments.Find(id)
	if !ok || !e.Imported || p.app.Islets == nil {
		return errors.New("Cet îlot ne peut pas être réinitialisé.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	defer p.app.noteBackups(id)
	if p.app.Agent != nil {
		if err := p.app.Agent.AuthorizeIsletReset(ctx, id); err != nil {
			return err
		}
	}
	err := p.app.Environments.ResetIslet(ctx, id, p.app.Islets.Paths(id).Reference, func() error {
		if p.app.Agent == nil {
			return nil
		}
		p.app.Environments.Refresh(ctx)
		p.app.tellRunning()
		return p.app.Agent.CompleteIsletReset(ctx, id)
	})
	p.app.Environments.Refresh(context.Background())
	p.app.emit("environments:changed", nil)
	p.app.publishAll()
	return isletFailed("reset "+id, "Cet îlot n’a pas pu être réinitialisé. Réessayez.", err)
}

// RemoveIslet removes a closed islet and everything in it. What the agent and
// the preferences hold for it goes first: its identifier will serve another
// islet, which must inherit no connection, no microphone and no device. Any
// failure there keeps the islet, rather than a free identifier that remembers.
func (p *API) RemoveIslet(id string) error {
	e, ok := environments.Find(id)
	if !ok || !e.Imported || p.app.Islets == nil {
		return errors.New("Cet îlot ne peut pas être retiré.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), removeWithin)
	defer cancel()
	// The same reserved-action gate must pass before asking the guest to stop.
	// Final removal below rechecks authorization and revokes its permissions.
	if p.app.Agent != nil {
		if err := p.app.Agent.AuthorizeIsletRemoval(ctx, id); err != nil {
			return err
		}
	}
	err := p.app.Environments.KillThenChange(ctx, id, environments.OperationRemoving, func() error {
		if err := p.app.forgetInAgent(ctx, id); err != nil {
			log.Printf("islets: remove %s: %v", id, err)
			return errors.New("Cet îlot n’a pas pu être retiré : le service Osixia Atoll ne répond pas. Réessayez.")
		}
		if err := p.app.Preferences.Forget(id); err != nil {
			return err
		}
		if host, ok := p.app.Settings.(interface{ ForgetIslet(string) }); ok {
			host.ForgetIslet(id)
		}
		if err := p.app.Islets.Remove(ctx, id); err != nil {
			log.Printf("islets: remove %s: %v", id, err)
			return errors.New("Cet îlot n’a pas pu être retiré. Réessayez.")
		}
		return nil
	})
	if err != nil {
		return isletFailed("remove "+id, "Cet îlot n’a pas pu être retiré. Réessayez.", err)
	}
	environments.SetImported(p.app.Islets.List())
	environments.Forget(id)
	p.app.Environments.Refresh(context.Background())
	p.app.emit("environments:changed", nil)
	p.app.publishAll()
	// One the policy requires may have waited for its place.
	p.app.installRequired()
	return nil
}

// forgetInAgent takes from the agent what it holds for an environment that
// leaves: its connections, the local network, the media it was kept from, the
// microphone and the devices. Without an answer of the agent, nothing is sure,
// and this fails.
func (a *App) forgetInAgent(ctx context.Context, id string) error {
	if a.Agent == nil {
		return nil
	}
	state, tunnels := a.Agent.Snapshot()
	if !state.Available {
		return errors.New("agent unavailable")
	}
	for _, t := range tunnels {
		if !slices.ContainsFunc(t.Uses, func(u settings.Use) bool { return u.Environment == id }) {
			continue
		}
		var uses []agentclient.Use
		for _, u := range t.Uses {
			if u.Environment != id {
				uses = append(uses, agentclient.Use{Environment: u.Environment, Required: u.Required, On: u.On})
			}
		}
		if err := a.Agent.SetUses(ctx, t.ID, uses); err != nil {
			return err
		}
	}
	if slices.Contains(state.LocalNetwork, id) {
		if err := a.Agent.SetLocalNetwork(ctx, id, false); err != nil {
			return err
		}
	}
	if slices.Contains(state.NoWired, id) {
		if err := a.Agent.SetMedium(ctx, id, false, true); err != nil {
			return err
		}
	}
	if slices.Contains(state.NoWifi, id) {
		if err := a.Agent.SetMedium(ctx, id, true, true); err != nil {
			return err
		}
	}
	if a.Agent.CaptureAllowed(id) {
		if err := a.Agent.SetCapture(ctx, id, false); err != nil {
			return err
		}
	}
	for busID, holder := range a.Agent.USBHolders() {
		if holder == id {
			if err := a.Agent.DetachUSB(ctx, busID); err != nil {
				return err
			}
		}
	}
	return nil
}
