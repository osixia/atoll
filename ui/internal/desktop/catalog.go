package desktop

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/fetch"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The places islets are proposed from (ARCHITECTURE.md 12.9); a catalog
// trusted is "catalog-" and its publisher.
const (
	catalogHere    = "here"
	catalogKey     = "key"
	catalogTrusted = "catalog-"
	// catalogComputer and its order: one kept with the organization file.
	catalogComputer = "computer-"
)

const (
	readCatalogWithin = 3 * time.Minute
	trustWithin       = 30 * time.Second
	// findComputerWithin bounds the asking of osixia-atoll-agent for the
	// catalogs of the computer.
	findComputerWithin = 10 * time.Second
)

// CatalogIslet is an islet a catalog proposes. Size is what it downloads,
// with the islets under it this computer does not have yet; Here tells
// that an islet of this name from this publisher is already here.
type CatalogIslet struct {
	Source       string `json:"source"`
	ID           string `json:"id"`
	Version      string `json:"version"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	System       string `json:"system"`
	Architecture string `json:"architecture"`
	Emulated     bool   `json:"emulated"`
	Size         int64  `json:"size"`
	Here         bool   `json:"here"`
	Download     bool   `json:"download"`
	// Limits are what the person will not be able to do once it is added.
	isletfile.Limits
	// Tags are those its publisher put on its versions, latest aside, for
	// the person to choose the one it follows (ARCHITECTURE.md 12.9,
	// « Étiquettes »).
	Tags []CatalogTag `json:"tags"`
}

// CatalogTag is a tag of an islet of a catalog and the version it names.
type CatalogTag struct {
	Tag      string `json:"tag"`
	Version  string `json:"version"`
	Size     int64  `json:"size"`
	Here     bool   `json:"here"`
	Download bool   `json:"download"`
	isletfile.Limits
}

// CatalogGroup is a catalog and what it proposes, or why it could not be
// read. Removable is a catalog the person trusted, which they may stop
// trusting; Computer, a possibly partial mirror on this computer.
type CatalogGroup struct {
	Source    string         `json:"source"`
	Name      string         `json:"name"`
	URL       string         `json:"url"`
	Removable bool           `json:"removable"`
	Computer  bool           `json:"computer"`
	Failure   string         `json:"failure"`
	Islets    []CatalogIslet `json:"islets"`
}

// CatalogIslets is what the catalogs propose. CanTrust tells that another
// catalog may be added here.
type CatalogIslets struct {
	Available bool           `json:"available"`
	CanTrust  bool           `json:"canTrust"`
	Catalogs  []CatalogGroup `json:"catalogs"`
}

// CatalogCandidate describes a provisional identity without exposing the keys.
type CatalogCandidate struct {
	ID        string   `json:"id"`
	Host      string   `json:"host"`
	Private   bool     `json:"private"`
	Examples  []string `json:"examples"`
	Name      string   `json:"name"`
	Publisher string   `json:"publisher"`
	Islets    int      `json:"islets"`
}

type namedSource struct {
	id        string
	name      string
	removable bool
	catalogs.Source
}

// catalogSources are the catalogs of this computer, in order: one waiting
// in the folder of the files to add, as on a USB key; the one of a key
// chosen; those kept with the organization file, as a key always plugged
// in, before any download; those trusted, which
// the agent keeps, those preinstalled with this build first, each removable.
// Managed computers use the public catalogs selected by their organization
// alongside the private ones assigned to the person. The one waiting in
// the folder is read by the keys trusted, whatever the policy says of the
// files: signed, it is that of its publisher, the way an islet comes
// without network.
func (a *App) catalogSources() []namedSource {
	org := a.organizationNow()
	managed := !org.CatalogsAddable()
	var sources []namedSource
	if _, err := os.Lstat(filepath.Join(incomingDir(), catalog.File)); err == nil {
		sources = append(sources, namedSource{id: catalogHere, name: "Sur cet ordinateur", Source: catalogs.Source{Dir: incomingDir(), Keys: a.trustedKeys()}})
	}
	// The catalog of a key chosen by « Depuis une clé… », read as the one
	// of the folder, through osixia-atoll-agent (ARCHITECTURE.md 12.4).
	if k := a.keyCatalog.Load(); k != nil {
		sources = append(sources, namedSource{id: catalogKey, name: "Sur une clé", Source: catalogs.Source{Key: k, Keys: a.trustedKeys()}})
	}
	// The catalogs of the computer, kept by the installation with its
	// organization file (ARCHITECTURE.md 6.0): read the same way, with no
	// more trust.
	if a.Catalogs != nil {
		ctx, cancel := context.WithTimeout(context.Background(), findComputerWithin)
		for _, k := range a.Catalogs.ComputerCatalogs(ctx) {
			sources = append(sources, namedSource{id: catalogComputer + k.Dir, name: "Sur cet ordinateur", Source: catalogs.Source{Key: k, Keys: a.trustedKeys()}})
		}
		cancel()
	}
	// A catalog whose key is revoked reads as unsigned: refused. Without the
	// agent, the preinstalled ones cannot be removed.
	for _, t := range a.trustedCatalogs() {
		if t.URL == "" {
			// A publisher whose islets come as files only: its key reads
			// them (trustedKeys), there is no catalog to show.
			continue
		}
		// One the policy gives stays, the administrator's.
		var publication func(context.Context) ([]byte, error)
		if a.onISO() && t.Builtin && !t.Given && t.Publisher == "osixia" && fetch.PublicationURL(t.URL) {
			publication = a.Agent.IsletAuthorities
		}
		shared := !t.Given && (managed || t.Builtin)
		var token string
		if !shared {
			if organizationCatalogAt(org, t.URL) {
				continue
			}
			token = a.catalogToken(t)
		}
		sources = append(sources, namedSource{id: catalogTrusted + t.Publisher, name: settings.DisplayName(t.Name, t.Publisher), removable: a.Agent != nil && !managed && !t.Given,
			Source: catalogs.Source{Shared: shared, Publication: publication, URL: t.URL, ServerPin: t.ServerPin, Keys: isletfile.Trusted([]isletfile.Key{{Publisher: t.Publisher, Public: t.Key}}, a.organizationNow().RevokedKeys), Token: token}})
	}
	return sources
}

// trustedCatalogs are the catalogs trusted, as the agent keeps them, those
// preinstalled with this build included; without the agent, the preinstalled
// ones alone.
func (a *App) trustedCatalogs() []agentclient.TrustedCatalog {
	if a.Agent == nil {
		if !a.organizationNow().CatalogsAddable() {
			return nil
		}
		var list []agentclient.TrustedCatalog
		for _, p := range catalogs.PreinstalledCatalogs() {
			list = append(list, agentclient.TrustedCatalog{URL: p.URL, Publisher: p.Publisher, Name: p.Name, Key: p.Key, Builtin: true})
		}
		return list
	}
	return a.Agent.Catalogs()
}

// catalogToken is the token of the private catalog t: one the policy of
// the person gives, asked to osixia-atoll-agent for this reading, never kept
// here (ARCHITECTURE.md 12.9); else the one the person gave, in her space.
func (a *App) catalogToken(t agentclient.TrustedCatalog) string {
	if t.Given {
		if a.Agent == nil {
			return ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), findComputerWithin)
		defer cancel()
		token, err := a.Agent.CatalogToken(ctx, t.URL)
		if err != nil {
			// Read without it: refused by its server, said as any catalog
			// that cannot be read.
			log.Printf("catalogs: access to %s: %v", t.Publisher, err)
		}
		return token
	}
	if a.Catalogs == nil {
		return ""
	}
	return a.Catalogs.PinnedToken(t.URL, t.ServerPin, t.Key)
}

func (a *App) commonCatalogKeys() []isletfile.Key {
	org := a.organizationNow()
	var keys []isletfile.Key
	for _, t := range a.trustedCatalogs() {
		if t.URL != "" && !t.Given && (t.Builtin || !org.CatalogsAddable()) {
			keys = append(keys, isletfile.Key{Publisher: t.Publisher, Public: t.Key})
		}
	}
	return isletfile.Trusted(keys, org.RevokedKeys)
}

// trustedKeys are the keys of the catalogs trusted, without those this
// build or the policy revoked: a file one of them signed is verified
// (ARCHITECTURE.md 12.9).
func (a *App) trustedKeys() []isletfile.Key {
	var keys []isletfile.Key
	for _, t := range a.trustedCatalogs() {
		keys = append(keys, isletfile.Key{Publisher: t.Publisher, Public: t.Key})
	}
	return isletfile.Trusted(keys, a.organizationNow().RevokedKeys)
}

func (a *App) catalogSource(id string) (namedSource, bool) {
	for _, s := range a.catalogSources() {
		if s.id == id {
			return s, true
		}
	}
	return namedSource{}, false
}

// CatalogIslets reads the catalogs, at the moment the person looks.
func (p *API) CatalogIslets() (CatalogIslets, error) {
	out := CatalogIslets{Catalogs: []CatalogGroup{}}
	sources := p.app.catalogSources()
	if p.app.Islets == nil || p.app.Catalogs == nil {
		return out, nil
	}
	out.Available, out.CanTrust = len(sources) > 0, p.canTrustCatalog()
	ctx, cancel := context.WithTimeout(context.Background(), readCatalogWithin)
	defer cancel()
	for _, src := range sources {
		group := CatalogGroup{Source: src.id, Name: src.name, URL: src.URL, Removable: src.removable, Computer: src.Key.Computer(), Islets: []CatalogIslet{}}
		signed, err := p.app.Catalogs.ReadSigned(ctx, src.Source)
		c := signed.Catalog
		var available catalogs.Availability
		if err == nil {
			available, err = p.app.Catalogs.Availability(ctx, src.Source, signed)
		}
		if err != nil {
			// One of the computer that no key trusted signed is left out,
			// as any it could not read: nothing the person can do about it.
			if !group.Computer {
				group.Failure = err.Error()
				out.Catalogs = append(out.Catalogs, group)
			}
			continue
		}
		if src.id == catalogHere || src.id == catalogKey || group.Computer {
			group.Name = settings.DisplayName(c.Name, src.name)
		}
		for _, it := range catalogs.Preferred(c, runtime.GOARCH) {
			islet := CatalogIslet{Source: src.id, ID: it.ID, Version: it.Version, Name: settings.DisplayName(it.Name, "Îlot"),
				Description: settings.DisplayName(it.Description, ""), System: it.System, Architecture: it.Architecture, Emulated: it.Architecture != runtime.GOARCH, Tags: []CatalogTag{}}
			// Here: nothing to download, one more islet of the image here.
			here := func(it catalog.Item) bool {
				return it.Islet != "" && p.app.Islets.HasRelease(c.Publisher, it.Islet, it.Version, it.Architecture)
			}
			// The limits told are those of the image it would be made of.
			limits := func(it catalog.Item) isletfile.Limits {
				if !here(it) {
					return it.Limits
				}
				l := p.app.Islets.ReleaseLimits(c.Publisher, it.Islet, it.Version, it.Architecture)
				return isletfile.Limits{NoReset: l.NoReset || it.NoReset, NoRemoval: l.NoRemoval || it.NoRemoval}
			}
			islet.Here, islet.Limits = here(it), limits(it)
			size, downloads := p.app.catalogTransfer(c, it, available)
			islet.Size, islet.Download = size, len(downloads) > 0
			for _, tag := range catalogTags(c, it.ID, it.Architecture) {
				tagged := c.Items[c.Tagged(it.Architecture, func(o catalog.Item) bool { return o.ID == it.ID }, tag)]
				size, downloads := p.app.catalogTransfer(c, tagged, available)
				islet.Tags = append(islet.Tags, CatalogTag{Tag: tag, Version: tagged.Version, Size: size, Download: len(downloads) > 0, Here: here(tagged), Limits: limits(tagged)})
			}
			group.Islets = append(group.Islets, islet)
		}
		out.Catalogs = append(out.Catalogs, group)
	}
	return out, nil
}

type catalogPreview struct {
	id        string
	at        time.Time
	source    catalogs.Discovery
	tokenHash [32]byte
}

var errPreview = errors.New("Recommencez l’ajout de ce catalogue pour vérifier son identité.")

func (p *API) preview(id string, private bool) (*catalogPreview, error) {
	v := p.app.catalogPreview.Load()
	if v == nil || v.id != id || v.source.Private != private || time.Since(v.at) > 5*time.Minute {
		return nil, errPreview
	}
	return v, nil
}

func (p *API) canTrustCatalog() bool {
	return p.app.Catalogs != nil && p.app.Agent != nil && p.app.organizationNow().CatalogsAddable() && !p.app.policy().IsletChangesRefused()
}
func (p *API) discover(address, pin, token string) (catalogs.Discovery, error) {
	if !p.canTrustCatalog() {
		return catalogs.Discovery{}, errors.New("Ajouter un catalogue n’est pas disponible ici.")
	}
	address, err := catalogs.CatalogURL(address)
	if err != nil {
		return catalogs.Discovery{}, err
	}
	for _, known := range p.app.trustedCatalogs() {
		if policy.SameCatalogAddress(known.URL, address) {
			return catalogs.Discovery{}, errors.New("Ce catalogue a déjà été ajouté.")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), readCatalogWithin)
	defer cancel()
	if p.app.onISO() && fetch.PublicationURL(address) {
		for _, built := range catalogs.PreinstalledCatalogs() {
			if built.URL == address && built.Publisher == "osixia" && token == "" {
				d, err := p.app.Catalogs.DiscoverPublication(ctx, address, pin, p.app.Agent.IsletAuthorities)
				if err != nil {
					return catalogs.Discovery{}, err
				}
				if !slices.Equal(d.Key, built.Key) || d.Catalog.Publisher != built.Publisher {
					return catalogs.Discovery{}, catalogs.ErrIdentity
				}
				return d, nil
			}
		}
		return catalogs.Discovery{}, catalogs.ErrRefused
	}
	return p.app.Catalogs.Discover(ctx, address, pin, token)
}

// With no challenge this is always anonymous. A private server must first
// have been shown to the person, and the token can only go to that server.
func (p *API) PreviewCatalog(address, id, token string) (CatalogCandidate, error) {
	var empty CatalogCandidate
	var pin string
	if id != "" {
		v, err := p.preview(id, true)
		if err != nil || token == "" {
			return empty, errPreview
		}
		address, pin = v.source.Address, v.source.Pin
	} else if token != "" {
		return empty, errPreview
	}
	d, err := p.discover(address, pin, token)
	if err != nil {
		return empty, err
	}
	u, _ := url.Parse(d.Address)
	v := &catalogPreview{id: rand.Text(), at: time.Now(), source: d, tokenHash: sha256.Sum256([]byte(token))}
	out := CatalogCandidate{Host: u.Host, ID: v.id, Private: d.Private, Examples: []string{}}
	if !d.Private {
		c := d.Catalog
		out.Name = settings.DisplayName(c.Name, c.Publisher)
		out.Publisher = c.Publisher
		items := catalogs.Preferred(c, runtime.GOARCH)
		out.Islets = len(items)
		for _, it := range items[:min(len(items), 3)] {
			out.Examples = append(out.Examples, it.Name)
		}
	}
	v.source.Raw = nil
	v.source.Signature = nil
	v.source.Catalog.Items = nil
	p.app.catalogPreview.Store(v)
	return out, nil
}

func (p *API) TrustCatalog(id, token string) error {
	v, err := p.preview(id, false)
	if err != nil || v.tokenHash != sha256.Sum256([]byte(token)) {
		return errPreview
	}
	old := v.source
	d, err := p.discover(old.Address, old.Pin, token)
	if err != nil {
		return err
	}
	c := d.Catalog
	if d.Private || !slices.Equal(d.Key, old.Key) || c.Publisher != old.Catalog.Publisher || c.Name != old.Catalog.Name {
		return catalogs.ErrIdentity
	}
	if !p.app.catalogPreview.CompareAndSwap(v, nil) {
		return errPreview
	}
	ctx, cancel := context.WithTimeout(context.Background(), trustWithin)
	defer cancel()
	t := agentclient.TrustedCatalog{URL: d.Address, Publisher: c.Publisher, Name: c.Name, Key: d.Key, ServerPin: d.Pin}
	if err := p.app.Agent.AddCatalog(ctx, t, d.Raw, d.Signature); err != nil {
		return err
	}
	if err := p.app.Catalogs.SetPinnedToken(t.URL, t.ServerPin, t.Key, token); err != nil {
		return agentipc.Tell("catalogs", agentipc.NotSaved, err)
	}
	p.app.publishAll()
	return nil
}

// ForgetCatalog has the agent no longer trust the catalog at address. The
// islets added from it stay, no longer verified at their next import.
func (p *API) ForgetCatalog(address string) error {
	if p.app.Agent == nil {
		return errors.New("Ce catalogue ne peut pas être retiré ici.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), trustWithin)
	defer cancel()
	if err := p.app.Agent.RemoveCatalog(ctx, address); err != nil {
		return err
	}
	if err := p.app.Catalogs.ForgetToken(address); err != nil {
		log.Printf("catalogs: token: %v", err)
	}
	p.app.publishAll()
	return nil
}

// catalogTags are the tags the versions of the islet id of c carry, latest
// aside, in order.
func catalogTags(c catalog.Catalog, id string, architectures ...string) []string {
	architecture := runtime.GOARCH
	if len(architectures) > 0 {
		architecture = architectures[0]
	}
	var tags []string
	for _, it := range c.Items {
		if it.ID != id || it.Architecture != architecture {
			continue
		}
		for _, tag := range it.Tags {
			if tag != catalog.Latest && !slices.Contains(tags, tag) {
				tags = append(tags, tag)
			}
		}
	}
	slices.Sort(tags)
	return tags
}

// AddCatalogIslet downloads and adds an islet of a catalog, those it starts
// from first when this computer does not have them, and returns its
// identifier. It follows tag, the version it names, latest when empty
// (ARCHITECTURE.md 12.9, « Étiquettes »). Its progress goes out as
// "islets:progress", the download first; a stop keeps what was downloaded,
// for the next time. It goes to the archipelago group (placeAdded).
func (p *API) AddCatalogIslet(source, id, version, tag, group string) (string, error) {
	added, err := p.addCatalogIslet(source, id, version, tag)
	if err == nil {
		p.app.placeAdded(added, group)
	}
	return added, err
}

func (p *API) addCatalogIslet(source, id, version, tag string) (string, error) {
	if p.app.Islets == nil || p.app.Catalogs == nil {
		return "", errors.New("L’ajout d’un îlot n’est pas disponible ici.")
	}
	src, ok := p.app.catalogSource(source)
	if !ok {
		return "", errors.New("Cet îlot n’est plus proposé.")
	}
	ctx, release, err := p.app.holdImportFrom(context.Background(), onKey(src.Source))
	if err != nil {
		return "", err
	}
	defer release()
	signed, err := p.app.Catalogs.ReadSigned(ctx, src.Source)
	c := signed.Catalog
	if err != nil {
		return "", err
	}
	architecture := catalogs.PreferredArchitecture(c, runtime.GOARCH, func(it catalog.Item) bool { return it.ID == id })
	i := slices.IndexFunc(c.Items, func(it catalog.Item) bool {
		return it.ID == id && it.Version == version && it.Architecture == architecture
	})
	if i < 0 {
		return "", errors.New("Cet îlot n’est plus proposé.")
	}
	if tag == catalog.Latest {
		tag = ""
	}
	// The version the tag names, no other.
	if tag != "" && c.Tagged(architecture, func(it catalog.Item) bool { return it.ID == id }, tag) != i {
		return "", errors.New("Cette version n’est plus proposée.")
	}
	it := c.Items[i]
	// Its image already here, from this publisher and at this version: one
	// islet more of it, nothing downloaded, verified again as any instance.
	if it.Islet != "" && p.app.Islets.HasRelease(c.Publisher, it.Islet, it.Version, it.Architecture) {
		r, err := p.app.Islets.InstanceOfRelease(ctx, c.Publisher, it.Islet, it.Version, tag, it.Architecture)
		if err == nil {
			p.app.isletAdded()
			return r.ID, nil
		}
		if !errors.Is(err, islets.ErrNoImage) {
			log.Printf("catalogs: one more %s: %v", it.ID, err)
			return "", cancelled(err)
		}
	}
	if src.Key.Computer() {
		available, err := p.app.Catalogs.Availability(ctx, src.Source, signed)
		if err != nil {
			return "", err
		}
		_, downloads := p.app.catalogTransfer(c, it, available)
		if len(downloads) > 0 {
			online, ok := p.app.catalogSource(catalogTrusted + c.Publisher)
			if !ok {
				return "", catalogs.ErrUnreachable
			}
			src.Source, err = p.app.Catalogs.WithDownloads(ctx, src.Source, signed, online.Source, downloads)
			if err != nil {
				return "", cancelled(err)
			}
		}
	}
	if err := p.app.keepParents(ctx, src.Source, c, it, manualDownload, func(progress islets.Progress) { p.app.emit("islets:progress", progress) }); err != nil {
		return "", cancelled(err)
	}
	r, err := p.app.importFromCatalog(ctx, src.Source, c, it, islets.As{Tag: tag}, manualDownload, func(progress islets.Progress) { p.app.emit("islets:progress", progress) })
	if err != nil {
		return "", cancelled(err)
	}
	p.app.isletAdded()
	return r.ID, nil
}

func cancelled(err error) error {
	if err == nil {
		return errors.New("Cet îlot n’a pas pu être ajouté.")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("L’ajout a été annulé.")
	}
	return isletFailed("add", "Cet îlot n’a pas pu être ajouté. Réessayez.", err)
}

// All layers of an islet follow the same choice. Read the computer's
// current rate at each file, including when resuming an incomplete one.
// OpenPaced applies it to network transfers only.
type isletDownload bool

const (
	manualDownload    isletDownload = false
	automaticDownload isletDownload = true
)

func (a *App) isletDownloadRate(mode isletDownload) int64 {
	if mode == manualDownload {
		return 0
	}
	return int64(a.computer().DownloadMiBPerSecond()) << 20
}

func (a *App) openCatalogItem(ctx context.Context, src catalogs.Source, it catalog.Item, mode isletDownload, report func(islets.Progress)) (io.ReadCloser, func(), error) {
	return a.Catalogs.OpenPaced(ctx, src, it, a.isletDownloadRate(mode), func(have, total int64) {
		report(islets.Progress{Phase: islets.PhaseDownloading, Done: have, Total: total})
	})
}

// importFromCatalog gets the file of it and imports it as as, checked
// against what c announced, its progress given to report; what was
// downloaded goes once the import has read it.
func (a *App) importFromCatalog(ctx context.Context, src catalogs.Source, c catalog.Catalog, it catalog.Item, as islets.As, mode isletDownload, report func(islets.Progress)) (islets.Record, error) {
	signed, err := a.Catalogs.ReadSigned(ctx, src)
	if err != nil {
		return islets.Record{}, err
	}
	as.Catalog = &agentv1.SignedCatalog{Catalog: signed.Raw, Signature: signed.Signature}
	file, done, err := a.openCatalogItem(ctx, src, it, mode, report)
	if err != nil {
		return islets.Record{}, err
	}
	defer file.Close()
	r, err := a.Islets.ImportAs(ctx, file, catalogs.Expect(c, it), as, report)
	switch {
	case err == nil, errors.Is(err, islets.ErrParentKept), errors.Is(err, islets.ErrDuplicate), errors.Is(err, islets.ErrRefused), errors.Is(err, isletfile.ErrRevoked):
		// Read whole, or refused: nothing to resume.
		done()
	}
	if err != nil && !errors.Is(err, islets.ErrParentKept) {
		log.Printf("catalogs: add %s: %v", it.ID, err)
	}
	return r, err
}

// parentBeside keeps the islet ref, and those under it, from the catalog
// waiting in the folder of the files to add, as for an islet chosen there:
// one action, the system doing the rest. A revoked parent must be reported.
func (p *API) parentBeside(ctx context.Context, ref isletfile.Parent) error {
	src, ok := p.app.catalogSource(catalogHere)
	if !ok || p.app.Catalogs == nil {
		return islets.ErrNoParent{Parent: ref}
	}
	c, err := p.app.Catalogs.Read(ctx, src.Source)
	if err != nil {
		return err
	}
	for _, b := range c.Items {
		if b.Disk != ref.SHA256 || b.Name != ref.Name || b.Version != ref.Version {
			continue
		}
		report := func(progress islets.Progress) { p.app.emit("islets:progress", progress) }
		if err := p.app.keepParents(ctx, src.Source, c, b, manualDownload, report); err != nil {
			return err
		}
		_, err := p.app.importFromCatalog(ctx, src.Source, c, b, islets.As{ParentOnly: true}, manualDownload, report)
		if errors.Is(err, islets.ErrParentKept) {
			return nil
		}
		return cancelled(err)
	}
	return islets.ErrNoParent{Parent: ref}
}

// revokedIslet tells whether an installed islet is no longer verified: the
// key that signed it revoked, or its publisher no longer trusted, its
// catalog removed, preinstalled or not, whichever key of it signed the
// islet (ARCHITECTURE.md 12.9).
func (a *App) revokedIslet(r islets.Record) bool {
	if r.KeyID != "" && isletfile.RevokedID(r.KeyID, a.organizationNow().RevokedKeys) {
		return true
	}
	return r.Publisher != "" && !slices.ContainsFunc(a.trustedCatalogs(), func(t agentclient.TrustedCatalog) bool { return t.Publisher == r.Publisher })
}

// namedEnvironments are the islets as the pages show them, the publisher of
// each by its name.
func (a *App) namedEnvironments() []environments.Status {
	list := slices.Clone(a.Environments.Statuses())
	for i := range list {
		if list[i].Publisher != "" {
			list[i].Publisher = a.publisherName(list[i].Publisher)
		}
	}
	return list
}

// publisherName is the name of the catalog trusted of a publisher, as the
// person knows it, else its identifier.
func (a *App) publisherName(publisher string) string {
	for _, t := range a.trustedCatalogs() {
		if t.Publisher == publisher {
			return settings.DisplayName(t.Name, t.Publisher)
		}
	}
	return publisher
}
