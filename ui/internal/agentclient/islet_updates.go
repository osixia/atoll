package agentclient

import (
	"context"
	"errors"
	"slices"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// The new versions of the islets of a publisher in their state of base
// (ARCHITECTURE.md 12.9 and 13.3): osixia-atoll-agent says which islets, decides
// when to download, within the policy and the choice of the person, and
// verifies what was downloaded before an islet takes it.

// maxCandidates bounds what the interface takes from a response.
const maxCandidates = 64

// IsletUpdateCandidate is an islet whose catalog the agent asks us to read.
type IsletUpdateCandidate struct {
	Environment, Publisher, PublisherIslet, Version string
	// Tag is the tag it follows, as osixia-atoll-agent decides it
	// (ARCHITECTURE.md 12.9, « Étiquettes »).
	Tag string
	// Only an imposed renewal of a used islet enters the common plan.
	Used                                          bool
	RenewImposed, RenewBackup, RenewBackupImposed bool
}

// IsletUpdateOffer is a newer version found in a catalog, and what is to
// download for it.
type IsletUpdateOffer struct {
	Environment, Version string
	Size                 int64
}

// IsletUpdatePlan is the decision of osixia-atoll-agent, and what the page shows.
type IsletUpdatePlan struct {
	SystemOffer    string `json:"-"`
	SystemPrepared string `json:"-"`
	SystemFailed   string `json:"-"`
	// SystemPrevious is the version the computer can go back to,
	// SystemReturn the one it goes back to at the next start, SystemLeft
	// the one a return left (ARCHITECTURE.md 13.3, « Régressions
	// découvertes tard »).
	SystemPrevious     string `json:"-"`
	SystemReturn       string `json:"-"`
	SystemLeft         string `json:"-"`
	SystemReturnFailed bool   `json:"-"`
	// Decision: none, download, ask or deferred.
	Decision string `json:"decision"`
	// DeferredUntil, in milliseconds since 1970, 0 without.
	DeferredUntil int64 `json:"deferredUntil"`
	Overdue       bool  `json:"overdue"`
	Deferrable    bool  `json:"deferrable"`
	// Rules are the rules in force, the person's choices included.
	Rules policy.UpdateRules `json:"rules"`
	// NextSearch is when osixia-atoll-agent wants the next search, in
	// milliseconds since 1970 (ARCHITECTURE.md 13.3, « Quand chercher »).
	NextSearch int64 `json:"nextSearch"`
}

var errNoPlan = errors.New("Les mises à jour des îlots ne sont pas disponibles.")

// NextIsletSearch gives the deadline in milliseconds and closes the
// channel when it changes. Reading both together cannot miss a change.
func (c *Client) NextIsletSearch() (int64, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.searchChanged == nil {
		c.searchChanged = make(chan struct{})
	}
	return c.nextSearchUnix * 1000, c.searchChanged
}

func plan(r *agentv1.Response) (IsletUpdatePlan, error) {
	p := r.GetIsletUpdatePlan()
	if p == nil {
		return IsletUpdatePlan{}, errNoPlan
	}
	decision := map[agentv1.IsletUpdatePlan_Decision]string{
		agentv1.IsletUpdatePlan_DECISION_NONE: "none", agentv1.IsletUpdatePlan_DECISION_DOWNLOAD: "download",
		agentv1.IsletUpdatePlan_DECISION_ASK: "ask", agentv1.IsletUpdatePlan_DECISION_DEFERRED: "deferred",
	}[p.Decision]
	if decision == "" {
		return IsletUpdatePlan{}, errNoPlan
	}
	out := IsletUpdatePlan{SystemOffer: p.SystemOffer, SystemPrepared: p.SystemPrepared, SystemFailed: p.SystemFailed,
		SystemPrevious: p.SystemPrevious, SystemReturn: p.SystemReturn, SystemLeft: p.SystemLeft, SystemReturnFailed: p.SystemReturnFailed, Decision: decision, Overdue: p.Overdue, Deferrable: p.Deferrable,
		Rules: policy.UpdateRules{DownloadDeferral: int(p.DownloadDeferral), MaxAge: int(p.MaxAge), CheckHours: int(p.CheckHours)}}
	if p.DeferredUntilUnix > 0 {
		out.DeferredUntil = p.DeferredUntilUnix * 1000
	}
	if p.NextSearchUnix > 0 {
		out.NextSearch = p.NextSearchUnix * 1000
	}
	return out, nil
}

// SignedCatalog is a catalog as its publisher signed it, which osixia-atoll-agent
// verifies itself.
type SignedCatalog struct{ Catalog, Signature []byte }

// updateRoom is what a request keeps, beside its catalog, for the manifest,
// its signature and the path of the disk of UpdateIslet.
const updateRoom = 8 << 10

// Fits tells whether osixia-atoll-agent can verify s: a catalog within
// catalog.MaxSize may still not fit in a request (agentipc.MaxSize).
func (s SignedCatalog) Fits() bool {
	return proto.Size(&agentv1.Request{IsletCatalogs: signedCatalogs([]SignedCatalog{s})}) <= agentipc.MaxSize-updateRoom
}

// fits tells whether r can be sent.
func fits(r *agentv1.Request) bool {
	r.ProtocolVersion = agentipc.Version
	return proto.Size(r) <= agentipc.MaxSize
}

func signedCatalogs(signed []SignedCatalog) []*agentv1.SignedCatalog {
	var out []*agentv1.SignedCatalog
	for _, s := range signed {
		out = append(out, &agentv1.SignedCatalog{Catalog: s.Catalog, Signature: s.Signature})
	}
	return out
}

// IsletUpdates gives the islets in their state of base; with offers, what
// osixia-atoll-agent decides for them.
func (c *Client) IsletUpdates(ctx context.Context, offers []IsletUpdateOffer) ([]IsletUpdateCandidate, IsletUpdatePlan, error) {
	return c.OfferIsletUpdates(ctx, offers, nil)
}

// OfferIsletUpdates is IsletUpdates with the catalogs signed the offers
// come from, which osixia-atoll-agent verifies. Catalogs that do not fit
// in one request with the offers (agentipc.MaxSize) go before, in requests
// of their own, in their order: the agent keeps them for the request of
// the offers, which alone decides (splitCatalogs). The requests follow one
// another, no other action of the client between them.
func (c *Client) OfferIsletUpdates(ctx context.Context, offers []IsletUpdateOffer, catalogs []SignedCatalog) ([]IsletUpdateCandidate, IsletUpdatePlan, error) {
	req := &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES}
	for _, o := range offers {
		req.IsletUpdateOffers = append(req.IsletUpdateOffers, &agentv1.IsletUpdateOffer{Environment: o.Environment, Version: o.Version, Size: o.Size})
	}
	// Catalogs without offers would be staged: they serve nothing.
	if len(offers) > 0 {
		req.IsletCatalogs = signedCatalogs(catalogs)
	}
	staged, err := splitCatalogs(req)
	if err != nil {
		return nil, IsletUpdatePlan{}, err
	}
	c.callMu.Lock()
	defer c.callMu.Unlock()
	var r *agentv1.Response
	for i, next := range append(staged, req) {
		previous := r
		if r, err = c.request(ctx, next); err != nil {
			return nil, IsletUpdatePlan{}, err
		}
		// Another agent forgot the catalogs staged with the former one.
		if i > 0 && r.Instance != previous.Instance {
			return nil, IsletUpdatePlan{}, errSearchRestarted
		}
	}
	var previous []IsletPrevious
	for _, k := range r.IsletPrevious {
		if len(previous) == maxCandidates || !validIslet.MatchString(k.Environment) {
			break
		}
		previous = append(previous, IsletPrevious{Environment: k.Environment, Version: k.Version, KeptUnix: k.KeptUnix, Size: max(k.Size, 0)})
	}
	c.mu.Lock()
	c.isletPrevious = previous
	c.mu.Unlock()
	var candidates []IsletUpdateCandidate
	for _, k := range r.IsletUpdateCandidates {
		if len(candidates) == maxCandidates || !validIslet.MatchString(k.Environment) {
			break
		}
		tag := k.Tag
		if !catalog.TagPattern.MatchString(tag) {
			tag = catalog.Latest
		}
		candidates = append(candidates, IsletUpdateCandidate{Environment: k.Environment, Publisher: k.Publisher, PublisherIslet: k.PublisherIslet, Version: k.Version, Tag: tag, Used: k.Used,
			RenewImposed: k.RenewImposed, RenewBackup: k.RenewBackup, RenewBackupImposed: k.RenewBackupImposed})
	}
	p, err := plan(r)
	return candidates, p, err
}

var (
	errCatalogTooLarge = errors.New("Un catalogue est trop volumineux pour être vérifié.")
	errSearchRestarted = errors.New("Le service Osixia Atoll a redémarré pendant la recherche des mises à jour.")
)

// splitCatalogs keeps in req, with its offers, as many of its last
// catalogs as fit in a request, and gives the others, in their order, in
// requests before it, each as full as it can be.
func splitCatalogs(req *agentv1.Request) ([]*agentv1.Request, error) {
	if fits(req) {
		return nil, nil
	}
	all := req.IsletCatalogs
	k := len(all)
	for ; k > 0; k-- {
		req.IsletCatalogs = all[k-1:]
		if !fits(req) {
			break
		}
	}
	req.IsletCatalogs = all[k:]
	if !fits(req) {
		return nil, errCatalogTooLarge
	}
	var staged []*agentv1.Request
	var last *agentv1.Request
	for _, s := range all[:k] {
		if last != nil {
			last.IsletCatalogs = append(last.IsletCatalogs, s)
			if fits(last) {
				continue
			}
			last.IsletCatalogs = last.IsletCatalogs[:len(last.IsletCatalogs)-1]
		}
		last = &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES, IsletCatalogs: []*agentv1.SignedCatalog{s}}
		if !fits(last) {
			return nil, errCatalogTooLarge
		}
		staged = append(staged, last)
	}
	return staged, nil
}

// UpdateIslet asks osixia-atoll-agent whether the islet id may take the version of
// manifest and signature, the one the catalog signed names, its disk
// downloaded at disk, empty when its image is here already.
func (c *Client) UpdateIslet(ctx context.Context, id string, manifest, signature []byte, disk string, signed SignedCatalog) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id, IsletManifest: manifest, IsletSignature: signature, IsletDiskPath: disk,
		IsletCatalogs: signedCatalogs([]SignedCatalog{signed})})
}

// Renewal distinguishes an explicit request from a renewal due under
// the policy, which the agent must authorize against the current plan.
type Renewal struct {
	Keep, Automatic bool
}

// RenewIslet is UpdateIslet for an islet worked in.
func (c *Client) RenewIslet(ctx context.Context, id string, manifest, signature []byte, disk string, signed SignedCatalog, renewal Renewal) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, Environment: id, IsletManifest: manifest, IsletSignature: signature, IsletDiskPath: disk,
		IsletCatalogs: signedCatalogs([]SignedCatalog{signed}), IsletRenew: true, IsletRenewKeep: renewal.Keep, IsletRenewAutomatic: renewal.Automatic})
}

// IsletPrevious is the former version a renewal kept of an islet.
type IsletPrevious struct {
	Environment, Version string
	KeptUnix, Size       int64
}

// IsletPrevious are the former versions kept, as the last search said.
func (c *Client) IsletPrevious() []IsletPrevious {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.isletPrevious)
}

// RevertIslet puts the stopped islet id back on its former version.
func (c *Client) RevertIslet(ctx context.Context, id, version, image string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REVERT_ISLET, Environment: id, IsletUpdateVersion: version, Id: image})
}

// DropPreviousIslet drops the former version kept of the islet id.
func (c *Client) DropPreviousIslet(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DROP_PREVIOUS_ISLET, Environment: id})
}

// DownloadUpdatesNow is « Télécharger maintenant ».
func (c *Client) DownloadUpdatesNow(ctx context.Context) (IsletUpdatePlan, error) {
	r, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DOWNLOAD_UPDATES_NOW})
	if err != nil {
		return IsletUpdatePlan{}, err
	}
	return plan(r)
}

// IsletUpdatesSearched tells osixia-atoll-agent a search is over, ended well
// or not; it gives when the next is due.
func (c *Client) IsletUpdatesSearched(ctx context.Context, ended bool) (IsletUpdatePlan, error) {
	r, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES_SEARCHED, IsletUpdatesEnded: ended})
	if err != nil {
		return IsletUpdatePlan{}, err
	}
	return plan(r)
}

// DeferIsletUpdates is « Plus tard ».
func (c *Client) DeferIsletUpdates(ctx context.Context) (IsletUpdatePlan, error) {
	r, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_DEFER_ISLET_UPDATES})
	if err != nil {
		return IsletUpdatePlan{}, err
	}
	return plan(r)
}

// CommitIsletUpdate follows the durable replacement authorized by UpdateIslet.
func (c *Client) CommitIsletUpdate(ctx context.Context, id, version string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_COMMIT_ISLET_UPDATE, Environment: id, IsletUpdateVersion: version})
}

// IsletCleanup carries only the aggregate estimate and a confirmation token.
type IsletCleanup struct {
	Bytes uint64 `json:"bytes"`
	Token string `json:"token"`
}

func (c *Client) IsletCleanup(ctx context.Context, remove bool, token string) (IsletCleanup, error) {
	action := agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP
	if remove {
		if len(token) != 64 {
			return IsletCleanup{}, errors.New("Vérifiez à nouveau la place à libérer.")
		}
		action = agentv1.Action_ACTION_CLEAN_ISLET_IMAGES
	}
	response, err := c.exchange(ctx, &agentv1.Request{Action: action, IsletCleanupToken: token})
	if err != nil {
		return IsletCleanup{}, err
	}
	result := response.GetIsletCleanup()
	if result == nil || !remove && len(result.Token) != 64 || remove && result.Token != "" {
		return IsletCleanup{}, errors.New("Le nettoyage n’est pas disponible sur cet ordinateur.")
	}
	return IsletCleanup{Bytes: result.DiskBytes, Token: result.Token}, nil
}
