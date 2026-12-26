// Package filesend follows the offers of the islets to send files to another
// one (ARCHITECTURE.md 11.7), for the bar: it takes the offers the guest agent
// gateway checked, gives the choice of the person to osixia-atoll-agent, which
// decides, tells the guest agents to open their files port, and closes each offer
// once osixia-atoll-agent says how its send ended.
package filesend

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/files"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
)

// Gateway is the guest gateway, as gatewayclient.Client.
type Gateway interface {
	CloseOffer(id string, offer uint32, sent bool)
	OpenFiles(id string)
}

// Agent is osixia-atoll-agent, as agentclient.Client.
type Agent interface {
	SendFiles(ctx context.Context, send *agentv1.FileSend) error
	CancelSend(ctx context.Context, source string, offer uint32) error
}

// FolderPrefix names the folder of a send in the destination, followed by the
// name of the source islet: « Reçu de Internet », in the downloads of the
// person (ARCHITECTURE.md 11.7).
const FolderPrefix = "Reçu de "

// Outcomes of a send, for the bar; empty while it runs or waits.
const (
	Sent           = "sent"
	NoSpace        = "noSpace"
	Busy           = "busy"
	SourceCanceled = "sourceCanceled"
	Canceled       = "canceled"
	Failed         = "failed"
	// The source could not read its files, or the destination could not
	// write them.
	SourceFailed      = "sourceFailed"
	DestinationFailed = "destinationFailed"
	// The send made safe stopped, its conversion having failed.
	ConversionFailed = "conversionFailed"
)

// Offer is an offer of an islet, and its send once accepted.
type Offer struct {
	// Revision is local to this coordinator. A guest may reuse its OfferID
	// after reconnecting, but not a choice made for a previous offer.
	Revision uint64 `json:"revision"`
	Source   string `json:"source"`
	OfferID  uint32 `json:"offerId"`
	Name     string `json:"name"`
	Items    uint32 `json:"items"`
	Files    uint32 `json:"files"`
	Folders  uint32 `json:"folders"`
	Size     uint64 `json:"size"`
	Skipped  uint32 `json:"skipped"`
	TooLarge bool   `json:"tooLarge"`
	// Opening is the destination chosen while it opens and its service gets
	// ready, before osixia-atoll-agent is asked.
	Opening string `json:"opening"`
	// Waiting: Opening has been waited for a while; the person may have to
	// log in there.
	Waiting bool `json:"waiting"`
	// Problem says why the last destination chosen did not receive it; the
	// offer waits for another choice.
	Problem string `json:"problem"`
	// Destination is empty until the person chose it.
	Destination string `json:"destination"`
	Entries     uint32 `json:"entries"`
	Bytes       uint64 `json:"bytes"`
	Outcome     string `json:"outcome"`
	// ArrivalPending is set only on the desktop's presentation copy.
	ArrivalPending bool   `json:"arrivalPending,omitempty"`
	Renamed        uint32 `json:"renamed"`
	// Retry: the send ended without arriving and may leave again, to the
	// same destination; the islet keeps its offer open until then.
	Retry bool `json:"retry"`
	// MakeSafe: the send is made safe (ARCHITECTURE.md 11.7, « Rendre
	// sûr »), as the person asked or osixia-atoll-agent imposed; Page of Pages
	// is the page being converted, LeftOut the files that could not be.
	MakeSafe bool   `json:"makeSafe"`
	Page     uint32 `json:"page"`
	Pages    uint32 `json:"pages"`
	LeftOut  uint32 `json:"leftOut"`
	// accepting: osixia-atoll-agent is being asked; Destination is set only once
	// it agreed, so that its state is never read before.
	accepting bool
	// gone: its guest agent went away while accepting or sending, and forgot
	// its files; next is what it offered since it came back, shown once
	// osixia-atoll-agent answered, or once the result of the send was closed.
	gone bool
	next *Offer
	// choice is the destination chosen, from the opening to the answer of
	// osixia-atoll-agent.
	choice string
}

// running tells whether the send of the offer runs, or may already run while
// osixia-atoll-agent is being asked.
func (o *Offer) running() bool {
	return o.accepting || o.Destination != "" && o.Outcome == ""
}

// Coordinator holds one offer per islet.
type Coordinator struct {
	Gateway Gateway
	Agent   Agent
	// Shown requires a visible islet whose viewer currently has focus.
	Shown func(id string) bool
	// Name gives the name of an islet as the interface shows it.
	Name func(id string) string
	// Changed tells the interface that the offers changed; it must not
	// block.
	Changed func()
	// Ended tells the interface that the send of source ended, or could not
	// start (Problem), after
	// Changed; optional, it must not block for long.
	Ended func(source, destination string, sent bool)

	mu           sync.Mutex
	offers       map[string]*Offer
	nextRevision uint64
	// stops end the openings, by source, when the offer goes meanwhile.
	stops map[string]context.CancelFunc
}

func (c *Coordinator) changed() {
	if c.Changed != nil {
		c.Changed()
	}
}

// Offer takes an offer of the gateway, checked again against the contract
// (ARCHITECTURE.md 7.1): an identifier and a name out of it refuse the offer;
// totals out of it make it too large, whatever the gateway said.
func (c *Coordinator) Offer(o *gatewayv1.SendOffer) {
	id := o.GetInstanceId()
	if o.GetOfferId() == 0 || files.CheckName(o.GetName()) != nil || !c.Shown(id) {
		c.Gateway.CloseOffer(id, o.GetOfferId(), false)
		return
	}
	totals := files.Totals{Items: o.GetItemCount(), Files: o.GetFileCount(), Folders: o.GetFolderCount(), Size: o.GetTotalSize()}
	tooLarge := o.GetTooLarge() || totals.Check(files.MaxTotalSize) != nil
	c.mu.Lock()
	if c.offers == nil {
		c.offers = map[string]*Offer{}
	}
	old := c.offers[id]
	if old != nil && old.running() && !old.gone {
		// A send of this islet runs: the gateway only sends again the
		// offer it still has open, after a restart of the interface.
		c.mu.Unlock()
		return
	}
	c.nextRevision++
	offer := &Offer{Revision: c.nextRevision, Source: id, OfferID: o.GetOfferId(), Name: o.GetName(), Items: o.GetItemCount(),
		Files: o.GetFileCount(), Folders: o.GetFolderCount(), Size: o.GetTotalSize(), Skipped: o.GetSkipped(), TooLarge: tooLarge}
	if old != nil && old.running() {
		old.next = offer
		c.mu.Unlock()
		return
	}
	c.stopOpening(id)
	c.offers[id] = offer
	c.mu.Unlock()
	c.changed()
}

// Disconnected forgets the offer of an islet whose guest agent went away, unless
// its send runs: osixia-atoll-agent then says how it ends, and Dismiss gives
// way to what the islet offered since. While osixia-atoll-agent is still being
// asked, AcceptSafe forgets it at the answer. The result of an ended send
// stays until it is closed, without another try.
func (c *Coordinator) Disconnected(id string) {
	c.mu.Lock()
	o := c.offers[id]
	if o != nil && (o.running() || o.Outcome != "") {
		o.gone, o.next = true, nil
		retry := o.Retry
		o.Retry = false
		c.mu.Unlock()
		if retry {
			c.changed()
		}
		return
	}
	if o == nil {
		c.mu.Unlock()
		return
	}
	c.stopOpening(id)
	delete(c.offers, id)
	c.mu.Unlock()
	c.changed()
}

// Offers returns the offers, for the bar.
func (c *Coordinator) Offers() []Offer {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Offer, 0, len(c.offers))
	for _, o := range c.offers {
		out = append(out, *o)
	}
	// In a stable order: each send has its icon in the bar.
	slices.SortFunc(out, func(a, b Offer) int { return strings.Compare(a.Source, b.Source) })
	return out
}

// Decline refuses the offer of source, which sends nothing.
func (c *Coordinator) Decline(source string, revision uint64) {
	c.mu.Lock()
	o := c.offers[source]
	if o == nil || o.Revision != revision || o.Destination != "" || o.accepting {
		c.mu.Unlock()
		return
	}
	c.stopOpening(source)
	delete(c.offers, source)
	c.mu.Unlock()
	c.Gateway.CloseOffer(source, o.OfferID, false)
	c.changed()
}

// errGone says that the offer no longer waits for a destination.
var errGone = errors.New("Cet envoi n’est plus proposé.")

// agentTimeout bounds the answer of osixia-atoll-agent to a send.
const agentTimeout = 10 * time.Second

// Accept gives the choice of the person to osixia-atoll-agent, which checks it and
// opens both files ports, then tells both guest agents. ready, optional, first
// opens the destination and waits for its service, the offer showing
// Opening meanwhile; declining the offer then ends the context of ready,
// and Accept returns without error.
func (c *Coordinator) Accept(ctx context.Context, source, destination string, revision uint64, ready func(context.Context) error) error {
	return c.AcceptSafe(ctx, source, destination, revision, false, ready)
}

// AcceptSafe is Accept, the send made safe when the person asked
// (makeSafe); osixia-atoll-agent also makes safe the sends to an islet whose
// rules want it, whatever this says.
func (c *Coordinator) AcceptSafe(ctx context.Context, source, destination string, revision uint64, makeSafe bool, ready func(context.Context) error) error {
	c.mu.Lock()
	o := c.offers[source]
	switch {
	case o == nil || o.Revision != revision || o.Destination != "" || o.choice != "":
		c.mu.Unlock()
		return errGone
	case o.TooLarge:
		c.mu.Unlock()
		return errors.New("Cet envoi est trop gros.")
	case destination == source:
		c.mu.Unlock()
		return errors.New("Choisissez un autre îlot.")
	}
	o.choice, o.Problem = destination, ""
	if ready != nil {
		rctx, stop := context.WithCancel(ctx)
		o.Opening = destination
		if c.stops == nil {
			c.stops = map[string]context.CancelFunc{}
		}
		c.stops[source] = stop
		c.mu.Unlock()
		c.changed()
		err := ready(rctx)
		c.mu.Lock()
		if c.offers[source] == o {
			c.stopOpening(source)
		}
		o.Opening, o.Waiting = "", false
		if c.offers[source] != o {
			// Declined meanwhile.
			c.mu.Unlock()
			c.changed()
			return nil
		}
		if err != nil {
			o.choice, o.Problem = "", err.Error()
			c.mu.Unlock()
			c.told(source, destination)
			return err
		}
	}
	send := &agentv1.FileSend{Source: source, Destination: destination, OfferId: o.OfferID, ItemCount: o.Items,
		FileCount: o.Files, FolderCount: o.Folders, TotalSize: o.Size, SourceName: files.SafeName(FolderPrefix + c.Name(source)), MakeSafe: makeSafe}
	o.MakeSafe = makeSafe
	o.accepting = true
	c.mu.Unlock()
	actx, cancel := context.WithTimeout(ctx, agentTimeout)
	err := c.Agent.SendFiles(actx, send)
	cancel()
	c.mu.Lock()
	o.accepting, o.choice = false, ""
	if o.gone {
		// The islet lost the files of this offer: a send started, or whose
		// answer was lost, stops here, before the ports are opened to what it
		// may offer now under the same identifier.
		if o.next != nil {
			c.offers[source] = o.next
		} else {
			delete(c.offers, source)
		}
		c.mu.Unlock()
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), agentTimeout)
		_ = c.Agent.CancelSend(cctx, source, o.OfferID)
		cancel()
		c.told(source, destination)
		if err == nil {
			err = errGone
		}
		return err
	}
	if err == nil {
		o.Destination = destination
	} else {
		o.Problem = err.Error()
	}
	c.mu.Unlock()
	if err != nil {
		// Its islets are no longer busy.
		c.told(source, destination)
		return err
	}
	c.Gateway.OpenFiles(source)
	c.Gateway.OpenFiles(destination)
	c.changed()
	return nil
}

// told says that the send of source to destination ended or could not start.
func (c *Coordinator) told(source, destination string) {
	c.changed()
	if c.Ended != nil {
		c.Ended(source, destination, false)
	}
}

// Problem is why the last destination chosen for the offer of source did not
// receive it, empty without any.
func (c *Coordinator) Problem(source string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if o := c.offers[source]; o != nil {
		return o.Problem
	}
	return ""
}

// Waiting marks that the destination of the offer of source, which opens,
// has been waited for a while: the bar asks to log in there.
func (c *Coordinator) Waiting(source string) {
	c.mu.Lock()
	o := c.offers[source]
	if o == nil || o.Opening == "" || o.Waiting {
		c.mu.Unlock()
		return
	}
	o.Waiting = true
	c.mu.Unlock()
	c.changed()
}

// stopOpening ends the opening of the offer of source, if any; c.mu held.
func (c *Coordinator) stopOpening(source string) {
	if stop := c.stops[source]; stop != nil {
		stop()
		delete(c.stops, source)
	}
}

// Busy lists the islets of the sends being opened, accepted or running: the
// source and the destination need to run until the send ends.
func (c *Coordinator) Busy() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []string
	for _, o := range c.offers {
		switch {
		case o.choice != "":
			ids = append(ids, o.Source, o.choice)
		case o.Destination != "" && o.Outcome == "":
			ids = append(ids, o.Source, o.Destination)
		}
	}
	return ids
}

// Cancel stops the running send of source.
func (c *Coordinator) Cancel(ctx context.Context, source string) error {
	c.mu.Lock()
	o := c.offers[source]
	if o == nil || o.Destination == "" || o.Outcome != "" {
		c.mu.Unlock()
		return nil
	}
	id := o.OfferID
	c.mu.Unlock()
	return c.Agent.CancelSend(ctx, source, id)
}

// DeclineUnchosen abandons the offer of source if it still awaits a
// destination. Check and removal are atomic with Accept: hiding the chooser
// cannot cancel a destination already opening, an authorization in flight
// or a running send.
func (c *Coordinator) DeclineUnchosen(source string, revision uint64) {
	c.mu.Lock()
	o := c.offers[source]
	if o == nil || o.Revision != revision || o.Destination != "" || o.Opening != "" || o.choice != "" || o.accepting {
		c.mu.Unlock()
		return
	}
	declined := *o
	delete(c.offers, source)
	c.mu.Unlock()
	c.Gateway.CloseOffer(declined.Source, declined.OfferID, false)
	c.changed()
}

// Dismiss forgets the ended send of source, once its « Fermer » was
// clicked; one kept for another try closes its offer then. What its islet
// offered since it came back shows then, never in place of a result unread.
func (c *Coordinator) Dismiss(source string) {
	c.mu.Lock()
	o := c.offers[source]
	if o == nil || o.Outcome == "" {
		c.mu.Unlock()
		return
	}
	delete(c.offers, source)
	if o.next != nil {
		c.offers[source] = o.next
	}
	c.mu.Unlock()
	if o.Retry {
		c.Gateway.CloseOffer(o.Source, o.OfferID, false)
	}
	c.changed()
}

// retryable says whether an ended send may leave again, the same files to
// the same destination: a failure of one side, or a lack of room or time.
// Sent, canceled by the person, or files changed meanwhile (the plan of the
// islet no longer holds), it may not.
func retryable(outcome string) bool {
	switch outcome {
	case NoSpace, Busy, SourceFailed, DestinationFailed, Failed, ConversionFailed:
		return true
	}
	return false
}

// Retry puts an ended send kept for another try back before its choice and
// returns its destination, and whether it was asked made safe, for Accept:
// osixia-atoll-agent checks it again as any send. The islet kept the offer
// open, which serves its files again.
func (c *Coordinator) Retry(source string, revision uint64) (string, bool, error) {
	c.mu.Lock()
	o := c.offers[source]
	if o == nil || o.Revision != revision || !o.Retry {
		c.mu.Unlock()
		return "", false, errGone
	}
	destination, safe := o.Destination, o.MakeSafe
	o.Destination, o.Outcome, o.Retry, o.Problem = "", "", false, ""
	o.Entries, o.Bytes, o.Renamed, o.Page, o.Pages, o.LeftOut = 0, 0, 0, 0, 0, 0
	c.mu.Unlock()
	c.changed()
	return destination, safe, nil
}

// Update follows the sends osixia-atoll-agent reports; an ended one closes its
// offer, unless it may be tried again (Retry): the offer then stays open in
// the islet until the person tries again or closes the view. A send
// accepted that osixia-atoll-agent no longer knows, after its restart, failed.
// osixia-atoll-agent lists the sends in their order and keeps ended ones a while:
// the last one of an offer is its current try. An islet whose guest agent
// went away meanwhile has nothing left to close nor to send again.
func (c *Coordinator) Update(states []*agentv1.FileSendState) {
	type ending struct {
		source      string
		destination string
		offer       uint32
		sent        bool
		kept        bool
	}
	var endings []ending
	c.mu.Lock()
	changed := false
	for _, o := range c.offers {
		if o.Destination == "" || o.Outcome != "" {
			continue
		}
		var st *agentv1.FileSendState
		for _, s := range states {
			if s.Source == o.Source && s.OfferId == o.OfferID {
				st = s
			}
		}
		before := *o
		if st == nil {
			o.Outcome = Failed
		} else {
			o.Entries, o.Bytes, o.Renamed = st.Entries, st.Bytes, st.Renamed
			// Made safe by osixia-atoll-agent too when the destination wants it.
			o.MakeSafe = o.MakeSafe || st.MakeSafe
			o.Page, o.Pages, o.LeftOut = st.Page, st.Pages, st.LeftOut
			o.Outcome = outcome(st.Outcome)
		}
		if o.Outcome != "" {
			o.Retry = retryable(o.Outcome) && !o.gone
			endings = append(endings, ending{source: o.Source, destination: o.Destination, offer: o.OfferID, sent: o.Outcome == Sent, kept: o.Retry || o.gone})
		}
		changed = changed || before != *o
	}
	c.mu.Unlock()
	for _, e := range endings {
		if !e.kept {
			c.Gateway.CloseOffer(e.source, e.offer, e.sent)
		}
	}
	if changed {
		c.changed()
	}
	if c.Ended != nil {
		for _, e := range endings {
			c.Ended(e.source, e.destination, e.sent)
		}
	}
}

func outcome(o agentv1.FileSendState_Outcome) string {
	switch o {
	case agentv1.FileSendState_OUTCOME_UNSPECIFIED:
		return ""
	case agentv1.FileSendState_OUTCOME_SENT:
		return Sent
	case agentv1.FileSendState_OUTCOME_NO_SPACE:
		return NoSpace
	case agentv1.FileSendState_OUTCOME_DESTINATION_BUSY:
		return Busy
	case agentv1.FileSendState_OUTCOME_SOURCE_CANCELED:
		return SourceCanceled
	case agentv1.FileSendState_OUTCOME_CANCELED:
		return Canceled
	case agentv1.FileSendState_OUTCOME_SOURCE_FAILED:
		return SourceFailed
	case agentv1.FileSendState_OUTCOME_DESTINATION_FAILED:
		return DestinationFailed
	case agentv1.FileSendState_OUTCOME_CONVERSION_FAILED:
		return ConversionFailed
	}
	return Failed
}
