package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// assistance keeps the request for assistance of the person open until the
// MDM says it has it (ARCHITECTURE.md 7.3, « Demande d’assistance »), one at
// a time: in the folder of osixia-atoll-agent in her space, since she wrote
// it. It leaves with an exchange made while that space is open.
type assistance struct {
	mu    sync.Mutex
	files personaldir.Files
	kept  *agentv1.KeptAssistance
	// name is that of the computer on its screens.
	name    func() string
	changed func()
	now     func() time.Time
}

const (
	assistanceFile = "assistance.pb"
	maxAssistance  = 8 << 10
)

var (
	errAssistanceWaiting = errors.New("Votre demande précédente n’est pas encore partie. Elle partira toute seule.")
	errAssistanceLong    = fmt.Errorf("Votre message est trop long : %d caractères au plus.", mdmexchange.MaxAssistanceText)
)

func newAssistance(name func() string, changed func()) *assistance {
	return &assistance{files: personaldir.Closed{}, kept: &agentv1.KeptAssistance{}, name: name, changed: changed, now: time.Now}
}

// reload takes the request of the space now open, or none; one not valid is
// none.
func (a *assistance) reload(files personaldir.Files) {
	kept := &agentv1.KeptAssistance{}
	data, err := files.Read(assistanceFile, maxAssistance)
	if err == nil {
		if err = strict.Unmarshal(data, kept); err == nil && len(kept.Id) != 0 {
			err = mdmexchange.CheckAssistance(&mdmexchangev1.AssistanceRequest{Id: kept.Id, Text: kept.Text})
		}
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("assistance: request of the person not read: %v", err)
		}
		kept = &agentv1.KeptAssistance{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.files, a.kept = files, kept
}

// save keeps next, a.mu held.
func (a *assistance) save(next *agentv1.KeptAssistance) error {
	data, err := proto.Marshal(next)
	if err != nil {
		return err
	}
	if err := a.files.Write(assistanceFile, data); err != nil {
		return err
	}
	a.kept = next
	return nil
}

// ask keeps a request with text, as the person typed it.
func (a *assistance) ask(text string) error {
	text = mdmexchange.CleanAssistance(text)
	if utf8.RuneCountInString(text) > mdmexchange.MaxAssistanceText {
		return errAssistanceLong
	}
	id := make([]byte, mdmexchange.AssistanceID)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.kept.Id) != 0 {
		return errAssistanceWaiting
	}
	return a.save(&agentv1.KeptAssistance{Id: id, Text: text, ReceivedUnix: a.kept.ReceivedUnix})
}

// assistanceToSend is the request waiting for the MDM, as its client sends
// it at each exchange (Exchange.assistance) until confirmAssistance; nil
// without one, or without a space open.
func (a *assistance) assistanceToSend() *mdmexchangev1.AssistanceRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.kept.Id) == 0 {
		return nil
	}
	return &mdmexchangev1.AssistanceRequest{Id: bytes.Clone(a.kept.Id), Text: a.kept.Text, ComputerName: a.name()}
}

// confirmAssistance is the MDM saying it durably keeps the request id
// (Answer.assistance): what the person wrote is erased here. False, nothing
// done, for one not waiting. After an error, it is sent again, which the MDM
// knows. Called by the client of the MDM alone, from its answer.
func (a *assistance) confirmAssistance(id []byte) (bool, error) {
	a.mu.Lock()
	if len(a.kept.Id) == 0 || !bytes.Equal(id, a.kept.Id) {
		a.mu.Unlock()
		return false, nil
	}
	err := a.save(&agentv1.KeptAssistance{ReceivedUnix: a.now().Unix()})
	a.mu.Unlock()
	if err != nil {
		return false, err
	}
	a.changed()
	return true, nil
}

// state is what the interface is told, nil when the person never asked.
func (a *assistance) state() *agentv1.Assistance {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.kept.Id) == 0 && a.kept.ReceivedUnix == 0 {
		return nil
	}
	return &agentv1.Assistance{Waiting: len(a.kept.Id) != 0, ReceivedUnix: a.kept.ReceivedUnix}
}

// withAssistance keeps the request the person makes and asks for an exchange
// at once, and tells where it is in every response, as withMDMSync does for
// the exchanges and under the same conditions.
func withAssistance(call func(context.Context, *agentv1.Request) *agentv1.Response, a *assistance, sync mdmSyncer, spaceOpen func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		if r.Action == agentv1.Action_ACTION_ASK_ASSISTANCE {
			if sync == nil || !sync.Status().Managed {
				err = errNoMDM
			} else if err = a.ask(r.AssistanceText); err == nil {
				sync.Sync()
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		if err != nil {
			response.Error = err.Error()
		}
		if sync != nil && spaceOpen() && sync.Status().Managed {
			response.Assistance = a.state()
		}
		return response
	}
}
