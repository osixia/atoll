package desktop

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage"
	"github.com/osixia/atoll/ui/internal/environments"
	gatewayv1 "github.com/osixia/atoll/ui/internal/gatewayproto/v1"
	"google.golang.org/protobuf/proto"
)

type GuestUpdateStatus struct {
	Message string `json:"message"`
	Busy    bool   `json:"busy"`
	Retry   bool   `json:"retry"`
}
type guestUpdateTracking struct {
	mu              sync.Mutex
	status          map[string]GuestUpdateStatus
	capabilities    map[string]*updatev1.Capability
	active          map[string]bool
	attempted       map[string]string
	last            map[string]time.Time
	running         bool
	queued          map[string]*gatewayv1.UpdateCapability
	inflight        map[string]string
	lastFingerprint map[string]string
	// versions is the version of the service of each islet connected, told by
	// osixia-atoll-agent from its fingerprint; empty when unknown.
	versions map[string]string
}

func (t *guestUpdateTracking) init() {
	if t.status == nil {
		t.status = map[string]GuestUpdateStatus{}
		t.capabilities = map[string]*updatev1.Capability{}
		t.active = map[string]bool{}
		t.attempted = map[string]string{}
		t.last = map[string]time.Time{}
		t.queued = map[string]*gatewayv1.UpdateCapability{}
		t.inflight = map[string]string{}
		t.lastFingerprint = map[string]string{}
		t.versions = map[string]string{}
	}
}

func (a *App) guestUpdateSnapshot() map[string]GuestUpdateStatus {
	t := &a.guestUpdate
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]GuestUpdateStatus{}
	for id, s := range t.status {
		out[id] = s
	}
	return out
}
func (a *App) guestUpdateStatus(id string, s GuestUpdateStatus) {
	t := &a.guestUpdate
	t.mu.Lock()
	t.init()
	if s.Message == "" {
		delete(t.status, id)
	} else {
		t.status[id] = s
	}
	t.mu.Unlock()
	a.emit("network:changed", nil)
}

func (a *App) guestUpdateCapability(event *gatewayv1.UpdateCapability) {
	a.observeGuestUpdate(event)
}
func (a *App) observeGuestUpdate(event *gatewayv1.UpdateCapability) {
	if event == nil || a.Agent == nil || a.Gateway == nil {
		return
	}
	id := event.InstanceId
	if _, ok := environments.Find(id); !ok {
		return
	}
	cap := event.Capability
	if cap == nil {
		a.guestUpdateStatus(id, GuestUpdateStatus{Message: "Le service de mise à jour doit être installé une première fois dans cet îlot."})
		return
	}
	if guestpackage.CheckCapability(cap) != nil {
		return
	}
	cap = proto.Clone(cap).(*updatev1.Capability)
	fingerprint := fmt.Sprintf("%s/%d/%t/%t", hex.EncodeToString(cap.Sha256), cap.UpdaterProtocol, cap.HealthPending, cap.PreviousUpdateFailed)
	t := &a.guestUpdate
	t.mu.Lock()
	t.init()
	t.capabilities[id] = cap
	if t.active[id] {
		// The same announce during a try is kept too: the islet says it is
		// free again, after a sending the try may have waited for.
		t.queued[id] = &gatewayv1.UpdateCapability{InstanceId: id, Capability: cap}
		t.mu.Unlock()
		return
	}
	if t.attempted[id] == fingerprint {
		if cap.PreviousUpdateFailed {
			t.status[id] = GuestUpdateStatus{Message: "Le nouveau service n’a pas démarré correctement. La version précédente a été rétablie."}
		}
		t.mu.Unlock()
		a.emit("network:changed", nil)
		return
	}
	if t.lastFingerprint[id] == fingerprint && time.Since(t.last[id]) < time.Second {
		t.mu.Unlock()
		return
	}
	if t.running {
		t.queued[id] = &gatewayv1.UpdateCapability{InstanceId: id, Capability: cap}
		t.mu.Unlock()
		return
	}
	t.running = true
	t.active[id] = true
	t.inflight[id] = fingerprint
	t.last[id] = time.Now()
	t.lastFingerprint[id] = fingerprint
	t.mu.Unlock()
	go func() {
		defer func() {
			t.mu.Lock()
			t.active[id] = false
			delete(t.inflight, id)
			t.running = false
			var next *gatewayv1.UpdateCapability
			for other, event := range t.queued {
				next = event
				delete(t.queued, other)
				break
			}
			t.mu.Unlock()
			if next != nil {
				a.observeGuestUpdate(next)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		a.guestUpdateStatus(id, GuestUpdateStatus{Message: "Vérification du service…", Busy: true})
		request, version, err := a.Agent.PrepareGuestUpdate(ctx, id, cap)
		if err == nil && request == nil {
			a.guestServiceVersion(id, cap.Sha256, version)
		}
		if err == nil && request != nil {
			defer func() {
				drop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = a.Agent.DropGuestUpdate(drop, request)
				clear(request.Ticket)
			}()
			a.guestUpdateStatus(id, GuestUpdateStatus{Message: "Mise à jour du service… Vos applications restent ouvertes.", Busy: true})
			a.Gateway.OpenFiles(id)
			err = a.Agent.RunGuestUpdate(ctx, request)
		}
		log.Printf("guest update %s: prepared %t: %v", id, request != nil, err)
		if err == nil {
			t.mu.Lock()
			t.attempted[id] = fingerprint
			t.mu.Unlock()
			if request == nil && cap.HealthPending {
				a.guestUpdateStatus(id, GuestUpdateStatus{Message: "Vérification du redémarrage du service…", Busy: true})
			} else if request == nil {
				a.guestUpdateStatus(id, GuestUpdateStatus{})
			} else {
				a.guestUpdateStatus(id, GuestUpdateStatus{Message: "Service remplacé. Vérification de son redémarrage…"})
			}
			return
		}
		// osixia-atoll-agent tells by the code of its error what holds the update,
		// its words being only for the person.
		code := agentipc.ErrorCodeOf(err)
		if code == agentv1.ErrorCode_ERROR_CODE_BUSY {
			// The islet announces itself again at the end of the sending,
			// kept even during this try: osixia-atoll-agent gives that announce
			// one more try at once (ARCHITECTURE.md 13.1).
			a.guestUpdateStatus(id, GuestUpdateStatus{Message: "La mise à jour attend la fin de l’envoi de fichiers.", Retry: true})
		} else {
			message := "Le service n’a pas pu être mis à jour. La version précédente est conservée."
			var reported *agentipc.Error
			// Trying again changes nothing while the islet and the computer
			// stay as they are.
			retry := code != agentv1.ErrorCode_ERROR_CODE_UPDATER_INCOMPATIBLE
			if code == agentv1.ErrorCode_ERROR_CODE_CATALOGUE_MISSING {
				message = "Les mises à jour du service doivent être préparées sur cet ordinateur."
			} else if (request != nil || !retry) && errors.As(err, &reported) && reported.Message != "" {
				message = reported.Message
			}
			// Publish both together so a reconnect cannot lose the failed attempt.
			t.mu.Lock()
			t.attempted[id] = fingerprint
			t.status[id] = GuestUpdateStatus{Message: message, Retry: retry}
			t.mu.Unlock()
			a.emit("network:changed", nil)
		}
	}()
}

func (p *API) RetryGuestUpdate(id string) error {
	t := &p.app.guestUpdate
	t.mu.Lock()
	cap := t.capabilities[id]
	if cap == nil || t.active[id] {
		t.mu.Unlock()
		return errors.New("La mise à jour n’est pas disponible maintenant.")
	}
	delete(t.attempted, id)
	delete(t.last, id)
	cap = proto.Clone(cap).(*updatev1.Capability)
	t.mu.Unlock()
	p.app.guestUpdateCapability(&gatewayv1.UpdateCapability{InstanceId: id, Capability: cap})
	return nil
}

// guestServiceVersion keeps the version of the service of a connected islet,
// only if it is still the one osixia-atoll-agent was asked about.
func (a *App) guestServiceVersion(id string, sha256 []byte, version string) {
	a.mu.Lock()
	connected := a.instances[id]
	a.mu.Unlock()
	t := &a.guestUpdate
	t.mu.Lock()
	t.init()
	current := t.capabilities[id] != nil && bytes.Equal(t.capabilities[id].Sha256, sha256)
	changed := connected && current && t.versions[id] != version
	if changed {
		t.versions[id] = version
	}
	t.mu.Unlock()
	if changed {
		a.emit("network:changed", nil)
	}
}

// guestServices gives, for each islet whose service is connected, its
// version, empty when unknown.
func (a *App) guestServices() map[string]string {
	a.mu.Lock()
	ids := make([]string, 0, len(a.instances))
	for id := range a.instances {
		ids = append(ids, id)
	}
	a.mu.Unlock()
	t := &a.guestUpdate
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		out[id] = t.versions[id]
	}
	return out
}
