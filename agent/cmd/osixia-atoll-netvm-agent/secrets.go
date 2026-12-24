package main

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// The connections come without their secrets (ARCHITECTURE.md 11.6.3):
// NetworkManager asks for the secret of one when it is about to join its
// network, from the connection asked by osixia-atoll-agent as by itself,
// and osixia-atoll-netvm-agent, its secret agent, asks osixia-atoll-agent.
// The secrets received are kept in memory alone, while the connection given
// is the same.
const (
	agentPath        = "/org/freedesktop/NetworkManager/SecretAgent"
	nmAgent          = nmName + ".SecretAgent"
	nmAgentManager   = nmName + ".AgentManager"
	agentManagerPath = nmPath + "/AgentManager"
	noSecrets        = nmAgent + ".NoSecrets"
	// NetworkManager asks for new secrets once those it had failed: the
	// network refused them, and osixia-atoll-agent asks the person.
	requestNew = 0x2
	// secretTime bounds the wait for an answer of osixia-atoll-agent.
	secretTime = 20 * time.Second
)

// The settings of NetworkManager that hold the secret of each security.
var secretSetting = map[netvmv1.Security]string{
	netvmv1.Security_SECURITY_PERSONAL:   "802-11-wireless-security",
	netvmv1.Security_SECURITY_ENTERPRISE: "802-1x",
}

// secretAgent is the secret agent of NetworkManager. Its exported methods are
// those of the interface nmAgent, called on the bus of the VM.
type secretAgent struct {
	m *manager

	mu sync.Mutex
	// send writes on the port of osixia-atoll-agent and status sends it the
	// state of the VM, nil while the port is closed.
	send   func(*netvmv1.VmMessage) error
	status func() error
	next   uint64
	// waiting are the requests waiting for their answer, by id.
	waiting map[uint64]chan *netvmv1.Secret
}

// register makes osixia-atoll-netvm-agent the secret agent of NetworkManager,
// before any connection is given.
func (a *secretAgent) register() error {
	if err := a.m.conn.Export(a, agentPath, nmAgent); err != nil {
		return err
	}
	return a.m.conn.Object(nmName, agentManagerPath).Call(nmAgentManager+".Register", 0, "osixia-atoll-netvm-agent").Err
}

// attach gives the port of osixia-atoll-agent, detach takes it back: the
// requests waiting fail.
func (a *secretAgent) attach(send func(*netvmv1.VmMessage) error, status func() error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.send, a.status = send, status
}

func (a *secretAgent) detach() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.send, a.status = nil, nil
	for id, done := range a.waiting {
		done <- nil
		delete(a.waiting, id)
	}
}

// answer gives the answer of osixia-atoll-agent to the request waiting for it.
func (a *secretAgent) answer(s *netvmv1.Secret) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if done, ok := a.waiting[s.Request]; ok {
		done <- s
		delete(a.waiting, s.Request)
	}
}

// ask asks osixia-atoll-agent for the secret of connection id, or of the
// account of the Ethernet card mac, after the state of the VM: it gives it
// only for a network the VM says in range, a card it says plugged.
func (a *secretAgent) ask(id, mac string) (*netvmv1.Secret, error) {
	a.mu.Lock()
	if a.send == nil {
		a.mu.Unlock()
		return nil, errors.New("no port")
	}
	a.next++
	request := a.next
	done := make(chan *netvmv1.Secret, 1)
	if a.waiting == nil {
		a.waiting = map[uint64]chan *netvmv1.Secret{}
	}
	a.waiting[request] = done
	send, status := a.send, a.status
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.waiting, request)
		a.mu.Unlock()
	}()
	if err := status(); err != nil {
		return nil, err
	}
	if err := send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_SecretRequest{SecretRequest: &netvmv1.SecretRequest{Id: request, Connection: id, Ethernet: mac}}}); err != nil {
		return nil, err
	}
	select {
	case s := <-done:
		if s == nil {
			return nil, errors.New("port closed")
		}
		return s, nil
	case <-time.After(secretTime):
		return nil, errors.New("no answer")
	}
}

// fromNetworkManager tells whether sender is NetworkManager.
func (a *secretAgent) fromNetworkManager(sender dbus.Sender) bool {
	var owner string
	if a.m.conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, nmName).Store(&owner) != nil {
		return false
	}
	return owner != "" && string(sender) == owner
}

// GetSecrets gives NetworkManager the secret of a connection given, kept or
// asked of osixia-atoll-agent.
func (a *secretAgent) GetSecrets(sender dbus.Sender, connection map[string]map[string]dbus.Variant, _ dbus.ObjectPath, setting string, _ []string, flags uint32) (map[string]map[string]dbus.Variant, *dbus.Error) {
	refused := dbus.NewError(noSecrets, []any{"no secrets"})
	if !a.fromNetworkManager(sender) {
		return nil, refused
	}
	id := value[string](connection["connection"], "id")
	if strings.HasPrefix(id, wiredPrefix) {
		return a.wiredSecrets(id, setting, flags)
	}
	m := a.m
	m.mu.Lock()
	n, kept := m.given[id], m.secrets[id]
	if flags&requestNew != 0 {
		delete(m.secrets, id)
	}
	m.mu.Unlock()
	if n == nil || setting != secretSetting[n.Security] || n.GetEnterprise().GetMethod() == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS {
		return nil, refused
	}
	if flags&requestNew != 0 {
		// Refused by the network: never tried again from here.
		return nil, refused
	}
	if kept == nil || !bytes.Equal(kept.Mark, n.Secret) {
		s, err := a.ask(id, "")
		switch {
		case err != nil:
			log.Printf("secret of %s: %v", id, err)
			return nil, refused
		case s.Refused:
			log.Printf("secret of %s refused", id)
			return nil, refused
		}
		if err := netvm.ValidateSecret(s, n); err != nil {
			log.Printf("secret of %s: %v", id, err)
			return nil, refused
		}
		m.mu.Lock()
		if g := m.given[id]; g != nil && bytes.Equal(g.Secret, s.Mark) {
			m.secrets[id] = s
		}
		m.mu.Unlock()
		kept = s
	}
	if n.Security == netvmv1.Security_SECURITY_ENTERPRISE {
		return map[string]map[string]dbus.Variant{setting: {"password": dbus.MakeVariant(kept.AccountPassword)}}, nil
	}
	return map[string]map[string]dbus.Variant{setting: {"psk": dbus.MakeVariant(kept.Password)}}, nil
}

// wiredSecrets gives NetworkManager the password of the account of the
// Ethernet card of connection id, kept or asked of osixia-atoll-agent, as
// GetSecrets for Wi-Fi.
func (a *secretAgent) wiredSecrets(id, setting string, flags uint32) (map[string]map[string]dbus.Variant, *dbus.Error) {
	refused := dbus.NewError(noSecrets, []any{"no secrets"})
	m := a.m
	m.mu.Lock()
	w, kept := m.givenWired[id], m.secrets[id]
	if flags&requestNew != 0 {
		delete(m.secrets, id)
	}
	m.mu.Unlock()
	if w == nil || w.Enterprise == nil || w.Enterprise.Method == netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS || setting != "802-1x" || flags&requestNew != 0 {
		// Refused by the network: never tried again from here.
		return nil, refused
	}
	if kept == nil || !bytes.Equal(kept.Mark, w.Secret) {
		s, err := a.ask("", w.Mac)
		switch {
		case err != nil:
			log.Printf("secret of %s: %v", id, err)
			return nil, refused
		case s.Refused:
			log.Printf("secret of %s refused", id)
			return nil, refused
		}
		if err := netvm.ValidateWiredSecret(s, w); err != nil {
			log.Printf("secret of %s: %v", id, err)
			return nil, refused
		}
		m.mu.Lock()
		if g := m.givenWired[id]; g != nil && bytes.Equal(g.Secret, s.Mark) {
			m.secrets[id] = s
		}
		m.mu.Unlock()
		kept = s
	}
	return map[string]map[string]dbus.Variant{setting: {"password": dbus.MakeVariant(kept.AccountPassword)}}, nil
}

// CancelGetSecrets: a request waiting ends by itself, within secretTime.
func (a *secretAgent) CancelGetSecrets(_ dbus.ObjectPath, _ string) *dbus.Error { return nil }

// SaveSecrets and DeleteSecrets: osixia-atoll-agent keeps the secrets.
func (a *secretAgent) SaveSecrets(_ map[string]map[string]dbus.Variant, _ dbus.ObjectPath) *dbus.Error {
	return nil
}

func (a *secretAgent) DeleteSecrets(_ map[string]map[string]dbus.Variant, _ dbus.ObjectPath) *dbus.Error {
	return nil
}
