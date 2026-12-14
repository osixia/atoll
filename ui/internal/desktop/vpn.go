package desktop

import (
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
)

// SaveVPN saves a connection, and returns what was left out of it, for the
// person: the commands of an imported configuration, never run.
func (p *API) SaveVPN(in agentclient.Input) (string, error) {
	if p.app.Agent == nil {
		return "", errors.New("La gestion des connexions n’est pas disponible en démo.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.Save(ctx, in)
}
func (p *API) DeleteVPN(id string) error {
	if p.app.Agent == nil {
		return errors.New("La gestion des connexions n’est pas disponible en démo.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.Delete(ctx, id)
}
func (p *API) SetVPNUses(id string, uses []agentclient.Use) error {
	if p.app.Agent == nil {
		return errors.New("La gestion des connexions n’est pas disponible en démo.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	_, tunnels := p.app.Agent.Snapshot()
	var affected []string
	for _, t := range tunnels {
		if t.ID == id {
			for _, u := range t.Uses {
				affected = append(affected, u.Environment)
			}
		}
	}
	for _, u := range uses {
		if !slices.Contains(affected, u.Environment) {
			affected = append(affected, u.Environment)
		}
	}
	// Each islet in use has its TAP from the agent, which puts its card on it.
	if engine, ok := p.app.Environments.Engine.(*environments.Libvirt); ok {
		for _, env := range affected {
			// The computer has no VM of its own.
			if env == agentclient.HostEnvironment {
				continue
			}
			_, ok := environments.Find(env)
			if !ok {
				return errors.New("Îlot inconnu.")
			}
			state, err := engine.State(ctx, env)
			if err != nil {
				return err
			}
			if state == environments.StateAbsent {
				continue
			}
			if p.app.Agent.Tap(env) == "" {
				return errors.New("Le service Osixia Atoll n’est pas disponible.")
			}
		}
	}
	return p.app.Agent.SetUses(ctx, id, uses)
}

// SetLocalNetwork lets an environment reach the local network of the
// computer, its printers and storage, or the Internet only; the agent
// decides and keeps it.
func (p *API) SetLocalNetwork(id string, on bool) error {
	if p.app.Agent == nil {
		return errors.New("Ce réglage n’est pas disponible en démo.")
	}
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.SetLocalNetwork(ctx, id, on)
}

// SetTunnelsOnly keeps an environment, or the computer (HostEnvironment),
// from going anywhere outside its connections, or lets it go directly to
// the Internet beside them; the agent decides and keeps it.
func (p *API) SetTunnelsOnly(id string, on bool) error {
	if p.app.Agent == nil {
		return errors.New("Ce réglage n’est pas disponible en démo.")
	}
	if _, ok := environments.Find(id); !ok && id != agentclient.HostEnvironment {
		return errors.New("Îlot inconnu.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.SetTunnelsOnly(ctx, id, on)
}

// SetEnvironmentMedium lets an environment use the network while the
// computer is connected by cable, or by Wi-Fi (wifi), or keeps it from it;
// the agent decides and keeps it.
func (p *API) SetEnvironmentMedium(id string, wifi, on bool) error {
	if p.app.Agent == nil {
		return errors.New("Ce réglage n’est pas disponible en démo.")
	}
	if _, ok := environments.Find(id); !ok {
		return errors.New("Îlot inconnu.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.SetMedium(ctx, id, wifi, on)
}

// SavePlace saves a private network, new without identifier; the agent
// checks it again.
func (p *API) SavePlace(in agentclient.Place) error {
	if p.app.Agent == nil {
		return errors.New("La gestion des réseaux privés n’est pas disponible en démo.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.SavePlace(ctx, in)
}

// DeletePlace deletes a private network: its remote connection leads
// nowhere any more, and its environments no longer reach it.
func (p *API) DeletePlace(id string) error {
	if p.app.Agent == nil {
		return errors.New("La gestion des réseaux privés n’est pas disponible en démo.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.DeletePlace(ctx, id)
}

// tellRunning tells the agent which environments run, whose tunnels it
// keeps up; one paused, in standby or stopped uses none (ARCHITECTURE.md 9):
// its private networks come back a few seconds after it resumes. Nor does
// one whose network is cut: its VM has no network card. A state not known
// yet counts as running.
func (a *App) tellRunning() {
	if a.Agent == nil {
		return
	}
	var running, started []string
	for _, s := range a.Environments.Statuses() {
		if (s.State == environments.StateRunning || s.State == environments.StateUnknown) && a.environmentNetwork(s.ID) {
			running = append(running, s.ID)
		}
		// Every islet that ran, its network cut or not: never taken in its
		// state of base by the agent. A state not known yet counts.
		switch s.State {
		case environments.StateRunning, environments.StatePaused, environments.StateSaved, environments.StateUnknown:
			started = append(started, s.ID)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.Agent.SetRunning(ctx, running, started); err != nil {
		log.Printf("network: running islets not told: %v", err)
	}
}

// privateShield is the state of the private networks environment uses now,
// that of the one that goes worst, as their shield shows it; empty without
// any (bar.Indicators.Private).
func (a *App) privateShield(environment string) string {
	if a.Agent == nil {
		return ""
	}
	_, tunnels := a.Agent.Snapshot()
	return privateShieldFor(tunnels, environment)
}

// Shared aggregate for the bar and the control centre: inactive connections
// do not contribute, and a required connection contributes even with On false.
func privateShieldFor(tunnels []settings.Tunnel, environment string) string {
	order := []string{"failed", "warning", "connecting", "off", "on", "verified"}
	worst := ""
	for _, t := range tunnels {
		if !t.Active(environment) {
			continue
		}
		state := "on"
		switch t.Link {
		case settings.LinkFailed:
			state = "failed"
		case settings.LinkConnecting:
			state = "connecting"
		case settings.LinkOff, settings.LinkAway:
			state = "off"
		case settings.LinkInternal:
			state = "verified"
		case settings.LinkOn:
			if t.Probe == "unreachable" {
				state = "warning"
			} else if t.Probed && t.Probe == "reachable" {
				state = "verified"
			}
		}
		if worst == "" || slices.Index(order, state) < slices.Index(order, worst) {
			worst = state
		}
	}
	return worst
}

// EnrolOrgVPN enrols this computer in the private network of the
// organisation key with the answer of its administrator to its request: the
// address of this computer in a tunnel of WireGuard, or its certificate for
// IKEv2, chosen on a key; in the administrator mode, which osixia-atoll-agent
// checks, with the certificate against the key of this computer.
func (p *API) EnrolOrgVPN(key, address string, certificate *agentclient.USBFile) error {
	if p.app.Agent == nil {
		return errors.New("La gestion des réseaux privés n’est pas disponible ici.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	var addresses []string
	if a := strings.TrimSpace(address); a != "" {
		addresses = []string{a}
	}
	return p.app.Agent.EnrolOrgVPN(ctx, key, addresses, certificate)
}

// SaveOrgVPNRequest writes the request of this computer for the private
// network of the organisation key, public, on the USB key device (its
// identifier in the list of the devices), for its administrator; it gives
// where, for the person.
func (p *API) SaveOrgVPNRequest(key, device string) (string, error) {
	if p.app.Agent == nil {
		return "", errors.New("La gestion des réseaux privés n’est pas disponible ici.")
	}
	busID, ok := keyBusID(device)
	if !ok || busID == "" {
		return "", errors.New("Choisissez une clé USB.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return p.app.Agent.SaveOrgVPNRequest(ctx, key, busID)
}

// SetOrgVPNLogin gives the private network of the organisation key, of
// IKEv2 by person, her account, which osixia-atoll-agent keeps and gives the VPN VM
// alone; both empty, forgets it. osixia-atoll-agent checks them and the right to
// connect.
func (p *API) SetOrgVPNLogin(key, identity, password string) error {
	if p.app.Agent == nil {
		return errors.New("La gestion des réseaux privés n’est pas disponible ici.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer p.app.NetworkChanged()
	return p.app.Agent.SetOrgVPNLogin(ctx, key, strings.TrimSpace(identity), password)
}
