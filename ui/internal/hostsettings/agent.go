package hostsettings

import (
	"github.com/godbus/dbus/v5"
)

// The interface registers with NetworkManager as a secret agent: when the
// saved password of a Wi-Fi network is refused, or missing, NetworkManager
// asks the agents for a new one. The agent declines at once and marks the
// network refused, so that the interface asks for the password in its own
// window instead of a dialog of the desktop.
const (
	agentPath    = dbus.ObjectPath("/org/freedesktop/NetworkManager/SecretAgent")
	agentIface   = nmName + ".SecretAgent"
	agentManager = nmName + ".AgentManager"
	agentID      = "net.osixia.atoll.ui"
	// Settings that hold the password of a personal or enterprise network.
	settingPSK   = "802-11-wireless-security"
	settingEAP   = "802-1x"
	userCanceled = agentIface + ".UserCanceled"
	noSecrets    = agentIface + ".NoSecrets"
	// requestNew asks for new secrets: the saved ones were refused.
	requestNew = 0x2
	// agentOwned marks a secret kept by an agent, such as the keyring of a
	// desktop, rather than by NetworkManager.
	agentOwned = 0x1
)

type agent struct {
	host    *Host
	changed func()
}

// register exports the agent on conn and registers it with NetworkManager.
func (h *Host) register(conn *dbus.Conn, changed func()) error {
	if err := conn.Export(&agent{host: h, changed: changed}, agentPath, agentIface); err != nil {
		return err
	}
	return conn.Object(nmName, nmPath+"/AgentManager").Call(agentManager+".Register", 0, agentID).Err
}

// GetSecrets marks the Wi-Fi network refused and declines. A secret kept by
// another agent and not refused is left to that agent.
func (a *agent) GetSecrets(connection map[string]map[string]dbus.Variant, _ dbus.ObjectPath, setting string, _ []string, flags uint32) (map[string]map[string]dbus.Variant, *dbus.Error) {
	wifi, ok := connection["802-11-wireless"]
	if !ok || (setting != settingPSK && setting != settingEAP) {
		return nil, dbus.NewError(noSecrets, []any{"Secret inconnu de l’interface Osixia Atoll."})
	}
	if flags&requestNew == 0 && secretFlags(connection[setting])&agentOwned != 0 {
		return nil, dbus.NewError(noSecrets, []any{"Secret gardé par un autre agent."})
	}
	a.host.refuse(networkID(value[[]byte](wifi, "ssid")))
	if a.changed != nil {
		a.changed()
	}
	return nil, dbus.NewError(userCanceled, []any{"Le mot de passe est demandé dans l’interface Osixia Atoll."})
}

// secretFlags returns the flags of the password of a setting.
func secretFlags(setting map[string]dbus.Variant) uint32 {
	return value[uint32](setting, "psk-flags") | value[uint32](setting, "password-flags")
}

func (a *agent) CancelGetSecrets(dbus.ObjectPath, string) *dbus.Error { return nil }

// The secrets stay in the connections, which NetworkManager keeps itself.
func (a *agent) SaveSecrets(map[string]map[string]dbus.Variant, dbus.ObjectPath) *dbus.Error {
	return nil
}
func (a *agent) DeleteSecrets(map[string]map[string]dbus.Variant, dbus.ObjectPath) *dbus.Error {
	return nil
}

// refuse records that the password of a network was refused.
func (h *Host) refuse(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.refused[id] = true
}
