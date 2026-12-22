package agentipc

import "path/filepath"

// ManagedDisplaySocket is the session-facing SPICE relay of a managed
// islet. The agent authorizes the peer and its current owner.
func ManagedDisplaySocket(id string) string {
	return filepath.Join("/run/osixia-atoll/managed-islets", id, "spice.sock")
}

// ManagedTPMSocket connects QEMU to the private emulator for this islet.
func ManagedTPMSocket(id string) string {
	return filepath.Join("/run/osixia-atoll/managed-islets", id, "tpm", "ctrl.sock")
}

// ManagedAudioRuntime is the private PipeWire runtime of a dedicated QEMU.
func ManagedAudioRuntime(id string) string {
	return filepath.Join("/run/osixia-atoll/managed-islets", id, "audio")
}

// ManagedGuestAgentDir holds one directory per managed islet, made by the
// agent and modifiable by root only, where libvirt binds the channel of its
// guest agent (ARCHITECTURE.md 7.1). The guest gateway watches it.
const ManagedGuestAgentDir = "/run/osixia-atoll/guest-agent"

// GuestGatewayGroup is the group of the guest gateway, a system service
// under its own account (ARCHITECTURE.md 7.1): the agent gives it the guest
// agent channels of the islets of the person open, and of no other.
const GuestGatewayGroup = "osixia-atoll-guest-gateway"

// GuestGatewaySocket is where the interface reaches the guest gateway, made
// by systemd (osixia-atoll-guest-gateway.socket), root's alone until the
// agent gives it to the account it serves, and to no other.
const GuestGatewaySocket = "/run/osixia-atoll/guest-gateway.sock"

// ManagedGuestAgentSocket is the guest agent channel of a managed islet.
func ManagedGuestAgentSocket(id string) string {
	return filepath.Join(ManagedGuestAgentDir, id, "guest-agent.sock")
}

// ManagedFilesSocket is the files port of a managed islet, reached by the
// agent only (ARCHITECTURE.md 11.7).
func ManagedFilesSocket(id string) string {
	return filepath.Join("/run/osixia-atoll/managed-islets", id, "files.sock")
}

// PortalDisplaySocket is the session-facing SPICE relay of the captive
// portal VM, piloted by osixia-atoll-agent (ARCHITECTURE.md 9.4).
const PortalDisplaySocket = "/run/osixia-atoll/portal/spice.sock"

// ManagedSpeakerSocket carries one SpeakerReady byte then raw stereo PCM,
// from the relay osixia-atoll-agent starts while the islet may play
// (ARCHITECTURE.md 10.1).
func ManagedSpeakerSocket(id string) string {
	return filepath.Join(filepath.Dir(ManagedDisplaySocket(id)), "speaker.sock")
}

// ManagedMicrophoneSocket carries one MicrophoneReady byte to the session,
// then raw mono PCM from it, to the relay osixia-atoll-agent starts while
// the islet may take the microphone (ARCHITECTURE.md 10.1).
func ManagedMicrophoneSocket(id string) string {
	return filepath.Join(filepath.Dir(ManagedDisplaySocket(id)), "microphone.sock")
}

const (
	SpeakerReady    byte = 1
	MicrophoneReady byte = 2
)
