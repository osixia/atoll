package agentclient

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

// Firmware is what osixia-atoll-agent read of the protections the firmware
// and the processor of the computer give (ARCHITECTURE.md 11.1.3), each
// "on", "off", "absent" (the computer does not have it) or "unknown":
// information for the administrator, which nothing decides from.
type Firmware struct {
	SecureBoot      string `json:"secureBoot"`
	MemoryErased    string `json:"memoryErased"`
	MemoryEncrypted string `json:"memoryEncrypted"`
	DMA             string `json:"dma"`
	TPM             string `json:"tpm"`
	// AuthenticatedDisk is "off" when the organization asks for it on a
	// computer installed without, "absent" when neither (ARCHITECTURE.md
	// 6.0.1, « Chiffrement authentifié »).
	AuthenticatedDisk string `json:"authenticatedDisk"`
}

func firmwareState(p agentv1.FirmwareProtection) string {
	switch p {
	case agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ON:
		return "on"
	case agentv1.FirmwareProtection_FIRMWARE_PROTECTION_OFF:
		return "off"
	case agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ABSENT:
		return "absent"
	}
	return "unknown"
}

// Firmware gives the protections of the firmware, as osixia-atoll-agent last
// said them; nil before it did, or with an agent without them.
func (c *Client) Firmware() *Firmware {
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.firmware
	if f == nil || !c.state.Available {
		return nil
	}
	return &Firmware{SecureBoot: firmwareState(f.SecureBoot), MemoryErased: firmwareState(f.MemoryErased),
		MemoryEncrypted: firmwareState(f.MemoryEncrypted), DMA: firmwareState(f.Dma), TPM: firmwareState(f.Tpm),
		AuthenticatedDisk: firmwareState(f.AuthenticatedDisk)}
}
