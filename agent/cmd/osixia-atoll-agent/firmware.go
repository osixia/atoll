package main

import (
	"context"
	"log"

	"github.com/osixia/atoll/agent/internal/firmware"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withFirmware adds to every response the protections of the firmware and
// the processor of the computer (ARCHITECTURE.md 11.1.3), read once, at the
// start: they do not change while it runs. Information for the
// administrator, shown in Protection: nothing is decided from it.
func withFirmware(call func(context.Context, *agentv1.Request) *agentv1.Response, read firmware.Protections) func(context.Context, *agentv1.Request) *agentv1.Response {
	log.Printf("firmware: secure boot %v, memory erased at restart %v, memory encrypted %v, protection from the devices %v, TPM 2.0 %v",
		read.SecureBoot, read.MemoryErased, read.MemoryEncrypted, read.DMA, read.TPM)
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil {
			response.Firmware = firmwareProtections(read)
		}
		return response
	}
}

func firmwareProtections(p firmware.Protections) *agentv1.FirmwareProtections {
	return &agentv1.FirmwareProtections{
		SecureBoot: firmwareProtection(p.SecureBoot), MemoryErased: firmwareProtection(p.MemoryErased),
		MemoryEncrypted: firmwareProtection(p.MemoryEncrypted), Dma: firmwareProtection(p.DMA), Tpm: firmwareProtection(p.TPM),
	}
}

func firmwareProtection(s firmware.State) agentv1.FirmwareProtection {
	switch s {
	case firmware.On:
		return agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ON
	case firmware.Off:
		return agentv1.FirmwareProtection_FIRMWARE_PROTECTION_OFF
	case firmware.Absent:
		return agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ABSENT
	}
	return agentv1.FirmwareProtection_FIRMWARE_PROTECTION_UNSPECIFIED
}
