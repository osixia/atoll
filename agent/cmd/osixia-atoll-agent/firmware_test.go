package main

import (
	"context"
	"testing"

	"github.com/osixia/atoll/agent/internal/firmware"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestWithFirmware(t *testing.T) {
	read := firmware.Protections{SecureBoot: firmware.On, MemoryErased: firmware.Off, MemoryEncrypted: firmware.Unknown, DMA: firmware.On, TPM: firmware.Absent}
	call := withFirmware(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, read)
	got := call(context.Background(), &agentv1.Request{}).Firmware
	if got.SecureBoot != agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ON || got.MemoryErased != agentv1.FirmwareProtection_FIRMWARE_PROTECTION_OFF ||
		got.MemoryEncrypted != agentv1.FirmwareProtection_FIRMWARE_PROTECTION_UNSPECIFIED || got.Dma != agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ON ||
		got.Tpm != agentv1.FirmwareProtection_FIRMWARE_PROTECTION_ABSENT {
		t.Fatalf("got %v", got)
	}
	none := withFirmware(func(context.Context, *agentv1.Request) *agentv1.Response { return nil }, read)
	if none(context.Background(), &agentv1.Request{}) != nil {
		t.Fatal("a response made of nothing")
	}
}
