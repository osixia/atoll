package main

import (
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Only parts of islet files may be read this way: this path gives bytes of a
// key to the interface unread, so that it must not reach anything else.
func TestReadIsletRefusals(t *testing.T) {
	islet := &agentv1.UsbFile{BusId: "1-1", Path: "sda1/travail.atoll"}
	for name, r := range map[string]*agentv1.Request{
		"no file":    {UsbLength: 1024},
		"other file": {UsbFile: &agentv1.UsbFile{BusId: "1-1", Path: "sda1/wg0.conf"}, UsbLength: 1024},
		"no length":  {UsbFile: islet},
		"too long":   {UsbFile: islet, UsbLength: maxIsletPart + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if response := readIslet(&usbvm.Manager{}, r); response.Error == "" || len(response.UsbData) != 0 {
				t.Fatalf("%v", response)
			}
		})
	}
	if response := readIslet(nil, &agentv1.Request{UsbFile: islet, UsbLength: 1024}); response.Error == "" {
		t.Fatalf("%v", response)
	}
}
