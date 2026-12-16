package agentclient

import (
	"context"

	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type systemCheckIPC struct{ req *agentv1.Request }

func (s *systemCheckIPC) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	s.req = r
	return &agentv1.Response{SystemUpdateVersion: "2026.12.2"}, nil
}

func TestCheckSystemSources(t *testing.T) {
	ipc := &systemCheckIPC{}
	c := &Client{IPC: ipc}
	if got, err := c.CheckSystemUpdate(t.Context()); err != nil || got != "2026.12.2" || ipc.req.Action != agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE || ipc.req.UsbFile != nil {
		t.Fatal(got, err)
	}
	file := USBFile{BusID: "1-2", Path: "part/system.iso"}
	if _, err := c.CheckUSBSystemUpdate(t.Context(), file); err != nil || ipc.req.UsbFile.GetPath() != file.Path {
		t.Fatal(err)
	}
	for _, f := range []*USBFile{nil, &file} {
		if _, err := c.PrepareSystemUpdate(t.Context(), f, "2026.12.2"); err != nil || ipc.req.SystemUpdateVersion != "2026.12.2" || ipc.req.Action != agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE || (ipc.req.UsbFile == nil) != (f == nil) {
			t.Fatal(err)
		}
	}
}

func TestSystemKeyRequest(t *testing.T) {
	ipc := &systemCheckIPC{}
	c := &Client{IPC: ipc}
	if _, err := c.WriteSystemUpdateKey(t.Context(), "1-2"); err != nil || ipc.req.Action != agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY || ipc.req.UsbDevice != "1-2" || ipc.req.UsbFile != nil {
		t.Fatal(ipc.req, err)
	}
	if _, err := c.PrepareSystemUpdate(t.Context(), nil, "2026.12.3"); err == nil {
		t.Fatal("changed version")
	}
}
