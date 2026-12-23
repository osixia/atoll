package main

import (
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// A device is served only while the one asked for is on its socket.
func TestSamePlugged(t *testing.T) {
	former := usbDevices
	usbDevices = t.TempDir()
	t.Cleanup(func() { usbDevices = former })
	plug := func(device string) {
		t.Helper()
		dir := filepath.Join(usbDevices, "1-2")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"busnum": "1\n", "devnum": device + "\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if samePlugged("1-2", 0) {
		t.Fatal("no device")
	}
	plug("4")
	if !samePlugged("1-2", 1<<16|4) || samePlugged("1-2", 0) || samePlugged("../1-2", 1<<16|4) {
		t.Fatal("the device asked for")
	}
	plug("5")
	if samePlugged("1-2", 1<<16|4) {
		t.Fatal("another device")
	}
}

// Every request about a device is compared: none added later is forgotten.
func TestAskedCoversEveryDeviceRequest(t *testing.T) {
	fields := (&usbvmv1.HostRequest{}).ProtoReflect().Descriptor().Oneofs().ByName("body").Fields()
	for i := range fields.Len() {
		r := &usbvmv1.HostRequest{}
		// The time alone is a value, not a message: about no device.
		if fields.Get(i).Message() == nil {
			r.ProtoReflect().Set(fields.Get(i), protoreflect.ValueOfInt64(1))
			if _, ok := asked(r); ok {
				t.Errorf("%s: about a device", fields.Get(i).Name())
			}
			continue
		}
		body := r.ProtoReflect().Mutable(fields.Get(i)).Message()
		bus := body.Descriptor().Fields().ByName("bus_id")
		if bus != nil {
			body.Set(bus, protoreflect.ValueOfString("1-2"))
		}
		if got, ok := asked(r); ok != (bus != nil) || ok && got != "1-2" {
			t.Errorf("%s: %q, %v", fields.Get(i).Name(), got, ok)
		}
	}
}
