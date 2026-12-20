package usbfiles

import (
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func TestExportRefusedWhileTransferred(t *testing.T) {
	const bus = "1-2"
	woke := false
	s := &Store{Block: t.TempDir(), Wake: func() { woke = true }}
	release, err := s.Transfer(bus)
	if err != nil {
		t.Fatal(err)
	}
	r := &usbvmv1.WriteFile{BusId: bus, Name: "export.bin", Data: []byte("a"), ChoosePartition: true, Last: true}
	if got := s.Write(r); got.Error == "" || woke {
		t.Fatal("export accessed a redirected key")
	}
	release()
	s.Write(r)
	if !woke {
		t.Fatal("key still blocked after return")
	}
}
