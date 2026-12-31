package policystore

import (
	"os"
	"path/filepath"
	"testing"
)

// The former lists of devices are left out, those of an islet too, rather
// than refuse the start; the rest is kept, and an unknown setting refused.
func TestFormerDeviceListsLeftOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	read := func(document string) error {
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := loadPerson(path)
		if err == nil && (p.DeviceRules != nil || p.Islets["travail"].USB == nil) {
			t.Fatalf("read %+v", p)
		}
		return err
	}
	former := `"usbKindsOff":{"value":["usb/storage"],"imposed":true}`
	islet := `"image":"osixia/debian","usb":{"value":false,"imposed":true}`
	if err := read(`{` + former + `,"islets":{"travail":{` + islet + `,` + former + `}}}`); err != nil {
		t.Fatal(err)
	}
	if err := read(`{"islets":{"travail":{` + islet + `,` + former + `}}}`); err != nil {
		t.Fatal(err)
	}
	if read(`{"islets":{"travail":{`+islet+`,"fantaisie":1}}}`) == nil {
		t.Fatal("unknown setting accepted")
	}
}
