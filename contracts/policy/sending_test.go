package policy

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/files"
)

func TestHarden(t *testing.T) {
	a := Sending{Enabled: true, NoSend: []string{"internet"}, OpenURLs: []string{"debian", "ubuntu"}, MaxBytes: 1 << 30}
	b := Sending{Enabled: true, NoSend: []string{"travail", "internet"}, NoReceive: []string{"debian"}, OpenURLs: []string{"ubuntu"}}
	h := a.Harden(b)
	if !h.Enabled || !slices.Equal(h.NoSend, []string{"internet", "travail"}) || !slices.Equal(h.NoReceive, []string{"debian"}) ||
		!slices.Equal(h.OpenURLs, []string{"ubuntu"}) || h.MaxBytes != 1<<30 {
		t.Fatalf("hardened %+v", h)
	}
	if a.Harden(Sending{}).Enabled {
		t.Fatal("closed rule opened")
	}
	if (Sending{}).MaxFileBytes() != files.DefaultMaxTotalSize || (Sending{MaxBytes: 5}).MaxFileBytes() != 5 {
		t.Fatal("bound of a send")
	}
}

func TestSendingValidated(t *testing.T) {
	for document, ok := range map[string]bool{
		`{"fileSending":{"value":{"enabled":true,"maxBytes":1024}}}`:            true,
		`{"fileSending":{"value":{"enabled":true,"noSend":["internet"]}}}`:      false,
		`{"fileSending":{"value":{"enabled":true,"openUrls":["debian"]}}}`:      false,
		`{"fileSending":{"value":{"maxBytes":99999999999999}}}`:                 false,
		`{"clipboardSending":{"value":{"enabled":true,"openUrls":["debian"]}}}`: false,
		`{"clipboardSending":{"value":{"enabled":true}}}`:                       true,
		`{"clipboardSending":{"value":{"maxBytes":1}}}`:                         false,
		`{"clipboardSending":{"value":{"noSend":["a","a"]}}}`:                   false,
	} {
		if _, err := Parse([]byte(document)); (err == nil) != ok {
			t.Errorf("%s: %v", document, err)
		}
	}
}
