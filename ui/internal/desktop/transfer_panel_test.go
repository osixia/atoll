package desktop

import (
	"testing"
	"time"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/filesend"
)

func TestClipboardPanelSurvivesFocusLossWithoutShowingAgain(t *testing.T) {
	for _, failed := range []bool{false, true} {
		w := &visibilityWindow{}
		a := &App{Window: w, visible: true, view: ViewMini, device: DeviceClipboard, shownAt: time.Now().Add(-time.Second), clipboardFailed: failed}
		if !failed {
			a.clipboardTransfer = &clipboardTransfer{source: "debian", destination: "internet"}
		}
		for range 2 {
			a.dismiss()
		}
		if !a.visible || w.hides != 0 || w.shows != 0 {
			t.Fatal("focus loss hid or raised the transfer panel")
		}
	}
	a := &App{device: DeviceClipboard}
	if a.keepTransferPanel() {
		t.Fatal("choice or success retained the panel")
	}
	a.clipboardFailed = true
	a.device = DeviceWiFi
	if a.keepTransferPanel() {
		t.Fatal("clipboard failure retained another menu")
	}
}

func TestFileShortcutFollowsBothParticipants(t *testing.T) {
	for _, tc := range []struct {
		name             string
		offer            filesend.Offer
		source, receiver string
	}{
		{"choice", filesend.Offer{Source: "debian"}, "pending", ""},
		{"opening", filesend.Offer{Source: "debian", Opening: "ubuntu"}, "sending", "sending"},
		{"login", filesend.Offer{Source: "debian", Opening: "ubuntu", Waiting: true}, "sending", "sending"},
		{"transfer", filesend.Offer{Source: "debian", Destination: "ubuntu"}, "sending", "sending"},
		{"success", filesend.Offer{Source: "debian", Destination: "ubuntu", Outcome: filesend.Sent}, "ended", "ended"},
		{"failure", filesend.Offer{Source: "debian", Destination: "ubuntu", Outcome: filesend.Failed}, "ended", "ended"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offers := []filesend.Offer{tc.offer}
			for id, want := range map[string]string{"debian": tc.source, "ubuntu": tc.receiver, "internet": "", "": ""} {
				got := fileOffersIndicator(offers, id)
				if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != (bar.FileSend{Source: "debian", State: want})) {
					t.Fatalf("%s: got %v want %q", id, got, want)
				}
			}
		})
	}
	if len(fileOffersIndicator(nil, "ubuntu")) != 0 {
		t.Fatal("shortcut retained after removal")
	}
}

// Two islets sending to the same one: each send has its icon, and the view
// of one neither keeps nor closes the other.
func TestEachSendHasItsIcon(t *testing.T) {
	offers := []filesend.Offer{{Source: "debian", Destination: "ubuntu"}, {Source: "internet"}}
	got := fileOffersIndicator(offers, "ubuntu")
	if len(got) != 1 || got[0] != (bar.FileSend{Source: "debian", State: "sending"}) {
		t.Fatalf("receiver %v", got)
	}
	offers[1].Destination = "ubuntu"
	if got := fileOffersIndicator(offers, "ubuntu"); len(got) != 2 || got[0].Source != "debian" || got[1].Source != "internet" {
		t.Fatalf("two sends %v", got)
	}
	for _, tc := range []struct {
		requested, current, want string
		ok                       bool
	}{
		{"internet", "debian", "internet", true},
		{"perso", "debian", "perso", false},
		{"", "internet", "internet", true},
		{"", "perso", "debian", true},
	} {
		if got, ok := filesSourceFor(offers, tc.requested, tc.current); got != tc.want || ok != tc.ok {
			t.Fatalf("%+v: got %q %t", tc, got, ok)
		}
	}
	if got, ok := filesSourceFor(nil, "", "debian"); got != "" || !ok {
		t.Fatalf("no send: %q %t", got, ok)
	}
}

// The view of a send of files goes on a click elsewhere in every phase: its
// icon shows it again, and only its buttons change the send.
func TestFilePanelGoesOnFocusLoss(t *testing.T) {
	for _, offer := range []filesend.Offer{
		{Source: "debian"},
		{Source: "debian", Opening: "internet", Waiting: true},
		{Source: "debian", Destination: "internet"},
		{Source: "debian", Destination: "internet", Outcome: filesend.Failed},
	} {
		a := &App{device: DeviceFiles, filesSource: "debian"}
		if a.keepTransferPanel() {
			t.Fatalf("%+v kept its view", offer)
		}
		if got := fileOffersIndicator([]filesend.Offer{offer}, "debian"); len(got) != 1 {
			t.Fatalf("%+v lost its icon", offer)
		}
	}
}
