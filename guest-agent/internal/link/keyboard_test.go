package link

import (
	"testing"
	"time"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

// The keyboard of the computer reaches the session from version 8, checked:
// one that does not hold ends the connection, as any unexpected message.
func TestKeyboardOfTheComputer(t *testing.T) {
	var got []string
	s := &Session{OnRegional: func(l, v, z string) { got = append(got, l+"+"+v+"@"+z) }}
	message := func(l, v string, z ...string) *guestagentv1.HostMessage {
		r := &guestagentv1.Regional{KeyboardLayout: l, KeyboardVariant: v}
		if len(z) > 0 {
			r.TimeZone = z[0]
		}
		return &guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Regional{Regional: r}}
	}
	if err := s.handle(message("fr", "bepo", "Europe/Paris"), 8); err != nil || len(got) != 1 || got[0] != "fr+bepo@Europe/Paris" {
		t.Fatalf("%v %v", got, err)
	}
	if err := s.handle(message("fr", "bepo"), 7); err == nil {
		t.Fatal("accepted at version 7")
	}
	for _, bad := range [][2]string{{"", ""}, {"fr')]", ""}, {"fr", "x y"}} {
		if err := s.handle(message(bad[0], bad[1]), 8); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if err := s.handle(message("fr", "", "../etc/passwd"), 8); err == nil {
		t.Fatal("accepted a time zone that climbs")
	}
	if len(got) != 1 {
		t.Fatalf("applied %v", got)
	}
}

// The time of the computer reaches the clock from version 8, within bounds.
func TestClockOfTheComputer(t *testing.T) {
	var got []int64
	s := &Session{OnClock: func(ms int64) { got = append(got, ms) }}
	clock := func(ms int64) *guestagentv1.HostMessage {
		return &guestagentv1.HostMessage{Message: &guestagentv1.HostMessage_Clock{Clock: &guestagentv1.Clock{UnixMillis: ms}}}
	}
	now := time.Now().UnixMilli()
	if err := s.handle(clock(now), 8); err != nil || len(got) != 1 || got[0] != now {
		t.Fatalf("%v %v", got, err)
	}
	if s.handle(clock(now), 7) == nil || s.handle(clock(0), 8) == nil || s.handle(clock(-1), 8) == nil || len(got) != 1 {
		t.Fatalf("accepted %v", got)
	}
}
