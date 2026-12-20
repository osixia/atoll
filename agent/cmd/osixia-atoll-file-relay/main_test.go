package main

import "testing"

func TestRelayIdentity(t *testing.T) {
	const name = "atoll-r0123456789abcdef01234567"
	for _, uid := range []int{61184, 64010, 65519} {
		if !relayIdentity(name, uid, nil) || !relayIdentity(name, uid, []int{uid}) {
			t.Fatalf("rejected isolated relay %d", uid)
		}
	}
	for _, uid := range []int{0, 1000, 61183, 65520, 65534} {
		if relayIdentity(name, uid, nil) {
			t.Fatalf("accepted out-of-range account %d", uid)
		}
	}
	for _, bad := range []string{"", "osixia-atoll-relay", name + "a", name[:30] + "z"} {
		if relayIdentity(bad, 64010, nil) {
			t.Fatalf("accepted unexpected relay account %q", bad)
		}
	}
	if relayIdentity(name, 61184, []int{61184, 61185}) {
		t.Fatal("accepted additional group")
	}
}
