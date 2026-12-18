package main

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func waitSetup(t *testing.T, x *translator) *translation {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		x.mu.Lock()
		cur, busy := x.current, x.busy
		x.mu.Unlock()
		if !busy {
			return cur
		}
		if time.Now().After(deadline) {
			t.Fatal("translation did not settle")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTranslationNetworkChanges(t *testing.T) {
	w := nat64Want{connection: "/active/1", iface: "eth0", router: netip.MustParseAddr("fe80::1"),
		resolvers: []netip.Addr{netip.MustParseAddr("fd00:1::53")}}
	var x translator
	var starts, stops, queries atomic.Int32
	run := func(tr translation, ended func()) (func(), error) {
		starts.Add(1)
		return func() { stops.Add(1) }, nil
	}
	dns := func(context.Context, []netip.Addr) (netip.Prefix, error) {
		queries.Add(1)
		return netip.Prefix{}, errNoNAT64
	}
	x.followWith(w, dns, run)
	if waitSetup(t, &x) != nil || !x.unavailable() {
		t.Fatal("missing negative DNS diagnosis")
	}
	w.prefix = netip.MustParsePrefix("2001:db8:64::/48")
	x.followWith(w, dns, run)
	cur := waitSetup(t, &x)
	if cur == nil || cur.prefix != w.prefix || x.unavailable() || queries.Load() != 1 {
		t.Fatal("router announcement did not supersede DNS")
	}
	if x.followWith(w, dns, run) != cur {
		t.Fatal("renewing a prefix restarted translation")
	}
	w.connection = "/active/2"
	x.followWith(w, dns, run)
	if waitSetup(t, &x) == nil || starts.Load() != 2 || stops.Load() != 1 {
		t.Fatal("same DNS on another connection reused the old tunnel")
	}
	w.prefix = netip.Prefix{}
	x.followWith(w, dns, run)
	if waitSetup(t, &x) != nil || !x.unavailable() || queries.Load() != 2 || stops.Load() != 2 {
		t.Fatal("withdrawal did not stop translation and retry DNS")
	}
	x.follow(nat64Want{})
	if x.unavailable() {
		t.Fatal("diagnosis survived disconnection")
	}
}

func TestTranslationDiscoveryCancelled(t *testing.T) {
	var x translator
	w := nat64Want{resolvers: []netip.Addr{netip.MustParseAddr("fd00:1::53")}}
	dns := func(ctx context.Context, _ []netip.Addr) (netip.Prefix, error) {
		<-ctx.Done()
		return netip.Prefix{}, errNoNAT64
	}
	x.followWith(w, dns, nil)
	x.follow(nat64Want{})
	if waitSetup(t, &x) != nil || x.unavailable() || !x.failed.IsZero() {
		t.Fatal("stale discovery affected the next connection")
	}
}

func TestLocalFailureDoesNotBlameNetwork(t *testing.T) {
	for _, prefix := range []string{"fd00:1::/48", "64:ff9b::/96"} {
		var x translator
		w := nat64Want{resolvers: []netip.Addr{netip.MustParseAddr("fd00:1::53")}, prefix: netip.MustParsePrefix(prefix)}
		x.followWith(w, nil, func(tr translation, ended func()) (func(), error) {
			if tr.prefix.Contains(w.resolvers[0]) {
				t.Error("overlapping DNS mapping")
			}
			return nil, errors.New("startup failed")
		})
		if waitSetup(t, &x) != nil || x.unavailable() {
			t.Fatal("local error reported as missing NAT64")
		}
	}
}
