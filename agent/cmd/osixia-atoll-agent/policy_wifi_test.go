package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The password of a Wi-Fi of the organisation never leaves osixia-atoll-agent: read
// without it, the policy sent back without it keeps it; the network VM
// receives it.
func TestOrgWiFiPasswordStaysInTheAgent(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	set := func(document string) string {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: []byte(document)}).Error
	}
	if e := set(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"personal","password":"le mot de passe"},"imposed":true}}}`); e != "" {
		t.Fatal(e)
	}
	for _, level := range []string{"once", "again"} {
		r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
		if r.Error != "" || !bytes.Contains(r.Policy, []byte("Bureau")) || bytes.Contains(r.Policy, []byte("le mot de passe")) {
			t.Fatalf("read %v: %s %s", level, r.Policy, r.Error)
		}
		if e := set(string(r.Policy)); e != "" {
			t.Fatalf("sent back: %s", e)
		}
	}
	p := store.Effective("1000")
	if p.WiFiNetworks["bureau"].Value.Password != "le mot de passe" {
		t.Fatal("password lost")
	}
	r := networkRules(p)
	if len(r.OrgWiFis) != 1 || r.OrgWiFis[0].Password != "le mot de passe" || r.OrgWiFis[0].Security != netvmv1.Security_SECURITY_PERSONAL || !r.OrgWiFis[0].Imposed {
		t.Fatalf("rules: %+v", r.OrgWiFis)
	}
	if e := set(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Autre","security":"personal"}}}}`); e == "" {
		t.Fatal("the password given to another name")
	}
}

// A network of this computer goes into the policy as it has it: the
// password from the store of the network VM, never through the interface;
// only in the administrator mode.
func TestAdoptNetwork(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	n := &netvm.Manager{Config: netvm.Config{Store: filepath.Join(dir, "network.pb")}}
	if _, err := n.Save(&netvmv1.Connection{Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "le mot de passe", Hidden: true}, false); err != nil {
		t.Fatal(err)
	}
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, func() *netvm.Manager { return n }, nil, nil, nil), a)
	ctx := context.Background()
	adopt := func(r *agentv1.Request) string {
		r.Action = agentv1.Action_ACTION_ADOPT_NETWORK
		return call(ctx, r).Error
	}
	if e := adopt(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Bureau")}}); e != "" {
		t.Fatal(e)
	}
	w := store.Effective("1000").WiFiNetworks["bureau"]
	if !w.Imposed || w.Value.Password != "le mot de passe" || !w.Value.Hidden || w.Value.Security != "personal" {
		t.Fatalf("adopted: %+v", w)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); bytes.Contains(r.Policy, []byte("le mot de passe")) {
		t.Fatal("password given back")
	}
	// Again: the same key, imposed still.
	if e := adopt(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Bureau")}}); e != "" || len(store.Effective("1000").WiFiNetworks) != 1 || !store.Effective("1000").WiFiNetworks["bureau"].Imposed {
		t.Fatalf("again: %s %+v", e, store.Effective("1000").WiFiNetworks)
	}
	if e := adopt(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Ailleurs")}}); e == "" {
		t.Fatal("a network not saved adopted")
	}
	if e := adopt(&agentv1.Request{Id: "00:00:5e:00:53:10"}); e == "" {
		t.Fatal("a card without account adopted")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	// Given back to this computer: out of the policy, its password kept
	// here, as one of its own.
	release := func(r *agentv1.Request) string {
		r.Action = agentv1.Action_ACTION_RELEASE_NETWORK
		return call(ctx, r).Error
	}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
	if e := adopt(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Bureau")}}); e == "" {
		t.Fatal("adopted with the mode closed")
	}
	if e := release(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Bureau")}}); e == "" {
		t.Fatal("given back with the mode closed")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "une phrase assez longue"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if e := release(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Bureau")}}); e != "" || len(store.Effective("1000").WiFiNetworks) != 0 {
		t.Fatalf("given back: %s %+v", e, store.Effective("1000").WiFiNetworks)
	}
	if w, err := n.SavedOrgWiFi([]byte("Bureau")); err != nil || w.Password != "le mot de passe" {
		t.Fatalf("kept here: %+v %v", w, err)
	}
	if e := release(&agentv1.Request{Wifi: &agentv1.WifiLogin{Ssid: []byte("Bureau")}}); e == "" {
		t.Fatal("a Wi-Fi out of the policy given back")
	}
}
