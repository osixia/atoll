package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

// oneFileKey is a key with one file, whatever its path.
type oneFileKey []byte

func (k oneFileKey) Files([]string, uint64) ([]*usbvmv1.File, []string, error) { return nil, nil, nil }
func (k oneFileKey) ReadFile(_, _ string, _ uint64) ([]byte, error)            { return k, nil }
func (k oneFileKey) ReadPart(string, string, uint64, uint32) ([]byte, error)   { return k, nil }
func (k oneFileKey) NewWrite(string, string) (*usbvm.Write, error)             { return nil, errNoKeys }

// The certificate of an authority on a key comes back alone; a file with
// anything else gives nothing to the interface.
func TestUSBAuthority(t *testing.T) {
	text := policy.AuthorityPEM(authoritytest.Root(t, time.Now(), nil))
	read := func(data string) *agentv1.Response {
		call := withUSB(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} },
			func() *usbvm.Manager { return nil }, func() storageFiles { return oneFileKey(data) }, nil, nil, nil, nil, nil)
		return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_AUTHORITY, UsbFile: &agentv1.UsbFile{BusId: "1-1", Path: "racine.pem"}})
	}
	if r := read("Autorité\n" + text); r.Error != "" || r.UsbAuthority != text {
		t.Fatalf("authority: %q %q", r.Error, r.UsbAuthority)
	}
	if r := read(text + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"); r.Error == "" || r.UsbAuthority != "" {
		t.Fatalf("file with a key: %q %q", r.Error, r.UsbAuthority)
	}
}

// The authority set on the spot reaches the rules of the network VM; one
// that no longer holds is refused, said.
func TestPolicyAuthority(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	call := withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil)
	set := func(der []byte) string {
		e := policy.EnterpriseAuth{Method: policy.MethodPEAP, Domain: "radius.example.org", CA: policy.AuthorityPEM(der)}
		data, err := json.Marshal(policy.Policy{CableAccount: &policy.Setting[policy.EnterpriseAuth]{Value: e},
			WiFiNetworks: map[string]policy.Setting[policy.OrgWiFi]{"bureau": {Value: policy.OrgWiFi{SSID: "Bureau", Security: policy.WiFiEnterprise, Enterprise: &e}}}})
		if err != nil {
			t.Fatal(err)
		}
		return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: data}).Error
	}
	now := time.Now()
	good := authoritytest.Root(t, now, nil)
	if e := set(good); e != "" {
		t.Fatal(e)
	}
	if e := set(authoritytest.Root(t, now, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) })); !strings.Contains(e, "n’est plus valable") {
		t.Fatalf("expired: %q", e)
	}
	p, err := store.Get("1000")
	if err != nil {
		t.Fatal(err)
	}
	r := networkRules(p)
	if len(r.OrgWiFis) != 1 || !bytes.Equal(r.OrgWiFis[0].Authority, good) || r.Cable == nil || !bytes.Equal(r.Cable.Authority, good) {
		t.Fatalf("rules: %+v", r)
	}
}
