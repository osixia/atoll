package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/netcert"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/tpmkey/tpmkeytest"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

// The request on a USB key, the certificate from one, the key changed: each
// said in the journal without its content, none passed on.
func TestNetworkCertificateActions(t *testing.T) {
	var journal bytes.Buffer
	log.SetOutput(&journal)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	tpm := tpmkeytest.Emulator(t)
	cert := &netcert.Computer{Path: filepath.Join(t.TempDir(), "network-certificate.json"), TPM: &tpm, Write: writeComputerVPNKey}
	keys := &testKeys{files: map[string]map[string][]byte{"1-1": {}}}
	var side storageFiles = keys
	asked, locked := false, false
	call := withNetworkCertificate(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			t.Fatalf("%v passed on", r.Action)
		}
		return &agentv1.Response{}
	}, cert, func() storageFiles { return side }, func() bool { return asked }, func() bool { return locked })
	do := func(r *agentv1.Request) *agentv1.Response { return call(t.Context(), r) }

	if r := do(&agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.NetworkCertificate != nil {
		t.Fatalf("shown without use: %v", r.NetworkCertificate)
	}
	r := do(&agentv1.Request{Action: agentv1.Action_ACTION_SAVE_NETWORK_REQUEST, UsbDevice: "1-1"})
	if r.Error != "" || len(r.UsbFiles) != 1 || r.NetworkCertificate.State != agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_MISSING {
		t.Fatalf("request: %v", r)
	}
	request := keys.files["1-1"][r.UsbFiles[0].Path]
	if string(request) != r.NetworkCertificate.Request {
		t.Fatal("another request on the key")
	}
	block, _ := pem.Decode(request)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	install := func(data []byte) *agentv1.Response {
		keys.files["1-1"]["sda1/poste.crt"] = data
		return do(&agentv1.Request{Action: agentv1.Action_ACTION_INSTALL_NETWORK_CERTIFICATE, UsbFile: &agentv1.UsbFile{BusId: "1-1", Path: "sda1/poste.crt"}})
	}
	if r := install([]byte("bonjour")); r.Error == "" || r.NetworkCertificate.Until != 0 || strings.Contains(journal.String(), "installed") {
		t.Fatalf("not a certificate: %v", r)
	}
	now := time.Now()
	if r := install(authoritytest.Client(t, now, csr.PublicKey, nil)); r.Error != "" || r.NetworkCertificate.State != agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_READY || r.NetworkCertificate.Until <= now.Unix() {
		t.Fatalf("certificate: %v", r)
	}
	locked = true
	if r := do(&agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_NETWORK_KEY}); r.Error != errNetworkKeyLocked.Error() || r.NetworkCertificate.Request != string(request) {
		t.Fatalf("locked: %v", r)
	}
	locked = false
	if r := do(&agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_NETWORK_KEY}); r.Error != "" || r.NetworkCertificate.Request == string(request) || r.NetworkCertificate.State != agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_MISSING {
		t.Fatalf("changed: %v", r)
	}
	if j := journal.String(); !strings.Contains(j, "network-certificate-installed") || !strings.Contains(j, "network-key-changed") || strings.Contains(j, "BEGIN") || strings.Contains(j, "poste") {
		t.Fatalf("journal: %s", j)
	}
	if info, err := os.Stat(cert.Path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", info, err)
	}
	side = nil
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_SAVE_NETWORK_REQUEST, agentv1.Action_ACTION_INSTALL_NETWORK_CERTIFICATE} {
		if r := do(&agentv1.Request{Action: a}); r.Error != errNoKeys.Error() {
			t.Fatalf("%v without the keys: %q", a, r.Error)
		}
	}
}

// Reserved to the administrator, the key not changed while the computer
// locks.
func TestNetworkCertificateReserved(t *testing.T) {
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_SAVE_NETWORK_REQUEST, agentv1.Action_ACTION_INSTALL_NETWORK_CERTIFICATE, agentv1.Action_ACTION_CHANGE_NETWORK_KEY} {
		if !reserved(&agentv1.Request{Action: a}) {
			t.Errorf("%v not reserved", a)
		}
	}
	if !stationWorkAction(agentv1.Action_ACTION_CHANGE_NETWORK_KEY) {
		t.Error("the key changed while locking")
	}
}

// A network of the policy that asks for it is enough to show the state, and
// to have the key made; without a TPM, it says so.
func TestNetworkCertificateAsked(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	cable := func(method string) policy.Policy {
		return policy.Policy{CableAccount: &policy.Setting[policy.EnterpriseAuth]{Value: policy.EnterpriseAuth{Method: method, Domain: "radius.example.org"}}}
	}
	if r := networkRules(cable(policy.MethodTLS)); r.Cable == nil || r.Cable.Method.String() != "ENTERPRISE_METHOD_TLS" {
		t.Fatalf("rules: %+v", r)
	}
	none := &netcert.Computer{Path: filepath.Join(t.TempDir(), "k"), Write: writeComputerVPNKey}
	if shownNetworkCertificate(none, false) != nil {
		t.Fatal("shown without use")
	}
	if s := shownNetworkCertificate(none, true); s.State != agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_UNSUPPORTED || s.Request != "" {
		t.Fatalf("without a TPM: %v", s)
	}
	tpm := tpmkeytest.Emulator(t)
	made := make(chan struct{}, 1)
	c := &netcert.Computer{Path: filepath.Join(t.TempDir(), "k"), TPM: &tpm, Write: writeComputerVPNKey, Changed: func() { made <- struct{}{} },
		Configured: func() string { return store.Computer().NetworkCertificateNow() }}
	if networkCertificateReport(c, []policy.Policy{{}, cable(policy.MethodPEAP)}) != nil {
		t.Fatal("reported without use")
	}
	networkCertificateReport(c, []policy.Policy{{}, cable(policy.MethodTLS)})
	select {
	case <-made:
	case <-time.After(10 * time.Second):
		t.Fatal("no key made")
	}
	r := networkCertificateReport(c, nil)
	if r == nil || r.State != mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_MISSING || r.Request == "" {
		t.Fatalf("report: %+v", r)
	}
	// Given by the configuration of the computer, imposed or not.
	block, _ := pem.Decode([]byte(r.Request))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authoritytest.Client(t, time.Now(), csr.PublicKey, nil)}))
	if _, err := store.SetComputer(policy.Computer{NetworkCertificate: &policy.Setting[string]{Value: text, Imposed: true}}); err != nil {
		t.Fatal(err)
	}
	if r := networkCertificateReport(c, nil); r.State != mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_READY || r.Until.IsZero() {
		t.Fatalf("configured: %+v", r)
	}
	digest := sha256.Sum256(nil)
	if _, err := c.Sign(digest[:]); err != nil {
		t.Fatal(err)
	}
}

// The states of the interface and of the MDM are the same, of the same
// numbers.
func TestNetworkCertificateStatesMatch(t *testing.T) {
	if len(agentv1.NetworkCertificateState_name) != len(mdmreportv1.NetworkCertificateState_name) {
		t.Fatal("not as many")
	}
	for n, name := range agentv1.NetworkCertificateState_name {
		if mdmreportv1.NetworkCertificateState_name[n] != name {
			t.Errorf("%d: %s", n, name)
		}
	}
}
