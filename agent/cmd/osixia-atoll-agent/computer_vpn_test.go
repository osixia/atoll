package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// fakeKeySealer seals by xor, only to tell a sealed file from a plain one.
type fakeKeySealer struct{ fail bool }

func (s fakeKeySealer) Seal(data, _ []byte) ([]byte, []byte, error) {
	if s.fail {
		return nil, nil, errors.New("TPM failed")
	}
	out := bytes.Clone(data)
	for i := range out {
		out[i] ^= 0x5a
	}
	return []byte("public"), out, nil
}

func (s fakeKeySealer) Unseal(public, private, _ []byte) ([]byte, error) {
	if s.fail || string(public) != "public" {
		return nil, errors.New("TPM failed")
	}
	_, data, err := s.Seal(private, nil)
	return data, err
}

func keyOf(k *computerVPNKey, kind string) string {
	key, _ := k.get(kind)
	return key
}

// The key of the private network of the computer: sealed by the TPM, kept
// as long as a network is given, forgotten after, never made while the
// first start holds the TPM; in a plain file without a TPM.
func TestComputerVPNKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	k := &computerVPNKey{path: path, tpm: fakeKeySealer{}}
	key := keyOf(k, policy.VPNWireGuard)
	if key == "" {
		t.Fatal("no key made")
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Contains(b, []byte(`"public"`)) || bytes.Contains(b, []byte(`"key"`)) {
		t.Fatalf("file %s %v", b, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	// Read again by another start: the same key.
	if again := keyOf(&computerVPNKey{path: path, tpm: fakeKeySealer{}}, policy.VPNWireGuard); again != key {
		t.Fatalf("key read again %q, made %q", again, key)
	}
	// Sealed, it does not read without the TPM.
	if keyOf(&computerVPNKey{path: path}, policy.VPNWireGuard) != "" {
		t.Fatal("a sealed key read without its TPM")
	}
	// No longer given: forgotten; the next network gets a new key.
	k.get("")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key kept: %v", err)
	}
	if next := keyOf(k, policy.VPNWireGuard); next == "" || next == key {
		t.Fatal("no new key")
	}
	k.get("")

	// The first start not over: nothing made in the TPM.
	if keyOf(&computerVPNKey{path: path, tpm: fakeKeySealer{}, held: true}, policy.VPNWireGuard) != "" {
		t.Fatal("a key made while the TPM is held")
	}
	// A TPM that fails is tried again a minute later, not at each read.
	now := time.Unix(1000, 0)
	failing := &computerVPNKey{path: path, tpm: fakeKeySealer{fail: true}, now: func() time.Time { return now }}
	if keyOf(failing, policy.VPNWireGuard) != "" {
		t.Fatal("a key without its TPM")
	}
	failing.tpm = fakeKeySealer{}
	if keyOf(failing, policy.VPNWireGuard) != "" {
		t.Fatal("tried again at once")
	}
	now = now.Add(computerVPNKeyRetry)
	if keyOf(failing, policy.VPNWireGuard) == "" {
		t.Fatal("not tried again")
	}
	failing.get("")

	// Without a TPM, a plain file.
	plain := &computerVPNKey{path: path}
	if keyOf(plain, policy.VPNWireGuard) == "" {
		t.Fatal("no key without a TPM")
	}
	if b, _ := os.ReadFile(path); !bytes.Contains(b, []byte(`"key"`)) {
		t.Fatalf("file without a TPM %s", b)
	}
}

// The network the configuration gives, with its key; none, the key
// forgotten.
func TestComputerNet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	k := &computerVPNKey{path: path}
	c := policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Value: policy.ComputerVPN{Name: "Siège", Type: policy.VPNWireGuard,
		Endpoint: "vpn.example.org:51820", ServerKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", AllowedIPs: []string{"0.0.0.0/0"},
		Addresses: []string{"10.8.0.12/32"}, Keepalive: 25}}}
	n := computerNet(c, policy.SetByAdministrator, k)
	if n == nil || n.PrivateKey == "" || n.Keepalive != 25 || n.SetBy != policy.SetByAdministrator || len(n.Addresses) != 1 {
		t.Fatalf("network %+v", n)
	}
	if computerNet(policy.Computer{}, policy.SetByAdministrator, k) != nil {
		t.Fatal("a network without configuration")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key kept without network")
	}
}

// Of IKEv2, the key has its request, waits as that of WireGuard, and each
// type has its own: changed for the other, the key is a new one.
func TestComputerVPNKeyOfIKEv2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	if key, request := (&computerVPNKey{path: path, tpm: fakeKeySealer{}, held: true}).get(policy.VPNIKEv2); key != "" || request != "" {
		t.Fatal("a key made while the TPM is held")
	}
	k := &computerVPNKey{path: path, tpm: fakeKeySealer{}}
	key, request := k.get(policy.VPNIKEv2)
	block, _ := pem.Decode([]byte(request))
	if !strings.HasPrefix(key, "-----BEGIN PRIVATE KEY-----") || block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("request %q", request)
	}
	// The TPM seals 128 bytes at most: the key alone, never its PEM.
	var file computerVPNKeyFile
	if data, err := os.ReadFile(path); err != nil || json.Unmarshal(data, &file) != nil || len(file.Private) != 32 || len(file.Key) != 0 {
		t.Fatalf("file %+v %v", file, err)
	}
	if again, same := k.get(policy.VPNIKEv2); again != key || same != request {
		t.Fatal("another key or request at the next read")
	}
	if again := keyOf(&computerVPNKey{path: path, tpm: fakeKeySealer{}}, policy.VPNIKEv2); again != key {
		t.Fatal("another key at the next start")
	}
	wireguard, none := k.get(policy.VPNWireGuard)
	if wireguard == "" || none != "" || wireguard == key {
		t.Fatalf("WireGuard after IKEv2: %q", none)
	}
	if again := keyOf(&computerVPNKey{path: path, tpm: fakeKeySealer{}}, policy.VPNWireGuard); again != wireguard {
		t.Fatal("the key of WireGuard not kept")
	}
	if back := keyOf(k, policy.VPNIKEv2); back == "" || back == key {
		t.Fatal("the former key of IKEv2 came back")
	}
	// A type changed while osixia-atoll-agent did not run, too.
	if other := keyOf(&computerVPNKey{path: path, tpm: fakeKeySealer{}}, policy.VPNWireGuard); other == "" || other == wireguard {
		t.Fatal("the former key of WireGuard came back")
	}
}

// signedFor is a certificate for the key of request, valid until until.
func signedFor(t *testing.T, request string, until time.Time) string {
	t.Helper()
	block, _ := pem.Decode([]byte(request))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: until},
		&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autorité"}}, csr.PublicKey, authority)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The certificate of the computer goes into its configuration, once checked
// against its key; another key, an expired or a malformed one changes
// nothing; a new one of the same key replaces it. Nothing private goes into
// the configuration, which is what an export carries.
func TestComputerCertificate(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := vpn.Open(filepath.Join(dir, "vpns.pb"), []string{vpn.HostEnvironment}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := &computerVPNKey{path: filepath.Join(dir, "computer-vpn.key")}
	service.Computer = func() *vpn.ComputerNet { return computerNet(store.Computer(), policy.SetByAdministrator, key) }
	applied := 0
	call := withComputerCertificate(func(context.Context, *agentv1.Request) *agentv1.Response { return service.Snapshot() }, service, key, func() { applied++ })
	enrol := func(cert string) string {
		return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: vpn.ComputerVPNID, VpnCertificate: cert}).Error
	}
	if enrol("x") == "" {
		t.Fatal("a certificate without a network")
	}
	_, request := key.get(policy.VPNIKEv2)
	year := time.Now().Add(365 * 24 * time.Hour)
	configuration := policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Imposed: true, Value: policy.ComputerVPN{Name: "Siège", Type: policy.VPNIKEv2,
		Endpoint: "vpn.example.org:500", ServerID: "vpn.example.org", CA: signedFor(t, request, year), AllowedIPs: []string{"0.0.0.0/0"}}}}
	if _, err := store.SetComputer(configuration); err != nil {
		t.Fatal(err)
	}
	if name, data, err := service.OrgRequest(vpn.ComputerVPNID); err != nil || !strings.HasPrefix(name, "osixia-atoll-") || !strings.HasSuffix(name, ".csr") || string(data) != request {
		t.Fatalf("request %s %v", name, err)
	}
	other, err := vpn.NewComputerKey()
	if err != nil {
		t.Fatal(err)
	}
	_, otherRequest, err := vpn.ComputerKey(other)
	if err != nil {
		t.Fatal(err)
	}
	for name, cert := range map[string]string{
		"other key": signedFor(t, otherRequest, year),
		"expired":   signedFor(t, request, time.Now().Add(-time.Hour)),
		"malformed": "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		"empty":     "",
	} {
		if enrol(cert) == "" || key.installed() != "" || applied != 0 {
			t.Fatalf("%s accepted", name)
		}
	}
	first, second := signedFor(t, request, year), signedFor(t, request, year.Add(time.Hour))
	for i, cert := range []string{first, second} {
		if e := enrol("\n" + cert); e != "" {
			t.Fatal(e)
		}
		again := &computerVPNKey{path: key.path}
		if k, _ := again.get(policy.VPNIKEv2); k != keyOf(key, policy.VPNIKEv2) || again.installed() != cert || key.installed() != cert || applied != i+1 {
			t.Fatalf("certificate %d not kept beside its key", i)
		}
		if store.Computer().ComputerVPNNow().Certificate != "" {
			t.Fatal("a certificate installed on the spot in the configuration")
		}
	}
	if info, err := os.Stat(key.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	// Not written, it is told, the former one still used.
	key.write = func(string, []byte) error { return errors.New("disk full") }
	if e := enrol(first); e != errComputerCertificateNotKept.Error() || key.installed() != second || applied != 2 {
		t.Fatalf("not written: %q", e)
	}
	key.write = nil
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: vpn.ComputerVPNID, VpnAddresses: []string{"10.8.0.12/32"}}); r.Error == "" {
		t.Fatal("an address for IKEv2")
	}
}

// Out of the administrator mode, neither the request nor the certificate of
// the computer passes.
func TestComputerCertificateNeedsTheMode(t *testing.T) {
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	passed := false
	call := withAdmin(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		passed = passed || r.Action != agentv1.Action_ACTION_SNAPSHOT
		return &agentv1.Response{}
	}, a)
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
	for _, action := range []agentv1.Action{agentv1.Action_ACTION_ENROL_ORG_VPN, agentv1.Action_ACTION_SAVE_ORG_VPN_REQUEST} {
		if r := call(t.Context(), &agentv1.Request{Action: action, Id: vpn.ComputerVPNID}); r.Error == "" || passed {
			t.Fatalf("%v passed closed", action)
		}
	}
}

// fakeNetworks notes that the new key was applied.
type fakeNetworks struct {
	applied int
	err     error
}

func (n *fakeNetworks) ComputerKeyChanged(context.Context) error { n.applied++; return n.err }

// imposedSettings are those of a computer whose organisation imposes its
// network: the administrator writes nothing of it.
type imposedSettings struct{ c policy.Computer }

func (s imposedSettings) Computer() policy.Computer { return s.c }

// The key of the computer changed, of both types, with a TPM and without:
// another one, kept for the next start, applied and told in the journal
// without a key; refused locked or without a network of the computer.
func TestChangeComputerKey(t *testing.T) {
	var journal bytes.Buffer
	log.SetOutput(&journal)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, kind := range []string{policy.VPNWireGuard, policy.VPNIKEv2} {
		for name, tpm := range map[string]fakeKeySealer{"TPM": {}, "file": {}} {
			path := filepath.Join(t.TempDir(), "computer-vpn.key")
			k := &computerVPNKey{path: path}
			again := &computerVPNKey{path: path}
			if name == "TPM" {
				k.tpm, again.tpm = tpm, tpm
			}
			settings := imposedSettings{policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Imposed: true, Value: policy.ComputerVPN{Type: kind}}}}
			networks, locked := &fakeNetworks{}, false
			call := withComputerKey(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
				if r.Action != agentv1.Action_ACTION_SNAPSHOT {
					t.Fatalf("%v passed on", r.Action)
				}
				return &agentv1.Response{}
			}, networks, settings, k, func() bool { return locked })
			change := func() string {
				return call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_COMPUTER_VPN_KEY}).Error
			}
			former, formerRequest := k.get(kind)
			former0, _ := os.ReadFile(path)
			locked = true
			if e := change(); e != errComputerVPNLocked.Error() || keyOf(k, kind) != former || networks.applied != 0 {
				t.Fatalf("%s %s: locked: %q", kind, name, e)
			}
			locked = false
			journal.Reset()
			if e := change(); e != "" || networks.applied != 1 {
				t.Fatalf("%s %s: %q, applied %d", kind, name, e, networks.applied)
			}
			key, request := k.get(kind)
			if key == "" || key == former || kind == policy.VPNIKEv2 && request == formerRequest {
				t.Fatalf("%s %s: the same key", kind, name)
			}
			if keyOf(again, kind) != key {
				t.Fatalf("%s %s: another key at the next start", kind, name)
			}
			if data, _ := os.ReadFile(path); bytes.Equal(data, former0) || bytes.Contains(data, []byte(`"key"`)) != (name == "file") {
				t.Fatalf("%s %s: file %s", kind, name, data)
			}
			if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
				t.Fatalf("%s %s: the former key left in %v", kind, name, entries)
			}
			if j := journal.String(); !strings.Contains(j, "computer-vpn-key-changed") || strings.Contains(j, key) || strings.Contains(j, former) {
				t.Fatalf("%s %s: journal %q", kind, name, j)
			}
			// The VPN VM that fails: the key is changed, and it is said.
			networks.err = errors.New("VPN VM down")
			if e := change(); e != errComputerKeyLate.Error() || keyOf(k, kind) == key {
				t.Fatalf("%s %s: not applied: %q", kind, name, e)
			}
		}
	}
	networks := &fakeNetworks{}
	if err := changeComputerKey(t.Context(), networks, imposedSettings{}, &computerVPNKey{path: filepath.Join(t.TempDir(), "k")}, func() bool { return false }); err != errComputerVPNNone || networks.applied != 0 {
		t.Fatalf("without a network: %v", err)
	}
}

// A new key that cannot be made leaves the former in use; one that cannot
// be written leaves the one the file holds, the same at the next start.
func TestChangeComputerKeyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	k := &computerVPNKey{path: path, tpm: fakeKeySealer{}}
	settings := imposedSettings{policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Value: policy.ComputerVPN{Type: policy.VPNWireGuard}}}}
	networks := &fakeNetworks{}
	change := func() error {
		return changeComputerKey(t.Context(), networks, settings, k, func() bool { return false })
	}
	nextStart := func() string {
		return keyOf(&computerVPNKey{path: path, tpm: fakeKeySealer{}}, policy.VPNWireGuard)
	}
	former := keyOf(k, policy.VPNWireGuard)
	k.tpm = fakeKeySealer{fail: true}
	if err := change(); err != errComputerKeyKept || keyOf(k, policy.VPNWireGuard) != former || nextStart() != former || networks.applied != 0 {
		t.Fatalf("TPM failed: %v", err)
	}
	k.tpm, k.held = fakeKeySealer{}, true
	if err := change(); err != errComputerKeyKept || nextStart() != former {
		t.Fatalf("TPM held: %v", err)
	}
	k.held = false
	k.write = func(string, []byte) error { return errors.New("disk full") }
	if err := change(); err != errComputerKeyUnsure || keyOf(k, policy.VPNWireGuard) != former || nextStart() != former || networks.applied != 1 {
		t.Fatalf("not written: %v", err)
	}
	// Written, its folder not confirmed on the disk: the new one, in both.
	k.write = func(path string, data []byte) error {
		return errors.Join(writeComputerVPNKey(path, data), errors.New("disk failed"))
	}
	if err := change(); err != errComputerKeyUnsure || keyOf(k, policy.VPNWireGuard) == former || nextStart() != keyOf(k, policy.VPNWireGuard) || networks.applied != 2 {
		t.Fatalf("not confirmed: %v", err)
	}
	k.write = nil
	if err := change(); err != nil {
		t.Fatal(err)
	}
}

// Under a network its organisation imposes, a new key leaves the computer
// without a certificate; its administrator installs another on the spot, the
// configuration untouched. The one that expires last is used, whoever gave
// it; the installed one goes with its key.
func TestInstalledCertificateUnderImposedNetwork(t *testing.T) {
	dir := t.TempDir()
	k := &computerVPNKey{path: filepath.Join(dir, "computer-vpn.key"), tpm: fakeKeySealer{}}
	_, request := k.get(policy.VPNIKEv2)
	day := func(n int) time.Time { return time.Now().Add(time.Duration(n) * 24 * time.Hour).Truncate(time.Second) }
	settings := imposedSettings{policy.Computer{ComputerVPN: &policy.Setting[policy.ComputerVPN]{Imposed: true, Value: policy.ComputerVPN{Name: "Siège", Type: policy.VPNIKEv2,
		Endpoint: "vpn.example.org:500", ServerID: "vpn.example.org", CA: signedFor(t, request, day(900)), Certificate: signedFor(t, request, day(100)), AllowedIPs: []string{"0.0.0.0/0"}}}}}
	given := &settings.c.ComputerVPN.Value
	service, err := vpn.Open(filepath.Join(dir, "vpns.pb"), []string{vpn.HostEnvironment}, nil)
	if err != nil {
		t.Fatal(err)
	}
	service.Computer = func() *vpn.ComputerNet { return computerNet(settings.c, policy.SetByOrganization, k) }
	used := func(when string, want time.Time) {
		t.Helper()
		r := service.Snapshot()
		if r.ComputerVpn == nil || len(r.Vpns) != 0 || !slices.Contains(r.TunnelsOnly, vpn.HostEnvironment) {
			t.Fatalf("%s: the computer is not kept: %v", when, r)
		}
		if got := r.ComputerVpn.Ikev2.CertificateUntil; want.IsZero() && got != 0 || !want.IsZero() && got != want.Unix() {
			t.Fatalf("%s: until %d, want %v", when, got, want)
		}
	}
	install := func(cert string) error {
		return installComputerCertificate(service, k, &agentv1.Request{VpnCertificate: cert})
	}
	change := func() {
		t.Helper()
		if err := changeComputerKey(t.Context(), &fakeNetworks{}, settings, k, func() bool { return false }); err != nil {
			t.Fatal(err)
		}
		_, request = k.get(policy.VPNIKEv2)
	}
	used("given", day(100))
	formerRequest := request
	change()
	used("new key", time.Time{})
	if install(signedFor(t, formerRequest, day(100))) == nil || install(signedFor(t, request, day(-1))) == nil || install("x") == nil {
		t.Fatal("a certificate of the former key, expired or malformed installed")
	}
	if err := install(signedFor(t, request, day(200))); err != nil {
		t.Fatal(err)
	}
	used("installed", day(200))
	given.Certificate = signedFor(t, request, day(100))
	used("the organisation gives a shorter one", day(200))
	given.Certificate = signedFor(t, request, day(300))
	used("the organisation gives a longer one", day(300))
	given.Certificate = ""
	given.ServerID, given.Endpoint = "other.example.org", "other.example.org:500"
	used("another server", day(200))
	k = &computerVPNKey{path: k.path, tpm: k.tpm}
	used("next start", day(200))

	// The file altered: what no longer checks is not used, the key stays.
	data, err := os.ReadFile(k.path)
	if err != nil {
		t.Fatal(err)
	}
	key := keyOf(k, policy.VPNIKEv2)
	for name, cert := range map[string]string{"garbage": "x", "former key": signedFor(t, formerRequest, day(400)), "expired": signedFor(t, request, day(-1))} {
		var file computerVPNKeyFile
		if err := json.Unmarshal(data, &file); err != nil {
			t.Fatal(err)
		}
		file.Certificate = cert
		altered, _ := json.Marshal(file)
		if err := os.WriteFile(k.path, altered, 0o600); err != nil {
			t.Fatal(err)
		}
		k = &computerVPNKey{path: k.path, tpm: k.tpm}
		want := time.Time{}
		if name == "expired" {
			// Its end is told; the connection waits (vpn).
			want = day(-1)
		}
		used(name, want)
		if keyOf(k, policy.VPNIKEv2) != key {
			t.Fatalf("%s: the key lost", name)
		}
	}
	if err := install(signedFor(t, request, day(200))); err != nil {
		t.Fatal(err)
	}
	used("installed again", day(200))

	change()
	if used("changed again", time.Time{}); k.installed() != "" {
		t.Fatal("the certificate outlives its key")
	}
	for name, kind := range map[string]string{"WireGuard": policy.VPNWireGuard, "no network": ""} {
		if err := install(signedFor(t, request, day(200))); err != nil {
			t.Fatal(err)
		}
		k.get(kind)
		if k.installed() != "" {
			t.Fatalf("%s: certificate kept", name)
		}
		if data, _ := os.ReadFile(k.path); bytes.Contains(data, []byte("CERTIFICATE")) {
			t.Fatalf("%s: certificate left in the file", name)
		}
		_, request = k.get(policy.VPNIKEv2)
		used(name+" and back", time.Time{})
	}
}

// The MDM gets the public half of the key of the computer, that in use,
// never the private one, and nothing without a network; asking for it makes
// no key and forgets none.
func TestComputerVPNKeyReport(t *testing.T) {
	sources, _, _ := mdmStateFixture(t)
	path := filepath.Join(t.TempDir(), "computer-vpn.key")
	k := &computerVPNKey{path: path}
	if sources.computerKey = k; sources.mdmState().ComputerVpn != nil {
		t.Fatal("a key without network")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key made by the report")
	}
	public := func() []byte {
		raw, err := base64.StdEncoding.DecodeString(keyOf(k, policy.VPNWireGuard))
		if err != nil {
			t.Fatal(err)
		}
		private, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		return private.PublicKey().Bytes()
	}
	first := public()
	if got := sources.mdmState().ComputerVpn.GetWireguardPublicKey(); !bytes.Equal(got, first) {
		t.Fatalf("WireGuard: %x, want %x", got, first)
	}
	if _, err := k.change(policy.VPNWireGuard); err != nil {
		t.Fatal(err)
	}
	if got := sources.mdmState().ComputerVpn.GetWireguardPublicKey(); bytes.Equal(got, first) || !bytes.Equal(got, public()) {
		t.Fatalf("changed: %x", got)
	}
	_, request := k.get(policy.VPNIKEv2)
	if c := sources.mdmState().ComputerVpn; request == "" || c.GetCertificateRequest() != request || c.GetWireguardPublicKey() != nil {
		t.Fatalf("IKEv2: %v", c)
	}
	k.get("")
	if sources.mdmState().ComputerVpn != nil {
		t.Fatal("given without network")
	}
}
