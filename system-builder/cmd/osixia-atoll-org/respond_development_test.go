//go:build development

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/encoding/protowire"
)

const activationCode = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01"

// testWifi is a wifi.pb of the network VM, written by its fields: a Wi-Fi
// with an 802.1X account, one of the organization, one without password,
// a cable with an 802.1X account.
func testWifi() []byte {
	message := func(fields ...func([]byte) []byte) []byte {
		var b []byte
		for _, f := range fields {
			b = f(b)
		}
		return b
	}
	text := func(n protowire.Number, v string) func([]byte) []byte {
		return func(b []byte) []byte {
			return protowire.AppendString(protowire.AppendTag(b, n, protowire.BytesType), v)
		}
	}
	sub := func(n protowire.Number, v []byte) func([]byte) []byte {
		return func(b []byte) []byte { return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), v) }
	}
	yes := func(n protowire.Number) func([]byte) []byte {
		return func(b []byte) []byte {
			return protowire.AppendVarint(protowire.AppendTag(b, n, protowire.VarintType), 1)
		}
	}
	enterprise := message(text(2, "lucie"), text(3, "secret-8021x"))
	return message(
		yes(2),
		sub(3, message(text(1, "w1"), text(2, "Bureau"), sub(5, enterprise))),
		sub(3, message(text(1, "w2"), text(2, "Accueil"), text(4, "motdepasse"), yes(8))),
		sub(3, message(text(1, "w3"), text(2, "Maison"))),
		sub(8, message(text(1, "AA:BB:CC:DD:EE:01"), sub(3, enterprise))),
	)
}

func TestWifiSecrets(t *testing.T) {
	keys, err := wifiSecrets(testWifi())
	if err != nil || len(keys) != 2 || keys[0] != "personal-wifi:w1" || keys[1] != "wired:AA:BB:CC:DD:EE:01" {
		t.Fatalf("secrets of wifi.pb: %v %v", keys, err)
	}
	if _, err := wifiSecrets([]byte{0x1a, 0x05}); err == nil {
		t.Fatal("cut wifi.pb read")
	}
}

// A folder of secrets holds the files of the agent, no other.
func TestReadSecretsRefusals(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"empty":        {},
		"unknown file": {"secrets.txt": "x"},
		"unreadable":   {"catalog-tokens.json": "{"},
		"too large":    {"catalog-tokens.json": `{"https://catalog.example.org/":"` + strings.Repeat("a", maxSecrets) + `"}`},
	} {
		dir := t.TempDir()
		for file, content := range files {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := readSecrets(dir); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if _, err := enrolledPeople(people{}, people{}, people{}, people{}); err == nil {
		t.Error("response without anyone made")
	}
	if _, err := enrolledPeople(people{"p1": "p1.json"}, people{"p1": "Lucie"}, people{"p1": "ABCD"}, people{}); err == nil {
		t.Error("invalid activation code taken")
	}
	if _, err := enrolledPeople(people{"p1": "p1.json"}, people{"p1": "Lucie", "p2": "Paul"}, people{"p1": activationCode}, people{}); err == nil {
		t.Error("name of a person without policy taken")
	}
}

// The response respond makes from trial files opens on the computer whose
// request it answers, with every document for it and the revocation list
// of the CA: made by the commands, the CA, the key of the MDM and its
// certificate, the file and the list that revokes a former key.
func TestRespondMakesACompleteResponse(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	encryption, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := newAuthority([]string{"-name", "Organisation d’essai", at("ca.key")}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mdm", "former"} {
		if err := keygen([]string{at(name + ".key")}); err != nil {
			t.Fatal(err)
		}
		if err := certify([]string{"-ca", at("ca.key"), "-pub", at(name + ".pub"), "-out", at(name + ".crt")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := revoke([]string{"-ca", at("ca.key"), "-certificate", at("former.crt"), "-out", at("1.crl")}); err != nil {
		t.Fatal(err)
	}
	// The next list keeps the former revoked, at a higher number.
	if err := revoke([]string{"-ca", at("ca.key"), "-list", at("1.crl"), "-out", at("2.crl")}); err != nil {
		t.Fatal(err)
	}
	tls := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	tlsPublic, tlsKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tls, tls, tlsPublic, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at("tls.der"), der, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := file([]string{"-key", at("mdm.key"), "-certificate", at("mdm.crt"), "-authority", at("ca.crt"),
		"-mdm-origin", "https://mdm.example.org", "-mdm-encryption-key", base64.StdEncoding.EncodeToString(encryption.PublicKey().Bytes()),
		"-mdm-exchange-key", base64.StdEncoding.EncodeToString(exchange.PublicKey().Bytes()),
		"-mdm-tls-authority", at("tls.der"), "-out", at(orgfile.Name)}); err != nil {
		t.Fatal(err)
	}
	// Signed by the revoked key, no file is written.
	if err := file([]string{"-key", at("former.key"), "-certificate", at("mdm.crt"), "-authority", at("ca.crt"), "-out", at("x")}); err == nil {
		t.Fatal("signed with the certificate of another key")
	}
	org, err := os.ReadFile(at(orgfile.Name))
	if err != nil {
		t.Fatal(err)
	}
	kept, err := orgfile.Accept(org, now)
	if err != nil {
		t.Fatal(err)
	}
	authorities := kept.Authorities
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := enrollment.NewRequest(sha256.Sum256(org), signing, enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM, device.PublicKey(), &enrollmentv1.DeviceFacts{Installation: enrollmentv1.Installation_INSTALLATION_ISO}, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	secrets := filepath.Join(dir, "secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	write("secrets/given-catalog-tokens.json", []byte(`{"https://catalog.example.org/":"jeton-secret"}`), 0o600)
	write("secrets/wifi.pb", testWifi(), 0o600)
	out := filepath.Join(dir, "poste.atollrsp")
	if err := respond([]string{
		"-key", at("mdm.key"),
		"-certificate", at("mdm.crt"),
		"-revocation-list", at("2.crl"),
		"-file", at(orgfile.Name),
		"-request", write("poste.atollreq", request, 0o644),
		"-inventory", "ATOLL-1",
		"-computer", "poste-01",
		"-organization", write("organization.json", []byte(`{}`), 0o644),
		"-computer-configuration", write("computer.json", []byte(`{"publicName":{"value":"Accueil"}}`), 0o644),
		"-person", "p1=" + write("p1.json", []byte(`{"usb":{"value":false}}`), 0o644),
		"-person-name", "p1=Lucie",
		"-person-code", "p1=" + activationCode,
		"-person-secrets", "p1=" + secrets,
		"-person", "p2=" + write("p2.json", []byte(`{}`), 0o644),
		"-person-name", "p2=Paul",
		"-person-code", "p2=1234-5678-9ABC-DEFG-HJKM-NPQR",
		"-out", out,
	}); err != nil {
		t.Fatal(err)
	}
	response, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, lists, err := enrollment.OpenResponse(response, request, sha256.Sum256(org), authorities, device, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	revocations, err := orgca.ReadLists(authorities, lists)
	if err != nil || len(lists) != 1 {
		t.Fatalf("revocation lists: %d, %v", len(lists), err)
	}
	formerCertificate, err := readCertificate(at("former.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !revocations.Revokes(authorities, formerCertificate) {
		t.Fatal("the former key not revoked by the second list")
	}
	config, err := enrollment.ReadConfiguration(raw, authorities, orgca.At{Now: now, Lists: revocations})
	if err != nil || config.Anchor.Computer != "poste-01" || len(config.Documents) != 4 {
		t.Fatalf("configuration: %v", err)
	}
	print, _ := enrollment.ActivationPrint(activationCode)
	if len(config.People) != 2 || config.People[0].ID != "p1" || config.People[0].Name != "Lucie" || config.People[0].Activation != print ||
		config.People[0].Secrets == nil || config.People[1].Secrets != nil {
		t.Fatalf("people: %+v", config.People)
	}
	if bytes.Contains(raw, []byte("jeton-secret")) || bytes.Contains(raw, []byte("secret-8021x")) {
		t.Fatal("secrets in clear")
	}
	c, err := policy.ReadMDM(config.Documents[1], config.Anchor, config.At)
	if err != nil || c.Kind != policy.MDMComputer || c.Computer.PublicName.Value != "Accueil" {
		t.Fatalf("configuration of the computer: %v", err)
	}
}

// What the computer says of itself is shown, unknown when it does not say.
func TestDescribeFacts(t *testing.T) {
	got := describeFacts(&enrollmentv1.DeviceFacts{
		AtollVersion: "1.2.3", Installation: enrollmentv1.Installation_INSTALLATION_ISO,
		StrengthenedChain: enrollmentv1.DeviceFact_DEVICE_FACT_YES, Tpm: enrollmentv1.DeviceFact_DEVICE_FACT_NO,
		Manufacturer: "Fabricant Exemple", SerialNumber: "SN-0001",
	})
	for _, want := range []string{"sans preuve", "version d’Atoll : 1.2.3", "installation : notre ISO", "chaîne renforcée : oui",
		"TPM 2.0 : non", "disque chiffré : inconnu", "fabricant : Fabricant Exemple", "modèle : inconnu", "numéro de série : SN-0001"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q missing from:\n%s", want, got)
		}
	}
	if got := describeFacts(&enrollmentv1.DeviceFacts{Installation: enrollmentv1.Installation_INSTALLATION_SESSION}); !strings.Contains(got, "demande à refuser") {
		t.Fatalf("added session:\n%s", got)
	}
	if got := describeFacts(nil); !strings.Contains(got, "installation : inconnu") || !strings.Contains(got, "numéro de série : inconnu") {
		t.Fatalf("nothing known:\n%s", got)
	}
}
