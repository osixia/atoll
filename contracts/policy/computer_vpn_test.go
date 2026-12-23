package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/ikealgo"
)

func TestComputerVPN(t *testing.T) {
	const doc = `{"computerVpn": {"value": {"name": "Siège", "type": "wireguard", "endpoint": "vpn.example.org:51820",
		"serverKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowedIps": ["0.0.0.0/0"],
		"dns": ["10.8.0.1"], "addresses": ["10.8.0.12/32"]}, "imposed": true}}`
	c, err := ParseComputer([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	v := c.ComputerVPNNow()
	if v == nil || v.Endpoint != "vpn.example.org:51820" || len(v.Addresses) != 1 {
		t.Fatalf("network = %+v", v)
	}
	if (Computer{}).ComputerVPNNow() != nil {
		t.Fatal("a configuration without network gives one")
	}
	for name, bad := range map[string]string{
		"server key":  `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`,
		"no endpoint": ``,
		"address":     `224.0.0.1/32`,
		"ipv6":        `fd00::1/128`,
	} {
		d := doc
		switch name {
		case "server key":
			d = strings.Replace(d, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", bad, 1)
		case "no endpoint":
			d = strings.Replace(d, "vpn.example.org:51820", bad, 1)
		default:
			d = strings.Replace(d, "10.8.0.12/32", bad, 1)
		}
		if _, err := ParseComputer([]byte(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Of IPsec/IKEv2: by the certificate of the computer alone, public, never
// by an account; nothing of WireGuard beside it, nor the reverse.
func TestComputerVPNIKEv2(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "essai"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	good := ComputerVPN{Name: "Siège", Type: VPNIKEv2, Endpoint: "vpn.example.org:500", ServerID: "vpn.example.org", CA: cert, AllowedIPs: []string{"0.0.0.0/0"}}
	parse := func(v ComputerVPN) error {
		data, err := json.Marshal(Computer{ComputerVPN: &Setting[ComputerVPN]{Value: v}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseComputer(data)
		return err
	}
	if err := parse(good); err != nil {
		t.Fatalf("waiting for its certificate: %v", err)
	}
	good.Certificate = cert
	if err := parse(good); err != nil {
		t.Fatalf("with its certificate: %v", err)
	}
	good.Algorithms = &ikealgo.Algorithms{IKE: []string{"aes256gcm16-prfsha256-ecp256"}, ESP: []string{"aes256gcm16"}}
	if err := parse(good); err != nil {
		t.Fatalf("with its algorithms: %v", err)
	}
	for name, change := range map[string]func(*ComputerVPN){
		"no type":      func(v *ComputerVPN) { v.Type = "" },
		"no authority": func(v *ComputerVPN) { v.CA = "" },
		"no identity":  func(v *ComputerVPN) { v.ServerID = "" },
		"server key":   func(v *ComputerVPN) { v.ServerKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" },
		"weak algorithms": func(v *ComputerVPN) {
			v.Algorithms = &ikealgo.Algorithms{IKE: []string{"3des-md5-modp1024"}, ESP: []string{"null"}}
		},
		"addresses":         func(v *ComputerVPN) { v.Addresses = []string{"10.8.0.12/32"} },
		"not a certificate": func(v *ComputerVPN) { v.Certificate = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n" },
		"two certificates":  func(v *ComputerVPN) { v.Certificate = cert + cert },
		"a private key":     func(v *ComputerVPN) { v.Certificate = strings.ReplaceAll(cert, "CERTIFICATE", "PRIVATE KEY") },
		"of WireGuard, unforeseen": func(v *ComputerVPN) {
			v.Type, v.ServerKey = VPNWireGuard, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
		},
	} {
		bad := good
		change(&bad)
		if parse(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No account: its fields do not exist.
	if _, err := ParseComputer([]byte(`{"computerVpn": {"value": {"name": "Siège", "type": "ikev2", "identity": "lucie", "password": "secret"}}}`)); err == nil {
		t.Error("an account accepted")
	}
}
