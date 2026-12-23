package policy

import "testing"

const testCA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ==\n-----END CERTIFICATE-----\n"

// The private networks of the organisation: WireGuard by computer, IKEv2 by
// computer or person; checked strictly; in the person's policy.
func TestOrgVPNs(t *testing.T) {
	key := "iETlpczAvH1aq7QmoYX1qXVYSV1d+cLgRvqX6BXy2zI="
	p, err := Parse([]byte(`{"vpns":{"bureau":{"name":"Bureau","type":"wireguard","auth":"computer","endpoint":"vpn.atelier.example:51820","serverKey":"` + key + `","allowedIps":["10.0.0.0/8"],"dns":["10.0.0.1"]},
		"siege":{"name":"Siège","type":"ikev2","auth":"person","endpoint":"vpn.atelier.example:500","serverId":"vpn.atelier.example","ca":` + jsonString(testCA) + `,"allowedIps":["0.0.0.0/0"],"algorithms":{"ike":["aes256gcm16-prfsha256-ecp256"],"esp":["aes256gcm16"]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.VPNs) != 2 || p.VPNs["bureau"].ServerKey != key || p.VPNs["siege"].Algorithms == nil {
		t.Fatalf("read %+v", p.VPNs)
	}
	ike := func(algorithms string) string {
		return `{"vpns":{"a":{"name":"A","type":"ikev2","auth":"person","endpoint":"a:500","serverId":"a","ca":` + jsonString(testCA) + `,"allowedIps":["10.0.0.0/8"],"algorithms":` + algorithms + `}}}`
	}
	for name, bad := range map[string]string{
		"type":          `{"vpns":{"a":{"name":"A","type":"openvpn","auth":"computer","endpoint":"a:1","allowedIps":["10.0.0.0/8"]}}}`,
		"wg by person":  `{"vpns":{"a":{"name":"A","type":"wireguard","auth":"person","endpoint":"a:1","serverKey":"` + key + `","allowedIps":["10.0.0.0/8"]}}}`,
		"null key":      `{"vpns":{"a":{"name":"A","type":"wireguard","auth":"computer","endpoint":"a:1","serverKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowedIps":["10.0.0.0/8"]}}}`,
		"server key":    `{"vpns":{"a":{"name":"A","type":"wireguard","auth":"computer","endpoint":"a:1","serverKey":"abc","allowedIps":["10.0.0.0/8"]}}}`,
		"endpoint":      `{"vpns":{"a":{"name":"A","type":"wireguard","auth":"computer","endpoint":"a","serverKey":"` + key + `","allowedIps":["10.0.0.0/8"]}}}`,
		"no ca":         `{"vpns":{"a":{"name":"A","type":"ikev2","auth":"person","endpoint":"a:500","serverId":"a","allowedIps":["10.0.0.0/8"]}}}`,
		"wg algorithms": `{"vpns":{"a":{"name":"A","type":"wireguard","auth":"computer","endpoint":"a:1","serverKey":"` + key + `","allowedIps":["10.0.0.0/8"],"algorithms":{"signatures":["ecdsa-256-sha256"]}}}}`,
		"weak":          ike(`{"ike":["aes256-sha1-modp1024"],"esp":["aes256gcm16"]}`),
		"one side":      ike(`{"ike":["aes256gcm16-prfsha256-ecp256"]}`),
		"empty":         ike(`{}`),
		"unknown list":  ike(`{"ah":["sha256"]}`),
		"key":           `{"vpns":{"A b":{"name":"A","type":"wireguard","auth":"computer","endpoint":"a:1","serverKey":"` + key + `","allowedIps":["10.0.0.0/8"]}}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func jsonString(s string) string {
	out := `"`
	for _, r := range s {
		if r == '\n' {
			out += `\n`
		} else {
			out += string(r)
		}
	}
	return out + `"`
}

// When the end of a certificate is told: 30 and 7 days without a policy;
// very soon after soon, within a year; in the person's policy.
func TestCertificateNotice(t *testing.T) {
	if n := (Policy{}).CertificateNoticeNow(); n.Soon != 30 || n.VerySoon != 7 {
		t.Fatalf("default %+v", n)
	}
	p, err := Parse([]byte(`{"certificateNotice":{"soon":60,"verySoon":10}}`))
	if err != nil || p.CertificateNoticeNow() != (CertificateNotice{Soon: 60, VerySoon: 10}) {
		t.Fatalf("read %+v %v", p.CertificateNotice, err)
	}
	for _, bad := range []string{`{"certificateNotice":{"soon":5,"verySoon":10}}`, `{"certificateNotice":{"soon":400,"verySoon":10}}`, `{"certificateNotice":{"soon":5,"verySoon":-1}}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}
