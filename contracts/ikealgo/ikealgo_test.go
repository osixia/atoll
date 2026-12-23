package ikealgo

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	good := []Algorithms{
		{},
		{IKE: []string{"aes256gcm16-prfsha256-ecp256"}, ESP: []string{"aes256gcm16"}},
		{IKE: []string{"aes256ctr-sha256-ecp256bp", "aes256-sha512-prfsha512-modp3072"}, ESP: []string{"aes256ctr-sha256-ecp256bp-esn", "aes256gcm16-ecp384-ke1_mlkem768-noesn"},
			Signatures: []string{"ecdsa-256-sha256", "rsa-3072-sha256-sha512", "rsa/pss-4096-sha384"}},
		{Signatures: []string{"ecdsa-384-sha384"}},
	}
	for _, a := range good {
		if err := a.Check(); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	for _, p := range []string{"", "-", "aes256", "aes256-sha256", "aes256gcm16-ecp256", "aes256gcm16-sha256-ecp256", "aes256gcm16-aes256-sha256-prfsha256-ecp256", "sha256-ecp256",
		"aes256-sha1-ecp256", "aes256-md5-modp2048", "3des-sha256-modp2048", "null-sha256-ecp256", "aes256-sha256-modp1024", "aes256-sha256-ke1_mlkem768", "aes256gcm8-prfsha256-ecp256",
		"aes256-sha256-ecp256-esn", "aes256-sha256-ecp256-ecp256", "AES256-sha256-ecp256", "default", "aes256-sha256-ecp256 ", "aes256-sha256-ecp256,default",
		"aes256-sha256-ecp256\n\tremote_addrs = 1.2.3.4", "aes256-sha256-ecp256}", "aes256-sha256-ecp256#", "include /etc/passwd", "aes256gmac-ecp256", "é"} {
		if CheckIKE([]string{p}) == nil {
			t.Errorf("negotiation %q accepted", p)
		}
	}
	for _, p := range []string{"", "aes256", "aes256gmac", "null-sha256", "aes256gcm16-sha256", "aes256gcm16-prfsha256", "aes256-sha1", "ecp256-esn", "aes256gcm16-ke1_mlkem768", "aes256gcm16\n", "default"} {
		if CheckESP([]string{p}) == nil {
			t.Errorf("traffic %q accepted", p)
		}
	}
	for _, s := range []string{"", "pubkey", "any", "ecdsa", "ecdsa-256", "ecdsa-sha256", "ecdsa-256-sha1", "ecdsa-256-sha256-sha256", "ecdsa-224-sha256", "rsa-1024-sha256", "ecdsa-3072-sha256", "ecdsa-256-sha256-rsa-2048-sha256", "psk", "eap-256-sha256", "ecdsa-256-sha256\n"} {
		if CheckSignatures([]string{s}) == nil {
			t.Errorf("signature %q accepted", s)
		}
	}
	ike, esp := []string{"aes256gcm16-prfsha256-ecp256"}, []string{"aes256gcm16"}
	for _, a := range []Algorithms{{IKE: ike}, {ESP: esp}, {IKE: append(ike, ike...), ESP: esp}, {IKE: ike, ESP: make([]string, MaxItems+1)}, {IKE: []string{strings.Repeat("aes256-", 100)}, ESP: esp}} {
		if a.Check() == nil {
			t.Errorf("%v accepted", a)
		}
	}
	if err := CheckIKE([]string{strings.Repeat("x", 150)}); err == nil || len([]rune(err.Error())) > 250 {
		t.Errorf("not bounded: %v", err)
	}
}
