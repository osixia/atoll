package p11relay

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The whole chain, with the programs of Debian: EAP-TLS between eapol_test,
// made of the code of wpa_supplicant, and the RADIUS server of hostapd,
// OpenSSL signing through pkcs11-provider, p11-kit-client.so and this
// relay. Nothing is installed: ATOLL_EAPTLS_ROOTS lists, separated by
// colons, directories where the packages of Debian forky are unpacked: the
// tree of the system VMs (bin/.sysvm-root/tree), then pkcs11-provider,
// p11-kit-modules, eapoltest and hostapd. Without it, the test is skipped.
func TestChain(t *testing.T) {
	roots := filepath.SplitList(os.Getenv("ATOLL_EAPTLS_ROOTS"))
	if len(roots) == 0 {
		t.Skip("ATOLL_EAPTLS_ROOTS: no Debian packages")
	}
	find := func(path string) string {
		for _, r := range roots {
			if _, err := os.Stat(filepath.Join(r, path)); err == nil {
				return filepath.Join(r, path)
			}
		}
		t.Fatalf("%s not found", path)
		return ""
	}
	const libs = "usr/lib/x86_64-linux-gnu"
	for _, c := range []struct {
		name, version, domain string
		foreign, password     bool
		signatures            int32
	}{
		// Three times in the same process: the provider, once used, must
		// leave the proof of the server to OpenSSL itself.
		{name: "TLS 1.2", version: "1.2", domain: "radius.example.org", signatures: 3},
		{name: "TLS 1.3", version: "1.3", domain: "radius.example.org", signatures: 3},
		{name: "server of another authority", version: "1.2", domain: "radius.example.org", foreign: true},
		{name: "server of another name", version: "1.2", domain: "other.example.org"},
		// The sign-in by password goes on under the same configuration.
		{name: "PEAP", version: "1.2", domain: "radius.example.org", password: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}
			ca, caKey := issue(t, nil, nil, nil, "Autorité d’essai")
			server, serverKey := issue(t, ca, caKey, nil, "radius.example.org")
			trusted := ca
			if c.foreign {
				trusted, _ = issue(t, nil, nil, nil, "Autre autorité")
			}
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			client, _ := issue(t, ca, caKey, key, "poste.example.org")

			// The relay, its key here in place of the TPM.
			var signed atomic.Int32
			socket := filepath.Join(dir, "p11")
			l, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go Token{
				Keys: func() []Key { return []Key{{"autre", &caKey.PublicKey}, {"0123456789ab", &key.PublicKey}} },
				Sign: func(name string, digest []byte) ([]byte, error) {
					if name != "0123456789ab" {
						return nil, errors.New("another key")
					}
					signed.Add(1)
					return key.Sign(rand.Reader, digest, crypto.SHA256)
				},
			}.Serve(l)

			run := func(ctx context.Context, extra []string, path string, args ...string) *exec.Cmd {
				var dirs []string
				for _, r := range roots {
					dirs = append(dirs, filepath.Join(r, libs))
				}
				c := exec.CommandContext(ctx, find(libs+"/ld-linux-x86-64.so.2"), append([]string{"--inhibit-cache", "--library-path", strings.Join(dirs, ":"), find(path)}, args...)...)
				c.Env = append([]string{"PATH=/nonexistent", "OPENSSL_MODULES=" + filepath.Dir(find(libs+"/ossl-modules/legacy.so"))}, extra...)
				return c
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			port := freePort(t)
			flags := "[DISABLE-TLSv1.3][ENABLE-TLSv1.2]"
			phase1 := "tls_disable_tlsv1_3=1"
			if c.version == "1.3" {
				flags, phase1 = "[ENABLE-TLSv1.3]", "tls_disable_tlsv1_3=0"
			}
			serverKeyDER, _ := x509.MarshalPKCS8PrivateKey(serverKey)
			users := write("users", "\"poste.example.org\" TLS\n\"alice\" PEAP\n\"alice\" MSCHAPV2 \"mot de passe\" [2]\n")
			clients := write("clients", "127.0.0.1 secret\n")
			hostapd := run(ctx, nil, "usr/sbin/hostapd", write("hostapd.conf", strings.Join([]string{
				"driver=none", "logger_stdout=-1", "logger_stdout_level=0", "eap_server=1", "eap_user_file=" + users,
				"ca_cert=" + write("ca.pem", certPEM(ca)), "server_cert=" + write("server.pem", certPEM(server)),
				"private_key=" + write("server.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER}))),
				"tls_flags=" + flags, "radius_server_clients=" + clients, fmt.Sprintf("radius_server_auth_port=%d", port), ""}, "\n")))
			var hostapdOut strings.Builder
			hostapd.Stdout, hostapd.Stderr = &hostapdOut, &hostapdOut
			if err := hostapd.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(500 * time.Millisecond)

			method := `eap=TLS
	identity="poste.example.org"
	client_cert="blob://cert"
	private_key="blob://key"`
			if c.password {
				method = `eap=PEAP
	identity="alice"
	password="mot de passe"
	phase2="auth=MSCHAPV2"`
			}
			debug := filepath.Join(dir, "debug")
			conf := write("openssl.cnf", OpenSSLConfig(find(libs+"/ossl-modules/pkcs11.so"), find(libs+"/pkcs11/p11-kit-client.so")))
			network := write("eap.conf", fmt.Sprintf(`network={
	key_mgmt=IEEE8021X
	%s
	ca_cert="%s"
	domain_suffix_match="%s"
	phase1="%s"
}
blob-base64-cert={
%s}
blob-base64-key={
%s}
`, method, write("trusted.pem", certPEM(trusted)), c.domain, phase1, body(client.Raw), body(PEM("0123456789ab"))))
			out, err := run(ctx, []string{"OPENSSL_CONF=" + conf, "P11_KIT_SERVER_ADDRESS=unix:path=" + socket, "PKCS11_PROVIDER_DEBUG=file:" + debug}, "usr/bin/eapol_test",
				"-c", network, "-a", "127.0.0.1", "-p", fmt.Sprint(port), "-s", "secret", "-t", "15", "-r", "2").CombinedOutput()
			cancel()
			hostapd.Wait()
			if n := signed.Load(); n != c.signatures {
				t.Errorf("%d signatures", n)
			}
			if c.signatures == 0 && !c.password {
				if err == nil {
					t.Fatalf("a wrong server accepted\n%s", out)
				}
				return
			}
			if err != nil || !strings.Contains(string(out), "\nSUCCESS") {
				t.Fatalf("%v\n%s\n--- hostapd\n%s", err, out, hostapdOut.String())
			}
			if want := "SSL: Using TLS version TLSv" + c.version; !strings.Contains(string(out), want) {
				t.Errorf("no %q\n%s", want, out)
			}
			if d, err := os.ReadFile(debug); err != nil || strings.Contains(string(d), "verify init") {
				t.Errorf("the provider of the token checked a signature: %v", err)
			}
		})
	}
}

func body(data []byte) string {
	text := string(pem.EncodeToMemory(&pem.Block{Type: "X", Bytes: data}))
	return strings.TrimSuffix(strings.TrimPrefix(text, "-----BEGIN X-----\n"), "-----END X-----\n")
}

func freePort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func issue(t *testing.T, parent *x509.Certificate, parentKey, key *ecdsa.PrivateKey, name string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if parent == nil {
		parent, parentKey = template, key
		template.IsCA, template.BasicConstraintsValid, template.KeyUsage, template.ExtKeyUsage = true, true, x509.KeyUsageCertSign, nil
	} else {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}
