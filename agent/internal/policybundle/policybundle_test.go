package policybundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/contracts/policy"
)

func testPolicy(t *testing.T) (policy.Policy, string, []byte) {
	t.Helper()
	picture := []byte("une image")
	sum := sha256.Sum256(picture)
	print := hex.EncodeToString(sum[:])
	p, err := policy.Parse([]byte(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"personal","password":"un secret du bureau"},"imposed":true}},
		"catalogs":{"prive":{"url":"https://islets.prive.example/v1/catalog.json","name":"Privé","key":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return p, print, picture
}

// In clear without a password; sealed with one, its secrets nowhere in the
// file; a file sealed with it opens by its print, unchanged.
func TestRoundTrip(t *testing.T) {
	p, print, picture := testPolicy(t)
	for _, password := range []string{"", "0123456789ABCDEFGHJKMNPQ"} {
		file, sealed, err := Seal(p, password, password != "")
		if err != nil {
			t.Fatal(err)
		}
		if (password != "") == bytes.Contains(file, []byte("un secret du bureau")) {
			t.Fatalf("protected %v, secret in the file: %s", password != "", file)
		}
		annex, err := sealed.SealFile(print, picture)
		if err != nil || (password != "") == bytes.Equal(annex, picture) {
			t.Fatalf("file %v", err)
		}
		b, err := Open(file, password)
		if err != nil {
			t.Fatal(err)
		}
		if b.Protected != (password != "") || b.GeneratedCode != (password != "") || len(b.Files) != 0 || b.Policy.WiFiNetworks["bureau"].Value.Password != "un secret du bureau" || b.Policy.Catalogs["prive"].URL == "" {
			t.Fatalf("opened %+v", b)
		}
		if got, err := b.OpenFile(print, annex); err != nil || !bytes.Equal(got, picture) {
			t.Fatalf("file %q %v", got, err)
		}
		changed := bytes.Clone(annex)
		changed[0] ^= 1
		if _, err := b.OpenFile(print, changed); err == nil {
			t.Fatal("a changed file opened")
		}
	}
}

// What a file may say: refused with its reason.
func TestOpenRefused(t *testing.T) {
	p, print, _ := testPolicy(t)
	sealed, _, _ := Seal(p, "secret", false)
	if _, err := Open(sealed, ""); err != ErrNeedsPassword {
		t.Fatalf("without password: %v", err)
	}
	if _, err := Open(sealed, "autre"); err != ErrWrongPassword {
		t.Fatalf("wrong password: %v", err)
	}
	if b, err := Open(sealed, "secret"); err != nil || b.GeneratedCode {
		t.Fatalf("a password of the file alone: %v", err)
	}
	clear, _, _ := Seal(p, "", false)
	var e map[string]any
	_ = json.Unmarshal(clear, &e)
	with := func(change func(map[string]any)) []byte {
		c := map[string]any{}
		for k, v := range e {
			c[k] = v
		}
		change(c)
		b, _ := json.Marshal(c)
		return b
	}
	for name, file := range map[string][]byte{
		"newer":   with(func(c map[string]any) { c["format"] = Format + 1 }),
		"mdm":     with(func(c map[string]any) { c["protection"] = "mdm" }),
		"unknown": with(func(c map[string]any) { c["extra"] = true }),
		"kind":    with(func(c map[string]any) { c["protection"] = "other" }),
		"a file not in the policy": with(func(c map[string]any) {
			c["content"] = map[string]any{"archive": c["content"].(map[string]any)["archive"], "files": []string{print}}
		}),
		"code":  with(func(c map[string]any) { c["code"] = true }),
		"empty": nil,
		"text":  []byte("[Interface]"),
		"kdf":   bytes.Replace(sealed, []byte(`"memory": 65536`), []byte(`"memory": 4194304`), 1),
	} {
		if _, err := Open(file, "secret"); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := Open(with(func(c map[string]any) { c["format"] = Format + 1 }), ""); err != ErrNewer {
		t.Fatalf("newer: %v", err)
	}
	if _, err := Open(with(func(c map[string]any) { c["protection"] = "mdm" }), ""); err != ErrMDM {
		t.Fatalf("mdm: %v", err)
	}
}

func TestGeneratedCodeAndExactPassword(t *testing.T) {
	p, _, _ := testPolicy(t)
	code := "0011456789ABCDEFGHJKMNPQ"
	generated, _, err := Seal(p, code, true)
	if err != nil {
		t.Fatal(err)
	}
	typed := "ooil-4567-89ab-cdef-ghjk-mnpq"
	if _, err = Open(generated, typed); err != nil {
		t.Fatalf("tolerant generated code: %v", err)
	}
	exact, _, err := Seal(p, typed, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Open(exact, typed); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(exact, code); err != ErrWrongPassword {
		t.Fatal("chosen password was normalized")
	}
	// The distinction is authenticated, not a hint that can be changed to
	// normalize a chosen password or bypass the code's parsing.
	changed := bytes.Replace(generated, []byte(`"generated-code"`), []byte(`"password"`), 1)
	if _, err = Open(changed, code); err == nil {
		t.Fatal("protection kind not authenticated")
	}
}
func TestLegacyAdminCodeExportsAreRefused(t *testing.T) {
	p, _, _ := testPolicy(t)
	data, _, _ := Seal(p, "export password", false)
	old := bytes.Replace(data, []byte(`"format": 3`), []byte(`"format": 1`), 1)
	if _, err := Open(old, "export password"); err != ErrOld {
		t.Fatalf("legacy format: %v", err)
	}
	withCode := bytes.Replace(data, []byte(`"format": 3`), []byte(`"code": true, "format": 2`), 1)
	if _, err := Open(withCode, "export password"); err == nil {
		t.Fatal("legacy administrator code field accepted")
	}
}

func BenchmarkGeneratedExport(b *testing.B) {
	code := "0123456789ABCDEFGHJKMNPQ"
	b.ReportAllocs()
	for range b.N {
		if _, _, err := Seal(policy.Policy{}, code, true); err != nil {
			b.Fatal(err)
		}
	}
}

// The catalogs of a person travel apart from their settings, read back
// strictly: one that is not valid refuses the export.
func TestPersonCatalogs(t *testing.T) {
	own := &catalogtrust.File{Version: catalogtrust.Version, Catalogs: []catalogtrust.Catalog{{URL: "https://atelier.example.test/catalog.json", Publisher: "atelier", Name: "Atelier", ServerPin: strings.Repeat("a", 64), Key: bytes.Repeat([]byte{4}, 32)}}, Removed: []string{"osixia"}}
	for _, valid := range []bool{true, false} {
		sealer, err := NewSealer("", false)
		if err != nil {
			t.Fatal(err)
		}
		catalogs := own
		if !valid {
			bad := *own
			bad.Removed = []string{"Pas un éditeur"}
			catalogs = &bad
		}
		file, err := sealer.Manifest(Archive{Purpose: "restore", People: []Person{{Key: "alice", Name: "Alice", Catalogs: catalogs}}})
		if !valid {
			if err == nil {
				t.Fatal("invalid catalogs exported")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := Open(file, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := b.Archive.People[0].Catalogs; got == nil || got.Catalogs[0].Publisher != "atelier" || !bytes.Equal(got.Catalogs[0].Key, own.Catalogs[0].Key) || got.Removed[0] != "osixia" {
			t.Fatalf("catalogs %+v", got)
		}
	}
}

// The secrets of a policy go one by one: an entry whose secret is not
// chosen is left out. A private catalog has none in the policy: its token
// is in the space of the person (transferstate), the catalog always goes.
func TestPolicySecrets(t *testing.T) {
	p, _, _ := testPolicy(t)
	names := PolicySecrets(p)
	if len(names) != 1 || names["wifi:bureau"] == "" {
		t.Fatalf("names: %v", names)
	}
	if !PolicySecret("wifi:bureau") || PolicySecret("vpn:prive") || PolicySecret("catalog:0123") || PolicySecret("given-catalog:0123") {
		t.Fatal("PolicySecret")
	}
	none := WithSecrets(p, nil)
	if none.WiFiNetworks != nil || none.Catalogs["prive"].URL == "" {
		t.Fatalf("none chosen: %+v", none)
	}
	if raw, _ := json.Marshal(none); bytes.Contains(raw, []byte("un secret du bureau")) {
		t.Fatal("password left")
	}
	wifi := WithSecrets(p, []string{"wifi:bureau"})
	if wifi.WiFiNetworks["bureau"].Value.Password != "un secret du bureau" {
		t.Fatalf("Wi-Fi chosen: %+v", wifi)
	}
}

// The fixed addresses come from the MDM alone: a folder with some is refused.
func TestFixedAddressesRefused(t *testing.T) {
	archive := func(computer string) error {
		_, err := parseArchive([]byte(`{"purpose":"restore","baseState":false,"computer":` + computer + `}`))
		return err
	}
	if err := archive(`{"localAddresses":{"value":false}}`); err != nil {
		t.Fatal(err)
	}
	if err := archive(`{"fixedAddresses":{"value":[{"anyCard":true,"address":"192.168.1.20","mask":24}]}}`); err != policy.ErrAddressesOnlyByMDM {
		t.Fatalf("fixed addresses: %v", err)
	}
}
