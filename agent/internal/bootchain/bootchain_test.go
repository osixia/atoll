package bootchain

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadAndToken(t *testing.T) {
	dir := t.TempDir()
	write := func(name, guid string, value string) {
		os.WriteFile(filepath.Join(dir, name+"-"+guid), append([]byte{0x27, 0, 0, 0}, value...), 0o644)
	}
	write("PK", EFIGlobal, "pk")
	write("KEK", EFIGlobal, "kek")
	write("db", EFIImageDB, "db")
	k, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k.PK != Digest([]byte("pk")) || k.DBX != Digest(nil) {
		t.Fatalf("%+v", k)
	}
	meta := `{"tokens":{"3":` + string(TokenJSON(k)) + `}}`
	h, err := ParseHeader([]byte(meta))
	if err != nil || h.Chain == nil || *h.Chain != k || len(h.ChainTokens) != 1 || h.ChainTokens[0] != 3 {
		t.Fatalf("%+v %v", h, err)
	}
	if !strings.Contains(string(TokenJSON(k)), `"keyslots":[]`) {
		t.Fatal(string(TokenJSON(k)))
	}
}

func TestParseHeader(t *testing.T) {
	srk := make([]byte, 90)
	for i := range srk {
		srk[i] = byte(i)
	}
	kept := append([]byte{0x81, 0, 0, 1, 0, 0x22}, srk...)
	meta := `{"tokens":{
		"0":{"type":"systemd-tpm2","keyslots":["1"],"tpm2-pcrs":[]},
		"1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7],"tpm2_srk":"` + base64.StdEncoding.EncodeToString(kept) + `"},
		"2":{"type":"systemd-tpm2","keyslots":["3"],"tpm2-pcrs":[7,11]}}}`
	h, err := ParseHeader([]byte(meta))
	if err != nil {
		t.Fatal(err)
	}
	if !h.Sealed || len(h.Provisional) != 1 || h.Provisional[0] != 1 || h.Chain != nil {
		t.Fatalf("%+v", h)
	}
	other := append([]byte(nil), srk...)
	other[40]++
	if !h.SameTPM(srk) || h.SameTPM(other) || h.SameTPM(nil) {
		t.Fatal("same TPM")
	}
	for _, bad := range []string{
		`{"tokens":{"0":{"type":"osixia-atoll-chain","pk":"x","kek":"","db":"","dbx":""}}}`,
		`{"tokens":{"0":{"type":"systemd-tpm2","keyslots":["99"],"tpm2-pcrs":[]}}}`,
		`not json`,
	} {
		if _, err := ParseHeader([]byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := ParseHeader(make([]byte, MaxHeader+1)); err == nil {
		t.Fatal("too large")
	}
	d := Digest(nil)
	two := `{"tokens":{"0":{"type":"osixia-atoll-chain","pk":"` + d + `","kek":"` + d + `","db":"` + d + `","dbx":"` + d + `"},"1":{"type":"osixia-atoll-chain","pk":"` + d + `","kek":"` + d + `","db":"` + d + `","dbx":"` + d + `"}}}`
	if h, err := ParseHeader([]byte(two)); err != nil || h.Chain != nil || len(h.ChainTokens) != 2 {
		t.Fatalf("%+v %v", h, err)
	}
}
