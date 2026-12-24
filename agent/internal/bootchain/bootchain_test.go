package bootchain

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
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
	// A lock bound to PCR 7 alone, or to PCR 7 and 11 by value, is none
	// of ours.
	if h.Sealed || h.Signed || len(h.Provisional) != 1 || h.Provisional[0] != 1 || h.Chain != nil {
		t.Fatalf("%+v", h)
	}
	// PCR 7 and the signed policy of PCR 11: sealed and signed, its SRK
	// kept; a policy on no PCR is no provisional lock.
	signed := `{"tokens":{
		"0":{"type":"systemd-tpm2","keyslots":["1"],"tpm2-pcrs":[],"tpm2_pubkey_pcrs":[11],"tpm2_pubkey":"cHVi"},
		"1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7],"tpm2_pubkey_pcrs":[11],"tpm2_pubkey":"cHVi","tpm2_srk":"` + base64.StdEncoding.EncodeToString(kept) + `"},
		"2":{"type":"systemd-tpm2","keyslots":["3"],"tpm2-pcrs":[7],"tpm2_pubkey_pcrs":[11]}}}`
	if h, err = ParseHeader([]byte(signed)); err != nil || !h.Sealed || !h.Signed || len(h.Provisional) != 0 || !h.SameTPM(srk) {
		t.Fatalf("%+v %v", h, err)
	}
	other := append([]byte(nil), srk...)
	other[40]++
	if !h.SameTPM(srk) || h.SameTPM(other) || h.SameTPM(nil) {
		t.Fatal("same TPM")
	}
	for _, bad := range []string{
		`{"tokens":{"0":{"type":"osixia-atoll-chain","pk":"x","kek":"","db":"","dbx":""}}}`,
		`{"tokens":{"0":{"type":"systemd-tpm2","keyslots":["99"],"tpm2-pcrs":[]}}}`,
		`{"keyslots":{"32":{}}}`,
		`{"keyslots":{"-1":{}}}`,
		`not json`,
	} {
		if _, err := ParseHeader([]byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	// The key slots, those without a token too (the key of data).
	if h, err := ParseHeader([]byte(`{"keyslots":{"4":{},"0":{}}}`)); err != nil || len(h.Keyslots) != 2 || h.Keyslots[0] != 0 || h.Keyslots[1] != 4 {
		t.Fatalf("%+v %v", h, err)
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

// The note of the cleared TPM gives the key slot of the provisional lock
// sealed after the clear; the provisional locks are read apart from the
// one bound to PCR 7 alone, which is none of ours.
func TestClearedNote(t *testing.T) {
	meta, _ := json.Marshal(map[string]any{"tokens": map[string]json.RawMessage{
		"0": json.RawMessage(`{"type":"systemd-tpm2","keyslots":["1"],"tpm2-pcrs":[]}`),
		"1": json.RawMessage(`{"type":"systemd-tpm2","keyslots":["4"],"tpm2-pcrs":[]}`),
		"2": json.RawMessage(`{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7]}`),
		"3": ClearedJSON(ClearedLock{Slot: 4}),
	}})
	h, err := ParseHeader(meta)
	if err != nil {
		t.Fatal(err)
	}
	if h.Cleared == nil || h.Cleared.Slot != 4 || len(h.ClearedTokens) != 1 || h.ClearedTokens[0] != 3 || strconv.Itoa(len(h.Provisional)) != "2" || h.Provisional[0] != 1 || h.Sealed || h.Signed {
		t.Fatalf("%+v", h)
	}
	for _, bad := range []string{
		`{"tokens":{"3":{"type":"osixia-atoll-tpm-cleared","keyslots":[]}}}`,
		`{"tokens":{"3":{"type":"osixia-atoll-tpm-cleared","keyslots":[],"slot":32}}}`,
		`{"tokens":{"3":{"type":"osixia-atoll-tpm-cleared","keyslots":[],"slot":1},"4":{"type":"osixia-atoll-tpm-cleared","keyslots":[],"slot":2}}}`,
	} {
		if _, err := ParseHeader([]byte(bad)); err == nil {
			t.Fatalf("read: %s", bad)
		}
	}
}

// Only the provisional locks are marked, the rest of their token kept.
func TestDeadTokens(t *testing.T) {
	dead, err := DeadTokens([]byte(`{"tokens":{
		"0":{"type":"systemd-tpm2","keyslots":["1"],"tpm2-blob":"AAEC","tpm2-pcrs":[],"tpm2-policy-hash":"0000000000000000000000000000000000000000000000000000000000000000","tpm2_srk":"Aw=="},
		"1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7],"tpm2_pubkey_pcrs":[11],"tpm2_pubkey":"QQ=="},
		"2":{"type":"` + ClearedToken + `","keyslots":[],"slot":1}},"keyslots":{"1":{},"2":{}}}`))
	if err != nil || len(dead) != 1 {
		t.Fatalf("%v, %v", dead, err)
	}
	want := `{"keyslots":["1"],"tpm2-blob":"AAEC","tpm2-pcrs":[],"tpm2-policy-hash":"` + deadPolicy + `","tpm2_srk":"Aw==","type":"systemd-tpm2"}`
	if string(dead[0]) != want {
		t.Fatalf("%s", dead[0])
	}
	if _, err := DeadTokens([]byte("{")); err == nil {
		t.Error("metadata not read accepted")
	}
}
