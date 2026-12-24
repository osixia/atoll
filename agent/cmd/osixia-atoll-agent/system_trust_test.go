package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/systemfetch"
	"github.com/osixia/atoll/contracts/updatetrust"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestPublicationRecovery(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	authority := func(start time.Time) []byte {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.AddDate(10, 0, 0), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
		data, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
		check(err)
		return data
	}
	old := authority(now.AddDate(-11, 0, 0))
	current := authority(now.AddDate(-6, 0, 0))
	next := authority(now.AddDate(-1, 0, 0))
	if _, err := systemfetch.Authorities(old, now); err == nil {
		t.Fatal("expired CA accepted")
	}
	if _, err := systemfetch.Authorities(append(current, next...), now); err != nil {
		t.Fatal(err)
	}
	var keys []*metadata.Key
	var signers []signature.Signer
	for range 6 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		k, err := metadata.KeyFromPublicKey(pub)
		check(err)
		signer, err := signature.LoadED25519Signer(key)
		check(err)
		keys = append(keys, k)
		signers = append(signers, signer)
	}
	encode := func(v any) []byte { data, err := json.Marshal(v); check(err); return data }
	root := func(index int, expiry time.Time, cross bool) []byte {
		r := metadata.Root(expiry)
		r.Signed.Version = int64(index + 1)
		for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
			for _, k := range keys[index*3 : index*3+3] {
				check(r.Signed.AddKey(k, role))
			}
			r.Signed.Roles[role].Threshold = 2
		}
		if cross {
			for _, s := range signers[:2] {
				_, err := r.Sign(s)
				check(err)
			}
		}
		for _, s := range signers[index*3 : index*3+2] {
			_, err := r.Sign(s)
			check(err)
		}
		return encode(r)
	}
	expired := now.AddDate(-1, 0, 0)
	future := now.AddDate(1, 0, 0)
	first := root(0, expired, false)
	second := root(1, future, true)
	publication := func(roots [][]byte, version int64, ca []byte, expiry time.Time, count int) []byte {
		ts := metadata.Timestamp(expiry)
		sn := metadata.Snapshot(expiry)
		tg := metadata.Targets(expiry)
		ts.Signed.Version = version
		sn.Signed.Version = version
		tg.Signed.Version = version
		ts.Signed.Meta["snapshot.json"].Version = version
		sn.Signed.Meta["targets.json"].Version = version
		file, err := metadata.TargetFile().FromBytes("authorities.der", ca, "sha256")
		check(err)
		tg.Signed.Targets["authorities.der"] = file
		start := 3 * (len(roots) - 1)
		for i, s := range signers[start : start+2] {
			_, err := ts.Sign(s)
			check(err)
			_, err = sn.Sign(s)
			check(err)
			if i < count {
				_, err = tg.Sign(s)
				check(err)
			}
		}
		return encode(map[string]any{"roots": roots, "timestamp": encode(ts), "snapshot": encode(sn), "targets": encode(tg), "authorities": ca})
	}
	original := publication([][]byte{first}, 1, old, expired, 2)
	_, err := updatetrust.Bootstrap(original, now.AddDate(-2, 0, 0))
	check(err)
	usr, state := t.TempDir(), t.TempDir()
	check(os.WriteFile(filepath.Join(usr, installmedia.TrustName), original, 0600))
	local, err := loadPublication(usr, state)
	check(err)
	roots := [][]byte{first, second}
	fresh := publication(roots, 3, current, future, 2)
	var fields map[string]json.RawMessage
	check(json.Unmarshal(fresh, &fields))
	read := func(name string) []byte { var data []byte; check(json.Unmarshal(fields[name], &data)); return data }
	fresh, err = updatetrust.Assemble(roots, read("timestamp"), read("snapshot"), read("targets"), current, now)
	check(err)
	badCA := bytes.Replace(fresh, encode(current), encode(next), 1)
	for name, b := range map[string][]byte{
		"changed CA": badCA, "one signature": publication(roots, 3, current, future, 1),
		"untrusted root":    publication([][]byte{first, root(1, future, false)}, 3, current, future, 2),
		"expired metadata":  publication(roots, 3, current, expired, 2),
		"expired authority": publication(roots, 3, old, future, 2),
		"missing rotation":  publication([][]byte{second}, 3, current, future, 2),
		"oversize":          make([]byte, installmedia.MaxTrustSize+1),
	} {
		if _, err := local.Refresh(b, now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	key := recordSystemKey{data: map[string][]byte{"uki/trust.json": fresh}}
	src, err := key.source()
	check(err)
	_, err = refreshPublication(context.Background(), src, local, state, func() bool { return false })
	if err != context.Canceled {
		t.Fatal("interruption", err)
	}
	if _, err := localPublication(state); !os.IsNotExist(err) {
		t.Fatal("saved interrupted publication")
	}
	_, err = refreshPublication(context.Background(), src, local, state, func() bool { return true })
	check(err)
	restored, err := loadPublication(usr, state)
	check(err)
	if !bytes.Equal(restored.Authorities, current) {
		t.Fatal("recovery failed")
	}
	if _, err = restored.Refresh(publication(roots, 2, current, future, 2), now); err == nil {
		t.Fatal("rollback accepted")
	}
	if _, err = restored.Refresh(publication(roots, 3, next, future, 2), now); err == nil {
		t.Fatal("same version changed")
	}
	// A mirror that lags or lies leaves the versions known as they were.
	for name, data := range map[string][]byte{"older": publication(roots, 2, current, future, 2), "changed": badCA, "stale": publication(roots, 4, current, expired, 2)} {
		mirror := testMirror(t, "https://miroir.example.org/atoll")
		src := mirrorSource(t, mirror, map[string][]byte{"uki/trust.json": data})
		if _, err := refreshPublication(t.Context(), src, restored, state, func() bool { return true }); err == nil {
			t.Errorf("%s accepted from a mirror", name)
		}
		if kept, err := localPublication(state); err != nil || !bytes.Equal(kept, fresh) {
			t.Errorf("%s: publication replaced: %v", name, err)
		}
	}
	_, err = restored.Refresh(fresh, now)
	check(err)
}
