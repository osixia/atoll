package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

func TestSystemUpdateTarget(t *testing.T) {
	const ref = "osixia-atoll/forky/x86_64"
	candidate := func(version string) installmedia.Manifest {
		m := installmedia.Manifest{Version: version, OS: "osixia-atoll", Ref: ref,
			Commit: strings.Repeat("a", 64), UKIs: map[string]installmedia.UKI{}}
		for _, slot := range []string{"a", "b"} {
			m.UKIs[slot] = installmedia.UKI{Name: installmedia.UKIName(version, slot), SHA256: strings.Repeat(slot, 64)}
		}
		return m
	}
	ctx := t.Context()
	m := candidate("2026.12.10")
	if err := checkSystemUpdateTarget(ctx, "2026.12.9", "other/branch", m); err == nil {
		t.Fatal("unauthorized branch accepted")
	}
	m.OS = "other"
	if err := checkSystemUpdateTarget(ctx, "2026.12.9", ref, m); err == nil {
		t.Fatal("other system accepted")
	}
	m.OS = "osixia-atoll"
	if err := checkSystemUpdateTarget(ctx, "", ref, m); err == nil {
		t.Fatal("unknown installed version accepted")
	}
	t.Run("signed source", func(t *testing.T) {
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(private, doc)
		policy := systemUpdatePolicy{trusted: public, authorizedRef: ref, currentVersion: "2026.12.9"}
		verify := func() (installmedia.Manifest, error) {
			return policy.verifyManifest(ctx, bytes.NewReader(doc), bytes.NewReader(sig))
		}
		if _, err := exec.LookPath("systemd-analyze"); err != nil {
			t.Skip("systemd-analyze unavailable")
		}
		if got, err := verify(); err != nil || got.Commit != m.Commit {
			t.Fatal(got, err)
		}
		policy.authorizedRef = "other/branch"
		if _, err := verify(); err == nil {
			t.Fatal("signed but unauthorized branch accepted")
		}
		policy.authorizedRef = ref
		policy.revoked = []string{hex.EncodeToString(public)}
		if _, err := verify(); err == nil {
			t.Fatal("revoked signer accepted")
		}
		policy.revoked = nil
		sig[0] ^= 1
		if _, err := verify(); err == nil {
			t.Fatal("tampered signature accepted")
		}
	})
	t.Run("comparison unavailable", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if err := checkSystemUpdateTarget(ctx, "2026.12.9", ref, m); err == nil {
			t.Fatal("accepted without comparison")
		}
	})
	t.Run("systemd ordering", func(t *testing.T) {
		if _, err := exec.LookPath("systemd-analyze"); err != nil {
			t.Skip("systemd-analyze unavailable")
		}
		for v, want := range map[string]error{"2026.12.9": errSystemOlder, "2026.12.10": errSystemCurrent} {
			if err := checkSystemUpdateTarget(ctx, "2026.12.10", ref, candidate(v)); !errors.Is(err, want) {
				t.Fatalf("version %s: %v", v, err)
			}
		}
		for _, tc := range []struct {
			current, next string
			accept        bool
		}{
			{"2026.12.9", "2026.12.10", true},
			{"2026.12.10", "2026.12.9", false},
			{"2026.12.10", "2026.12.10", false},
			{"2026.12.10", "2026.12.10~rc1", false},
			{"2026.12.10~rc1", "2026.12.10", true},
		} {
			err := checkSystemUpdateTarget(ctx, tc.current, ref, candidate(tc.next))
			if (err == nil) != tc.accept {
				t.Errorf("%s to %s: %v", tc.current, tc.next, err)
			}
		}
	})
}
