package vpn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/probesign"
)

// osixia-atoll-agent checks the signed answer itself: signed by the key of the
// organisation, for its challenge and host, in time; whatever the VM says
// otherwise is not verified (ARCHITECTURE.md 9.1, expert level).
func TestSignedProbe(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	vm := &fakeVM{handshakes: map[string]int64{}, answers: map[string]vpnvm.Answer{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.ProbeUrl, v.ProbeSigner = "http://sonde.example:8080/", base64.StdEncoding.EncodeToString(public)
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	if err := Validate(v); err != nil {
		t.Fatal(err)
	}
	vpns := []*agentv1.Vpn{v}
	ctx := context.Background()
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	if !vm.config.Tunnels[0].ProbeSigned {
		t.Fatal("the VM is not told the probe is signed")
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	refresh := func() {
		t.Helper()
		if err := l.Refresh(ctx, vpns); err != nil {
			t.Fatal(err)
		}
	}
	// ask sends a challenge, then gives the answer of sign after delay.
	ask := func(sign ed25519.PrivateKey, host string, again bool, delay time.Duration) string {
		t.Helper()
		l.signed[v.Id].at = time.Now().Add(-signedEvery)
		refresh()
		challenge := vm.challenges[v.Id]
		if len(challenge) != probesign.ChallengeSize {
			t.Fatal("no challenge")
		}
		l.signed[v.Id].at = time.Now().Add(-delay)
		signedFor := challenge
		if again {
			signedFor = make([]byte, probesign.ChallengeSize)
		}
		vm.answers[v.Id] = vpnvm.Answer{Challenge: challenge, Body: probesign.Answer(ed25519.Sign(sign, probesign.Message(host, signedFor))), At: time.Now()}
		refresh()
		return v.Probe
	}
	refresh()
	if v.Probe != "" || vm.challenges[v.Id] == nil {
		t.Fatalf("probe %q before its answer", v.Probe)
	}
	if got := ask(private, "sonde.example:8080", false, time.Second); got != "reachable" {
		t.Fatalf("signed answer: %q", got)
	}
	for name, got := range map[string]string{
		"another key":       ask(stranger, "sonde.example:8080", false, time.Second),
		"another host":      ask(private, "intranet.example", false, time.Second),
		"another challenge": ask(private, "sonde.example:8080", true, time.Second),
		"too late":          ask(private, "sonde.example:8080", false, answerTime+time.Second),
	} {
		if got != "unreachable" {
			t.Errorf("%s: %q", name, got)
		}
	}
	// No answer in time: unreachable, and a new challenge later.
	if ask(private, "sonde.example:8080", false, time.Second) != "reachable" {
		t.Fatal("not verified again")
	}
	l.signed[v.Id].at = time.Now().Add(-signedEvery)
	refresh()
	l.signed[v.Id].at = time.Now().Add(-answerTime - time.Second)
	refresh()
	if v.Probe != "unreachable" {
		t.Fatalf("without answer: %q", v.Probe)
	}
	// The tunnel down forgets the probe.
	vm.handshakes[v.Id] = 0
	l.since[v.Id] = time.Now()
	refresh()
	if _, ok := l.signed[v.Id]; ok || v.Probe != "" {
		t.Fatal("probe kept with the tunnel down")
	}
}

func TestValidateProbeSigner(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(public)
	for _, c := range []struct {
		url, text, signer string
		ok                bool
	}{
		{"http://sonde.example/", "", key, true},
		{"", "", key, false},
		{"http://sonde.example/", "Intranet", key, false},
		{"http://sonde.example/", "", key[:20], false},
		{"http://sonde.example/", "", "pas une clé", false},
	} {
		v := testVPN()
		v.ProbeUrl, v.ProbeText, v.ProbeSigner = c.url, c.text, c.signer
		if err := Validate(v); (err == nil) != c.ok {
			t.Errorf("Validate(%q, %q, %q) = %v", c.url, c.text, c.signer, err)
		}
	}
}
