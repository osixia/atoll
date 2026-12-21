package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// isletsOf gives the islets as the policy names them, from a map.
func isletsOf(m map[string]policy.Islet) func() func(id string) policy.Islet {
	return func() func(id string) policy.Islet { return func(id string) policy.Islet { return m[id] } }
}

func share(send, receive, links, imposed bool) *policy.Setting[policy.IsletSending] {
	return &policy.Setting[policy.IsletSending]{Value: policy.IsletSending{Send: send, Receive: receive, OpenURLs: links}, Imposed: imposed}
}

// The rules of sends follow the policy: proposed, they apply until the
// person chooses; imposed, the person only hardens them, and the bound of
// a send is the policy's. The share of an islet is in its entry.
func TestFileSendingBoundedByThePolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := openFileSends(testFiles(t, filepath.Join(dir, "state", "file-sending.pb")), []string{"internet", "travail", "perso"}, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	applied := policy.Policy{FileSending: &policy.Setting[policy.Sending]{Value: policy.Sending{Enabled: true}}}
	islets := map[string]policy.Islet{"travail": {FileSending: share(true, false, false, false)}}
	s.applied = func() policy.Policy { return applied }
	s.islets = isletsOf(islets)
	rules := func() *agentv1.FileSending { r, _ := s.snapshot(); return r }
	if r := rules(); !r.Enabled || !slices.Equal(r.NoReceive, []string{"travail"}) {
		t.Fatalf("proposed rules not applied before a choice: %v", r)
	}
	if err := s.setRules(&agentv1.FileSending{}); err != nil || rules().Enabled {
		t.Fatalf("choice over a proposal: %v %v", err, rules())
	}
	applied.FileSending = &policy.Setting[policy.Sending]{Value: policy.Sending{Enabled: true, MaxBytes: 1 << 20}, Imposed: true}
	islets["internet"] = policy.Islet{FileSending: share(false, true, false, true)}
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != errImposedSending {
		t.Fatalf("rules opened against an imposed floor: %v", err)
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"internet"}, NoReceive: []string{"perso"}}); err != nil {
		t.Fatalf("hardening refused: %v", err)
	}
	if r := rules(); !r.Enabled || !slices.Equal(r.NoSend, []string{"internet"}) || !slices.Equal(r.NoReceive, []string{"perso"}) {
		t.Fatalf("hardened rules %v", r)
	}
	s.mu.Lock()
	_, err = s.refusal("internet", "travail")
	refused := err != nil
	s.mu.Unlock()
	if !refused || s.limit() != 1<<20 {
		t.Fatalf("floor of the policy not applied: refused %v, limit %d", refused, s.limit())
	}
}

// The share of an islet alone, imposed or proposed, changes only that
// islet: the sends stay closed when the person keeps them so.
func TestIsletShareAlone(t *testing.T) {
	s, err := openFileSends(testFiles(t, filepath.Join(t.TempDir(), "file-sending.pb")), []string{"internet", "travail"}, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	islets := map[string]policy.Islet{"internet": {FileSending: share(false, false, false, true)}, "travail": {FileSending: share(true, false, false, false)}}
	s.islets = isletsOf(islets)
	if r, _ := s.snapshot(); r.Enabled || !slices.Equal(r.NoSend, []string{"internet"}) || !slices.Equal(r.NoReceive, []string{"internet", "travail"}) {
		t.Fatalf("rules %v", r)
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != errImposedSending {
		t.Fatalf("an imposed share opened: %v", err)
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"internet"}, NoReceive: []string{"internet"}}); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.snapshot(); !r.Enabled || slices.Contains(r.NoReceive, "travail") {
		t.Fatalf("the proposal still counts after a choice: %v", r)
	}
}

// Under an imposed share of text, the person cannot open links in that
// islet; links stay possible elsewhere.
func TestClipboardSendingBoundedByThePolicy(t *testing.T) {
	dir := t.TempDir()
	envs := newEnvSet([]string{"internet", "travail"})
	s, err := openClipboardSends(testFiles(t, filepath.Join(dir, "clipboard-sending.pb")), envs, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	s.applied = func() policy.Policy {
		return policy.Policy{ClipboardSending: &policy.Setting[policy.Sending]{Value: policy.Sending{Enabled: true}, Imposed: true}}
	}
	s.islets = isletsOf(map[string]policy.Islet{"internet": {ClipboardSending: share(true, true, false, true)}})
	if err := s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"internet"}}); err != errImposedSending {
		t.Fatalf("links opened against an imposed share: %v", err)
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"travail"}}); err != nil {
		t.Fatalf("links refused where the policy leaves them: %v", err)
	}
	if r := s.current(); !r.Enabled || !slices.Equal(r.OpenUrls, []string{"travail"}) {
		t.Fatalf("rules %v", r)
	}
	s.recheck()
}
