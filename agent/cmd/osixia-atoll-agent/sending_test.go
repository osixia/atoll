package main

import (
	"fmt"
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

// What the policy imposes never becomes a choice of the person, whatever she
// changes meanwhile from the rules shown to her: lifted, her own choices come
// back. The interface only sends back the rules it was given, changed.
func TestImposedSendingIsNotAChoice(t *testing.T) {
	type sends struct {
		set   func(*agentv1.FileSending) error
		shown func() *agentv1.FileSending
		// reload reads again what was kept.
		reload func()
	}
	ids := []string{"internet", "travail", "perso"}
	for _, text := range []bool{false, true} {
		open := func(t *testing.T, applied func() policy.Policy, islets map[string]policy.Islet) sends {
			files := testFiles(t, filepath.Join(t.TempDir(), "sending.pb"))
			if text {
				s, err := openClipboardSends(files, newEnvSet(ids), os.Getuid())
				if err != nil {
					t.Fatal(err)
				}
				s.applied, s.islets = applied, isletsOf(islets)
				return sends{s.setRules, s.current, func() { s.reload(files) }}
			}
			s, err := openFileSends(files, ids, os.Getuid())
			if err != nil {
				t.Fatal(err)
			}
			s.applied, s.islets = applied, isletsOf(islets)
			return sends{s.setRules, func() *agentv1.FileSending { r, _ := s.snapshot(); return r }, func() { s.reload(files) }}
		}
		global := func(p *policy.Policy, enabled, imposed bool) {
			rule := &policy.Setting[policy.Sending]{Value: policy.Sending{Enabled: enabled}, Imposed: imposed}
			if text {
				p.ClipboardSending = rule
			} else {
				p.FileSending = rule
			}
		}
		impose := func(islets map[string]policy.Islet, id string) {
			rule := share(false, false, false, true)
			if text {
				islets[id] = policy.Islet{ClipboardSending: rule}
			} else {
				rule.Value.MakeSafe = true
				islets[id] = policy.Islet{FileSending: rule}
			}
		}
		kind := map[bool]string{false: "files", true: "text"}[text]
		change := func(t *testing.T, s sends, change func(*agentv1.FileSending)) {
			t.Helper()
			r := s.shown()
			change(r)
			if err := s.set(r); err != nil {
				t.Fatal(err)
			}
			s.reload()
		}
		want := func(t *testing.T, s sends, enabled bool, noSend, noReceive, links []string) {
			t.Helper()
			r := s.shown()
			if r.Enabled != enabled || !slices.Equal(r.NoSend, noSend) || !slices.Equal(r.NoReceive, noReceive) || !slices.Equal(r.OpenUrls, links) || len(r.MakeSafe) != 0 {
				t.Fatalf("rules %v", r)
			}
		}

		t.Run(kind+", her choices come back", func(t *testing.T) {
			var applied policy.Policy
			islets := map[string]policy.Islet{}
			s := open(t, func() policy.Policy { return applied }, islets)
			var links []string
			if text {
				links = []string{"internet", "travail"}
			}
			change(t, s, func(r *agentv1.FileSending) {
				r.Enabled, r.NoReceive, r.OpenUrls = true, []string{"internet"}, links
			})
			// Closed for all, and travail apart; she still closes perso.
			global(&applied, false, true)
			impose(islets, "travail")
			if r := s.shown(); r.Enabled || !slices.Contains(r.NoReceive, "travail") || slices.Contains(r.OpenUrls, "travail") {
				t.Fatalf("floor not applied: %v", r)
			}
			change(t, s, func(r *agentv1.FileSending) { r.NoSend = append(r.NoSend, "perso") })
			for name, loosen := range map[string]func(*agentv1.FileSending){
				"enabled": func(r *agentv1.FileSending) { r.Enabled = true },
				"send":    func(r *agentv1.FileSending) { r.NoSend = []string{"perso"} },
				"receive": func(r *agentv1.FileSending) { r.NoReceive = []string{"internet"} },
			} {
				r := s.shown()
				loosen(r)
				if err := s.set(r); err != errImposedSending {
					t.Fatalf("%s loosened: %v", name, err)
				}
			}
			applied = policy.Policy{}
			clear(islets)
			want(t, s, true, []string{"perso"}, []string{"internet"}, links)
		})

		// Imposed open, the sends close again once lifted unless she opened
		// them herself; a change on an islet does not close them meanwhile.
		t.Run(kind+", imposed open", func(t *testing.T) {
			var applied policy.Policy
			s := open(t, func() policy.Policy { return applied }, nil)
			global(&applied, true, true)
			change(t, s, func(r *agentv1.FileSending) { r.NoSend = []string{"perso"} })
			want(t, s, true, []string{"perso"}, nil, nil)
			applied = policy.Policy{}
			want(t, s, false, []string{"perso"}, nil, nil)

			// Closed by her while imposed open, they stay hers to close.
			global(&applied, true, true)
			change(t, s, func(r *agentv1.FileSending) { r.Enabled = false })
			want(t, s, false, []string{"perso"}, nil, nil)
			change(t, s, func(r *agentv1.FileSending) { r.Enabled = true })
			applied = policy.Policy{}
			want(t, s, true, []string{"perso"}, nil, nil)
		})

		// Never chosen, closed by the policy, then lifted: a proposal applies.
		t.Run(kind+", imposed closed before any choice", func(t *testing.T) {
			var applied policy.Policy
			s := open(t, func() policy.Policy { return applied }, nil)
			global(&applied, false, true)
			change(t, s, func(r *agentv1.FileSending) { r.NoReceive = []string{"perso"} })
			global(&applied, true, false)
			want(t, s, true, nil, []string{"perso"}, nil)
			applied = policy.Policy{}
			want(t, s, false, nil, []string{"perso"}, nil)
		})

		// She chooses for one islet: the others, one given later and whether
		// the sends are open keep following what the policy proposes.
		t.Run(kind+", chosen islet by islet", func(t *testing.T) {
			var applied policy.Policy
			islets := map[string]policy.Islet{}
			propose := func(id string, send, receive, links bool) {
				if text {
					islets[id] = policy.Islet{ClipboardSending: share(send, receive, links, false)}
				} else {
					islets[id] = policy.Islet{FileSending: share(send, receive, false, false)}
				}
			}
			links := func(ids ...string) []string {
				if !text {
					return nil
				}
				return ids
			}
			s := open(t, func() policy.Policy { return applied }, islets)
			global(&applied, true, false)
			propose("travail", false, true, false)
			propose("internet", false, true, true)
			// The rest of the share of internet is as proposed until then.
			change(t, s, func(r *agentv1.FileSending) { r.NoReceive = []string{"internet"} })
			want(t, s, true, []string{"internet", "travail"}, []string{"internet"}, links("internet"))
			propose("travail", true, false, true)
			propose("internet", true, true, false)
			propose("perso", true, false, false)
			want(t, s, true, []string{"internet"}, []string{"internet", "perso", "travail"}, links("internet", "travail"))
			// No longer proposed open, the sends close; closed by her, they
			// stay so whatever is proposed, the shares still following.
			applied = policy.Policy{}
			want(t, s, false, []string{"internet"}, []string{"internet", "perso", "travail"}, links("internet", "travail"))
			global(&applied, true, false)
			change(t, s, func(r *agentv1.FileSending) { r.Enabled = false })
			delete(islets, "travail")
			want(t, s, false, []string{"internet"}, []string{"internet", "perso"}, links("internet"))
			// Asked for what already applies, nothing becomes a choice.
			change(t, s, func(*agentv1.FileSending) {})
			clear(islets)
			want(t, s, false, []string{"internet"}, []string{"internet"}, links("internet"))
		})

		// A request names no choice itself, and a file naming rules of an
		// islet without her choice does not count.
		t.Run(kind+", choices are not given", func(t *testing.T) {
			s := open(t, func() policy.Policy { return policy.Policy{} }, nil)
			change(t, s, func(r *agentv1.FileSending) {
				if len(r.ChosenIslets) != 0 || r.EnabledChosen {
					t.Fatalf("choices shown: %v", r)
				}
				r.ChosenIslets, r.EnabledChosen = []string{"travail"}, true
			})
			want(t, s, false, nil, nil, nil)
			kept, err := chooseRules(&agentv1.FileSending{}, givenRules{}, &agentv1.FileSending{ChosenIslets: []string{"travail"}, EnabledChosen: true})
			if err != nil || len(kept.ChosenIslets) != 0 || kept.EnabledChosen {
				t.Fatalf("choices taken from a request: %v, %v", kept, err)
			}
			if r := boundRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"perso"}}, givenRules{}); r.Enabled || len(r.NoSend) != 0 {
				t.Fatalf("rules not chosen applied: %v", r)
			}
		})

		// The rules of as many islets as Atoll takes are read again.
		t.Run(kind+", many islets", func(t *testing.T) {
			before := ids
			defer func() { ids = before }()
			ids = nil
			for i := range 64 {
				ids = append(ids, fmt.Sprintf("islet-%058d", i))
			}
			s := open(t, func() policy.Policy { return policy.Policy{} }, nil)
			var links []string
			if text {
				links = ids
			}
			change(t, s, func(r *agentv1.FileSending) { r.NoSend, r.NoReceive, r.OpenUrls = ids, ids, links })
			want(t, s, false, ids, ids, links)
		})
	}
}
