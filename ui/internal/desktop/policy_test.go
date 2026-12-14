package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// changePolicy changes the policy that applies, known from then on, as
// osixia-atoll-agent would give it.
func (a *App) changePolicy(change func(*policy.Policy)) {
	a.policyMu.Lock()
	p := a.documents.Policy
	a.policyMu.Unlock()
	change(&p)
	a.setPolicy(p)
}

// Until osixia-atoll-agent gave the policy, the islet files are refused; given,
// its own choice applies.
func TestPolicyUnknownRefusesIsletFiles(t *testing.T) {
	a := &App{}
	if !a.policy().IsletFilesDisabled {
		t.Fatal("islet files accepted before the policy is known")
	}
	if !a.setPolicy(policy.Policy{}) || a.policy().IsletFilesDisabled {
		t.Fatal("standalone policy refuses the islet files")
	}
	if a.setPolicy(policy.Policy{}) {
		t.Fatal("the same policy reported as changed")
	}
}
