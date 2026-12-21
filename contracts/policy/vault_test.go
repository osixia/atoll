package policy

import "testing"

func TestVaultNow(t *testing.T) {
	for _, c := range []struct {
		vault             *Setting[bool]
		all               bool
		required, offered bool
	}{
		{nil, false, false, true},
		{&Setting[bool]{Value: true}, false, false, true},
		{&Setting[bool]{Value: false}, false, false, false},
		{&Setting[bool]{Value: true, Imposed: true}, false, true, true},
		{&Setting[bool]{Value: true}, true, true, true},
	} {
		required, offered := Policy{Vault: c.vault, Imposed: c.all}.VaultNow()
		if required != c.required || offered != c.offered {
			t.Errorf("%+v %v: %v %v", c.vault, c.all, required, offered)
		}
	}
	if !(Policy{}).WelcomeShown() || (Policy{Welcome: &Setting[bool]{}}).WelcomeShown() {
		t.Fatal("welcome")
	}
	if (Policy{Vault: &Setting[bool]{Imposed: true}}).validateVault() == nil {
		t.Fatal("vault forbidden")
	}
}

// The fewest characters of a new code are the policy's, proposed or imposed
// alike, within their choices; the key imposed only when imposed on.
func TestCodeRules(t *testing.T) {
	if pin, code := (Policy{}).CodeRules(); pin != DefaultPINMin || code != DefaultCodeMin {
		t.Fatalf("defaults: %d, %d", pin, code)
	}
	p := Policy{PINMin: &Setting[int]{Value: 8}, CodeMin: &Setting[int]{Value: 16, Imposed: true}}
	if pin, code := p.CodeRules(); pin != 8 || code != 16 || p.validateVault() != nil {
		t.Fatalf("given: %d, %d", pin, code)
	}
	if (Policy{PINMin: &Setting[int]{Value: 5}}).validateVault() == nil || (Policy{CodeMin: &Setting[int]{Value: 4}}).validateVault() == nil {
		t.Fatal("a minimum out of its choices accepted")
	}
	if (Policy{SecurityKey: &Setting[bool]{Value: true}}).SecurityKeyRequired() || !(Policy{SecurityKey: &Setting[bool]{Value: true}, Imposed: true}).SecurityKeyRequired() {
		t.Fatal("security key")
	}
}

func TestCodeMinimumLocks(t *testing.T) {
	mdm := &MDMLayer[Policy]{Document: Policy{PINMin: &Setting[int]{Value: 8}, CodeMin: &Setting[int]{Value: 16}}, Locks: map[string]Lock{}}
	if pin, code := ResolvePolicy(Policy{}, mdm).CodeRules(); pin != 8 || code != 16 {
		t.Fatalf("proposed minimums: %d %d", pin, code)
	}
	for _, key := range []string{"pinMin", "codeMin"} {
		for _, lock := range []Lock{"", LockPerson, LockAll} {
			mdm.Locks = map[string]Lock{}
			if lock != "" {
				mdm.Locks[key] = lock
			}
			asked := ResolvePolicy(Policy{}, mdm)
			asked.Locked = nil
			wantPin, wantCode := 8, 16
			// The administrator selects Atoll's built-in minimum for one field.
			if key == "pinMin" {
				asked.PINMin = nil
				wantPin = DefaultPINMin
			} else {
				asked.CodeMin = nil
				wantCode = DefaultCodeMin
			}
			local, err := LocalizePolicy(Policy{}, asked, mdm, Administer)
			if lock == LockAll {
				if err != ErrLockedByOrganization {
					t.Fatalf("%s: %v", key, err)
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if pin, code := ResolvePolicy(local, mdm).CodeRules(); pin != wantPin || code != wantCode {
				t.Fatalf("%s %q: %d %d", key, lock, pin, code)
			}
		}
	}
}
