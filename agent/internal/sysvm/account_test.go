package sysvm

import (
	"context"
	"errors"
	"testing"
)

// Without its own account, published before, a system VM does not start:
// libvirt would run it under the account common to its VMs.
func TestCreateNeedsTheAccount(t *testing.T) {
	domain := func(label string) string { return "<domain type='kvm'><name>vm</name>" + label + "</domain>" }
	good := func(context.Context, Account) error { return nil }
	for name, c := range map[string]struct {
		definition string
		prepare    func(context.Context, Account) error
		starts     bool
	}{
		"own account":         {domain(USBAccount.Seclabel()), good, true},
		"with devices":        {domain(USBAccount.DeviceSeclabel()), good, true},
		"no account":          {domain(""), good, false},
		"another VM's":        {domain(NetworkAccount.Seclabel()), good, false},
		"root":                {domain(Account{"root", 0}.Seclabel()), good, false},
		"two labels":          {domain(USBAccount.Seclabel() + NetworkAccount.Seclabel()), good, false},
		"chosen by libvirt":   {domain("<seclabel type='dynamic' model='dac' relabel='yes'/>"), good, false},
		"account unpublished": {domain(USBAccount.Seclabel()), func(context.Context, Account) error { return errors.New("conflict") }, false},
		"nothing publishes":   {domain(USBAccount.Seclabel()), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			created := false
			err := Create(t.Context(), func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				created = args[0] == "create"
				return nil, nil
			}, c.prepare, USBAccount, c.definition)
			if created != c.starts || (err == nil) != c.starts {
				t.Fatalf("created %v: %v", created, err)
			}
		})
	}
}
