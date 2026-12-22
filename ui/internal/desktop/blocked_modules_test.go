package desktop

import "testing"

func TestNeededModules(t *testing.T) {
	needed := neededModules([]byte("# Osixia Atoll\nkvm_intel\n dm-crypt \nnot a name\n"))
	if len(needed) != 2 || !needed["kvm_intel"] || !needed["dm_crypt"] {
		t.Fatalf("needed = %v", needed)
	}
}
