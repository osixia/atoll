package desktop

import "testing"

// A kind the contract does not know never reaches the configuration.
func TestSetHardwareOffUnknown(t *testing.T) {
	if err := (&API{}).SetHardwareOff("bluetooth", true); err == nil {
		t.Fatal("unknown kind accepted")
	}
}
