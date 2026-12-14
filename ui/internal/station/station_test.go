package station

import (
	"testing"
)

func TestHostLockNeedsAgent(t *testing.T) {
	if err := (Host{}).Lock(); err == nil {
		t.Fatal("host lock without agent accepted")
	}
}
