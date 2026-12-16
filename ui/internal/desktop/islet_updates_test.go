package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

func TestIsletUpdateRateFollowsComputer(t *testing.T) {
	a := new(App)
	if got := a.isletUpdateRate(); got != 2<<20 {
		t.Fatalf("default rate: %d", got)
	}
	for _, rate := range []int{64, 1} {
		a.setComputer(policy.Computer{UpdateDownloadMiB: &policy.Setting[int]{Value: rate, Imposed: true}})
		if got := a.isletUpdateRate(); got != int64(rate)*1024*1024 {
			t.Fatalf("%d MiB/s became %d bytes/s", rate, got)
		}
	}
}
