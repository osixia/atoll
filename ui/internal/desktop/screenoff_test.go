package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/display"
)

// The delays the page offers are those the policy accepts.
func TestScreenOffChoices(t *testing.T) {
	if !slices.Equal(display.ScreenOffChoices, policy.ScreenOffChoices) {
		t.Fatalf("page %v, policy %v", display.ScreenOffChoices, policy.ScreenOffChoices)
	}
}
