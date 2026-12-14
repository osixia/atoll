package hostsettings

import (
	"os"
	"testing"

	envs "github.com/osixia/atoll/ui/internal/environments"
)

// TestMain gives the tests their environments: Debian, Ubuntu and Internet.
func TestMain(m *testing.M) {
	envs.UseFixtures()
	os.Exit(m.Run())
}
