package desktop

import (
	"os"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
)

// TestMain keeps the tests away from the session they are run from: from a
// terminal of the development session, OSIXIA_ATOLL_DEV_SESSION and
// LABWC_PID are inherited, and the test of Logout would end the real
// compositor, closing the session. The tests use the environments of the
// tests, Debian, Ubuntu and Internet (environments.UseFixtures).
func TestMain(m *testing.M) {
	environments.UseFixtures()
	for _, name := range []string{"LABWC_PID", "OSIXIA_ATOLL_DEV_SESSION", "OSIXIA_ATOLL_SESSION"} {
		os.Unsetenv(name)
	}
	os.Exit(m.Run())
}
