package environments

import (
	"os"
	"testing"
)

// TestMain gives the tests their environments: Debian, Ubuntu and Internet.
func TestMain(m *testing.M) {
	UseFixtures()
	os.Exit(m.Run())
}
