package environments

import (
	"slices"
	"testing"
)

// fixtures are the environments the tests of Osixia Atoll use, as the
// prototype list had them before its islets came from their recipes:
// Debian, Ubuntu, Windows and Internet, a browser VM on one screen.
var fixtures = []Environment{
	{ID: "debian", Name: "Debian", Color: "#d70751", Icon: "terminal", Backupable: true},
	{ID: "ubuntu", Name: "Ubuntu", Color: "#e95420", Icon: "terminal", Backupable: true},
	{ID: "windows", Name: "Windows", Color: "#0078d4", Icon: "grid-2x2", Backupable: true},
	{ID: "internet", Name: "Internet", Color: "#2563eb", Icon: "globe", Screens: 1},
}

// UseFixtures gives the prototype list the environments of the tests, in
// the order they know (Debian, Ubuntu, Windows, Internet), for the tests of
// a package (its TestMain); given identifiers, only those. It refuses to run
// outside a test: the program never shows them.
func UseFixtures(ids ...string) {
	if !testing.Testing() {
		panic("environments: fixtures outside a test")
	}
	catalog.Lock()
	defer catalog.Unlock()
	builtin = nil
	for _, e := range fixtures {
		if len(ids) == 0 || slices.Contains(ids, e.ID) {
			builtin = append(builtin, e)
		}
	}
}
