// Package distribution is what this build of Atoll trusts from the start,
// and what it never trusts (ARCHITECTURE.md 12.9): the only file whoever
// builds Atoll again changes, Osixia or an organisation. It holds data only.
package distribution

// Catalog is a publisher of islets trusted from the start, preinstalled as
// the authorities of a browser: the person who administers the computer may
// remove it, and it comes back with no new version of Atoll; the policy of
// an organisation will too.
type Catalog struct {
	// Name is what the interface shows, Publisher the identifier of the
	// publisher in the files of its islets.
	Name, Publisher string
	// URL is the HTTPS address of its catalog.json; empty, the publisher has
	// none to read: its islets come as files, from a USB key or the folder
	// of the files to add, signed by Key.
	URL string
	// Key is its public Ed25519 key, in hexadecimal; empty, the publisher is
	// not trusted yet, left out until this build gives it one.
	Key string
}

// Catalogs are the publishers this build trusts from the start: one line
// each to add another. The key of Osixia is to come, made away from this
// repository (ARCHITECTURE.md 12.9); until then, its catalog is left out.
var Catalogs = []Catalog{
	{Name: "Osixia", Publisher: "osixia", URL: "https://islets.atoll.osixia.net/v1/catalog.json", Key: ""},
}

// Development is the publisher of the islets built on a development
// computer (make dev-islets), with the key of that computer alone: its
// public part is given at build by -ldflags "-X …/distribution.developmentKey=…"
// (Makefile, from .osixia-atoll-dev-signing/publisher.pub). A build without
// it, as one to distribute, does not know this publisher.
var Development = Catalog{Name: "Osixia Development", Publisher: "osixia-dev"}

var developmentKey string

// Trusted are the publishers of this build that have a key: Catalogs, then
// Development in a development build.
func Trusted() []Catalog {
	var out []Catalog
	for _, c := range Catalogs {
		if c.Key != "" {
			out = append(out, c)
		}
	}
	if developmentKey != "" {
		d := Development
		d.Key = developmentKey
		out = append(out, d)
	}
	return out
}

// RevokedKeys are public Ed25519 keys, in hexadecimal, never trusted: a key
// that leaked, or that its publisher no longer holds. They cannot be taken
// away, by the person or a policy, which can only add some; a catalog above
// whose key is here is ignored. The list only grows from a version to the
// next.
var RevokedKeys = []string{}
