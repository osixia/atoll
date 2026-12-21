package catalogs

import (
	"bytes"
	"context"
	"crypto/sha256"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/installmedia"
)

// Availability records only absent entries, keyed by their identity in
// the signed catalogue. A read failure is never evidence of absence.
type Availability struct{ missing map[entry]bool }
type entry struct{ id, architecture, version, hash string }

func identity(it catalog.Item) entry {
	return entry{it.ID, it.Architecture, it.Version, it.SHA256}
}

func (a Availability) Missing(it catalog.Item) bool { return a.missing[identity(it)] }

func (c *Catalogs) Availability(ctx context.Context, src Source, s Signed) (Availability, error) {
	if !src.Key.Computer() {
		return Availability{}, nil
	}
	if c.ReadKey == nil {
		return Availability{}, ErrNoKeyReader
	}
	name, _ := keyName(src.Key, installmedia.KeptAvailability)
	size := sha256.Size + len(s.Catalog.Items)
	data, err := c.ReadKey(ctx, src.Key.BusID, name, 0, uint32(size+1))
	sum := sha256.Sum256(s.Raw)
	if err != nil || len(data) != size || !bytes.Equal(data[:sha256.Size], sum[:]) {
		return Availability{}, ErrFile
	}
	a := Availability{missing: make(map[entry]bool)}
	for i, v := range data[sha256.Size:] {
		switch v {
		case 0:
			a.missing[identity(s.Catalog.Items[i])] = true
		case 1:
		default:
			return Availability{}, ErrFile
		}
	}
	return a, nil
}

type supplement struct {
	source Source
	items  map[entry]catalog.Item
}

// WithDownloads prepares a manual addition from a partial mirror. Only
// use addresses from a fresh online catalogue signed by the very key
// that signed the local one. The local proof still accompanies the import.
func (c *Catalogs) WithDownloads(ctx context.Context, local Source, s Signed, online Source, missing []catalog.Item) (Source, error) {
	if !local.Key.Computer() || online.URL == "" || online.Key != nil || online.Dir != "" || len(online.Keys) != 1 {
		return Source{}, ErrRefused
	}
	if _, err := catalog.Parse(s.Raw, s.Signature, online.Keys); err != nil {
		return Source{}, ErrRefused
	}
	live, err := c.ReadForUpdate(ctx, online)
	if err != nil {
		return Source{}, err
	}
	if live.Fallback {
		return Source{}, ErrUnreachable
	}
	if live.Catalog.Publisher != s.Catalog.Publisher {
		return Source{}, ErrRefused
	}
	extra := &supplement{source: online, items: make(map[entry]catalog.Item)}
	for _, want := range missing {
		id := identity(want)
		for _, it := range live.Catalog.Items {
			if identity(it) == id && it.Size == want.Size && it.Disk == want.Disk && it.Islet == want.Islet {
				extra.items[id] = it
				break
			}
		}
		if _, ok := extra.items[id]; !ok {
			return Source{}, ErrRefused
		}
	}
	local.supplement = extra
	return local, nil
}
