package desktop

import (
	"context"
	"errors"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/islets"
)

// missingParents gives the islets of c under it that this computer does not
// have yet, the lowest first, as a docker pull of a layer finds those under
// it (ARCHITECTURE.md 12.9): ok false when one is not in c.
func (a *App) missingParents(c catalog.Catalog, it catalog.Item) (missing []catalog.Item, ok bool) {
	for it.From != nil && !a.Islets.HasParent(*it.From) {
		parent, found := catalogs.ParentOf(c, it)
		if !found || len(missing) == isletfile.MaxChain {
			return nil, false
		}
		missing = append([]catalog.Item{parent}, missing...)
		it = parent
	}
	return missing, true
}

// keepParents keeps, from the catalog of src, the images of the islets
// under it this computer does not have yet, adding none of them as an
// islet.
func (a *App) keepParents(ctx context.Context, src catalogs.Source, c catalog.Catalog, it catalog.Item, mode isletDownload, report func(islets.Progress)) error {
	missing, ok := a.missingParents(c, it)
	if !ok {
		return islets.ErrNoParent{Parent: *it.From}
	}
	for _, parent := range missing {
		if _, err := a.importFromCatalog(ctx, src, c, parent, islets.As{ParentOnly: true}, mode, report); !errors.Is(err, islets.ErrParentKept) {
			if err == nil {
				err = errors.New("Cet îlot n’a pas pu être ajouté.")
			}
			return err
		}
	}
	return nil
}

// sizeWithParents is what adding it downloads, or takes room for when here
// already: it and the islets under it this computer does not have yet.
func (a *App) sizeWithParents(c catalog.Catalog, it catalog.Item) int64 {
	size := it.Size
	missing, _ := a.missingParents(c, it)
	for _, parent := range missing {
		size += parent.Size
	}
	return size
}
