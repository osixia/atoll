package desktop

import (
	"context"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/ui/internal/catalogs"
)

func TestOnlyAnImportFromAKeyIsAKeyCopy(t *testing.T) {
	a := &App{}
	for _, key := range []bool{false, true, false} {
		_, release, err := a.holdImportFrom(context.Background(), key)
		if err != nil {
			t.Fatal(err)
		}
		if a.keyCopy() != key {
			t.Fatalf("copy from a key = %v, want %v", a.keyCopy(), key)
		}
		// A second import, refused, changes nothing of the first.
		if _, _, err := a.holdImportFrom(context.Background(), !key); err == nil {
			t.Fatal("two imports at once")
		}
		if a.keyCopy() != key {
			t.Fatal("a refused import changed the one under way")
		}
		release()
		if a.keyCopy() {
			t.Fatal("still copying after its end")
		}
	}
}

func TestACatalogOfTheComputerIsNotOnAKey(t *testing.T) {
	for _, c := range []struct {
		src  catalogs.Source
		want bool
	}{
		{catalogs.Source{URL: "https://example.org"}, false},
		{catalogs.Source{Key: &catalogs.KeyDir{BusID: "1-2", Dir: "1/islets"}}, true},
		{catalogs.Source{Key: &catalogs.KeyDir{BusID: installmedia.KeptCatalogsBus, Dir: "islets"}}, false},
	} {
		if got := onKey(c.src); got != c.want {
			t.Errorf("onKey(%+v) = %v", c.src, got)
		}
	}
}
