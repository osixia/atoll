package background

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/ui/internal/personal"
)

// While the space is set aside, the picture served before is served again
// from memory, and no other is read.
func TestPictureServedWhileSetAside(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "background.jpg"), filepath.Join(dir, "other.jpg")
	for _, p := range []string{path, other} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := path
	h := HandlerAt("/test-aside.jpg", func() string { return file }, nil)
	get := func() (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/test-aside.jpg", nil))
		return w.Code, w.Body.String()
	}
	if code, _ := get(); code != http.StatusOK || !Served("/test-aside.jpg", path) {
		t.Fatalf("not served: %d", code)
	}
	if err := personal.CloseDoor(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer personal.OpenDoor()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if code, body := get(); code != http.StatusOK || body != path {
		t.Fatalf("set aside: %d %q, not the picture kept", code, body)
	}
	file = other
	if code, _ := get(); code != http.StatusNotFound {
		t.Fatalf("another picture read while set aside: %d", code)
	}
}
