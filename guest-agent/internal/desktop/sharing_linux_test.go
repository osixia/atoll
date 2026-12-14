package desktop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSharingMenusHideAndRestoreSystemEntries(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_DATA_HOME", base)
	if err := SetSharing(false); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"applications/osixia-atoll-send-files.desktop", "kio/servicemenus/osixia-atoll-send.desktop"} {
		data, err := os.ReadFile(filepath.Join(base, rel))
		if err != nil || string(data) != "[Desktop Entry]\nHidden=true\n" {
			t.Fatalf("menu %s: %q %v", rel, data, err)
		}
	}
	if err := SetSharing(true); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"applications/osixia-atoll-send-files.desktop", "kio/servicemenus/osixia-atoll-send.desktop"} {
		if _, err := os.Stat(filepath.Join(base, rel)); !os.IsNotExist(err) {
			t.Fatalf("override remains: %s %v", rel, err)
		}
	}
}
