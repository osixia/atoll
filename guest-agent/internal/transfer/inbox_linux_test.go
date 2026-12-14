package transfer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultInbox(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	config := filepath.Join(home, ".config", "user-dirs.dirs")
	cases := map[string]string{
		"": filepath.Join(home, "Téléchargements", InboxFolder),
		`XDG_DOWNLOAD_DIR="$HOME/Téléchargements"`:    filepath.Join(home, "Téléchargements", InboxFolder),
		`XDG_DOWNLOAD_DIR="$HOME/Downloads"`:          filepath.Join(home, "Downloads", InboxFolder),
		`XDG_DOWNLOAD_DIR="/srv/files"`:               filepath.Join("/srv/files", InboxFolder),
		`XDG_DOWNLOAD_DIR="$HOME/"`:                   filepath.Join(home, "Téléchargements", InboxFolder),
		`XDG_DOWNLOAD_DIR=relative`:                   filepath.Join(home, "Téléchargements", InboxFolder),
		`XDG_DOWNLOAD_DIR="$HOME/../../etc"`:          filepath.Join(filepath.Dir(filepath.Dir(home)), "etc", InboxFolder),
		"# comment\nXDG_DESKTOP_DIR=\"$HOME/Bureau\"": filepath.Join(home, "Téléchargements", InboxFolder),
	}
	for content, want := range cases {
		if content == "" {
			os.Remove(config)
		} else {
			write(t, config, content+"\n", 0o644)
		}
		got, err := DefaultInbox()
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", content, got, err, want)
		}
	}
}
