package transfer

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// DefaultInbox returns the folder of the received sends: InboxFolder in the
// downloads folder of the session, as xdg-user-dir names it
// (Téléchargements on a French system), or Téléchargements in the home
// folder without one.
func DefaultInbox() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" || !filepath.IsAbs(config) {
		config = filepath.Join(home, ".config")
	}
	downloads := userDir(filepath.Join(config, "user-dirs.dirs"), home, "XDG_DOWNLOAD_DIR")
	if downloads == "" {
		downloads = filepath.Join(home, "Téléchargements")
	}
	return filepath.Join(downloads, InboxFolder), nil
}

// userDir reads one folder of user-dirs.dirs, whose lines are
// XDG_NAME_DIR="$HOME/Folder" or an absolute path; it returns "" when the
// file or the line is missing, malformed, or names the home folder itself.
func userDir(path, home, key string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		value, ok := strings.CutPrefix(line, key+"=")
		if !ok {
			continue
		}
		dir, err := unquote(value)
		if err != nil {
			return ""
		}
		if rest, ok := strings.CutPrefix(dir, "$HOME"); ok {
			dir = home + rest
		}
		dir = filepath.Clean(dir)
		if !filepath.IsAbs(dir) || dir == filepath.Clean(home) {
			return ""
		}
		return dir
	}
	return ""
}

func unquote(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", errors.New("not quoted")
	}
	return strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`), nil
}

// SessionInbox: on Linux, the guest agent runs in the session and writes in Dir.
func SessionInbox() func() (string, Identity, error) { return nil }
