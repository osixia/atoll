package builder

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

//go:embed guest/osixia-atoll-install-guest-agent.sh
var installLinux []byte

//go:embed guest/osixia-atoll-install-guest-agent.cmd
var installWindows []byte

//go:embed guest/osixia-atoll-install-guest-agent.ps1
var installWindowsTask []byte

//go:embed guest/osixia-atoll.ico
var windowsIcon []byte

//go:embed guest/osixia-atoll-prepare-share.sh
var prepareLinux []byte

//go:embed guest/LISEZMOI.txt
var readme []byte

// The send to another islet, in the right click and the menu of the
// applications of Linux (ARCHITECTURE.md 11.7).
//
//go:embed guest/osixia-atoll-send.py
var sendNautilus []byte

//go:embed guest/osixia-atoll-send.desktop
var sendDolphin []byte

//go:embed guest/osixia-atoll-send-files.desktop
var sendApplication []byte

// toolsImage makes the disc shown to each VM: the Osixia Atoll service for its
// system, and how to install it. A disc that the guest may read and never change.
func (s *Store) toolsImage(ctx context.Context, run string) (string, error) {
	source := filepath.Join(run, "tools")
	if err := os.RemoveAll(source); err != nil {
		return "", err
	}
	if err := os.MkdirAll(source, 0o700); err != nil {
		return "", err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"LISEZMOI.txt", readme, 0o644}, {"osixia-atoll-install-guest-agent.sh", installLinux, 0o755}, {"osixia-atoll-install-guest-agent.cmd", installWindows, 0o644},
		{"osixia-atoll-install-guest-agent.ps1", installWindowsTask, 0o644}, {"osixia-atoll-prepare-share.sh", prepareLinux, 0o755},
		{"osixia-atoll.ico", windowsIcon, 0o644},
		{"osixia-atoll-send.py", sendNautilus, 0o644}, {"osixia-atoll-send.desktop", sendDolphin, 0o644},
		{"osixia-atoll-send-files.desktop", sendApplication, 0o644},
	} {
		if err := os.WriteFile(filepath.Join(source, f.name), f.data, f.mode); err != nil {
			return "", err
		}
	}
	for _, name := range []string{"osixia-atoll-guest-agent", "osixia-atoll-guest-agent-arm64", "osixia-atoll-guest-agent.exe"} {
		data, err := os.ReadFile(filepath.Join(s.Tools, name))
		if errors.Is(err, os.ErrNotExist) {
			// A development UI reload may have retired the generation that
			// launched this still-open tool. PATH points to the current one.
			if current, lookupErr := exec.LookPath(name); lookupErr == nil {
				data, err = os.ReadFile(current)
			}
		}
		if err != nil {
			return "", fmt.Errorf("Le service Osixia Atoll manque à côté de cet outil : %w", err)
		}
		mode := os.FileMode(0o644)
		if name != "osixia-atoll-guest-agent.exe" {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(source, name), data, mode); err != nil {
			return "", err
		}
	}
	updates := filepath.Join(s.Tools, "guest-updates")
	if _, err := os.Stat(updates); errors.Is(err, os.ErrNotExist) {
		if current, e := exec.LookPath("osixia-atoll-guest-agent"); e == nil {
			updates = filepath.Join(filepath.Dir(current), "guest-updates")
		}
	}
	if err := os.Mkdir(filepath.Join(source, "guest-updates"), 0755); err != nil {
		return "", err
	}
	for _, name := range []string{"update-key.pub", "linux-amd64.atupd", "linux-arm64.atupd", "windows-amd64.atupd"} {
		in, err := os.Open(filepath.Join(updates, name))
		if err != nil {
			return "", fmt.Errorf("Les paquets de mise à jour du service manquent : %w", err)
		}
		out, err := os.Create(filepath.Join(source, "guest-updates", name))
		if err != nil {
			in.Close()
			return "", err
		}
		_, err = io.Copy(out, io.LimitReader(in, (32<<20)+4097))
		in.Close()
		e := out.Close()
		if err != nil {
			return "", err
		}
		if e != nil {
			return "", e
		}
	}
	image, err := folderImage(ctx, source, run, "tools.iso")
	if err != nil {
		return "", err
	}
	return image, os.RemoveAll(source)
}

// folderImage makes a read-only disc of a folder: the same way to give scripts
// and installers to Linux and Windows, with files over 4 Gio too. Links stay
// links: none is followed out of the folder.
func folderImage(ctx context.Context, folder, run, name string) (string, error) {
	return labelledImage(ctx, folder, run, name, "OSIXIA-ATOLL")
}

// labelledImage is folderImage under the volume label. The disc "cidata"
// is plain ISO 9660, as cloud-localds makes it: with UDF, cloud-init does not
// take it (10 November 2026, Debian 13, DataSourceNone).
func labelledImage(ctx context.Context, folder, run, name, label string) (string, error) {
	info, err := os.Stat(folder)
	if err != nil || !info.IsDir() {
		return "", errors.New("Ce dossier n’est pas lisible.")
	}
	image := filepath.Join(run, name)
	args := []string{"-quiet", "-iso-level", "3", "-allow-limited-size", "-J", "-joliet-long", "-r", "-udf"}
	if label == seedLabel {
		args = []string{"-quiet", "-J", "-r"}
	}
	cmd := exec.CommandContext(ctx, genisoimage, append(args, "-V", label, "-o", image, "--", folder)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("Ce dossier n’a pas pu être préparé : %w: %.300s", err, out)
	}
	return image, nil
}
