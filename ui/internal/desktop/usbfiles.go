package desktop

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/hostsettings"
	"github.com/osixia/atoll/ui/internal/settings"
)

// USBFile is a file of a key, as the interface shows it: its name and the
// name of its key. Files come from the keys through the USB system VM and
// the agent, never through the file chooser of the webview, which would only
// show those of the host (ARCHITECTURE.md 11.6.1).
type USBFile struct {
	BusID  string `json:"busId"`
	Path   string `json:"path"`
	Size   uint64 `json:"size"`
	Name   string `json:"name"`
	Device string `json:"device"`
}

var fileKinds = map[string]agentv1.FileKind{
	"logo":      agentv1.FileKind_FILE_KIND_LOGO,
	"wireguard": agentv1.FileKind_FILE_KIND_WIREGUARD,
	"islet":     agentv1.FileKind_FILE_KIND_ISLET,
	"wallpaper": agentv1.FileKind_FILE_KIND_WALLPAPER,
	// The certificate of an IKEv2 server.
	"certificate": agentv1.FileKind_FILE_KIND_CERTIFICATE,
	// An export of the settings of a computer.
	"policy": agentv1.FileKind_FILE_KIND_POLICY,
	// A new organization file, imported in Administration.
	"organization": agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP,
	// What brings updates without network: a copy of the system updates of
	// another computer, or a catalog of islets.
	"updates": agentv1.FileKind_FILE_KIND_UPDATES,
}

// usbFilesWithin bounds a search on the keys, which mounts each of them.
const usbFilesWithin = 25 * time.Second

// holdStorage is how long after a search on the keys a key plugged in stays
// on the computer: until the next search of the chooser, a few seconds later.
const holdStorage = 10 * time.Second

// USBFiles is what a search on the keys found: the files, and the names of
// the keys it could not read.
type USBFiles struct {
	Files      []USBFile `json:"files"`
	Unreadable []string  `json:"unreadable"`
}

// USBFiles lists the files of kind, "logo" or "wireguard", on the keys no
// islet holds.
func (p *API) USBFiles(kind string) (USBFiles, error) {
	k, ok := fileKinds[kind]
	if !ok {
		return USBFiles{}, errors.New("Type de fichier inconnu.")
	}
	if p.app.Agent == nil {
		return USBFiles{Files: []USBFile{}, Unreadable: []string{}}, nil
	}
	// The chooser asks again every 3 s while it is open: a key plugged in
	// meanwhile is for it, not for the islet.
	host, _ := p.app.Settings.(*hostsettings.Host)
	if host != nil {
		host.HoldStorage(usbFilesWithin + holdStorage)
		defer host.HoldStorage(holdStorage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), usbFilesWithin)
	defer cancel()
	found, unreadable, err := p.app.Agent.USBFiles(ctx, k)
	if kind == "updates" && p.app.onISO() {
		system, failed, systemErr := p.app.Agent.USBFiles(ctx, agentv1.FileKind_FILE_KIND_SYSTEM_UPDATE)
		if systemErr == nil {
			err = nil
			found = append(found, system...)
			for _, bus := range failed {
				if !slices.Contains(unreadable, bus) {
					unreadable = append(unreadable, bus)
				}
			}
		} else if len(found) == 0 {
			return USBFiles{}, systemErr
		}
	}
	if err != nil {
		return USBFiles{}, err
	}
	names := map[string]string{}
	for _, d := range p.app.Settings.Snapshot().Devices {
		names[d.ID] = d.Label
	}
	device := func(busID string) string {
		for _, id := range []string{"usbvm-" + busID, "usb-" + busID} {
			if name := names[id]; name != "" {
				return name
			}
		}
		return settings.TypeName(settings.BusUSB, settings.KindStorage)
	}
	result := USBFiles{Files: make([]USBFile, len(found)), Unreadable: make([]string, len(unreadable))}
	for i, f := range found {
		result.Files[i] = USBFile{BusID: f.BusID, Path: f.Path, Size: f.Size, Name: settings.DisplayName(path.Base(f.Path), "?"), Device: device(f.BusID)}
	}
	for i, busID := range unreadable {
		result.Unreadable[i] = device(busID)
	}
	return result, nil
}

// ReadUSBLogo reads a logo of USBFiles, which the agent checks, as a data
// URL for the preview.
func (p *API) ReadUSBLogo(f USBFile) (string, error) {
	if p.app.Agent == nil {
		return "", errors.New("Ce fichier n’est plus sur la clé.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), usbFilesWithin)
	defer cancel()
	return p.app.Agent.USBLogo(ctx, agentclient.USBFile{BusID: f.BusID, Path: f.Path})
}

// keyBusID is the bus identifier of the key device, as the list of the
// devices names it: held by the USB VM (usbvm-) or by the computer (usb-),
// osixia-atoll-agent writing on the side that holds the USB (ARCHITECTURE.md 11.6.1).
func keyBusID(device string) (string, bool) {
	for _, prefix := range []string{"usbvm-", "usb-"} {
		if busID, ok := strings.CutPrefix(device, prefix); ok && busID != "" {
			return busID, true
		}
	}
	return "", false
}
