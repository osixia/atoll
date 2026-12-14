// Package desktop asks the session for the two things the send command
// cannot do on its own, having no window: the native file chooser
// (xdg-desktop-portal) and a notification when a send cannot start
// (ARCHITECTURE.md 11.7). Both run in the session bus of the person, inside
// the islet; nothing here is trusted by the host.
package desktop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/godbus/dbus/v5"
)

const (
	portalName      = "org.freedesktop.portal.Desktop"
	portalPath      = "/org/freedesktop/portal/desktop"
	fileChooser     = "org.freedesktop.portal.FileChooser"
	requestResponse = "org.freedesktop.portal.Request.Response"
	// maxChosen bounds the answer of the portal, as the guest agent bounds a request.
	maxChosen = 4096
)

// ChooseFiles opens the file chooser of the desktop and returns the chosen
// local files; none when the person closes it.
func ChooseFiles(ctx context.Context) ([]string, error) {
	conn, err := dbus.ConnectSessionBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// The answer comes as a signal on a request object whose path is known in
	// advance: subscribe before asking, or a fast answer would be missed.
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	token := "osixia_atoll_" + hex.EncodeToString(raw[:])
	sender := strings.ReplaceAll(strings.TrimPrefix(conn.Names()[0], ":"), ".", "_")
	request := dbus.ObjectPath(portalPath + "/request/" + sender + "/" + token)
	if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(request), dbus.WithMatchInterface("org.freedesktop.portal.Request"), dbus.WithMatchMember("Response")); err != nil {
		return nil, err
	}
	signals := make(chan *dbus.Signal, 4)
	conn.Signal(signals)
	options := map[string]dbus.Variant{
		"handle_token": dbus.MakeVariant(token),
		"multiple":     dbus.MakeVariant(true),
		"accept_label": dbus.MakeVariant("Envoyer"),
	}
	var handle dbus.ObjectPath
	if err := conn.Object(portalName, portalPath).CallWithContext(ctx, fileChooser+".OpenFile", 0, "", "Envoyer des fichiers", options).Store(&handle); err != nil {
		return nil, err
	}
	if handle != request {
		return nil, errors.New("unexpected file chooser request")
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case s, ok := <-signals:
			if !ok {
				return nil, errors.New("session bus closed")
			}
			if s.Path != request || s.Name != requestResponse {
				continue
			}
			return chosen(s.Body)
		}
	}
}

// chosen decodes the answer of the portal strictly: 0 and local file URIs.
func chosen(body []any) ([]string, error) {
	if len(body) != 2 {
		return nil, errors.New("unexpected file chooser answer")
	}
	code, ok := body[0].(uint32)
	results, ok2 := body[1].(map[string]dbus.Variant)
	if !ok || !ok2 {
		return nil, errors.New("unexpected file chooser answer")
	}
	if code != 0 {
		// 1: closed by the person; 2: ended otherwise. Nothing to send.
		return nil, nil
	}
	uris, ok := results["uris"].Value().([]string)
	if !ok || len(uris) > maxChosen {
		return nil, errors.New("unexpected file chooser answer")
	}
	var paths []string
	for _, u := range uris {
		p, err := localPath(u)
		if err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

func localPath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") || !filepath.IsAbs(u.Path) || strings.ContainsRune(u.Path, 0) {
		return "", fmt.Errorf("not a local file: %q", uri)
	}
	return filepath.Clean(u.Path), nil
}

// Notify shows a notification of the desktop.
func Notify(summary, body string) error {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications").Call(
		"org.freedesktop.Notifications.Notify", 0,
		"Osixia Atoll", uint32(0), "document-send", summary, body, []string{}, map[string]dbus.Variant{}, int32(-1),
	).Err
}
