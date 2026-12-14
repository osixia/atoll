package desktop

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/osixia/atoll/contracts/weburl"
)

// OpenWebURL uses the desktop portal already used by the file chooser.
// No shell or command line interprets the address.
// Success means the opening was requested, not that a page loaded.
func OpenWebURL(ctx context.Context, b []byte) error {
	if err := weburl.Check(b); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := dbus.ConnectSessionBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	token := "osixia_atoll_" + hex.EncodeToString(raw[:])
	sender := strings.ReplaceAll(strings.TrimPrefix(conn.Names()[0], ":"), ".", "_")
	request := dbus.ObjectPath(portalPath + "/request/" + sender + "/" + token)
	if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(request), dbus.WithMatchInterface("org.freedesktop.portal.Request"), dbus.WithMatchMember("Response")); err != nil {
		return err
	}
	signals := make(chan *dbus.Signal, 4)
	conn.Signal(signals)
	options := map[string]dbus.Variant{"handle_token": dbus.MakeVariant(token), "ask": dbus.MakeVariant(false)}
	var handle dbus.ObjectPath
	if err := conn.Object(portalName, portalPath).CallWithContext(ctx, "org.freedesktop.portal.OpenURI.OpenURI", 0, "", string(b), options).Store(&handle); err != nil {
		return errors.New("browser opening unavailable")
	}
	if handle != request {
		return errors.New("unexpected browser request")
	}
	for {
		select {
		case <-ctx.Done():
			// Non-blocking cancellation of a portal dialog still pending.
			conn.Object(portalName, request).Go("org.freedesktop.portal.Request.Close", 0, nil)
			return ctx.Err()
		case signal, ok := <-signals:
			if !ok {
				return errors.New("session bus closed")
			}
			if signal.Path != request || signal.Name != requestResponse {
				continue
			}
			if len(signal.Body) != 2 {
				return errors.New("unexpected browser response")
			}
			code, ok := signal.Body[0].(uint32)
			_, resultsOK := signal.Body[1].(map[string]dbus.Variant)
			if !ok || !resultsOK || code != 0 {
				return errors.New("browser opening refused")
			}
			return nil
		}
	}
}
