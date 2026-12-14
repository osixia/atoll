package desktop

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type webPortal struct {
	conn *dbus.Conn
	got  chan string
	code uint32
}

func (p *webPortal) OpenURI(sender dbus.Sender, parent, address string, options map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	token, ok := options["handle_token"].Value().(string)
	if !ok || parent != "" || options["ask"].Value() != false {
		return "", dbus.MakeFailedError(context.Canceled)
	}
	request := dbus.ObjectPath(portalPath + "/request/" + strings.ReplaceAll(strings.TrimPrefix(string(sender), ":"), ".", "_") + "/" + token)
	p.got <- address
	// The response can precede the method reply: the client must have
	// subscribed first. No real desktop portal or browser is involved.
	_ = p.conn.Emit(request, requestResponse, p.code, map[string]dbus.Variant{})
	return request, nil
}

func TestOpenWebURLUsesSessionPortal(t *testing.T) {
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("private session bus unavailable")
	}
	cmd := exec.Command(bin, "--session", "--nofork", "--print-address=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	scanner := bufio.NewScanner(out)
	if !scanner.Scan() {
		t.Fatal("no private bus address")
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", scanner.Text())
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.RequestName(portalName, dbus.NameFlagDoNotQueue); err != nil {
		t.Fatal(err)
	}
	for _, code := range []uint32{0, 1, 2} {
		p := &webPortal{conn: conn, got: make(chan string, 1), code: code}
		if err := conn.Export(p, portalPath, "org.freedesktop.portal.OpenURI"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := OpenWebURL(ctx, []byte("https://example.org/?private=one%20two&x=2"))
		cancel()
		if (err == nil) != (code == 0) {
			t.Fatalf("code %d: %v", code, err)
		}
		select {
		case got := <-p.got:
			if got != "https://example.org/?private=one%20two&x=2" {
				t.Fatal("altered URL")
			}
		default:
			t.Fatal("missing portal call")
		}
	}
}
