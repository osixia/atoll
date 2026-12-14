package transfer

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

func TestOpenURLGuestChecksBeforeLaunchingAndReportsOnlyResult(t *testing.T) {
	for _, test := range []struct {
		name, url               string
		fails, called, complete bool
	}{
		{"web", "https://example.org/?q=one%20two", false, true, true},
		{"launcher failure", "http://example.org", true, true, false},
		{"file", "file:///etc/passwd", false, false, false},
		{"paragraph", "voici https://example.org", false, false, false},
		{"newline", "https://example.org\n", false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			guest, host := net.Pipe()
			defer guest.Close()
			defer host.Close()
			_ = host.SetDeadline(time.Now().Add(time.Second))
			calls := make(chan string, 1)
			r := &Receiver{OpenURL: func(_ context.Context, b []byte) error {
				calls <- string(b)
				if test.fails {
					return errors.New("private launcher error")
				}
				return nil
			}}
			done := make(chan error, 1)
			go func() { done <- serve(guest, nil, r) }()
			var hello filesv1.GuestMessage
			if err := frame.Read(host, &hello, 64, nil); err != nil {
				t.Fatal(err)
			}
			if hello.GetHello().GetProtocolVersion() != files.ProtocolVersion {
				t.Fatal("wrong hello")
			}
			if err := frame.Write(host, &filesv1.HostMessage{Message: &filesv1.HostMessage_Welcome{Welcome: &filesv1.Welcome{ProtocolVersion: files.ProtocolVersion}}}, 64); err != nil {
				t.Fatal(err)
			}
			if err := frame.Write(host, &filesv1.HostMessage{Message: &filesv1.HostMessage_OpenUrl{OpenUrl: &filesv1.OpenURL{Url: []byte(test.url)}}}, files.MaxFrame); err != nil {
				t.Fatal(err)
			}
			var result filesv1.GuestMessage
			if err := frame.Read(host, &result, 64, nil); err != nil {
				t.Fatal(err)
			}
			if result.GetResult() == nil || result.GetResult().Complete != test.complete {
				t.Fatal("wrong result")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-calls:
				if !test.called || got != test.url {
					t.Fatal("wrong launch")
				}
			default:
				if test.called {
					t.Fatal("missing launch")
				}
			}
		})
	}
}
