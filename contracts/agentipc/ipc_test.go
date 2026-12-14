package agentipc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

func localServer(t *testing.T, uid uint32) (*http.Client, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "osixia-atoll-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := Handler(uid, func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{CanManage: true} })
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}, path
}

func TestAuthenticatedProtocolAndMalformedMessages(t *testing.T) {
	client, _ := localServer(t, uint32(os.Getuid()))
	valid, _ := proto.Marshal(&agentv1.Request{ProtocolVersion: Version, Action: agentv1.Action_ACTION_SNAPSHOT})
	wrongVersion, _ := proto.Marshal(&agentv1.Request{ProtocolVersion: Version + 1, Action: agentv1.Action_ACTION_SNAPSHOT})
	wrongAction, _ := proto.Marshal(&agentv1.Request{ProtocolVersion: Version, Action: agentv1.Action(999)})
	unknownField := append(append([]byte{}, valid...), 0xf8, 0x7f, 1)
	for _, tc := range []struct {
		name   string
		body   []byte
		status int
	}{{"valid", valid, 200}, {"wrong version", wrongVersion, 400}, {"unknown action", wrongAction, 400}, {"unknown field", unknownField, 400}, {"oversize", bytes.Repeat([]byte{1}, MaxSize+1), 400}} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := client.Post("http://agent/call", "application/x-protobuf", bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			if r.StatusCode != tc.status {
				t.Fatalf("status=%d, want %d", r.StatusCode, tc.status)
			}
			if tc.status == 200 {
				b, _ := io.ReadAll(r.Body)
				var response agentv1.Response
				if err := proto.Unmarshal(b, &response); err != nil || response.ProtocolVersion != Version || !response.CanManage {
					t.Fatal("invalid response")
				}
			}
		})
	}
}

func TestUnauthorizedPeerRefused(t *testing.T) {
	client, _ := localServer(t, uint32(os.Getuid()+1))
	r, err := client.Post("http://agent/call", "application/x-protobuf", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatal("unauthorized OS peer accepted")
	}
}

func TestClientRefusesUnprivilegedService(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("requires an unprivileged test account")
	}
	_, path := localServer(t, uint32(os.Getuid()))
	_, err := (Client{Path: path}).Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if !errors.Is(err, errUnauthenticated) {
		t.Fatal("client sent configuration to an unprivileged service")
	}
}

func TestClientReportsMissingService(t *testing.T) {
	_, err := (Client{Path: filepath.Join(t.TempDir(), "agent.sock")}).Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if !errors.Is(err, errNotInstalled) {
		t.Fatalf("missing service reported as an unhelpful retry: %v", err)
	}
}

func TestClientReportsStoppedService(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "osixia-atoll-stopped-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "agent.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	_ = listener.Close()
	_, err = (Client{Path: path}).Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if !errors.Is(err, errNotRunning) {
		t.Fatalf("stopped service reported as an unhelpful retry: %v", err)
	}
}

// The vault and device recovery have longer than the others.
func TestTimeFor(t *testing.T) {
	if timeFor(agentv1.Action_ACTION_HOLDER_GIVE_BACK) != SlowRequestTime || timeFor(agentv1.Action_ACTION_CREATE_VAULT) != SlowRequestTime || timeFor(agentv1.Action_ACTION_RECOVER_VAULT) != SlowRequestTime || timeFor(agentv1.Action_ACTION_SNAPSHOT) != RequestTime {
		t.Fatal("wrong bounds")
	}
}

// The code and the field of an error go beside its words, wrapped or not,
// and never without them.
func TestErrorCodeAndFieldGoWithTheError(t *testing.T) {
	response := &agentv1.Response{}
	SetError(response, fmt.Errorf("Ethernet : %w", FieldError(agentv1.ErrorField_ERROR_FIELD_MASK, "Ce masque n’est pas valable.")))
	if response.Error != "Ethernet : Ce masque n’est pas valable." || response.ErrorField != agentv1.ErrorField_ERROR_FIELD_MASK {
		t.Fatalf("field lost: %v", response)
	}
	SetError(response, errors.New("Îlot inconnu."))
	if response.ErrorField != agentv1.ErrorField_ERROR_FIELD_UNSPECIFIED || ErrorCodeOf(errors.New("Un envoi de fichiers est en cours.")) != agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED {
		t.Fatal("a field kept, or a code read from words")
	}
	dir, err := os.MkdirTemp("/tmp", "osixia-atoll-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := Handler(uint32(os.Getuid()), func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{ErrorCode: agentv1.ErrorCode_ERROR_CODE_BUSY, ErrorField: agentv1.ErrorField_ERROR_FIELD_NAME}
	})
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	b, _ := proto.Marshal(&agentv1.Request{ProtocolVersion: Version, Action: agentv1.Action_ACTION_SNAPSHOT})
	r, err := (&http.Client{Transport: transport}).Post("http://agent/call", "application/x-protobuf", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ = io.ReadAll(r.Body)
	var answer agentv1.Response
	if err := proto.Unmarshal(b, &answer); err != nil || answer.ErrorCode != agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED || answer.ErrorField != agentv1.ErrorField_ERROR_FIELD_UNSPECIFIED {
		t.Fatalf("a code without error: %v %v", &answer, err)
	}
}
