// Package installipc is the socket between the window of the installation
// of our ISO and osixia-atoll-install (ARCHITECTURE.md 6.0, « Ce que démarre
// l’ISO »): bounded Protobuf calls over HTTP on a Unix socket, the peer
// checked by the kernel on both ends. The installer serves the account of
// the start window alone; the window talks only to root.
package installipc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const (
	Version = 1
	// MaxSize bounds a message, a logo of the organization included.
	MaxSize = 512 << 10
	// Dir is reserved to root and the account of the start window, Socket
	// in it.
	Dir    = "/run/osixia-atoll-install-window"
	Socket = Dir + "/install.sock"
	// WaitTime bounds ACTION_STATE waiting for a change.
	WaitTime = 25 * time.Second
	// RequestTime bounds the other actions.
	RequestTime = 10 * time.Second
)

var (
	errUnavailable = errors.New("L’installation ne répond pas.")
	errInvalid     = errors.New("Réponse de l’installation invalide.")
)

// Client calls the installer at Path (Socket without), refusing a socket
// another account than root serves.
type Client struct{ Path string }

func (c Client) Call(ctx context.Context, request *installv1.Request) (*installv1.Response, error) {
	request.ProtocolVersion = Version
	b, err := proto.Marshal(request)
	if err != nil || len(b) > MaxSize {
		return nil, errors.New("Demande trop volumineuse.")
	}
	path := c.Path
	if path == "" {
		path = Socket
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err != nil {
			return nil, errUnavailable
		}
		if uid, err := peerUID(conn); err != nil || uid != 0 {
			conn.Close()
			return nil, errUnavailable
		}
		return conn, nil
	}}
	defer transport.CloseIdleConnections()
	timeout := RequestTime
	if request.Action == installv1.Action_ACTION_STATE {
		timeout = WaitTime + RequestTime
	}
	h := &http.Client{Transport: transport, Timeout: timeout}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://install/call", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-protobuf")
	res, err := h.Do(r)
	if err != nil {
		return nil, errUnavailable
	}
	defer res.Body.Close()
	b, err = io.ReadAll(io.LimitReader(res.Body, MaxSize+1))
	if err != nil || len(b) > MaxSize || res.StatusCode != http.StatusOK {
		return nil, errInvalid
	}
	var response installv1.Response
	if err := strict.Unmarshal(b, &response); err != nil || response.ProtocolVersion != Version {
		return nil, errInvalid
	}
	if response.Error != "" {
		return &response, errors.New(response.Error)
	}
	return &response, nil
}

type peerKey struct{}

// Handler serves call to the processes of the account uid alone, checked
// by the kernel at each connection.
func Handler(uid uint32, call func(context.Context, *installv1.Request) *installv1.Response) *http.Server {
	return &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: WaitTime + RequestTime, IdleTimeout: time.Second, MaxHeaderBytes: 4096,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			got, err := peerUID(conn)
			return context.WithValue(ctx, peerKey{}, err == nil && got == uid)
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Context().Value(peerKey{}) != true {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodPost || r.URL.Path != "/call" {
				http.NotFound(w, r)
				return
			}
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxSize))
			var req installv1.Request
			if err != nil || strict.Unmarshal(b, &req) != nil || req.ProtocolVersion != Version {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			response := call(r.Context(), &req)
			response.ProtocolVersion = Version
			b, err = proto.Marshal(response)
			if err != nil || len(b) > MaxSize {
				http.Error(w, "response too large", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(b)
		}),
	}
}

func peerUID(c net.Conn) (uint32, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a Unix connection")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var inner error
	if err := raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if inner != nil {
		return 0, inner
	}
	return cred.Uid, nil
}
