// Package agentipc implements bounded Protobuf calls on a local Unix socket.
// Neither the interface nor the agent accepts unauthenticated remote peers.
package agentipc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// Version 3 requires explicit export selections and read-only import preview.
// Mixed versions must refuse requests, never reuse an administrator code.
const Version = 3
const MaxSize = 256 << 10
const DefaultSocket = "/run/osixia-atoll/agent.sock"

// StartSocket is the socket of the start window on our ISO, reserved to its
// account, osixia-atoll-start, which serves only the actions of the start
// (ARCHITECTURE.md 6.2).
const StartSocket = "/run/osixia-atoll/start.sock"

// StartOver is the answer of the socket of the start window once the
// session of the person opens: it is served nothing more (ARCHITECTURE.md
// 6.0.1).
const StartOver = "La session s’ouvre."

// clientSocket is the socket a Client without Path reaches.
var clientSocket = DefaultSocket

// UseStartSocket makes every Client without Path reach StartSocket: the
// start window of our ISO, once, before any call. Its account reaches no
// other socket, and the agent serves it the actions of the start alone.
func UseStartSocket() { clientSocket = StartSocket }

// StartAccount is the account of the start window on our ISO
// (ARCHITECTURE.md 6.0.1).
const StartAccount = "osixia-atoll-start"

// Installed tells whether osixia-atoll-agent is installed on this computer,
// running or not: its socket, its service or its program is there.
func Installed() bool {
	for _, name := range []string{DefaultSocket, "/usr/lib/systemd/system/osixia-atoll-agent.service", "/usr/libexec/osixia-atoll/osixia-atoll-agent"} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

var errNotInstalled = errors.New("Les réseaux privés ne sont pas encore activés sur cet ordinateur.")
var errNotRunning = errors.New("Le service Osixia Atoll est arrêté. Relancez-le pour retrouver vos réseaux privés.")

// errNotAccessible: the socket is open to the account served only, another
// one, whose Osixia Atoll session is still open (ARCHITECTURE.md 6.2).
var errNotAccessible = errors.New("Osixia Atoll est ouvert pour une autre personne de cet ordinateur. Elle doit d’abord fermer sa session Atoll.")
var errUnauthenticated = errors.New("Le service Osixia Atoll n’a pas pu être authentifié.")

func PeerUID(c net.Conn) (uint32, error) {
	cred, err := peer(c)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}

// peer is the identity the kernel gives of the process at the other end of
// c, as it was when it connected.
func peer(c net.Conn) (*syscall.Ucred, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return nil, errors.New("not a Unix connection")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return nil, err
	}
	if inner != nil {
		return nil, inner
	}
	return cred, nil
}

// RequestTime bounds a request, and SlowRequestTime one of the slow actions:
// those of the vault, where cryptsetup runs Argon2id several times (21 s
// measured for a creation on a laptop, 24 novembre 2026).
const (
	RequestTime         = 20 * time.Second
	SlowRequestTime     = 2 * time.Minute
	TransferRequestTime = 6 * time.Hour
)

// timeFor is how long action may take.
func timeFor(action agentv1.Action) time.Duration {
	switch action {
	// The USB VM can take a full file deadline for each of the two reads.
	case agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY:
		return TransferRequestTime
	case agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE:
		return SlowRequestTime
	// The relay of a guest update has 85 s to copy the service into the
	// islet: cut sooner, the copy stops and the islet keeps the old one.
	case agentv1.Action_ACTION_RUN_GUEST_UPDATE:
		return SlowRequestTime
	// The three device VMs may each need a separate shutdown and check.
	case agentv1.Action_ACTION_HOLDER_GIVE_BACK:
		return SlowRequestTime
	// The code of a security key waits for its touch (ARCHITECTURE.md 11.1.3).
	case agentv1.Action_ACTION_UNLOCK, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST,
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE,
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE,
		agentv1.Action_ACTION_MANAGED_ISLET_CREATE, agentv1.Action_ACTION_REMOVE_ISLET, agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE,
		agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION:
		// A removal empties the islet's directory through its own account.
		return SlowRequestTime
	// A freeze, a reset, an export or a restore copies a whole disk.
	case agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, agentv1.Action_ACTION_MANAGED_ISLET_RESET,
		agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE, agentv1.Action_ACTION_MANAGED_ISLET_RESTORE:
		return TransferRequestTime
	// The first opening of the portal starts its VM until its browser is
	// idle, to take its snapshot.
	case agentv1.Action_ACTION_PORTAL_OPEN:
		return 6 * time.Minute
	// An organization file taken at the start copies its export from the
	// key and makes its people, as an import; one imported in
	// Administration copies its export too.
	case agentv1.Action_ACTION_EXPORT_POLICY, agentv1.Action_ACTION_IMPORT_POLICY, agentv1.Action_ACTION_RESTORE_PERSON_DATA,
		agentv1.Action_ACTION_USE_ORGANIZATION_FILE, agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE:
		return TransferRequestTime
	// The responses on the keys read, 1 MiB each at most, then the one of
	// this computer checked and applied (enrollment by a key).
	case agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST, agentv1.Action_ACTION_ENROLLMENT_READ_RESPONSE:
		return SlowRequestTime
	// Those by the administrator code may wait for the touch of a key too.
	case agentv1.Action_ACTION_ADMIT, agentv1.Action_ACTION_RESET_TPM_LOCKOUT, agentv1.Action_ACTION_ADMIN_UNLOCK, agentv1.Action_ACTION_ADD_ADMIN_KEY,
		agentv1.Action_ACTION_REMOVE_PERSON, agentv1.Action_ACTION_AUTHORIZE_VAULT_CHANGE, agentv1.Action_ACTION_CREATE_VAULT, agentv1.Action_ACTION_OPEN_VAULT, agentv1.Action_ACTION_RECOVER_VAULT, agentv1.Action_ACTION_CLOSE_VAULT, agentv1.Action_ACTION_CHANGE_VAULT_SECRET, agentv1.Action_ACTION_RECOVER_PENDING_IMPORT:
		return SlowRequestTime
	}
	return RequestTime
}

// Client never sends private configuration to a socket owned by another user.
type Client struct{ Path string }

func (c Client) Call(ctx context.Context, request *agentv1.Request) (*agentv1.Response, error) {
	request.ProtocolVersion = Version
	b, err := proto.Marshal(request)
	if err != nil || len(b) > MaxSize {
		return nil, errors.New("Configuration trop volumineuse.")
	}
	path := c.Path
	if path == "" {
		path = clientSocket
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err != nil {
			switch {
			case errors.Is(err, syscall.ENOENT):
				return nil, errNotInstalled
			case errors.Is(err, syscall.ECONNREFUSED):
				return nil, errNotRunning
			case errors.Is(err, syscall.EACCES):
				return nil, errNotAccessible
			}
			return nil, errors.New("Le service Osixia Atoll n’est pas disponible.")
		}
		uid, err := PeerUID(conn)
		if err != nil || uid != 0 {
			conn.Close()
			return nil, errUnauthenticated
		}
		return conn, nil
	}}
	defer transport.CloseIdleConnections()
	h := &http.Client{Transport: transport, Timeout: timeFor(request.Action)}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://agent/call", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-protobuf")
	res, err := h.Do(r)
	if err != nil {
		for _, cause := range []error{errNotInstalled, errNotRunning, errNotAccessible, errUnauthenticated} {
			if errors.Is(err, cause) {
				return nil, cause
			}
		}
		return nil, errors.New("Le service Osixia Atoll ne répond pas. Réessayez.")
	}
	defer res.Body.Close()
	b, err = io.ReadAll(io.LimitReader(res.Body, MaxSize+1))
	if err != nil || len(b) > MaxSize || res.StatusCode != http.StatusOK {
		return nil, errors.New("Réponse du service Osixia Atoll invalide.")
	}
	var response agentv1.Response
	if err := strict.Unmarshal(b, &response); err != nil || response.ProtocolVersion != Version {
		return nil, errors.New("Version du service Osixia Atoll incompatible.")
	}
	// A code or a field goes only with an error.
	if response.Error == "" {
		response.ErrorCode, response.ErrorField = agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED, agentv1.ErrorField_ERROR_FIELD_UNSPECIFIED
		return &response, nil
	}
	return &response, &Error{Message: response.Error, Code: response.ErrorCode, Field: response.ErrorField}
}

type peerKey struct{}

type pidKey struct{}

// PeerPID is the process that sent the request of ctx, as the kernel told
// when it connected; false outside Handler.
func PeerPID(ctx context.Context) (int32, bool) {
	pid, ok := ctx.Value(pidKey{}).(int32)
	return pid, ok && pid > 0
}

// Handler authenticates the OS peer and refuses unknown protocol fields.
func Handler(uid uint32, call func(context.Context, *agentv1.Request) *agentv1.Response) *http.Server {
	return HandlerFor(func() (uint32, bool) { return uid, true }, call)
}

// HandlerFor is Handler for the account account gives at each connection,
// none refusing every peer: on our ISO, the account of the person, known
// once she is chosen (ARCHITECTURE.md 6.2).
func HandlerFor(account func() (uint32, bool), call func(context.Context, *agentv1.Request) *agentv1.Response) *http.Server {
	return &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: RequestTime, IdleTimeout: time.Second, MaxHeaderBytes: 4096,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			cred, err := peer(conn)
			uid, bound := account()
			allowed := err == nil && bound && cred.Uid == uid
			ctx = context.WithValue(ctx, peerKey{}, allowed)
			if allowed {
				ctx = context.WithValue(ctx, pidKey{}, cred.Pid)
			}
			return ctx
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
			var req agentv1.Request
			if err != nil || strict.Unmarshal(b, &req) != nil || req.ProtocolVersion != Version {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			// A slow action has longer to answer; the others keep the bound
			// of the server.
			if t := timeFor(req.Action); t != RequestTime {
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(t))
			}
			response := call(r.Context(), &req)
			response.ProtocolVersion = Version
			if response.Error == "" {
				response.ErrorCode, response.ErrorField = agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED, agentv1.ErrorField_ERROR_FIELD_UNSPECIFIED
			}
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
