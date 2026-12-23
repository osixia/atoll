package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// startActions are all the start window may ask, on our ISO, by its socket
// reserved to its account (ARCHITECTURE.md 6.2), a closed list: read the
// state, reduced to what the start shows (startState); what of her policy
// the start needs (startPolicy); choose the person; her code of unlocking,
// her security key checked, or « Code oublié »; her
// first start (activation or administrator code, creation of her space or
// its refusal, recovery code shown); that of a new computer (organization
// file read on a key, its enrollment by a key); the end of the wait of the TPM by the administrator
// code; the start screen said in use; the accessibility of the start; read
// the layout of the screens, and the background of the organization, the
// only file of the policy it reads (startAllowed). Turning off and
// restarting go to logind.
// Neither the islets, nor the settings, nor her data, carried into her
// vault or taken back from another computer by her session (ARCHITECTURE.md
// 6.0.1), nor anything else.
var startActions = map[agentv1.Action]bool{
	agentv1.Action_ACTION_SNAPSHOT:              true,
	agentv1.Action_ACTION_WATCH:                 true,
	agentv1.Action_ACTION_POLICY:                true,
	agentv1.Action_ACTION_CHECK_SECURITY_KEY:    true,
	agentv1.Action_ACTION_CHOOSE_PERSON:         true,
	agentv1.Action_ACTION_OPEN_VAULT:            true,
	agentv1.Action_ACTION_RECOVER_VAULT:         true,
	agentv1.Action_ACTION_ADMIT:                 true,
	agentv1.Action_ACTION_CREATE_VAULT:          true,
	agentv1.Action_ACTION_VAULT_RECOVERY_CODE:   true,
	agentv1.Action_ACTION_SET_START_CHOICE:      true,
	agentv1.Action_ACTION_USB_FILES:             true,
	agentv1.Action_ACTION_USE_ORGANIZATION_FILE: true,
	agentv1.Action_ACTION_READ_DISPLAYS:         true,
	agentv1.Action_ACTION_RESET_TPM_LOCKOUT:     true,
	agentv1.Action_ACTION_CANCEL_ADMIN_KEY:      true,
	agentv1.Action_ACTION_START_ACTIVITY:        true,
	agentv1.Action_ACTION_SET_INPUT:             true,
	agentv1.Action_ACTION_POLICY_FILE:           true,
	// A keyboard that waits, answered by a click (ARCHITECTURE.md 11.6.1):
	// accepted there, it serves only to open.
	agentv1.Action_ACTION_USB_ACCEPT: true,
	agentv1.Action_ACTION_USB_REFUSE: true,

	// The enrollment by a key (enrollment_key.go), refused by
	// osixia-atoll-agent but on a new computer whose request waits for its
	// response.
	agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST: true,
	agentv1.Action_ACTION_ENROLLMENT_READ_RESPONSE: true,
}

const (
	errStartRefused = "La fenêtre de démarrage ne peut pas demander cela."
	errStartOver    = agentipc.StartOver
)

// startAllowed tells whether the start window may ask r: an action of the
// list, only organization files on a key, of the input of the
// computer its accessibility and its keyboard, never the mouse, and
// of the files of the policy the background of the organization alone, by
// its print as the organization names it now (background), none without.
func startAllowed(r *agentv1.Request, background string) bool {
	if !startActions[r.Action] {
		return false
	}
	switch r.Action {
	case agentv1.Action_ACTION_USB_FILES:
		return r.FileKind == agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP
	case agentv1.Action_ACTION_SET_INPUT:
		in := r.GetInput()
		return (in.GetAccessibility() != nil || in.GetKeyboard() != nil) && in.GetPointer() == nil
	case agentv1.Action_ACTION_POLICY_FILE:
		return policy.ValidFilePrint(background) && r.PolicyFile == background
	}
	return true
}

// withStartActions serves the start window: the actions of the start alone,
// each answered by the state of the start alone (startState), and nothing
// once the session of the person opens (opened): the window, still shown a
// few seconds, has no access to her (ARCHITECTURE.md 6.0.1). background
// gives the print of the background of the organization, read again at
// each request: one the organization no longer names is refused.
func withStartActions(call func(context.Context, *agentv1.Request) *agentv1.Response, opened func() bool, background func() string) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if opened() {
			return &agentv1.Response{Error: errStartOver}
		}
		if !startAllowed(r, background()) {
			return &agentv1.Response{Error: errStartRefused}
		}
		return startState(call(ctx, r))
	}
}

// startState is a response reduced to what the start shows
// (ARCHITECTURE.md 6.2): the people to choose, the vault, the admission and
// the first start of the person chosen, the accessibility, the keyboard and
// the layout of the screens, the battery and the turning off of the start screen left
// alone, the enrollment by a key, whether the network works, the organization (its name, logo,
// support and background shown from the start), whether the policy makes or
// gives the person islets, the TPM lock left provisional, how far the renewal of the volume keys is, and what each action of the start gives back,
// the background of the organization included; never the islets, the
// settings nor the networks of anybody.
func startState(full *agentv1.Response) *agentv1.Response {
	if full == nil {
		return &agentv1.Response{}
	}
	r := &agentv1.Response{
		ProtocolVersion:   full.ProtocolVersion,
		Error:             full.Error,
		ErrorCode:         full.ErrorCode,
		ErrorField:        full.ErrorField,
		Revision:          full.Revision,
		Instance:          full.Instance,
		Installation:      full.Installation,
		Admin:             full.Admin,
		Vault:             full.Vault,
		VaultRecoveryCode: full.VaultRecoveryCode,
		Admission:         full.Admission,
		Person:            full.Person,
		StartChoice:       full.StartChoice,
		Persons:           full.Persons,
		SecurityKey:       full.SecurityKey,
		Battery:           full.Battery,
		StartOffAt:        full.StartOffAt,
		Displays:          full.Displays,
		UsbFiles:          full.UsbFiles,
		UsbUnreadable:     full.UsbUnreadable,
		Organization:      full.Organization,
		HostNetwork:       full.HostNetwork,
		Medium:            full.Medium,
		Policy:            startPolicy(full.Policy),
		IsletsProvided:    full.IsletsProvided,
		ProvisionalLock:   full.ProvisionalLock,
		FirstStartFailed:  full.FirstStartFailed,
		// The part of the only file it may read (startAllowed).
		PolicyFileData: full.PolicyFileData,
		PolicyFileSize: full.PolicyFileSize,

		// Where the enrollment by a key is: its step, its code and its
		// last error, never the request nor a response.
		Enrollment: full.Enrollment,
	}
	// Of the input of the computer, the accessibility and the keyboard the
	// code is typed with, never the mouse.
	if in := full.GetInput(); in.GetAccessibility() != nil || in.GetKeyboard() != nil {
		r.Input = &agentv1.InputSettings{Accessibility: in.GetAccessibility(), Keyboard: in.GetKeyboard()}
	}
	// Of the USB devices, the keyboards that wait for their answer alone,
	// for the question shown over the start (ARCHITECTURE.md 11.6.1): their
	// identifier, state and code, never their name nor the other devices.
	for _, d := range full.GetUsbVm().GetDevices() {
		if d.Input != agentv1.InputState_INPUT_STATE_WAITING || d.KeyboardCode == "" && d.KeyboardFailures == 0 {
			continue
		}
		if r.UsbVm == nil {
			r.UsbVm = &agentv1.UsbVm{Connected: full.UsbVm.Connected}
		}
		r.UsbVm.Devices = append(r.UsbVm.Devices, &agentv1.UsbDevice{BusId: d.BusId, Input: d.Input,
			KeyboardCode: d.KeyboardCode, KeyboardTyped: d.KeyboardTyped, KeyboardFailures: d.KeyboardFailures})
	}
	// Whether the network works, never the networks seen nor saved.
	if n := full.GetNetworkVm(); n != nil {
		n = proto.Clone(n).(*agentv1.NetworkVm)
		n.Networks, n.Saved = nil, nil
		r.NetworkVm = n
	}
	return r
}

// startPolicy is what the start needs of the policy of the person chosen
// (ARCHITECTURE.md 8.3): the welcome, and whether islets may be added at her
// first start; empty when there is none or it cannot be read, as a person
// without policy. Whether the policy makes or gives her islets goes by
// Response.islets_provided, never which.
func startPolicy(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	p, err := policy.ParseShown(data)
	if err != nil {
		return nil
	}
	reduced := policy.Policy{Welcome: p.Welcome}
	if p.IsletChangesRefused() {
		reduced.IsletChanges = &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	}
	out, err := json.Marshal(reduced)
	if err != nil {
		return nil
	}
	return out
}

// serveStart opens the socket of the start window, reserved to its account
// (ARCHITECTURE.md 6.2): the system refuses it to any other before the
// agent, which checks again the account and that the window is on the
// screen at each request. Without the account, no start window: logged.
func serveStart(seat screen, call func(context.Context, *agentv1.Request) *agentv1.Response) (*http.Server, net.Listener) {
	account, err := user.Lookup(agentipc.StartAccount)
	if err != nil {
		log.Print("start window: ", err)
		return nil, nil
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 {
		log.Print("start window: invalid account")
		return nil, nil
	}
	l, err := listenOwned(agentipc.StartSocket, uid, gid)
	if err != nil {
		log.Print("start window: ", err)
		return nil, nil
	}
	start := func() (uint32, bool) { return uint32(uid), true }
	return agentipc.HandlerFor(start, withWatch(withScreen(seat, start, agentipc.PeerPID, call), stateChanges)), l
}

// socketChmod and socketChown are os.Chmod and os.Chown, replaced by a test.
var socketChmod, socketChown = os.Chmod, os.Chown

// listenOwned listens on path, a socket of uid alone: only a stale socket
// of root is replaced.
func listenOwned(path string, uid, gid int) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode()&os.ModeSocket == 0 || st.Uid != 0 && int(st.Uid) != uid {
			return nil, errors.New("unsafe existing socket")
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, errors.New("socket already served")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	// Created root's, writable by root alone, until it is given to uid:
	// its mode set first, while root's, as osixia-atoll-agent has no
	// CAP_FOWNER to change that of a file no longer its own.
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := socketChmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	if err := socketChown(path, uid, gid); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
