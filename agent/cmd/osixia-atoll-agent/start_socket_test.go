package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The start window reaches the actions of the start alone, and nothing once
// the session opens.
func TestStartActions(t *testing.T) {
	served := 0
	call := func(context.Context, *agentv1.Request) *agentv1.Response { served++; return &agentv1.Response{} }
	open := false
	background := strings.Repeat("a", 64)
	start := withStartActions(call, func() bool { return open }, func() string { return background })
	ctx := context.Background()
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_SNAPSHOT},
		{Action: agentv1.Action_ACTION_CHOOSE_PERSON},
		{Action: agentv1.Action_ACTION_OPEN_VAULT},
		{Action: agentv1.Action_ACTION_SET_START_CHOICE, StartChoice: &agentv1.StartChoice{}},
		{Action: agentv1.Action_ACTION_USB_FILES, FileKind: agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP},
		{Action: agentv1.Action_ACTION_READ_DISPLAYS},
		{Action: agentv1.Action_ACTION_POLICY},
		{Action: agentv1.Action_ACTION_CHECK_SECURITY_KEY},
		{Action: agentv1.Action_ACTION_RESET_TPM_LOCKOUT},
		{Action: agentv1.Action_ACTION_START_ACTIVITY},
		{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{}}},
		{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Keyboard: &agentv1.KeyboardSettings{}}},
		{Action: agentv1.Action_ACTION_POLICY_FILE, PolicyFile: background},
		{Action: agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST},
		{Action: agentv1.Action_ACTION_ENROLLMENT_READ_RESPONSE},
	} {
		if response := start(ctx, r); response.Error != "" {
			t.Fatalf("%v refused", r.Action)
		}
	}
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_MANAGED_ISLET_START},
		{Action: agentv1.Action_ACTION_SET_POLICY},
		{Action: agentv1.Action_ACTION_SAVE_DISPLAYS},
		{Action: agentv1.Action_ACTION_ADD_PERSON},
		{Action: agentv1.Action_ACTION_USB_FILES},
		{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Pointer: &agentv1.PointerSettings{}}},
		{Action: agentv1.Action_ACTION_SET_INPUT, Input: &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{}, Pointer: &agentv1.PointerSettings{}}},
		{Action: agentv1.Action_ACTION_SET_INPUT},
		{Action: agentv1.Action_ACTION_RECOVER_PENDING_IMPORT},
		{Action: agentv1.Action_ACTION_RESTORE_PERSON_DATA},
		{Action: agentv1.Action_ACTION_COMPLETE_PERSON_IMPORT},
		{Action: agentv1.Action_ACTION_CANCEL_POLICY_TRANSFER},
		{Action: agentv1.Action_ACTION_POLICY_FILE, PolicyFile: strings.Repeat("b", 64)},
		{Action: agentv1.Action_ACTION_POLICY_FILE},
		{Action: agentv1.Action_ACTION_PUT_POLICY_FILE, PolicyFile: background},
	} {
		if response := start(ctx, r); response.Error != errStartRefused {
			t.Fatalf("%v served", r.Action)
		}
	}
	// Without a background, or once the organization names another, no
	// file at all.
	for _, b := range []string{"", "x", strings.Repeat("b", 64)} {
		background = b
		if response := start(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY_FILE, PolicyFile: strings.Repeat("a", 64)}); response.Error != errStartRefused {
			t.Fatalf("file served with background %q", b)
		}
	}
	background = ""
	if response := start(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY_FILE}); response.Error != errStartRefused {
		t.Fatal("empty print served without background")
	}
	open = true
	before := served
	if response := start(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); response.Error != errStartOver || served != before {
		t.Fatal("served once the session opens")
	}
}

// The start window reads the state of the start alone: nothing of the
// islets, the settings nor the networks; of the policy, the welcome and the
// adding of islets.
func TestStartState(t *testing.T) {
	full := &agentv1.Response{
		Vault:          &agentv1.VaultState{Exists: true},
		Persons:        []*agentv1.PersonEntry{{Id: "a", Name: "Ana"}},
		Places:         []*agentv1.Place{{Id: "p"}},
		Vpns:           []*agentv1.Vpn{{Id: "v"}},
		ComputerVpn:    &agentv1.Vpn{Name: "Siège"},
		Archipelagos:   &agentv1.Archipelagos{},
		ManagedHostUsb: []string{"1:2"},
		Computer:       []byte(`{"publicName":"x"}`),
		Organization:   []byte(`{"name":"Osixia"}`),
		Input: &agentv1.InputSettings{
			Keyboard:      &agentv1.KeyboardSettings{Layout: "fr"},
			Pointer:       &agentv1.PointerSettings{LeftHanded: true},
			Accessibility: &agentv1.StartAccessibility{},
		},
		NetworkVm: &agentv1.NetworkVm{Connected: true, Networks: []*agentv1.WifiNetwork{{}}, Saved: []*agentv1.SavedWifi{{}}},
		Policy:    []byte(`{"welcome":{"value":false},"isletChanges":{"value":false,"imposed":true}}`),
	}
	r := startState(full)
	if r.Vault == nil || len(r.Persons) != 1 || string(r.Organization) != `{"name":"Osixia"}` || !r.NetworkVm.GetConnected() {
		t.Fatalf("start state lost: %v", r)
	}
	if len(r.Places) != 0 || len(r.Vpns) != 0 || r.ComputerVpn != nil || r.Archipelagos != nil || len(r.ManagedHostUsb) != 0 || len(r.Computer) != 0 {
		t.Fatalf("more than the start: %v", r)
	}
	if r.Input.GetKeyboard().GetLayout() != "fr" || r.Input.GetPointer() != nil || r.Input.GetAccessibility() == nil {
		t.Fatalf("input: %v", r.Input)
	}
	if len(r.NetworkVm.Networks) != 0 || len(r.NetworkVm.Saved) != 0 || len(full.NetworkVm.Networks) != 1 {
		t.Fatal("networks given, or the full state changed")
	}
	if got := string(r.Policy); got != `{"isletChanges":{"value":false,"imposed":true},"welcome":{"value":false}}` {
		t.Fatalf("policy %s", got)
	}
	if startPolicy(nil) != nil || startPolicy([]byte("{")) != nil {
		t.Fatal("no policy read as one")
	}
	if r := startState(&agentv1.Response{PolicyFileData: []byte("part"), PolicyFileSize: 9}); string(r.PolicyFileData) != "part" || r.PolicyFileSize != 9 {
		t.Fatal("part of the background lost")
	}
	if r := startState(&agentv1.Response{Enrollment: &agentv1.Enrollment{Step: agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE, Code: "ABCD2345"}}); r.GetEnrollment().GetCode() != "ABCD2345" {
		t.Fatal("enrollment lost")
	}
}

// Of the islets of the policy, the start reads only that there are some it
// makes or gives the person (Response.islets_provided): never their names
// nor their settings, and no islet in the policy it reads.
func TestStartPolicyIslets(t *testing.T) {
	ctx := context.Background()
	required := `{"islets":{"work":{"image":"acme/office","memoryMiB":{"value":4096},"installed":{"value":true,"imposed":true}}}}`
	initial := `{"islets":{"work":{"image":"acme/office","initialImage":"` + strings.Repeat("c", 64) + `"}}}`
	for document, provided := range map[string]bool{
		`{"welcome":{"value":true}}`: false,
		`{"islets":{"work":{"image":"acme/office","installed":{"value":true}}}}`: false,
		required: true,
		initial:  true,
	} {
		store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
		if err != nil {
			t.Fatal(err)
		}
		call := withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil)
		if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: []byte(document)}); r.Error != "" {
			t.Fatalf("%s: %s", document, r.Error)
		}
		full := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
		r := startState(full)
		if full.IsletsProvided != provided || r.IsletsProvided != provided {
			t.Fatalf("%s: islets provided %v, at the start %v", document, full.IsletsProvided, r.IsletsProvided)
		}
		if got := string(r.Policy); strings.Contains(got, "islets") || strings.Contains(got, "work") || strings.Contains(got, "acme") || strings.Contains(got, "4096") || strings.Contains(got, "ccc") {
			t.Fatalf("islets given: %s", got)
		}
	}
}

// The socket of the start window is its account's alone, 0600; a stale one
// of that account is replaced, a socket still served is not.
func TestListenOwned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "start.sock")
	l, err := listenOwned(path, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}
	if _, err := listenOwned(path, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("a socket served replaced")
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	l, err = listenOwned(path, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatalf("stale socket kept: %v", err)
	}
	l.Close()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenOwned(file, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("a file replaced")
	}
}

// Its mode is set while it is root's: osixia-atoll-agent, without
// CAP_FOWNER, may not change that of a socket already given.
func TestListenOwnedModeBeforeOwner(t *testing.T) {
	given := false
	chmod, chown := socketChmod, socketChown
	defer func() { socketChmod, socketChown = chmod, chown }()
	socketChmod = func(path string, mode os.FileMode) error {
		if given {
			return os.ErrPermission
		}
		return os.Chmod(path, mode)
	}
	socketChown = func(string, int, int) error { given = true; return nil }
	l, err := listenOwned(filepath.Join(t.TempDir(), "start.sock"), 30000, 30000)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if !given {
		t.Fatal("not given")
	}
}

// Of the USB devices, the start sees the keyboards that wait alone, their
// code and nothing of their name, and may answer them.
func TestStartWaitingKeyboards(t *testing.T) {
	full := &agentv1.Response{UsbVm: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{
		{BusId: "1-1", Product: "K120", Serial: "A1", Input: agentv1.InputState_INPUT_STATE_WAITING, KeyboardCode: "123456", KeyboardTyped: "12"},
		{BusId: "1-2", Product: "K120", Input: agentv1.InputState_INPUT_STATE_ACCEPTED},
		{BusId: "1-3", Product: "Clé", Input: agentv1.InputState_INPUT_STATE_WAITING},
		{BusId: "1-4", Product: "Stick", Environment: "e"},
	}}}
	got := startState(full).GetUsbVm().GetDevices()
	if len(got) != 1 || got[0].BusId != "1-1" || got[0].KeyboardCode != "123456" || got[0].KeyboardTyped != "12" || got[0].Product != "" || got[0].Serial != "" {
		t.Fatalf("waiting keyboards: %v", got)
	}
	if startState(&agentv1.Response{UsbVm: &agentv1.UsbVm{Connected: true}}).UsbVm != nil {
		t.Fatal("no keyboard waits: the USB shown")
	}
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_USB_ACCEPT, agentv1.Action_ACTION_USB_REFUSE} {
		if !startAllowed(&agentv1.Request{Action: a, Id: "1-1"}, "") {
			t.Fatalf("%s refused at the start", a)
		}
	}
	if startAllowed(&agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-1"}, "") {
		t.Fatal("a device given to an islet from the start")
	}
}
