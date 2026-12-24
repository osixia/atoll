package main

import (
	"context"
	"errors"
	"log"
	"sync/atomic"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// errReserved refuses a reserved function while the administrator mode is
// closed (ARCHITECTURE.md 12.10).
var errReserved = errors.New("Ouvrez d’abord le mode administrateur.")

// errCodeRequired refuses it while the computer requires a code and none
// is set (admin.RequireCode, ARCHITECTURE.md 12.10).
var errCodeRequired = errors.New("Un code administrateur est exigé sur cet ordinateur : choisissez-le d’abord.")

// reserved tells whether r asks a reserved function: adding or removing an
// islet, trusting a catalog or no longer, changing a policy, taking direct
// Internet from the computer. Preparing again a version of the system left
// aside is one too, which the state of the updates tells
// (systemOperations.withheld).
func reserved(r *agentv1.Request) bool {
	switch r.Action {
	case agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP, agentv1.Action_ACTION_CLEAN_ISLET_IMAGES, agentv1.Action_ACTION_FORGET_GUEST_SERVICE,
		agentv1.Action_ACTION_TAKE_JOURNAL_KEY,
		agentv1.Action_ACTION_RETURN_SYSTEM, agentv1.Action_ACTION_WITHDRAW_SYSTEM_RETURN,
		agentv1.Action_ACTION_SAVE_NETWORK_REQUEST, agentv1.Action_ACTION_INSTALL_NETWORK_CERTIFICATE, agentv1.Action_ACTION_CHANGE_NETWORK_KEY:
		return true
	case agentv1.Action_ACTION_REMOVE_PERSON, agentv1.Action_ACTION_COMPLETE_ISLET_RESET, agentv1.Action_ACTION_ADD_ISLET, agentv1.Action_ACTION_REMOVE_ISLET, agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, agentv1.Action_ACTION_ADD_CATALOG, agentv1.Action_ACTION_REMOVE_CATALOG, agentv1.Action_ACTION_SET_CATALOG_TOKEN, agentv1.Action_ACTION_SET_POLICY, agentv1.Action_ACTION_SET_COMPUTER, agentv1.Action_ACTION_SET_ORGANIZATION, agentv1.Action_ACTION_PUT_POLICY_FILE, agentv1.Action_ACTION_ENROL_ORG_VPN, agentv1.Action_ACTION_SAVE_ORG_VPN_REQUEST, agentv1.Action_ACTION_CHANGE_COMPUTER_VPN_KEY, agentv1.Action_ACTION_ADOPT_NETWORK, agentv1.Action_ACTION_RELEASE_NETWORK, agentv1.Action_ACTION_EXPORT_POLICY, agentv1.Action_ACTION_IMPORT_POLICY, agentv1.Action_ACTION_CANCEL_POLICY_TRANSFER, agentv1.Action_ACTION_RECOVER_PENDING_IMPORT,
		agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE, agentv1.Action_ACTION_ERASE_COMPUTER:
		return true
	// A renewal asked for empties an islet, as a reset; one the policy
	// imposes is checked against it (updateIslet).
	case agentv1.Action_ACTION_UPDATE_ISLET:
		return r.IsletRenew && !r.IsletRenewAutomatic
	case agentv1.Action_ACTION_SET_TUNNELS_ONLY:
		return r.Environment == vpn.HostEnvironment && r.Enabled
	// Giving a function back to the computer lowers the protection
	// (ARCHITECTURE.md 11.6.5); strengthening it does not.
	case agentv1.Action_ACTION_HOLDER_GIVE_BACK:
		return true
	// So does lending a device to the computer, at the request of the
	// person (ARCHITECTURE.md 11.6.1); giving it back does not.
	case agentv1.Action_ACTION_SET_LEND_PREFERENCE:
		// Automatic lending must not bypass the administrator code for a loan.
		return policy.Lend(r.Id) == policy.LendAlways
	case agentv1.Action_ACTION_USB_LEND:
		return true
	// Who holds each function is the computer's (ARCHITECTURE.md 11.6.5):
	// changed by its administrator alone, both ways.
	case agentv1.Action_ACTION_HOLDER_TRY:
		return true
	}
	return false
}

// refusedReserved is errReserved, or why the mode cannot open: the
// organisation allows no administration here (admin.CloseWhen), or has not
// confirmed the first code (admin.ManagedWhen).
func refusedReserved() error {
	if a := imputation.Load(); a != nil && *a != nil {
		switch s := (*a).State(); {
		case s.Closed:
			return admin.ErrClosed
		case s.Awaiting:
			return admin.ErrAwaiting
		}
	}
	return errReserved
}

// bySystem tells whether r may be asked by the system for the policy, with
// the administrator mode closed: an islet added under an instance name. The
// agent decides on it then, and admits only the instance the policy has the
// system make (islets.admit, ARCHITECTURE.md 12.10).
func bySystem(r *agentv1.Request) bool {
	return r.Action == agentv1.Action_ACTION_ADD_ISLET && r.IsletInstance != ""
}

// withAdmin adds the administrator mode to the local API, call: its
// actions, its state in every response, and the refusal of a reserved
// function while it is closed. The code never comes back.
func withAdmin(call func(context.Context, *agentv1.Request) *agentv1.Response, a *admin.Admin) func(context.Context, *agentv1.Request) *agentv1.Response {
	snapshot := func(ctx context.Context, err error) *agentv1.Response {
		response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		switch {
		case r.Action == agentv1.Action_ACTION_ADMIN_UNLOCK:
			response = snapshot(ctx, a.Unlock(r.AdminCode))
		case r.Action == agentv1.Action_ACTION_ADMIN_LOCK:
			a.Lock()
			response = snapshot(ctx, nil)
		case r.Action == agentv1.Action_ACTION_SET_ADMIN_CODE:
			response = snapshot(ctx, a.ChangeCode(r.AdminCurrentCode, r.AdminCode, true))
		case reserved(r) && !a.Allowed() && bySystem(r):
			response = call(ctx, r)
		case reserved(r) && !a.Allowed():
			if s := a.State(); s.CodeRequired {
				response = snapshot(ctx, errCodeRequired)
			} else if s.Closed {
				response = snapshot(ctx, admin.ErrClosed)
			} else if s.Awaiting {
				response = snapshot(ctx, admin.ErrAwaiting)
			} else {
				response = snapshot(ctx, errReserved)
			}
		case reserved(r) && a.CheckGeneration() != nil:
			response = snapshot(ctx, admin.ErrUnavailable)
		default:
			response = call(ctx, r)
		}
		s := a.State()
		response.Admin = &agentv1.AdminState{Protected: s.Protected, Open: s.Open, CodeRequired: s.CodeRequired, Closed: s.Closed, Awaiting: s.Awaiting}
		if !s.Until.IsZero() {
			response.Admin.Until = s.Until.Unix()
		}
		if !s.RetryAfter.IsZero() {
			response.Admin.RetryAfter = s.RetryAfter.Unix()
		}
		return response
	}
}

// byAdminCode tells whether the administrator mode is open by the
// administrator code: a computer without one leaves the mode open to all,
// which is not enough to see or remove the people of the other accounts of
// the Linux (ARCHITECTURE.md 6.2).
func byAdminCode(a *admin.Admin) func() bool {
	return func() bool {
		s := a.State()
		return s.Protected && s.Open
	}
}

// codeRequiredBy tells whether the configuration of the computer in force,
// that of the MDM included, requires an administrator code
// (adminCodeRequired, ARCHITECTURE.md 12.10), for admin.RequireCode.
func codeRequiredBy(policies *policystore.Store) func() bool {
	return func() bool { return policies.Computer().AdminCodeRequiredOn() }
}

// mdmEncryptionKey is the encryption key of the MDM that manages the
// computer, from the organization file it follows (mdmOrganization); nil
// without an MDM.
func mdmEncryptionKey(policies *policystore.Store, organizationDir string) []byte {
	if !policies.Managed() {
		return nil
	}
	file, err := mdmOrganization(policies, organizationDir)
	if err != nil {
		log.Printf("encryption key of the MDM: %v", err)
		return nil
	}
	return file.Mdm.EncryptionKey
}

// imputation is the administrator mode whose imputation the audit lines
// of a change of the rules carry (ARCHITECTURE.md 13.2): the person of the
// session; nil before it is open.
var imputation atomic.Pointer[*admin.Admin]

// imputed gives that field, nothing before the mode is known.
func imputed() string {
	if a := imputation.Load(); a != nil && *a != nil {
		return (*a).Imputation()
	}
	return ""
}
