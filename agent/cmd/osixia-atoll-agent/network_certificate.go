package main

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"time"

	"github.com/osixia/atoll/agent/internal/mdmreport"
	"github.com/osixia/atoll/agent/internal/netcert"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The certificate of this computer for the enterprise networks that ask for
// one (ARCHITECTURE.md 9.5, « Certificat de l’ordinateur »): its key, made
// in the TPM for the first such network the policy gives, or for the
// request the administrator saves, never leaves it. The network VM has each
// signature asked of netvm.Manager, which decides.

// networkCertificate is set once at the start of osixia-atoll-agent, before
// the network VM; nil in the tests.
var networkCertificate *netcert.Computer

// openNetworkCertificate opens the certificate kept in dir, or given by the
// configuration of the computer.
func openNetworkCertificate(dir string, policies *policystore.Store) *netcert.Computer {
	c := &netcert.Computer{Path: filepath.Join(dir, "network-certificate.json"), Held: tpmHeld, Write: writeComputerVPNKey, Changed: stateChanges.bump,
		Configured: func() string { return policies.Computer().NetworkCertificateNow() }}
	if theTPM() != nil {
		c.TPM = &tpmkey.TPM{Path: enrollmentTPM}
	}
	return c
}

var errNetworkKeyLocked = errors.New("Cet ordinateur est verrouillé. Déverrouillez-le avant de continuer.")

// withNetworkCertificate adds to the local API the certificate of this
// computer for the enterprise networks: its state while a network asks for
// it (asked) or it has a key, and the actions of the administrator
// (withAdmin): the request of the key written on a USB key, the certificate
// read on one, the key changed, the computer unlocked. None is a setting:
// they are permitted under a network the MDM imposes. side gives the files
// of the USB keys.
func withNetworkCertificate(call func(context.Context, *agentv1.Request) *agentv1.Response, cert *netcert.Computer, side func() storageFiles, asked, locked func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		var files []*agentv1.UsbFile
		own := true
		switch r.Action {
		case agentv1.Action_ACTION_SAVE_NETWORK_REQUEST:
			var saved *agentv1.UsbFile
			if saved, err = saveNetworkRequest(cert, side(), r.UsbDevice); err == nil {
				files = []*agentv1.UsbFile{saved}
			}
		case agentv1.Action_ACTION_INSTALL_NETWORK_CERTIFICATE:
			var data []byte
			if data, err = read(side(), r.UsbFile, agentv1.FileKind_FILE_KIND_CERTIFICATE); err == nil {
				err = cert.Install(data)
			}
			if err == nil {
				log.Printf("network-certificate-installed%s", imputed())
			}
		case agentv1.Action_ACTION_CHANGE_NETWORK_KEY:
			if locked() {
				err = errNetworkKeyLocked
			} else if err = cert.Change(); err == nil {
				log.Printf("network-key-changed%s", imputed())
			}
		default:
			own = false
		}
		if own {
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		response.NetworkCertificate = shownNetworkCertificate(cert, asked())
		if own {
			response.UsbFiles = files
		}
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

// saveNetworkRequest writes the request of the key, made if there is none,
// on the USB key device.
func saveNetworkRequest(cert *netcert.Computer, side storageFiles, device string) (*agentv1.UsbFile, error) {
	if side == nil {
		return nil, errNoKeys
	}
	name, data, err := cert.Request()
	if err != nil {
		return nil, err
	}
	var w *usbvm.Write
	if w, err = side.NewWrite(device, ""); err != nil {
		return nil, err
	}
	written, err := w.Write(name, data)
	if err != nil {
		return nil, err
	}
	return &agentv1.UsbFile{BusId: device, Path: written, Size: uint64(len(data))}, nil
}

// networkCertificateNow is the state of the certificate, the key made or
// tried again when a network asks for it; used is false while none does and
// there is no key.
func networkCertificateNow(cert *netcert.Computer, asked bool) (state netcert.State, request string, until time.Time, used bool) {
	if asked {
		cert.Prepare()
	}
	state, request, until = cert.Status()
	return state, request, until, asked || request != ""
}

func shownNetworkCertificate(cert *netcert.Computer, asked bool) *agentv1.NetworkCertificate {
	state, request, until, used := networkCertificateNow(cert, asked)
	if !used {
		return nil
	}
	shown := &agentv1.NetworkCertificate{State: agentv1.NetworkCertificateState(reportedState(state)), Request: request}
	if !until.IsZero() {
		shown.Until = until.Unix()
	}
	return shown
}

// reportedState is state for the MDM, and for the interface, whose values
// are the same.
func reportedState(state netcert.State) mdmreportv1.NetworkCertificateState {
	switch state {
	case netcert.Ready:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_READY
	case netcert.Missing:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_MISSING
	case netcert.Expired:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_EXPIRED
	case netcert.Early:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_EARLY
	case netcert.OtherKey:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_OTHER_KEY
	case netcert.Unsupported:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_UNSUPPORTED
	case netcert.KeyLost:
		return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_KEY_LOST
	}
	// Unused, a network asking for it: about to be made.
	return mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_BUSY
}

// networkCertificateReport is what the MDM knows of the certificate, asked
// for by the network of one of the people of the computer; nil without use.
func networkCertificateReport(cert *netcert.Computer, policies []policy.Policy) *mdmreport.NetworkCertificate {
	asked := false
	for _, p := range policies {
		asked = asked || p.AsksNetworkCertificate()
	}
	state, request, until, used := networkCertificateNow(cert, asked)
	if !used {
		return nil
	}
	return &mdmreport.NetworkCertificate{State: reportedState(state), Request: request, Until: until}
}
